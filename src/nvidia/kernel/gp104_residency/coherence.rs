// SPDX-License-Identifier: MIT
//! Ordered system-memory echo before admitting a first payload copy.
//! The transfer profile parks PCI bus mastering. It cannot provide Device.
//! This check is scoped to the DMA route tested, not GPU cache coherency
//! for a different aperture, a CUDA launch or a VRAM transfer.
use super::{
    active_gr::Active,
    echo::Scratch,
    pascal_copy::{Class, Echo},
};
#[path = "ce_owner.rs"]
pub(crate) mod ce_owner;
use super::super::channel::{errno, manager, prepare, PROBE_DMA_BITS};
use crate::{
    dma::LinuxDma,
    gpu::GpuLease,
    rmapi_engine::gp104_ce::{Exclusive, Scheduler},
};
use core::ffi::c_void;
use nv_rs_core::mmu::{engine_cache::Owner, gp10x_reservations::CaptureId};
use nv_rs_core::{dma::Manager, mmu::v2_map::PAGE_4K};

type Pool = Manager<LinuxDma, 2>;

#[inline(never)]
fn give_back(lease: &GpuLease, memory: &mut Pool) -> Result<(), i32> {
    memory.release_all().map_err(errno)?;
    let dma = memory
        .backend_mut_if_empty()
        .map_err(errno)?
        .take_context()?;
    // SAFETY: this loan is exclusive under the retained operation guard.
    // No work pins, mappings or allocations remain on the C context.
    unsafe { lease.return_gp104_dma(dma) }
}

// Borrow the two-slot manager in place. Moving the live pool through a
// Result would copy the allocation table twice onto the kernel stack.
#[inline(never)]
fn with_pool<T>(
    active: &mut Active<'_>,
    outstanding: &mut bool,
    operation: impl FnOnce(&mut Active<'_>, &mut Pool, &mut bool) -> Result<T, i32>,
) -> Result<T, i32> {
    let lease = &active.lease;
    // SAFETY: Active holds this registration under the operation guard.
    // Leave the loan outstanding on any ambiguous cleanup failure.
    let dma = unsafe { lease.take_gp104_dma() }?;
    *outstanding = true;
    let mut memory = match manager(dma, PROBE_DMA_BITS, ce_owner::BYTES, u32::MAX.into()) {
        Ok(m) => m,
        Err((error, dma)) => {
            // SAFETY: no allocation was attempted.
            unsafe { lease.return_gp104_dma(dma) }?;
            *outstanding = false;
            return Err(errno(error));
        }
    };
    operation(active, &mut memory, outstanding)
}

#[inline(never)]
fn scoped<D: Device + ?Sized, T>(
    active: &mut Active<'_>,
    device: &mut D,
    outstanding: &mut bool,
    operation: impl FnOnce(&mut Gate<'_, '_, D>) -> Result<T, i32>,
) -> Result<T, i32> {
    let owner = device.dma_owner()?;
    owner.verify_gr(active)?;
    with_pool(active, outstanding, |active, memory, outstanding| {
        let mut gate = match Gate::admit(active, device, owner, memory) {
            Ok(gate) => gate,
            Err(error) => {
                give_back(&active.lease, memory)?;
                *outstanding = false;
                return Err(error);
            }
        };
        let result = operation(&mut gate);
        *outstanding = !gate.closed;
        result
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Binding {
    pub id: CaptureId,
    pub cache: Owner,
    pub pci: *mut c_void,
    pub class: Class,
}

impl Binding {
    fn verify_gr(self, active: &mut Active<'_>) -> Result<(), i32> {
        if self.pci.is_null()
            || !active.matches_pci(self.pci)
            || active.id() != self.id
            || active.cache() != self.cache
        {
            return Err(-116);
        }
        active.check()
    }
}

/// # Safety
/// Only the exclusive DMA engine owner can implement this interface. Hold
/// a live, powered PCI and module reference and serialize all submissions
/// and removal on this task, with no pending work or alternate writers.
/// dma_owner must freshly verify DMA permission, bus mastering, engine,
/// route and generation. A parked ticket or an idle queue cannot grant it.
///
/// submit_echo must recheck the binding, submit the entire CE packet on
/// the exclusive physical channel of the verified class, read source and
/// echo exactly those bytes to reply, then release the first observed
/// word to completion with system scope. Wait for bounded completion.
/// No host or aperture fallback. Errors can mean partial submission.
/// drain_echo must independently verify retirement on this registration,
/// including translations, before success, even on an earlier error.
/// stop_queue must withdraw the channel and all translations before
/// releasing the queue pin. Hold every exclusion until successful stop.
pub(crate) unsafe trait Device {
    fn dma_owner(&mut self) -> Result<Binding, i32>;
    fn submit_echo(
        &mut self,
        owner: Binding,
        echo: &Echo,
        memory: &mut Pool,
        active: &mut Active<'_>,
    ) -> Result<(), i32>;
    fn drain_echo(&mut self, owner: Binding) -> Result<(), i32>;
    fn stop_queue(&mut self, owner: Binding, memory: &mut Pool) -> Result<(), i32>;
}

/// One admission, tied to the same GR and engine borrows throughout. A
/// failed drain leaves the pin held and allows only an explicit close retry.
/// Dropping the owner on failure leaves LinuxDma and its PCI reference live.
#[must_use]
pub(crate) struct Gate<'a, 'g, D: ?Sized> {
    active: &'a mut Active<'g>,
    device: &'a mut D,
    owner: Binding,
    scratch: Scratch<'a, 2>,
    attempted: bool,
    closed: bool,
}

impl<'a, 'g, D: Device + ?Sized> Gate<'a, 'g, D> {
    fn admit(
        active: &'a mut Active<'g>,
        device: &'a mut D,
        owner: Binding,
        memory: &'a mut Pool,
    ) -> Result<Self, i32> {
        let (handle, base) = prepare(memory, PAGE_4K, PAGE_4K).map_err(errno)?;
        Ok(Self {
            active,
            device,
            owner,
            scratch: Scratch {
                memory,
                handle,
                base,
                flight: None,
            },
            attempted: false,
            closed: false,
        })
    }

    fn check_path(&mut self) -> Result<(), i32> {
        self.owner.verify_gr(self.active)?;
        if self.device.dma_owner()? != self.owner {
            return Err(-116);
        }
        Ok(())
    }

    #[inline(never)]
    fn measure(&mut self) -> Result<(), i32> {
        for second in [false, true] {
            let pattern = self.scratch.stage_echo(
                self.owner.id.gpu_id,
                self.owner.id.generation.get(),
                second,
            )?;
            self.check_path()?;
            let owner = self.owner;
            self.scratch.exchange(
                owner.class,
                self.device,
                &pattern,
                |device, echo, memory| device.submit_echo(owner, echo, memory, self.active),
                |device| device.drain_echo(owner),
            )?;
            self.check_path()?;
        }
        Ok(())
    }

    // Keep an ambiguous retirement distinct from an invalid echo whose
    // producer has been verifiably withdrawn. Only the latter may free pages.
    #[inline(never)]
    fn measure_and_stop(&mut self) -> Result<Result<(), i32>, i32> {
        if self.attempted || self.closed {
            return Err(-16);
        }
        self.attempted = true;
        let measured = self.measure();
        if self.scratch.in_flight() {
            // A drain failed. No automatic retry or loan return.
            return measured.and(Err(-16));
        }
        self.device.stop_queue(self.owner, self.scratch.memory)?;
        Ok(measured)
    }

    #[inline(never)]
    pub(crate) fn with_verified<T>(
        &mut self,
        copy: impl FnOnce(&mut D) -> Result<T, i32>,
    ) -> Result<T, i32> {
        let measured = self.measure_and_stop()?;
        self.scratch.memory.release_all().map_err(errno)?;
        // Return neither the loan nor the registration to another caller
        // during the continuation, even though its echo pages are gone.
        let result = measured.and_then(|()| {
            self.check_path()?;
            let result = copy(self.device);
            self.check_path()?;
            result
        });
        self.return_loan()?;
        result
    }

    fn return_loan(&mut self) -> Result<(), i32> {
        give_back(&self.active.lease, self.scratch.memory)?;
        self.closed = true;
        Ok(())
    }

    pub(crate) fn close(&mut self) -> Result<(), i32> {
        if !self.closed {
            self.attempted = true;
            self.scratch
                .retire_echo(|| self.device.drain_echo(self.owner))?;
            self.device.stop_queue(self.owner, self.scratch.memory)?;
            self.return_loan()?;
        }
        Ok(())
    }
}

pub(crate) struct Target<'a> {
    pub engine: &'a mut crate::rmapi_engine::LiveEngine,
    pub table: &'a nv_rs_core::rmapi::channel::Table<crate::rmapi_node::kernel_alloc::KernelAlloc>,
    pub client: u32,
    pub channel: u32,
}

#[unsafe(no_mangle)]
#[inline(never)]
pub(crate) fn nv_rs_gp104_before_copy(
    held: &mut super::probe::RetainedGpu<'_, '_>,
    plan: &nv_rs_core::gpu::gp10x_activation::Plan,
    target: Target<'_>,
    authority: &mut dyn Exclusive,
    copy: &mut dyn FnMut() -> Result<(), i32>,
) -> Result<(), i32> {
    with_target(held, plan, target, authority, Some(copy))
}

/// The first measurement is terminal. Unlike a continuation, it must cut
/// MASTER and confirm PCI drain while both coherent allocations are live.
/// Never derive a permit for a later copy from the result.
#[unsafe(no_mangle)]
#[inline(never)]
pub(crate) fn nv_rs_gp104_measure_terminal(
    held: &mut super::probe::RetainedGpu<'_, '_>,
    plan: &nv_rs_core::gpu::gp10x_activation::Plan,
    target: Target<'_>,
    authority: &mut dyn Exclusive,
) -> Result<(), i32> {
    with_target(held, plan, target, authority, None)
}

/// Keep GR pinned while the scheduler mutates only its private CE state.
/// A GR sample and a list submission must never alias the mutable engine.
#[inline(never)]
fn with_target(
    held: &mut super::probe::RetainedGpu<'_, '_>,
    plan: &nv_rs_core::gpu::gp10x_activation::Plan,
    target: Target<'_>,
    authority: &mut dyn Exclusive,
    copy: Option<&mut dyn FnMut() -> Result<(), i32>>,
) -> Result<(), i32> {
    use super::active_gr;
    use crate::rmapi_engine::Gp104GrView;
    // Keep the original route across every early error, including a failed
    // first GR read. Without an identifiable grant only quarantine is safe.
    let mut pending = if copy.is_none() {
        match authority.current() {
            Ok(port) => Some(port),
            Err(error) => return finish(held, true, Err(error)),
        }
    } else {
        None
    };
    let engine = core::cell::RefCell::new(target.engine);
    let mut outstanding = false;
    let result = active_gr::with_sampler(
        held,
        plan,
        |held| {
            let read = engine.try_borrow().map_err(|_| -16)?;
            active_gr::sample(
                held,
                plan,
                &Gp104GrView {
                    engine: &read,
                    table: target.table,
                    client: target.client,
                    channel: target.channel,
                },
            )
        },
        |active| {
            let instance = target
                .table
                .channel(target.client, target.channel)
                .ok_or(-116)?
                .instance
                .address;
            let port = authority.current()?;
            if pending.is_some_and(|p| p != port) {
                return Err(-116);
            }
            port.owner.verify_gr(active)?;
            let run =
                |authority: &mut dyn Exclusive,
                 operation: &mut dyn FnMut(&mut dyn Device) -> Result<(), i32>| {
                    Scheduler::with_private(&engine, plan, instance, port, authority, |scheduler| {
                        ce_owner::PascalCe::with_queue(scheduler, |device| operation(device))
                    })
                };
            if let Some(copy) = copy {
                return run(authority, &mut |device| {
                    scoped(active, device, &mut outstanding, |gate| {
                        gate.with_verified(|_| copy())
                    })
                });
            }
            with_pool(active, &mut outstanding, |active, memory, outstanding| {
                let mut retirement = Ok(());
                let measured = run(authority, &mut |device| {
                    if device.dma_owner()? != port.owner {
                        return Err(-116);
                    }
                    port.owner.verify_gr(active)?;
                    let mut gate = Gate::admit(active, device, port.owner, memory)?;
                    let stopped = gate.measure_and_stop();
                    retirement = stopped.map(|_| ());
                    stopped?
                });
                // A failed park may already have reached the device. Consume
                // the one attempt before calling it, even after a CE error.
                let port = pending.take().ok_or(-116)?;
                finish_terminal(active, memory, outstanding, retirement, || {
                    authority.park_dma(port)
                })?;
                measured
            })
        },
    );
    if let Some(port) = pending {
        // Admission failed before a queue or scratch page could be exposed.
        if let Err(error) = authority.park_dma(port) {
            return finish(held, true, Err(error));
        }
    }
    finish(held, outstanding, result)
}

// Contain even a failed withdrawal. PCI drain cannot override a missing
// engine retirement, and neither can a clean read of the GR instance.
#[inline(never)]
fn finish_terminal(
    active: &mut Active<'_>,
    memory: &mut Pool,
    outstanding: &mut bool,
    retirement: Result<(), i32>,
    park: impl FnOnce() -> Result<(), i32>,
) -> Result<(), i32> {
    park()?;
    retirement?;
    active.check()?;
    give_back(&active.lease, memory)?;
    *outstanding = false;
    Ok(())
}

fn finish(
    held: &mut super::probe::RetainedGpu<'_, '_>,
    outstanding: bool,
    result: Result<(), i32>,
) -> Result<(), i32> {
    if outstanding {
        held.quarantine_dma();
        return Err(result.err().unwrap_or(-16));
    }
    result
}

#[cfg(test)]
#[inline(never)]
pub(crate) fn with_device(
    held: &mut super::probe::RetainedGpu<'_, '_>,
    plan: &nv_rs_core::gpu::gp10x_activation::Plan,
    view: &crate::rmapi_engine::Gp104GrView<'_, crate::rmapi_node::kernel_alloc::KernelAlloc>,
    device: &mut dyn Device,
    copy: &mut dyn FnMut(&mut dyn Device) -> Result<(), i32>,
) -> Result<(), i32> {
    let mut outstanding = false;
    let result = super::active_gr::with_active(held, plan, view, |active| {
        scoped(active, device, &mut outstanding, |gate| {
            gate.with_verified(|d| copy(d))
        })
    });
    finish(held, outstanding, result)
}

#[cfg(test)]
#[path = "coherence_tests.rs"]
pub(crate) mod tests;
