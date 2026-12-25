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
use core::ffi::c_void;
use nv_rs_core::mmu::{engine_cache::Owner, gp10x_reservations::CaptureId};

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
/// Hold the mapping, module and all exclusions until successful drain.
pub(crate) unsafe trait Device {
    fn dma_owner(&mut self) -> Result<Binding, i32>;
    fn submit_echo(&mut self, owner: Binding, echo: &Echo) -> Result<(), i32>;
    fn drain_echo(&mut self, owner: Binding) -> Result<(), i32>;
}

/// One admission, tied to the same GR and engine borrows throughout. A
/// failed drain leaves the pin held and allows only an explicit close retry.
/// Dropping the owner on failure leaves LinuxDma and its PCI reference live.
#[must_use]
pub(crate) struct Gate<'a, 'g, D: ?Sized> {
    active: &'a mut Active<'g>,
    device: &'a mut D,
    owner: Binding,
    scratch: Scratch,
    attempted: bool,
    closed: bool,
}

impl<'a, 'g, D: Device + ?Sized> Gate<'a, 'g, D> {
    pub(crate) fn prepare(active: &'a mut Active<'g>, device: &'a mut D) -> Result<Self, i32> {
        let owner = device.dma_owner()?;
        owner.verify_gr(active)?;
        // SAFETY: Device owns the live permission and Active pins this exact
        // registration under the operation mutex. Linux checks DMA admission.
        let scratch = unsafe { Scratch::allocate(owner.pci) }?;
        Ok(Self {
            active,
            device,
            owner,
            scratch,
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
                |device, echo| device.submit_echo(owner, echo),
                |device| device.drain_echo(owner),
            )?;
            self.check_path()?;
        }
        Ok(())
    }

    pub(crate) fn with_verified<T>(
        &mut self,
        copy: impl FnOnce(&mut D) -> Result<T, i32>,
    ) -> Result<T, i32> {
        if self.attempted || self.closed {
            return Err(-16);
        }
        self.attempted = true;
        let measured = self.measure();
        if !self.scratch.in_flight() {
            self.close()?;
        }
        measured?;
        self.check_path()?;
        let result = copy(self.device);
        self.check_path()?;
        result
    }

    pub(crate) fn close(&mut self) -> Result<(), i32> {
        if !self.closed {
            self.attempted = true;
            self.scratch
                .retire_echo(|| self.device.drain_echo(self.owner))?;
            self.scratch.close()?;
            self.closed = true;
        }
        Ok(())
    }
}

// Keep the gate in its own frame. If this owner cannot retire the page,
// losing the gate also permanently bars release of this registration.
#[inline(never)]
fn measure(
    active: &mut Active<'_>,
    device: &mut dyn Device,
    copy: &mut dyn FnMut(&mut dyn Device) -> Result<(), i32>,
    outstanding: &mut bool,
) -> Result<(), i32> {
    let mut gate = Gate::prepare(active, device)?;
    let result = gate.with_verified(|d| copy(d));
    *outstanding = !gate.closed;
    result
}

/// Private Rust entry for the DMA owner. Keep the promoted channel and
/// its mappings borrowed across both rounds and the first synchronous copy.
/// A parked PCI owner cannot implement Device. No mode switch is implicit.
#[unsafe(no_mangle)]
#[inline(never)]
pub(crate) fn nv_rs_gp104_before_copy(
    held: &mut super::probe::RetainedGpu<'_, '_>,
    plan: &nv_rs_core::gpu::gp10x_activation::Plan,
    view: &crate::rmapi_engine::Gp104GrView<'_, crate::rmapi_node::kernel_alloc::KernelAlloc>,
    device: &mut dyn Device,
    copy: &mut dyn FnMut(&mut dyn Device) -> Result<(), i32>,
) -> Result<(), i32> {
    let mut outstanding = false;
    let result = super::active_gr::with_active(held, plan, view, |active| {
        measure(active, device, copy, &mut outstanding)
    });
    if outstanding {
        held.quarantine_dma();
        return Err(result.err().unwrap_or(-16));
    }
    result
}

#[cfg(test)]
#[path = "coherence_tests.rs"]
pub(crate) mod tests;
