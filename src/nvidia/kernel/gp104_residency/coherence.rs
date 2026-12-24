// SPDX-License-Identifier: MIT
//! Ordered system-memory echo before admitting a first payload copy.
//! The transfer profile parks PCI bus mastering. It cannot provide Device.
//! This check is scoped to the DMA route tested, not GPU cache coherency
//! for a different aperture, a CUDA launch or a VRAM transfer.
use super::{
    super::channel::{cleanup, coherent, errno, PROBE_DMA_BITS},
    active_gr::Active,
};
use crate::dma::LinuxDma;
use core::ffi::c_void;
use nv_rs_core::{
    dma::{Handle, Manager, Pin, PinKind},
    le::idx,
    mmu::{engine_cache::Owner, gp10x_reservations::CaptureId, v2_map::PAGE_4K},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Binding {
    pub id: CaptureId,
    pub cache: Owner,
    pub pci: *mut c_void,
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

/// Three disjoint byte ranges inside one fresh coherent Linux mapping.
/// These are DMA addresses, never VRAM offsets, GPU VAs or CPU pointers.
pub(crate) struct Echo {
    pub source: u64,
    pub reply: u64,
    pub completion: u64,
    pub bytes: u32,
}

/// # Safety
/// Only the exclusive DMA engine owner can implement this interface. Hold
/// a live, powered PCI and module reference and serialize all submissions
/// and removal on this task, with no pending work or alternate writers.
/// dma_owner must freshly verify DMA permission, bus mastering, engine,
/// route and generation. A parked ticket or an idle queue cannot grant it.
///
/// submit_echo must recheck the binding, have the device read source and
/// echo exactly those bytes to reply, then release the first observed
/// word to completion with system scope. Wait for bounded completion.
/// No host or aperture fallback. Errors can mean partial submission.
/// drain_echo must independently verify retirement on this registration,
/// including translations, before success, even on an earlier error.
/// Hold the mapping, module and all exclusions until successful drain.
pub(crate) unsafe trait Device {
    fn dma_owner(&mut self) -> Result<Binding, i32>;
    fn submit_echo(&mut self, owner: Binding, echo: Echo) -> Result<(), i32>;
    fn drain_echo(&mut self, owner: Binding) -> Result<(), i32>;
}

// Private scratch arrangement only. Leave guards on both sides of each
// range and give the completion word its own cache line.
const SOURCE: u64 = 64;
const REPLY: u64 = PAGE_4K / 2;
const COMPLETION: u64 = PAGE_4K - 128;
const WORDS: usize = 6;
const CHUNK: usize = 64;

struct Pattern([u32; WORDS]);

impl Pattern {
    fn new(id: CaptureId, token: u64, second: bool) -> Self {
        // dma_adapter.c allocate_token() never recycles a live or old
        // token. Carry all 64 bits independently of the short signal.
        let generation = id.generation.get();
        let mask = if second { u32::MAX } else { 0 };
        Self([
            ((token as u32 & !3) | 1) ^ mask,
            token as u32 ^ mask,
            (token >> 32) as u32 ^ mask,
            id.gpu_id ^ mask,
            generation as u32 ^ mask,
            (generation >> 32) as u32 ^ mask,
        ])
    }

    fn expected_word(&self, offset: u64, complete: bool) -> u32 {
        if offset == COMPLETION {
            return if complete { self.0[0] } else { 0 };
        }
        for start in [SOURCE, REPLY] {
            if let Some(delta) = offset.checked_sub(start) {
                if let Some(&word) = self.0.get((delta / 4) as usize) {
                    return if start == REPLY && !complete {
                        !word
                    } else {
                        word
                    };
                }
            }
        }
        self.0[0] ^ offset as u32
    }
}

struct Scratch {
    memory: Manager<LinuxDma, 1>,
    handle: Handle,
    base: u64,
    flight: Option<Pin>,
}

impl Scratch {
    /// # Safety
    /// The caller holds the powered and authorized PCI owner while sleeping.
    // Construct the manager in its final Gate slot. Returning an opaque
    // allocation through another stack frame would import memcpy.
    #[inline(always)]
    unsafe fn allocate(pci: *mut c_void) -> Result<Self, i32> {
        // SAFETY: the live PCI owner is pinned through explicit cleanup.
        let (memory, handle, base) =
            unsafe { coherent(pci, PROBE_DMA_BITS, PAGE_4K, PAGE_4K, PAGE_4K - 1) }?;
        Ok(Self {
            memory,
            handle,
            base,
            flight: None,
        })
    }

    // CPU copies are possible only while the Manager has no mapping/work
    // pins. Every other byte is a guard, including the rest of the final line.
    #[inline(never)]
    fn page(&mut self, pattern: &Pattern, complete: bool) -> Result<(), i32> {
        let mut bytes = [0; CHUNK];
        for start in (0..PAGE_4K).step_by(CHUNK) {
            if complete {
                self.memory
                    .read_cpu(self.handle, start, &mut bytes)
                    .map_err(errno)?;
            }
            for at in (0..CHUNK).step_by(4) {
                let word = pattern.expected_word(start + at as u64, complete);
                if !complete {
                    idx::put_u32(&mut bytes, at, word);
                } else if idx::u32(&bytes, at) != word {
                    return Err(-5);
                }
            }
            if !complete {
                self.memory
                    .write_cpu(self.handle, start, &bytes)
                    .map_err(errno)?;
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn stage_echo(&mut self, id: CaptureId, second: bool) -> Result<Pattern, i32> {
        let info = self.memory.info(self.handle).map_err(errno)?;
        let pattern = Pattern::new(id, info.backing.token, second);
        self.page(&pattern, false)?;
        self.memory
            .flush_system_memory(self.handle)
            .map_err(errno)?;
        self.memory
            .sync_for_device(self.handle, 0, PAGE_4K)
            .map_err(errno)?;
        Ok(pattern)
    }

    fn observe_echo(&mut self, expected: u32) -> Result<(), i32> {
        // Synchronize even the release cache line for No-Snoop. Seeing the
        // signal only permits a later acquire and a full data comparison.
        self.memory
            .sync_for_cpu(self.handle, COMPLETION, 4)
            .map_err(errno)?;
        let info = self.memory.info(self.handle).map_err(errno)?;
        let mapping = info.mapping.ok_or(-5)?;
        // SAFETY: this dedicated, aligned coherent word is held in-flight
        // and the sole device writer releases it after the echo payload.
        let raw = unsafe {
            self.memory
                .backend()
                .read_shared_word(&info.backing, &mapping, COMPLETION)
        }
        .map_err(|e| e.0)?;
        if u32::from_le(raw) != expected {
            return Err(-5);
        }
        Ok(())
    }

    fn retire_echo(
        &mut self,
        device: &mut (impl Device + ?Sized),
        owner: Binding,
    ) -> Result<(), i32> {
        if self.flight.is_some() {
            device.drain_echo(owner)?;
            if let Some(pin) = self.flight.take() {
                if let Err(failure) = self.memory.unpin(pin) {
                    self.flight = Some(failure.pin);
                    return Err(errno(failure.error));
                }
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn exchange(
        &mut self,
        owner: Binding,
        device: &mut (impl Device + ?Sized),
        pattern: &Pattern,
    ) -> Result<(), i32> {
        // Keep the pin across ambiguous submission and drain failures.
        self.flight = Some(
            self.memory
                .pin(self.handle, PinKind::InFlight)
                .map_err(errno)?,
        );
        let echo = Echo {
            source: self.base + SOURCE,
            reply: self.base + REPLY,
            completion: self.base + COMPLETION,
            bytes: (WORDS * 4) as u32,
        };
        let observed = device
            .submit_echo(owner, echo)
            .and_then(|()| self.observe_echo(pattern.0[0]));
        self.retire_echo(device, owner)?;
        observed?;
        self.memory
            .sync_for_cpu(self.handle, 0, PAGE_4K)
            .map_err(errno)?;
        self.page(pattern, true)
    }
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
            let pattern = self.scratch.stage_echo(self.owner.id, second)?;
            self.check_path()?;
            self.scratch.exchange(self.owner, self.device, &pattern)?;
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
        if self.scratch.flight.is_none() {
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
            self.scratch.retire_echo(self.device, self.owner)?;
            cleanup(&mut self.scratch.memory)?;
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
