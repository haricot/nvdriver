//! GP104 single MSI, exclusive DISP source, physical index zero, no
//! software KDISP mask. The PCI access path sleeps. No MMIO or ACK in top.
use super::*;
use crate::irq::{IrqCallbacks, HANDLED, NONE, WAKE_THREAD};
use core::{
    cell::UnsafeCell,
    ffi::c_void,
    marker::PhantomPinned,
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
};

/// # Safety
/// Keep the same powered PCI owner. Mask/unmask must flush and verify
/// the actual interrupt producer. Serialize removal, PM and callbacks.
/// locked must enter the sleepable device operation mutex exactly once.
pub(crate) unsafe trait Source {
    fn mask(&self, masked: bool) -> Result<(), i32>;
    fn locked(
        &self,
        gpu: &GpuLease,
        f: impl FnOnce(&mut LockedGpuRegisters) -> Result<Outcome, Failure>,
    ) -> Result<Outcome, Failure>;
}

#[cfg(not(test))]
pub(crate) struct LinuxSource {
    pub owner: core::ptr::NonNull<c_void>,
    pub gate: unsafe fn(core::ptr::NonNull<c_void>, bool) -> Result<(), i32>,
}

#[cfg(not(test))]
unsafe impl Source for LinuxSource {
    fn mask(&self, masked: bool) -> Result<(), i32> {
        unsafe { (self.gate)(self.owner, masked) }
    }
    fn locked(
        &self,
        gpu: &GpuLease,
        f: impl FnOnce(&mut LockedGpuRegisters) -> Result<Outcome, Failure>,
    ) -> Result<Outcome, Failure> {
        let mut guard = unsafe { gpu.lock_register_io() }.map_err(|_| Failure::Interrupted)?;
        f(&mut guard)
    }
}

const NEW: u8 = 0;
const WAIT: u8 = 1;
const BUSY: u8 = 2;
const DONE: u8 = 3;
const FAILED: u8 = 4;

#[must_use]
pub(crate) struct ReturnIrq<'a, S, L> {
    gpu: GpuLease,
    id: CaptureId,
    source: L,
    session: UnsafeCell<&'a mut Session<S>>,
    phase: AtomicU8,
    enabled: AtomicBool,
    pending: AtomicBool,
    _pin: PhantomPinned,
}

/// Only the completed, masked owner can request retirement.
pub(crate) struct Stopped<'a>(&'a GpuLease, CaptureId);
impl Stopped<'_> {
    pub(crate) fn matches(&self, gpu: &GpuLease, id: CaptureId) -> bool {
        self.0.same_owner(gpu) && self.1 == id
    }
}

#[derive(Clone, Copy)]
enum Delivery {
    Interrupt,
    Worker(CaptureId),
    Wait,
}

impl<'a, S: Services + Timing, L: Source> ReturnIrq<'a, S, L> {
    /// # Safety
    /// Retain the capture, all service objects and powered owner until
    /// successful Linux close and OS work drain, even on a mask failure.
    /// The one vector belongs exclusively to this source. Require zero
    /// KDISP software flags and the GP104 fixed table, no other engines.
    pub(crate) unsafe fn new(session: &'a mut Session<S>, source: L) -> Result<Self, i32> {
        if session.connection.is_some() || session.id != session.services.capture() {
            return Err(-116);
        }
        Ok(Self {
            id: session.id,
            gpu: session.gpu.try_clone()?,
            source,
            session: UnsafeCell::new(session),
            phase: AtomicU8::new(NEW),
            enabled: AtomicBool::new(false),
            pending: AtomicBool::new(false),
            _pin: PhantomPinned,
        })
    }

    /// # Safety
    /// As for check_core_reply. Register and arm the source first. The
    /// sequence mutex held here excludes a wake during channel closure.
    pub(crate) unsafe fn begin(
        &self,
        guard: &mut LockedGpuRegisters,
        queue: &mut Page,
        reply: &mut Page,
        table: &mut Instance<Video<'_>>,
        previous: u32,
    ) -> Result<Report, Failure> {
        if !self.enabled.load(Ordering::Acquire)
            || !guard.matches_gpu(&self.gpu)
            || self
                .phase
                .compare_exchange(NEW, BUSY, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Err(Failure::Sequence);
        }
        // BUSY is the only mutable session access, under the operation lock.
        let result = unsafe {
            (**self.session.get()).check_core_reply(guard, queue, reply, table, previous)
        };
        self.phase.store(
            if result.is_ok() { WAIT } else { FAILED },
            Ordering::Release,
        );
        result
    }

    fn dispatch(
        &self,
        guard: &mut LockedGpuRegisters,
        delivery: Delivery,
    ) -> Result<Outcome, Failure> {
        if !guard.matches_gpu(&self.gpu)
            || matches!(delivery, Delivery::Worker(id) if id != self.id)
        {
            return Err(Failure::Foreign);
        }
        if !self.enabled.load(Ordering::Acquire)
            || self
                .phase
                .compare_exchange(WAIT, BUSY, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Err(Failure::Sequence);
        }
        let session = unsafe { &mut **self.session.get() };
        let result = (|| {
            session.validate(guard)?;
            if !session.services.may_sleep() {
                return Err(Failure::Sequence);
            }
            match delivery {
                Delivery::Interrupt => {
                    // _nv037646rm / _nv037675rm, engine 2. A wake alone is
                    // insufficient. The dispatcher checks 6100ac twice.
                    let (_, io) = guard.gp104_residency_io();
                    if super::super::supervisor::read(io, 0x100)? & (1 << 26) == 0
                        || session.events.queued()
                    {
                        return Ok(Outcome::Waiting);
                    }
                }
                Delivery::Worker(id) => {
                    if !session.events.queued() {
                        return Ok(Outcome::Waiting);
                    }
                    return unsafe { session.worker(guard, id) };
                }
                Delivery::Wait => {
                    if !session.events.waiting() {
                        return Ok(Outcome::Waiting);
                    }
                }
            }
            unsafe { session.resume(guard) }
        })();
        let phase = match result {
            Ok(Outcome::Returned) => DONE,
            Ok(Outcome::Waiting) | Err(Failure::Wait(_)) => WAIT,
            Err(_) => FAILED,
        };
        self.phase.store(phase, Ordering::Release);
        result
    }

    /// Service only the queued work for this generation. The caller must
    /// already hold the same operation lock and drain the work before close.
    pub(crate) fn worker(
        &self,
        guard: &mut LockedGpuRegisters,
        id: CaptureId,
    ) -> Result<Outcome, Failure> {
        self.dispatch(guard, Delivery::Worker(id))
    }

    /// One bounded continuation after a timer expiration. It cannot
    /// initiate the first event or convert a missing IRQ into success.
    pub(crate) fn wait(&self, guard: &mut LockedGpuRegisters) -> Result<Outcome, Failure> {
        self.dispatch(guard, Delivery::Wait)
    }

    pub(crate) fn outcome(&self) -> Result<Outcome, Failure> {
        match self.phase.load(Ordering::Acquire) {
            DONE => Ok(Outcome::Returned),
            FAILED => Err(Failure::Interrupted),
            _ => Ok(Outcome::Waiting),
        }
    }

    /// # Safety
    /// Require successful synchronous Linux close and OS work drain
    /// outside the device lock. Under the reacquired lock verify physical
    /// DMA quiescence and invalidate translations before invoking this.
    pub(crate) unsafe fn retire_video(
        &self,
        guard: &mut LockedGpuRegisters,
        id: CaptureId,
        table: &mut Instance<Video<'_>>,
    ) -> Result<(), i32> {
        if id != self.id || !guard.matches_gpu(&self.gpu) {
            return Err(-116);
        }
        if self.phase.load(Ordering::Acquire) != DONE
            || self.enabled.load(Ordering::Acquire)
            || self.pending.load(Ordering::Acquire)
        {
            return Err(-16);
        }
        unsafe { table.drained(guard, Stopped(&self.gpu, self.id)) }
    }

    unsafe extern "C" fn mask(ctx: *mut c_void) -> i32 {
        let s = unsafe { &*ctx.cast::<Self>() };
        if let Err(e) = s.source.mask(true) {
            return e;
        }
        s.enabled.store(false, Ordering::Release);
        s.pending.store(false, Ordering::Release);
        0
    }

    unsafe extern "C" fn unmask(ctx: *mut c_void) -> i32 {
        let s = unsafe { &*ctx.cast::<Self>() };
        if s.phase.load(Ordering::Acquire) != NEW {
            return -16;
        }
        s.enabled.store(true, Ordering::Release);
        // Linux calls mask on failure. Keep the handler available until
        // masking was actually confirmed by the chip owner.
        s.source.mask(false).err().unwrap_or(0)
    }

    unsafe extern "C" fn top(ctx: *mut c_void, index: u32) -> u32 {
        let s = unsafe { &*ctx.cast::<Self>() };
        if index != 0 || !s.enabled.load(Ordering::Acquire) {
            return NONE;
        }
        if matches!(s.phase.load(Ordering::Acquire), DONE | FAILED | NEW) {
            return NONE;
        }
        if s.pending.swap(true, Ordering::AcqRel) {
            HANDLED
        } else {
            WAKE_THREAD
        }
    }

    unsafe extern "C" fn thread(ctx: *mut c_void, index: u32) {
        let s = unsafe { &*ctx.cast::<Self>() };
        if index != 0
            || !s.pending.swap(false, Ordering::AcqRel)
            || !s.enabled.load(Ordering::Acquire)
        {
            return;
        }
        let result = s
            .source
            .locked(&s.gpu, |guard| s.dispatch(guard, Delivery::Interrupt));
        if result.is_err() && !matches!(result, Err(Failure::Wait(_))) {
            // A lock or ownership failure must not consume a later capture.
            let _ = s
                .phase
                .compare_exchange(WAIT, FAILED, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    pub(crate) const OPS: IrqCallbacks = IrqCallbacks {
        mask: Self::mask,
        unmask: Self::unmask,
        top: Self::top,
        thread: Self::thread,
    };
}

#[cfg(not(test))]
impl<S: Services + Timing> ReturnIrq<'_, S, LinuxSource> {
    /// # Safety
    /// In addition to new's invariants, the caller retains this pinned
    /// context and PCI power through a successful close. No live shared
    /// vector, INTx fallback, concurrent registration or generic GV100 HAL.
    pub(crate) unsafe fn prepare(
        self: core::pin::Pin<&Self>,
        pci: &crate::pci::LinuxPci,
    ) -> Result<crate::irq::LinuxIrq, i32> {
        if self.gpu.pci_token() != pci.lease_pointer() {
            return Err(-19);
        }
        let ctx = core::ptr::NonNull::from(self.get_ref()).cast();
        unsafe { crate::irq::LinuxIrq::prepare(pci, crate::irq::MSI, 1, &Self::OPS, ctx) }
    }
}
