//! GP104 single MSI, exclusive DISP source, physical index zero, no
//! software KDISP mask. The PCI access path sleeps. No MMIO or ACK in top.
use super::super::channel::instance::video::scanout::{Boot, Image};
use super::*;
use crate::irq::{IrqCallbacks, HANDLED, NONE, WAKE_THREAD};
use core::{
    cell::UnsafeCell,
    ffi::c_void,
    marker::PhantomPinned,
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
};

const DISP: u32 = 1 << 26;

/// Software fields from the retained intr owner. Never derive them from
/// the pending register. The default cold PF mask covers other engines.
#[derive(Clone, Copy)]
pub(crate) struct Route {
    pub id: CaptureId,
    pub owned: u32,
    pub allowed: u32,
    pub rail_gated: bool,
}

impl Route {
    fn check(self, id: CaptureId) -> Result<(), Failure> {
        if self.id != id || self.owned != DISP || self.allowed & DISP == 0 || self.rail_gated {
            return Err(Failure::Foreign);
        }
        Ok(())
    }

    /// # Safety
    /// Retain the single physical GP104 producer, D0, verified policy,
    /// exclusive vector and operation lock. Other sources must stay off.
    /// No source ACK, pending clear or unowned register modification.
    pub(crate) unsafe fn program(
        self,
        io: &mut GpuRegisters,
        id: CaptureId,
        was_enabled: bool,
        masked: bool,
    ) -> Result<(), Failure> {
        use super::super::supervisor::{expect, read};
        use nv_rs_core::gpu::gv100::stall::{program, EnableMode, StallPolicy};
        self.check(id)?;
        // Reject an inherited producer before taking over a vector. During
        // close always try to mask our bit even if another source appeared.
        if !was_enabled {
            expect(io, 0x140, 0)?;
        }
        if !masked && (was_enabled || read(io, 0x100)? & DISP != 0) {
            return Err(Failure::Sequence);
        }
        // 580 GP104 +398 -> _nv037753rm / _nv037550rm / _nv013845rm.
        // +3b8 is _nv037748rm (no HUB operations). Only this restricted
        // two-store path is shared with the GV100 implementation.
        program(
            io,
            StallPolicy {
                mode: if masked {
                    EnableMode::Disabled
                } else {
                    EnableMode::Hardware
                },
                reporting: EnableMode::Disabled,
                allowed: self.allowed,
                rm_owned: self.owned,
                hub_sources: 0,
                hub_base: 0,
                rail_gated: self.rail_gated,
            },
        )?;
        // _nv037574rm uses _nv037526rm on GP104. Require the exact raw
        // mask as well, so other enabled sources inhibit admission.
        expect(io, 0x140, if masked { 0 } else { DISP })
    }
}

/// # Safety
/// Keep the same powered PCI owner. Serialize removal, PM and callbacks.
/// locked must enter the sleepable device operation mutex exactly once.
pub(crate) unsafe trait Source {
    fn locked<T>(
        &self,
        gpu: &GpuLease,
        f: impl FnOnce(&mut LockedGpuRegisters) -> Result<T, Failure>,
    ) -> Result<T, Failure>;
}

#[cfg(not(test))]
pub(crate) struct LinuxSource;

#[cfg(not(test))]
unsafe impl Source for LinuxSource {
    fn locked<T>(
        &self,
        gpu: &GpuLease,
        f: impl FnOnce(&mut LockedGpuRegisters) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let mut guard = unsafe { gpu.lock_register_io() }.map_err(|_| Failure::Interrupted)?;
        f(&mut guard)
    }
}

const NEW: u8 = 0;
const WAIT: u8 = 1;
const BUSY: u8 = 2;
const DONE: u8 = 3;
const FAILED: u8 = 4;
const ARMED: u8 = 5;
const PIXELS: u8 = 6;

#[must_use]
pub(crate) struct ReturnIrq<'a, S, L> {
    gpu: GpuLease,
    id: CaptureId,
    source: L,
    route: Route,
    session: UnsafeCell<&'a mut Session<S>>,
    image: Option<UnsafeCell<Image<'a>>>,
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
    /// Confirm the software-owned route independently and hold it fixed
    /// across all calls including unmask, close and failure recovery.
    pub(crate) unsafe fn new(
        session: &'a mut Session<S>,
        source: L,
        route: Route,
    ) -> Result<Self, i32> {
        route.check(session.id).map_err(|_| -95)?;
        if session.connection.is_some() || session.id != session.services.capture() {
            return Err(-116);
        }
        Ok(Self {
            id: session.id,
            gpu: session.gpu.try_clone()?,
            source,
            route,
            session: UnsafeCell::new(session),
            image: None,
            phase: AtomicU8::new(NEW),
            enabled: AtomicBool::new(false),
            pending: AtomicBool::new(false),
            _pin: PhantomPinned,
        })
    }

    /// # Safety
    /// Require Image::save's physical grants (including exclusive AUX,
    /// its status and continuous PTIMER) and new's ownership. Call
    /// before pinning and Linux registration, in process context only.
    pub(crate) unsafe fn save_image(
        &mut self,
        guard: &mut LockedGpuRegisters,
        table: &Instance<Video<'_>>,
        boot: &Boot,
        saved: &'a mut [u8],
        current: &'a mut [u8],
    ) -> Result<(), Failure> {
        if *self.phase.get_mut() != NEW || self.image.is_some() {
            return Err(Failure::Sequence);
        }
        let session = self.session.get_mut();
        session.validate(guard)?;
        let (slot, io) = guard.gp104_residency_io();
        if !slot.matches_video(&session.ticket, Some(table.claim()))
            || !session.services.may_sleep()
        {
            return Err(Failure::Foreign);
        }
        *self.phase.get_mut() = FAILED;
        let image = slot.capture_pixels_with(&session.ticket, table.claim(), || unsafe {
            Image::save(&self.gpu, io, boot, session.id.generation, saved, current)
        })?;
        self.image = Some(UnsafeCell::new(image));
        session.pixels = true;
        *self.phase.get_mut() = NEW;
        Ok(())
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
        if self.image.is_some() && previous != 1 {
            return Err(Failure::Sequence);
        }
        if !self.enabled.load(Ordering::Acquire)
            || !guard.matches_gpu(&self.gpu)
            || self
                .phase
                .compare_exchange(ARMED, BUSY, Ordering::AcqRel, Ordering::Acquire)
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
                    if super::super::supervisor::read(io, 0x100)? & DISP == 0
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
            Ok(Outcome::Waiting)
                if guard.gp104_residency_io().0.pixels_pending(&session.ticket) =>
            {
                PIXELS
            }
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

    pub(crate) fn image_pending(&self) -> bool {
        self.phase.load(Ordering::Acquire) == PIXELS
    }

    /// # Safety
    /// Process context with no GPU lock held. Retain all save_image grants.
    /// The registration owner must synchronously close this exact vector
    /// and drain work for this capture before any AUX request or transfer.
    /// A failed close still owns the callback and its backing allocations.
    pub(crate) unsafe fn close_and_restore_with(
        &self,
        table: &Instance<Video<'_>>,
        close: impl FnOnce() -> Result<(), i32>,
        drain: impl FnOnce(CaptureId) -> Result<(), Failure>,
    ) -> Result<Outcome, Failure> {
        let image = self.image.as_ref().ok_or(Failure::Sequence)?;
        self.phase
            .compare_exchange(PIXELS, BUSY, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| Failure::Sequence)?;
        // Neither the mask callback nor synchronize_irq may wait behind
        // our own operation lock. BUSY excludes concurrent dispatch.
        let result = (|| {
            close().map_err(|_| Failure::Interrupted)?;
            if self.enabled.load(Ordering::Acquire) || self.pending.load(Ordering::Acquire) {
                return Err(Failure::Interrupted);
            }
            drain(self.id)?;
            self.source.locked(&self.gpu, |guard| {
                if !guard.matches_gpu(&self.gpu) {
                    return Err(Failure::Foreign);
                }
                let session = unsafe { &mut **self.session.get() };
                session.validate(guard)?;
                if !session.services.may_sleep() {
                    return Err(Failure::Sequence);
                }
                let link = session.connection.ok_or(Failure::Foreign)?;
                let (slot, io) = guard.gp104_residency_io();
                slot.finish_pixels(
                    &session.ticket,
                    table.claim(),
                    io,
                    |io| unsafe { (&mut *image.get()).restore(&self.gpu, io, link) },
                    || unsafe { (&*image.get()).finish(&self.gpu) },
                )
            })
        })();
        self.phase.store(
            if result.is_ok() { DONE } else { FAILED },
            Ordering::Release,
        );
        result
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

    // Linux mask/unmask are sleepable and serialized by the transition
    // mutex. Never call prepare, arm, quiesce or close under the GPU lock.
    fn gate(&self, masked: bool) -> Result<(), i32> {
        self.source
            .locked(&self.gpu, |guard| {
                if !guard.matches_gpu(&self.gpu) {
                    return Err(Failure::Foreign);
                }
                let (slot, io) = guard.gp104_residency_io();
                if !masked && (!slot.display_return_pending() || slot.occupied().is_none()) {
                    return Err(Failure::Sequence);
                }
                let was_enabled = self.enabled.load(Ordering::Acquire);
                // Retain a possibly live handler on any uncertain unmask.
                if !masked {
                    self.enabled.store(true, Ordering::Release);
                }
                unsafe { self.route.program(io, self.id, was_enabled, masked) }
            })
            .map_err(|_| -5)
    }

    unsafe extern "C" fn mask(ctx: *mut c_void) -> i32 {
        let s = unsafe { &*ctx.cast::<Self>() };
        if let Err(e) = s.gate(true) {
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
        // Linux calls mask on failure. Keep the handler available until
        // masking was actually confirmed by the chip owner.
        match s.gate(false) {
            Ok(()) => {
                s.phase.store(ARMED, Ordering::Release);
                0
            }
            Err(error) => {
                s.phase.store(FAILED, Ordering::Release);
                error
            }
        }
    }

    unsafe extern "C" fn top(ctx: *mut c_void, index: u32) -> u32 {
        let s = unsafe { &*ctx.cast::<Self>() };
        if index != 0 || !s.enabled.load(Ordering::Acquire) {
            return NONE;
        }
        if matches!(
            s.phase.load(Ordering::Acquire),
            DONE | FAILED | NEW | ARMED | PIXELS
        ) {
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
impl<'a, S: Services + Timing> ReturnIrq<'a, S, LinuxSource> {
    /// # Safety
    /// In addition to new's invariants, the caller retains this pinned
    /// context and PCI power through a successful close. No live shared
    /// vector, INTx fallback, concurrent registration or generic GV100 HAL.
    /// Drop the device operation guard before all Linux IRQ transitions.
    pub(crate) unsafe fn prepare<'irq>(
        self: core::pin::Pin<&'irq Self>,
        pci: &crate::pci::LinuxPci,
    ) -> Result<Registration<'irq, 'a, S>, i32> {
        if self.image.is_none() || self.phase.load(Ordering::Acquire) != NEW {
            return Err(-22);
        }
        if self.gpu.pci_token() != pci.lease_pointer() {
            return Err(-19);
        }
        let ctx = core::ptr::NonNull::from(self.get_ref()).cast();
        let irq =
            unsafe { crate::irq::LinuxIrq::prepare(pci, crate::irq::MSI, 1, &Self::OPS, ctx) }?;
        Ok(Registration { owner: self, irq })
    }
}

/// Keep the callback address and Linux registration paired. The unsafe
/// prepare contract extends through a failed close, including failed Drop.
#[cfg(not(test))]
#[must_use]
pub(crate) struct Registration<'irq, 'a, S> {
    owner: core::pin::Pin<&'irq ReturnIrq<'a, S, LinuxSource>>,
    irq: crate::irq::LinuxIrq,
}

#[cfg(not(test))]
impl<S: Services + Timing> Registration<'_, '_, S> {
    pub(crate) fn arm(&mut self) -> Result<(), i32> {
        self.irq.arm()
    }

    /// Abort or retry Linux teardown only. Never clears a display claim.
    pub(crate) fn close(&mut self) -> Result<(), i32> {
        self.irq.close()
    }

    /// # Safety
    /// Keep save_image's physical permissions, power and frozen writers.
    /// Run unlocked in process context. Drain all queued OS work for this
    /// capture. The retained transmitter and VGA mode must already be back.
    pub(crate) unsafe fn close_and_restore(
        &mut self,
        table: &Instance<Video<'_>>,
        drain: impl FnOnce(CaptureId) -> Result<(), Failure>,
    ) -> Result<Outcome, Failure> {
        unsafe {
            self.owner
                .close_and_restore_with(table, || self.irq.close(), drain)
        }
    }
}
