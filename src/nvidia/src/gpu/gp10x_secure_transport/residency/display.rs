//! GP104 four-head VGA return, no VBE and default VGA policy only.
//! _nv057599rm / _nv021767rm / _nv060431rm (580.178.04).
//! This transaction does not detach a display or establish engine ownership.
//! A successful register transfer alone cannot confirm scanout or panel power.
use super::{Error, Residency, NEXT};
use crate::gpu::registers::RegisterIo;
use core::{num::NonZeroU64, sync::atomic::Ordering};
use nv_rs_abi::NvStatus;

const HEADS: [u32; 4] = [0x619e00, 0x619e10, 0x619e20, 0x619e30];

/// OS/HAL boundaries for this specific path. The provider serializes all
/// events and register users, including through the final readback.
pub trait Console: RegisterIo {
    /// _nv021766rm / _nv021767rm notification and policy switch.
    fn switch_vga(&mut self, saving: bool) -> Result<(), NvStatus>;
    /// _nv050971rm after the VGA switch.
    fn before_heads(&mut self) -> Result<(), NvStatus>;
    /// _nv059906rm before the display +1338 callback.
    fn after_heads(&mut self) -> Result<(), NvStatus>;
    /// _nv024085rm with NULL arguments, owner +6e0, immediately after
    /// reading each enabled head. The argument is the service index.
    fn route_head(&mut self, index: u32) -> Result<(), Failure>;
    /// Complete _nv057598rm and confirm independent console restoration.
    fn post_and_verify(&mut self) -> Result<(), NvStatus>;
    /// Client-managed BOOTFB skips the legacy VT PRE/VBE/POST chain.
    fn verify_retained(&mut self) -> Result<(), Failure> {
        Err(Failure::Foreign)
    }
    /// An owner with a captured surface finishes in process context after
    /// IRQ close. Keep the same ticket and exclusion across that boundary.
    fn pixels_pending(&self) -> bool {
        false
    }
}

/// Software state sampled under the supervisor lock. These are not MMIO
/// addresses. Event 2 must belong to this transaction, after dispatch returns.
#[derive(Clone, Copy, Debug, Default)]
pub struct Supervisor {
    pub wait_status: u32,
    pub event_two_completed: bool,
    pub request_pending: bool,   // +192e
    pub transition_active: bool, // +1914
    pub dispatch: [bool; 3],     // +1930..+1932
    pub deferred_work: bool,     // +1f11, +2be0 and outstanding callbacks
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Waiting,
    Returned,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Foreign,
    Resident,
    Sequence,
    Interrupted,
    Wait(u32),
    Clock(crate::gpu::timer::delay::Error),
    Io(NvStatus),
    Readback,
}
impl From<NvStatus> for Failure {
    fn from(error: NvStatus) -> Self {
        Self::Io(error)
    }
}

/// Moving or dropping this key never clears the owner's exclusion.
#[derive(Debug)]
#[must_use]
pub struct Ticket(u64);

#[derive(PartialEq, Eq)]
enum Phase {
    Captured,
    Saved,
    Pixels,
    Waiting,
    Interrupted,
}

pub(super) struct Pending {
    id: u64,
    saved: [(u32, u32); 4],
    phase: Phase,
    has_image: bool,
}

fn read(io: &mut impl RegisterIo, offset: u32) -> Result<u32, Failure> {
    let value = io.read32(offset)?;
    if value == u32::MAX || value >> 20 == 0xbad {
        return Err(Failure::Readback);
    }
    Ok(value)
}

fn field(
    io: &mut impl Console,
    addr: u32,
    mask: u32,
    value: u32,
    twice: bool,
) -> Result<(), Failure> {
    let old = read(io, addr)?;
    // The full-field HAL path reads twice. Refuse an unstable source instead
    // of overwriting a concurrent change on the second read.
    if twice && read(io, addr)? != old {
        return Err(Failure::Readback);
    }
    io.write32(addr, (old & !mask) | (value & mask))?;
    Ok(())
}

impl Pending {
    fn restore(&self, io: &mut impl Console) -> Result<(), Failure> {
        io.switch_vga(false)?;
        for mask in [0x800, 0x8000] {
            field(io, 0x619498, mask, 0, true)?;
        }
        io.before_heads()?;
        for (base, (enable, saved)) in HEADS.into_iter().zip(self.saved) {
            field(io, base + 4, 1, enable, true)?;
            for mask in [0xff, 0xff00] {
                field(io, base + 8, mask, 0, false)?;
            }
            for mask in [0xff, 0xff00] {
                field(io, base + 12, mask, saved, false)?;
            }
        }
        field(io, 0x619480, 0x4000, 0, true)?;
        field(io, 0x619494, 8, 0, true)?;
        io.after_heads()?;
        for (index, (base, (enable, _))) in (4..).zip(HEADS.into_iter().zip(self.saved)) {
            if read(io, base + 4)? & 1 != enable {
                return Err(Failure::Readback);
            }
            if enable != 0 {
                io.route_head(index)?;
            }
        }
        io.post_and_verify()?;
        self.verify_heads(io)
    }

    fn verify_heads(&self, io: &mut impl RegisterIo) -> Result<(), Failure> {
        // Additional driver validation, outside the original VT_PRE trace.
        // A late event 2 can copy the now cleared +8 back over +12.
        for (base, (enable, saved)) in HEADS.into_iter().zip(self.saved) {
            if read(io, base + 4)? & 1 != enable
                || read(io, base + 8)? & 0xffff != 0
                || read(io, base + 12)? & 0xffff != saved
            {
                return Err(Failure::Readback);
            }
        }
        Ok(())
    }
}

/// The display can return while its own instance is retained. It cannot
/// return across a firmware allocation. Dropping this key never frees VRAM.
#[must_use]
pub struct VideoClaim(u64);

impl Residency {
    /// Retain the complete system reservation, including the display
    /// prefix and adjacent BAR/page-table storage. The physical allocator
    /// must commit the same interval before leaving the device lock.
    pub fn hold_video(&mut self, ticket: &Ticket, span: super::Range) -> Result<VideoClaim, Error> {
        if self.occupied().is_some() {
            return Err(Error::Busy);
        }
        if span.start >= span.end || span.start & 0xffff != 0 || span.end > (1 << 40) {
            return Err(Error::Geometry);
        }
        if !self
            .display
            .as_ref()
            .is_some_and(|p| p.id == ticket.0 && p.phase == Phase::Captured)
        {
            return Err(Error::Foreign);
        }
        self.video = Some((ticket.0, span));
        Ok(VideoClaim(ticket.0))
    }

    pub fn matches_video(&self, ticket: &Ticket, key: Option<&VideoClaim>) -> bool {
        match (self.video, key) {
            (None, None) => true,
            (Some((id, _)), Some(k)) => id == k.0 && id == ticket.0,
            _ => false,
        }
    }

    /// Only a still captured, unmodified console can cancel an unused
    /// grant. A failed installation leaves the display interrupted.
    pub fn cancel_video(&mut self, key: &VideoClaim) -> Result<(), Error> {
        if !self.video.is_some_and(|(id, _)| id == key.0)
            || !self
                .display
                .as_ref()
                .is_some_and(|p| p.id == key.0 && p.phase == Phase::Captured && !p.has_image)
        {
            return Err(Error::Foreign);
        }
        self.video = None;
        Ok(())
    }

    /// Retain the allocator and device lock. All uses of this reservation
    /// have ended, including outstanding fetches, IRQ work and DMA.
    pub fn release_video(&mut self, key: &VideoClaim) -> Result<(), Error> {
        if !self.video.is_some_and(|(id, _)| id == key.0) {
            return Err(Error::Foreign);
        }
        if self.display_held() {
            return Err(Error::Busy);
        }
        self.video = None;
        Ok(())
    }

    /// Freeze the video claim before any read of the previous image.
    /// Even a failed AUX transaction can leave hardware state uncertain.
    pub fn capture_pixels_with<T>(
        &mut self,
        ticket: &Ticket,
        video: &VideoClaim,
        capture: impl FnOnce() -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        if !self.matches_video(ticket, Some(video)) {
            return Err(Failure::Foreign);
        }
        let p = self.display.as_mut().ok_or(Failure::Sequence)?;
        if p.id != ticket.0 || p.phase != Phase::Captured || p.has_image || self.active.is_some() {
            return Err(Failure::Sequence);
        }
        p.phase = Phase::Interrupted;
        let image = capture()?;
        p.has_image = true;
        p.phase = Phase::Captured;
        Ok(image)
    }

    pub fn pixels_pending(&self, ticket: &Ticket) -> bool {
        self.display
            .as_ref()
            .is_some_and(|p| p.id == ticket.0 && p.phase == Phase::Pixels)
    }

    /// One attempt after synchronous IRQ drain. A changed head,
    /// partial transfer or stale claim cannot be retried on this ticket.
    pub fn finish_pixels<I: RegisterIo>(
        &mut self,
        ticket: &Ticket,
        video: &VideoClaim,
        io: &mut I,
        restore: impl FnOnce(&mut I) -> Result<(), Failure>,
        finish: impl FnOnce() -> Result<(), Failure>,
    ) -> Result<Outcome, Failure> {
        if !self.matches_video(ticket, Some(video)) || !self.pixels_pending(ticket) {
            return Err(Failure::Foreign);
        }
        let pending = self.display.as_mut().ok_or(Failure::Sequence)?;
        pending.phase = Phase::Interrupted;
        pending.verify_heads(io)?;
        restore(io)?;
        pending.verify_heads(io)?;
        finish()?;
        self.display = None;
        Ok(Outcome::Returned)
    }

    pub fn display_return_pending(&self) -> bool {
        self.display
            .as_ref()
            .is_some_and(|p| p.phase != Phase::Saved)
    }

    /// Includes a saved console and an interrupted return. Neither may
    /// lose its backing just because the next register read succeeds.
    pub fn display_held(&self) -> bool {
        self.display.is_some()
    }

    /// The caller holds the same device lock through setup and handoff.
    /// No setup after save or a failed/late return. An uncertain posted
    /// write poisons the transaction before a new owner can intervene.
    pub fn prepare_display_with<T>(
        &mut self,
        ticket: &Ticket,
        install: impl FnOnce() -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let p = self
            .display
            .as_mut()
            .filter(|p| p.id == ticket.0)
            .ok_or(Failure::Foreign)?;
        if p.phase != Phase::Captured || self.active.is_some() {
            return Err(Failure::Sequence);
        }
        p.phase = Phase::Interrupted;
        let installed = install()?;
        p.phase = Phase::Captured;
        Ok(installed)
    }

    /// Save before the handoff. A failed save performs no writes. Invalidate
    /// prior inventories, including after a successful return to the console.
    pub fn save_display(
        &mut self,
        generation: NonZeroU64,
        io: &mut impl RegisterIo,
    ) -> Result<Ticket, Error> {
        if self.occupied().is_some() || self.display.is_some() {
            return Err(Error::Busy);
        }
        if generation.get() <= self.last_generation {
            return Err(Error::StaleCapture);
        }
        let mut saved = [(0, 0); 4];
        for (base, head) in HEADS.into_iter().zip(&mut saved) {
            let enable = read(io, base + 4).map_err(Error::Display)?;
            let low = read(io, base + 8).map_err(Error::Display)?;
            let high = read(io, base + 8).map_err(Error::Display)?;
            if (low ^ high) & 0xffff != 0 {
                return Err(Error::Display(Failure::Readback));
            }
            *head = (enable & 1, low & 0xffff);
        }
        let id = NEXT
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::Exhausted)?;
        self.last_generation = generation.get();
        self.display = Some(Pending {
            id,
            saved,
            phase: Phase::Captured,
            has_image: false,
        });
        Ok(Ticket(id))
    }

    /// _nv057598rm with save=1, no VBE. Only a separate, independently
    /// authorized grant may follow a completed switch. In particular a
    /// partially written 619498 must not leave the grant path open.
    pub fn finish_display_save(
        &mut self,
        ticket: &Ticket,
        io: &mut impl Console,
    ) -> Result<(), Failure> {
        self.finish_display_save_with(ticket, io, |_| Ok(()))
    }

    /// Keep grants closed across a board-specific handoff. A failed
    /// request cannot be retried by issuing the same VGA writes again.
    pub fn finish_display_save_with<I: Console>(
        &mut self,
        ticket: &Ticket,
        io: &mut I,
        handoff: impl FnOnce(&mut I) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        let p = self
            .display
            .as_mut()
            .filter(|p| p.id == ticket.0)
            .ok_or(Failure::Foreign)?;
        if p.phase != Phase::Captured {
            return Err(Failure::Sequence);
        }
        p.phase = Phase::Interrupted;
        if p.has_image != io.pixels_pending() {
            return Err(Failure::Foreign);
        }
        if !p.has_image {
            io.switch_vga(true)?;
            for mask in [0x800, 4, 16, 0x8000] {
                field(io, 0x619498, mask, mask & 0x8000, true)?;
            }
        }
        handoff(io)?;
        p.phase = Phase::Saved;
        Ok(())
    }

    /// A notification check must return the display even if the notification
    /// was lost. Finish closing the channel first. Never expose a firmware
    /// grant between that close and supervisor delivery.
    pub fn probe_display_with<I: Console>(
        &mut self,
        ticket: &Ticket,
        io: &mut I,
        cycle: impl FnOnce(&mut I) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        self.finish_display_save_with(ticket, io, cycle)?;
        self.display.as_mut().ok_or(Failure::Sequence)?.phase = Phase::Waiting;
        Ok(())
    }

    /// One bounded decision per supervisor delivery, no poll or retry loop.
    /// The caller retains power and the same serialized owner across waits.
    pub fn return_display(
        &mut self,
        ticket: &Ticket,
        status: Supervisor,
        io: &mut impl Console,
    ) -> Result<Outcome, Failure> {
        self.return_display_with(ticket, io, |_| Ok(status))
    }

    /// Check the ticket and exclude new reservations *before* dispatch.
    /// A callback may already have consumed an interrupt when it fails.
    pub fn return_display_with<I: Console>(
        &mut self,
        ticket: &Ticket,
        io: &mut I,
        dispatch: impl FnOnce(&mut I) -> Result<Supervisor, Failure>,
    ) -> Result<Outcome, Failure> {
        let pending = self
            .display
            .as_mut()
            .filter(|p| p.id == ticket.0)
            .ok_or(Failure::Foreign)?;
        if matches!(pending.phase, Phase::Captured | Phase::Pixels) {
            return Err(Failure::Sequence);
        }
        if pending.phase == Phase::Interrupted {
            return Err(Failure::Interrupted);
        }
        // A saved image may coexist with a separately granted reservation.
        // Return starts only after retirement and then excludes new grants
        // across waits, including when a caller drops its temporary guard.
        if self.active.is_some() {
            return Err(Failure::Resident);
        }
        pending.phase = Phase::Interrupted;
        if pending.has_image != io.pixels_pending() {
            return Err(Failure::Foreign);
        }
        let status = dispatch(io)?;
        pending.phase = Phase::Waiting;
        if status.wait_status != 0 {
            return Err(Failure::Wait(status.wait_status));
        }
        // _nv024937rm returns zero on timer status 0x65 even when +192e
        // is still set. Do not start VT_PRE on the strength of that zero.
        if !status.event_two_completed
            || status.request_pending
            || status.transition_active
            || status.dispatch.contains(&true)
            || status.deferred_work
        {
            return Ok(Outcome::Waiting);
        }
        pending.phase = Phase::Interrupted;
        if pending.has_image {
            // _nv022255rm and _nv000839rm skip legacy console calls when
            // the client owns the screen. Supervisor event 2 independently
            // moves +8 into +12. Check its result without rewriting it.
            pending.verify_heads(io)?;
            io.verify_retained()?;
            if !self.video.is_some_and(|(id, _)| id == ticket.0) {
                return Err(Failure::Foreign);
            }
            pending.phase = Phase::Pixels;
            return Ok(Outcome::Waiting);
        }
        pending.restore(io)?;
        self.display = None;
        Ok(Outcome::Returned)
    }
}
