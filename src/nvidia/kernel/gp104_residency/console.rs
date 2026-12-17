//! GP104 0208, four heads, no VBE, default VGA policy. No automatic entry.
//! The service owner must provide interrupt ownership, OS work, clock
//! methods and independent panel verification. A register bank is insufficient.
#[path = "interrupt.rs"]
pub(crate) mod interrupt;
use super::channel::{instance::Connection, Authority, Page};
use super::supervisor::{Dispatcher, Handler};
use crate::gpu::{GpuLease, GpuRegisters, LockedGpuRegisters};
use core::num::NonZeroU32;
use nv_rs_abi::NvStatus;
use nv_rs_core::{
    gpu::{
        acr_inputs,
        gp10x_secure_transport::residency::{
            display::{Console, Failure, Outcome, Supervisor, Ticket},
            Error,
        },
        registers::RegisterIo,
        timer::{self, delay},
    },
    mmu::gp10x_reservations::CaptureId,
};

/// Software fields, not board defaults or values to infer from a VGA dump.
#[derive(Clone, Copy)]
pub(crate) struct Bios {
    pub restore_bit: bool, // GPU +909
    pub record_bit: bool,  // GPU +90a
    pub blocked: bool,     // GPU +929
    pub option: bool,      // GPU +970
    pub selector: u8,      // VBIOS +65c
}

/// All methods run under the same owner lock. Do not reacquire that lock.
/// The capture identifier is sampled from the retained software owner.
/// Absent objects in a known configuration differ from unavailable evidence.
pub(crate) trait Services {
    fn capture(&self) -> CaptureId;
    fn switch(&mut self, event: u32, argument: u32) -> Result<(), NvStatus>;
    /// None means no +2068 object. The table length is a byte at +170.
    fn entries(&self) -> Result<Option<u8>, NvStatus>;
    fn entry_key(&mut self, index: u8) -> Result<u8, NvStatus>;
    fn veto(&mut self, index: u8) -> Result<bool, NvStatus>;
    fn enabled(&mut self, index: u8) -> Result<bool, NvStatus>;
    /// A nonzero RM lookup status becomes None. Err is a transport failure.
    fn query(&mut self, key: u32, attr: u32) -> Result<Option<u32>, NvStatus>;
    fn minimum(&self) -> u32;
    fn apply(&mut self, value: u32) -> Result<(), NvStatus>;
    fn send(&mut self, key: u32, descriptor: &[u32; 66]) -> Result<(), NvStatus>;
    fn finish(&mut self, argument: u32) -> Result<(), NvStatus>;
    /// Record the VBIOS result and updated GPU +929 on this owner.
    fn record_scratch(&mut self, status: NvStatus, blocked: bool);
    /// Timer owner and policy for the same GPU. Independent bound on polls.
    fn timer_state(&self) -> Result<delay::GpuState, NvStatus>;
    fn poll_limit(&self) -> NonZeroU32;
    fn diagnostic(&mut self, event: delay::Diagnostic);
    /// Complete the software POST and independently check the output.
    fn post_and_verify(
        &mut self,
        io: &mut GpuRegisters,
        connection: Option<Connection>,
    ) -> Result<(), NvStatus>;
}

// _nv050971rm / _nv019952rm. The second indexed lookup fetches the
// selected element. Require a stable table under the operation lock.
fn update_owner(s: &mut impl Services) -> Result<(), NvStatus> {
    let Some(count) = s.entries()? else {
        return Ok(());
    };
    for index in 0..count {
        if s.entry_key(index)? != 7 {
            continue;
        }
        if s.entry_key(index)? != 7 {
            return Err(NvStatus::INVALID_LOCK_STATE);
        }
        if s.veto(index)? || !s.enabled(index)? {
            return Ok(());
        }
        let value = s.query(0x56, 0x40)?.unwrap_or(0).max(s.minimum());
        if value != 0 {
            s.apply(value)?;
            let mut descriptor = [0; 66];
            descriptor[0] = value;
            descriptor[0xec / 4] = 0x40;
            descriptor[0xf0 / 4] = 0x2043;
            descriptor[0x104 / 4] = 2;
            s.send(0x56, &descriptor)?;
            s.finish(0)?;
        }
        break;
    }
    Ok(())
}

struct Backend<'a, S> {
    io: &'a mut GpuRegisters,
    bios: &'a mut Bios,
    services: &'a mut S,
    connection: Option<Connection>,
    pixels: bool,
}

impl<S> RegisterIo for Backend<'_, S> {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        let v = self.io.read32(offset)?;
        if v == u32::MAX || v >> 20 == 0xbad {
            return Err(NvStatus::INVALID_ARGUMENT);
        }
        Ok(v)
    }
    fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
        self.io.write32(offset, value)
    }
}

// Only _nv059553rm's short delay, GP104 +1c0 = _nv059608rm.
// Invalid samples stop this transaction. It has no authority to run timer
// recovery or assume that a zero returned after recovery is elapsed time.
impl<S: Services> delay::Io for Backend<'_, S> {
    fn gpu_state(&mut self) -> Result<Option<delay::GpuState>, NvStatus> {
        self.services.timer_state().map(Some)
    }
    fn attached_now(&mut self) -> Result<bool, NvStatus> {
        let state = self.services.timer_state()?;
        Ok(state.attached_915 && state.reset_918 as u8 == 0)
    }
    fn trace_enabled_now(&mut self) -> Result<bool, NvStatus> {
        Ok(self.services.timer_state()?.trace_4de0)
    }
    fn time_lo_ns(&mut self) -> Result<timer::LowSample, timer::Error> {
        let low = self
            .io
            .read32(timer::TIME_LO)
            .map_err(timer::Error::Unavailable)?;
        if low & 31 != 0 {
            return Err(timer::Error::Unavailable(NvStatus::INVALID_ARGUMENT));
        }
        Ok(timer::LowSample::Direct(low))
    }
    fn time_ns(&mut self) -> Result<timer::Sample, timer::Error> {
        Err(timer::Error::Unavailable(NvStatus::NOT_SUPPORTED))
    }
    fn diagnostic(&mut self, event: delay::Diagnostic) {
        self.services.diagnostic(event);
    }
}

impl<S: Services> Console for Backend<'_, S> {
    fn switch_vga(&mut self, saving: bool) -> Result<(), NvStatus> {
        self.services
            .switch(0x0e00_e664, if saving { 0x3f0000 } else { 0x720000 })
    }
    fn before_heads(&mut self) -> Result<(), NvStatus> {
        update_owner(self.services)
    }
    fn after_heads(&mut self) -> Result<(), NvStatus> {
        // _nv059906rm, VGA field 0x4f through _nv060431rm.
        let selector = self.bios.selector;
        if self.bios.option && selector != 0xff {
            let old = self.read32(0x61949c)?;
            if self.read32(0x61949c)? != old {
                return Err(NvStatus::INVALID_LOCK_STATE);
            }
            self.write32(0x61949c, (old & !0x400) | (u32::from(selector & 1) << 10))?;
        }
        // _nv060200rm. When both software flags are known clear, the
        // read-only leaf returns 0x3f. _nv057599rm still invokes +1338.
        // Preserve the leaf result separately from POST. MMIO errors
        // above and below remain fatal, including an actual Err(0x3f).
        let word = acr_inputs::vbios_slot_238(self, 0)?;
        if self.bios.restore_bit {
            let value = (word & !1) | u32::from(self.bios.blocked);
            acr_inputs::vbios_slot_240(self, 0, value)?;
        } else if self.bios.record_bit {
            self.bios.blocked = word & 1 != 0;
        }
        let status = if self.bios.restore_bit || self.bios.record_bit {
            NvStatus::OK
        } else {
            NvStatus(0x3f)
        };
        self.services.record_scratch(status, self.bios.blocked);
        Ok(())
    }
    fn route_head(&mut self, index: u32) -> Result<(), Failure> {
        // Clock +6e0 _nv020714rm(index, 1, 0). _nv020445rm maps 4..7
        // to 16..19 hex, +390 to 10..13 hex and +608 to these four words.
        if !(4..8).contains(&index) {
            return Err(Failure::Sequence);
        }
        let addr = 0x614140 + (index - 4) * 0x800;
        let old = self.read32(addr)?;
        if old & 2 == 0 {
            return Ok(());
        }
        // _nv021381rm direct write, +5f8 _nv020681rm -> timer +180.
        self.write32(addr, old & !2)?;
        let limit = self.services.poll_limit();
        let status = delay::delay_ns(self, 5000, limit).map_err(Failure::Clock)?;
        if status != NvStatus::OK {
            // The outer stock callback ignores this status. Never certify
            // the panel or release the exclusion after a failed delay.
            return Err(Failure::Io(status));
        }
        Ok(())
    }
    fn pixels_pending(&self) -> bool {
        self.pixels
    }
    fn post_and_verify(&mut self) -> Result<(), NvStatus> {
        // _nv057598rm tests +929 again, *after* the route dispatch.
        if self.bios.blocked {
            return Err(NvStatus::NOT_SUPPORTED);
        }
        self.services.post_and_verify(self.io, self.connection)?;
        // A retained scanout can be repaired while our instance remains
        // installed. Keep the display ticket until the independent copy
        // and both readbacks. Table retirement still requires the old base.
        if self.pixels {
            let c = self.connection.ok_or(NvStatus::INVALID_LOCK_STATE)?;
            return c
                .retained(self.io)
                .map_err(|_| NvStatus::INVALID_LOCK_STATE);
        }
        if let Some(c) = self.connection {
            c.returned(self.io)
                .map_err(|_| NvStatus::INVALID_LOCK_STATE)?;
        }
        Ok(())
    }
}

/// No register access on drop. The per-probe residency slot, not the
/// temporary Linux guard, owns the exclusion and the saved words.
#[must_use]
pub(crate) struct Session<S> {
    gpu: GpuLease,
    ticket: Ticket,
    events: Dispatcher,
    id: CaptureId,
    bios: Bios,
    services: S,
    connection: Option<Connection>,
    pixels: bool,
}

fn check(lease: &GpuLease, guard: &LockedGpuRegisters, id: CaptureId) -> Result<(), Failure> {
    if !guard.matches_gpu(lease)
        || lease.identity() != Ok((0x13, 4))
        || lease.device() != Ok(0x1be0)
        || !lease
            .pci_identity()
            .is_ok_and(|pci| !pci.is_virtfn && pci.gpu_id() == id.gpu_id)
    {
        return Err(Failure::Foreign);
    }
    if guard.gp10x_recovery_required() {
        return Err(Failure::Interrupted);
    }
    Ok(())
}

impl<S: Services> Session<S> {
    /// # Safety
    /// Retain power and serialize removal, PM, supervisor delivery and
    /// register users for the whole transaction. Validate the board, HAL,
    /// software fields, VGA policy, service ownership and access rights
    /// before entering. The first call only captures the original image.
    pub(crate) unsafe fn capture(
        lease: &GpuLease,
        guard: &mut LockedGpuRegisters,
        id: CaptureId,
        bios: Bios,
        services: S,
    ) -> Result<Self, Error> {
        check(lease, guard, id).map_err(Error::Display)?;
        if services.capture() != id {
            return Err(Error::StaleCapture);
        }
        if bios.blocked {
            return Err(Error::Display(Failure::Io(NvStatus::NOT_SUPPORTED)));
        }
        let gpu = lease.try_clone().map_err(|_| Error::Foreign)?;
        let (slot, io) = guard.gp104_residency_io();
        let ticket = slot.save_display(id.generation, io)?;
        Ok(Self {
            gpu,
            ticket,
            events: Dispatcher::new(),
            connection: None,
            pixels: false,
            id,
            bios,
            services,
        })
    }

    fn validate(&self, guard: &LockedGpuRegisters) -> Result<(), Failure> {
        check(&self.gpu, guard, self.id)?;
        if self.services.capture() != self.id {
            return Err(Failure::Foreign);
        }
        Ok(())
    }

    /// # Safety
    /// Requires capture's invariants and permission to switch VGA. This
    /// neither stops scanout nor supplies physical memory ownership.
    #[cfg(test)]
    pub(crate) unsafe fn finish_save_leaf(
        &mut self,
        guard: &mut LockedGpuRegisters,
    ) -> Result<(), Failure> {
        self.validate(guard)?;
        let (slot, io) = guard.gp104_residency_io();
        slot.finish_display_save(
            &self.ticket,
            &mut Backend {
                io,
                bios: &mut self.bios,
                services: &mut self.services,
                connection: self.connection,
                pixels: self.pixels,
            },
        )
    }

    fn deliver(
        &mut self,
        guard: &mut LockedGpuRegisters,
        dispatch: impl FnOnce(&mut Dispatcher, &mut Backend<'_, S>) -> Result<Supervisor, Failure>,
    ) -> Result<Outcome, Failure> {
        self.validate(guard)?;
        let (slot, io) = guard.gp104_residency_io();
        slot.return_display_with(
            &self.ticket,
            &mut Backend {
                io,
                bios: &mut self.bios,
                services: &mut self.services,
                connection: self.connection,
                pixels: self.pixels,
            },
            |backend| dispatch(&mut self.events, backend),
        )
    }

    // Isolate the VT leaf for differential tests. No production service
    // can manufacture a successful event-2 snapshot.
    #[cfg(test)]
    pub(crate) unsafe fn resume_leaf(
        &mut self,
        guard: &mut LockedGpuRegisters,
        fixture: Supervisor,
    ) -> Result<Outcome, Failure> {
        self.deliver(guard, |_, _| Ok(fixture))
    }
}

impl<S: Services + Handler> Session<S> {
    /// # Safety
    /// Requires capture's invariants and permission for both the VGA
    /// switch and the direct 0208 initialization blocks. The caller must
    /// own the channel, its timeouts and all intermediate HAL operations.
    /// No part of this call certifies a scanout stop or releases VRAM.
    #[cfg(test)]
    pub(crate) unsafe fn finish_save(
        &mut self,
        guard: &mut LockedGpuRegisters,
    ) -> Result<(), Failure> {
        self.handoff(guard, false, |_, _| Ok(()))
    }

    fn handoff(
        &mut self,
        guard: &mut LockedGpuRegisters,
        probe: bool,
        cycle: impl FnOnce(&mut Backend<'_, S>, u32) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        self.validate(guard)?;
        let (slot, io) = guard.gp104_residency_io();
        let id = self.id;
        let mut backend = Backend {
            io,
            bios: &mut self.bios,
            services: &mut self.services,
            connection: self.connection,
            pixels: self.pixels,
        };
        let handoff = |b: &mut Backend<'_, S>| {
            self.events
                .begin(id, b.io, b.services, b.services.poll_limit())?;
            cycle(b, self.events.saved_clock()?)
        };
        if probe {
            slot.probe_display_with(&self.ticket, &mut backend, handoff)
        } else {
            slot.finish_display_save_with(&self.ticket, &mut backend, handoff)
        }
    }

    /// # Safety
    /// Require the same powered, serialized channel owner as capture, with
    /// explicit authority over the pending direct 0208 event and its ACK.
    /// First delivery is the owned IRQ. Later deliveries enter the wait path.
    pub(crate) unsafe fn resume(
        &mut self,
        guard: &mut LockedGpuRegisters,
    ) -> Result<Outcome, Failure> {
        let id = self.id;
        self.deliver(guard, |events, b| {
            events.poll(id, b.io, b.services, b.services.poll_limit())
        })
    }

    /// # Safety
    /// Only the OS work item for this capture may enter. Retain the same
    /// serialization and power as resume, including for a late delivery.
    pub(crate) unsafe fn worker(
        &mut self,
        guard: &mut LockedGpuRegisters,
        work: CaptureId,
    ) -> Result<Outcome, Failure> {
        if work != self.id {
            return Err(Failure::Foreign);
        }
        if !self.events.queued() {
            return Err(Failure::Sequence);
        }
        self.deliver(guard, |events, b| events.worker(work, b.io, b.services))
    }
}

impl<S: Services + Authority> Session<S> {
    /// # Safety
    /// Same power, exclusion and software ownership as capture. Requires
    /// authority for a fresh single-Core cycle, with no pending events,
    /// DISP+1966 clear and no command submission. Keep the page even on
    /// error until independent physical quiescence has been established.
    pub(crate) unsafe fn finish_save_with_core(
        &mut self,
        guard: &mut LockedGpuRegisters,
        page: &mut Page,
    ) -> Result<(), Failure> {
        self.validate(guard)?;
        page.check(&self.gpu, self.id)?;
        let client = self.services.core_client(self.id)?;
        self.handoff(guard, false, |b, saved| {
            page.cycle(
                b.io,
                b.services,
                client,
                saved,
                b.services.poll_limit(),
                |_, _, _| {},
            )
        })
    }
}

use super::channel::notify::{Binding, ContextOwner, Report, Timing};

impl<S: Services + Timing> Session<S> {
    /// # Safety
    /// As for finish_save_with_core. Both fresh pages are dedicated to this
    /// transaction. The caller holds the direct system-memory channel lease
    /// and the instance installation point, has excluded every competing
    /// writer and fetch, and has separately qualified the address domain
    /// and platform return. Keep all three allocations on uncertain exit.
    /// previous comes from this powered owner's live capture.
    pub(crate) unsafe fn check_core_reply(
        &mut self,
        guard: &mut LockedGpuRegisters,
        page: &mut Page,
        reply: &mut Page,
        table: &mut impl ContextOwner,
        previous: u32,
    ) -> Result<Report, Failure> {
        self.validate(guard)?;
        page.check(&self.gpu, self.id)?;
        if self.connection.is_some() || !self.services.may_sleep() {
            return Err(Failure::Sequence);
        }
        let client = self.services.core_client(self.id)?;
        let request = page.request(reply, client)?;
        let (slot, io) = guard.gp104_residency_io();
        if !slot.matches_video(&self.ticket, table.video()) {
            return Err(Failure::Foreign);
        }
        let video = table.video().is_some();
        let mut binding = Binding::prepare(table, request, io, |owner, io| {
            page.prepare_prefix()?;
            slot.prepare_display_with(&self.ticket, || unsafe {
                owner.install(&self.gpu, io, previous)
            })
        })?;
        let connection = binding.connection;
        self.connection = Some(connection);
        let mut notification = None;
        self.handoff(guard, true, |b, saved| {
            let limit = b.services.poll_limit();
            binding.connection.check(b.io)?;
            page.cycle(b.io, b.services, client, saved, limit, |page, io, owner| {
                // A notification failure is not a close failure. Preserve
                // the former and always run the bounded close on this owner.
                notification = Some(page.submit(reply, &mut binding, io, owner, limit));
            })?;
            if let Err(failure) = binding.retire(b.io) {
                // A failed video-table cleanup after a verified channel
                // close pins the physical grant. It must not suppress the
                // independent display return while the base is still ours.
                if !video {
                    return Err(failure);
                }
                connection.check(b.io)?;
                notification = Some(Err(super::channel::notify::Fault::Access(failure)));
            }
            Ok(())
        })?;
        // For video, only the threaded MSI owner initiates return.
        // Losing a response never frees or retries this transaction.
        Ok(Report {
            notification: notification.ok_or(Failure::Sequence)?,
            restoration: if video {
                Ok(Outcome::Waiting)
            } else {
                unsafe { self.resume(guard) }
            },
        })
    }
}

use super::channel::instance::{
    video::{Plan, Video},
    Instance,
};
use nv_rs_core::gpu::display::evo_context::Object;

impl<S: Services + Authority> Session<S> {
    /// # Safety
    /// The caller owns the authoritative region table, its backup and the
    /// physical grant for this capture. Keep all other allocators, writers,
    /// display fetches from the new range and PRAMIN users excluded until
    /// explicit retirement. Require a fully initialized, zeroed instance.
    pub(crate) unsafe fn reserve_video<'a>(
        &self,
        guard: &mut LockedGpuRegisters,
        page: &Page,
        reply: &Page,
        object: Object,
        plan: Plan<'a>,
    ) -> Result<Instance<Video<'a>>, i32> {
        self.validate(guard).map_err(|_| -116)?;
        page.check(&self.gpu, self.id).map_err(|_| -116)?;
        let client = self.services.core_client(self.id).map_err(|_| -116)?;
        let request = page.request(reply, client).map_err(|_| -116)?;
        Instance::reserve(&self.ticket, guard, page, request, object, plan)
    }
}
