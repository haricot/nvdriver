// SPDX-License-Identifier: MIT
//! One-shot transfer from the exclusive Linux owner, under the retained
//! operation mutex. No module switch, user ioctl or diagnostic lease.
use super::super::retained::status;
use super::*;
use crate::gp10x_reservation_audit::ReservationAudit;
use core::ffi::c_void;
use nv_rs_core::{
    fifo::load::{
        gp104::window::{self, handoff},
        SCHEDULING_DISABLE,
    },
    gpu::{gp104_compute::Grants, gp104_nvdec_ownership::Origin},
    mmu::{
        gp10x_probe,
        gp10x_reservations::{CaptureId, Evidence::Confirmed},
        vram::Range,
    },
};

unsafe extern "C" {
    fn nv_rs_pci_gp104_compute_begin(p: *mut c_void, ticket: *mut u64) -> i32;
    fn nv_rs_pci_gp104_compute_current(p: *mut c_void, ticket: u64) -> i32;
    fn nv_rs_pci_gp104_compute_drain(p: *mut c_void, ticket: u64) -> i32;
    fn nv_rs_pci_gp104_compute_end(p: *mut c_void, ticket: u64) -> i32;
    fn nv_rs_pci_gp104_compute_abandon(p: *mut c_void, ticket: u64) -> i32;
}

/// No generic BAR writer during transfer. Linux also checks the owning
/// task, power and register aperture under the PCI access lock on each I/O.
pub(super) struct Access<'a> {
    pub(super) lease: &'a GpuLease,
    pub(super) ticket: Option<u64>,
    pub(super) io: &'a mut GpuRegisters,
}

impl gp10x_probe::Io for Access<'_> {
    type Error = i32;

    fn read32(&mut self, offset: u32) -> Result<u32, i32> {
        RegisterIo::read32(self.io, offset).map_err(|_| -5)
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), i32> {
        if offset != SCHEDULING_DISABLE || value > 0x7f {
            return Err(-22);
        }
        window::Io::owned(self)?;
        RegisterIo::write32(self.io, offset, value).map_err(|_| -5)
    }
}

impl window::Io for Access<'_> {
    fn owned(&mut self) -> Result<(), i32> {
        match self.ticket {
            Some(ticket) => check_ticket(self.lease, ticket),
            #[cfg(any(not(test), feature = "host"))]
            None => super::runtime::current(self.lease),
            #[cfg(all(test, not(feature = "host")))]
            None => Err(-95),
        }
    }

    // Keep the register stream private. Only the powered RM worker may
    // identify a mismatch that has already prevented a clean handoff.
    fn note(&mut self, _: u32, _: u32) {}

    #[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
    fn return_mismatch(&mut self, field: u16, expected: u32, observed: u32) {
        if self.ticket.is_none() && field <= 24 {
            crate::adapter_start::gp104_rm_note(self.lease, 0x200 + field, expected);
            crate::adapter_start::gp104_rm_note(self.lease, 0x300 + field, observed);
        }
    }

    #[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
    fn pmu_wpr_restored(&mut self, echo: u32, position: u8) {
        if self.ticket.is_none() {
            crate::adapter_start::gp104_rm_note(self.lease, 0x500, echo);
            crate::adapter_start::gp104_rm_note(self.lease, 0x501, u32::from(position));
        }
    }

    #[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
    fn pmu_vpr_restored(&mut self, observed: u8, position: u8) {
        if self.ticket.is_none() {
            crate::adapter_start::gp104_rm_note(self.lease, 0x504, u32::from(observed));
            crate::adapter_start::gp104_rm_note(self.lease, 0x505, u32::from(position));
        }
    }

    #[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
    fn pmu_wpr_mismatch(&mut self, unload: u32, parked: u32) {
        if self.ticket.is_none() {
            crate::adapter_start::gp104_rm_note(self.lease, 0x502, unload);
            crate::adapter_start::gp104_rm_note(self.lease, 0x503, parked);
        }
    }
}

fn check_ticket(lease: &GpuLease, ticket: u64) -> Result<(), i32> {
    // SAFETY: the retained lease pins the adapter through the synchronous check.
    status(unsafe { nv_rs_pci_gp104_compute_current(lease.pci_token(), ticket) })
}

pub(crate) struct Physical {
    ticket: u64,
    cache: Owner,
    // Compact representation of the eight identical incoming grants.
    // No ticket, empty-list observation or PTOP can supply these rights.
    id: CaptureId,
    span: Range,
    parked: Option<handoff::Parked>,
    drained: bool,
    #[cfg(any(not(test), feature = "host"))]
    pub(super) gr: super::active_gr::Retirement,
}

impl Physical {
    fn attest<T>(&self, value: T) -> Observation<T> {
        Observation::Supplied {
            id: self.id,
            origin: Origin::OwnerAssertion,
            value,
        }
    }
}

// SAFETY: construction is private. The independent allocator and previous
// scheduler owner surrender their rights under the same operation lock.
// The PCI ref, GPU pin and grant survive every unconfirmed retirement.
unsafe impl Exclusion for Physical {
    fn current(&mut self, lease: &GpuLease) -> Observation<Coverage> {
        if self.parked.is_none() || check_ticket(lease, self.ticket).is_err() {
            return Observation::Refused;
        }
        self.attest(Coverage {
            grants: Grants {
                vram: Some(self.id),
                fifo: [Some(self.id); 7],
            },
            vram: self.span,
            cache: self.cache,
            exclusive_pci: Confirmed,
            d0_pinned: Confirmed,
            serialized: Confirmed,
            recovery_clear: Confirmed,
        })
    }

    fn drain(&mut self, lease: &GpuLease, io: &mut GpuRegisters) -> Observation<Quiescence> {
        self.drained = false;
        #[cfg(any(not(test), feature = "host"))]
        if self.gr.verify_retired(lease).is_err() {
            return Observation::Refused;
        }
        let Some(parked) = &self.parked else {
            return Observation::Refused;
        };
        let mut access = Access {
            lease,
            ticket: Some(self.ticket),
            io,
        };
        // Retained has closed the only borrower before entering here.
        // This profile never starts WPR or engines. Require the exact
        // independently verified inactive protection state to survive.
        if parked.verify_quiescent(&mut access, self.cache).is_err() {
            // Even a failed passive capture can advance a selector.
            // Never retry with a new baseline after losing this receipt.
            self.parked = None;
            return Observation::Refused;
        }
        // SAFETY: begin pinned this lease and we still hold the GPU operation mutex.
        if unsafe { nv_rs_pci_gp104_compute_drain(lease.pci_token(), self.ticket) } != 0 {
            return Observation::Refused;
        }
        // The firmware may still change CUR_CTX while the PCI drain runs.
        #[cfg(any(not(test), feature = "host"))]
        if self.gr.verify_retired(lease).is_err() {
            return Observation::Refused;
        }
        self.drained = true;
        self.attest(Quiescence {
            cache: self.cache,
            clients_drained: Confirmed,
            lists_parked: Confirmed,
            engines_idle: Confirmed,
            dma_drained: Confirmed,
            wpr_released: Confirmed,
        })
    }

    fn finish(
        &mut self,
        lease: &GpuLease,
        io: &mut GpuRegisters,
        scratch: &mut TopologyScratch,
        topology: &Topology,
    ) -> Result<(), i32> {
        if !self.drained {
            return Err(-16);
        }
        let mut access = Access {
            lease,
            ticket: Some(self.ticket),
            io,
        };
        self.parked
            .take()
            .ok_or(-116)?
            .give_back(&mut access, self.cache, scratch, topology)?;
        // SAFETY: all clients are gone, the slot is retired, and all seven
        // lists have just been returned under the same checked lease.
        status(unsafe { nv_rs_pci_gp104_compute_end(lease.pci_token(), self.ticket) })
    }
}

impl Storage<'_, Physical> {
    /// # Safety
    /// The exclusive PCI probe must have fenced prior mappings, users and
    /// display before registration. The allocator and previous scheduler
    /// owner cede the complete range and all seven lists to this operation.
    /// Inventory must describe this uninterrupted capture including separate
    /// confirmation of disabled WPR. No external producers, asynchronous
    /// clients, firmware changes or uninstrumented register access are allowed.
    /// On quarantine retain both tables and the scheduler storage permanently.
    #[inline(never)]
    pub(crate) unsafe fn with_transfer<T>(
        &mut self,
        guard: &mut LockedGpuRegisters,
        grants: &Grants,
        inventory: &mut Inventory<'_>,
        operation: impl FnOnce(&mut Retained<'_, Provider<'_, Physical>>) -> Result<T, i32>,
    ) -> Result<T, i32> {
        self.preflight(guard)?;
        let bdf = self.lease.pci_identity()?;
        if (bdf.domain, bdf.bus, bdf.slot, bdf.function) != inventory::TARGET
            || bdf.is_virtfn
            || self.lease.device()? != 0x1be0
            || self.lease.identity()? != (0x13, 4)
        {
            return Err(-19);
        }
        if self.scheduler.cache.state() != nv_rs_core::mmu::engine_cache::State::Empty
            || guard.gp10x_recovery_required()
        {
            return Err(-16);
        }
        let layout = inventory.stage_regions()?;
        let id = layout.binding().id;
        if bdf.gpu_id() != id.gpu_id {
            return Err(-19);
        }
        if !grants.covers(id) {
            return Err(-116);
        }
        guard
            .gp104_residency_io()
            .0
            .check_generation(id.generation)
            .map_err(reservation_errno)?;
        let pin = self.lease.try_clone()?;
        let pci = pin.pci_token();
        let mut ticket = 0;
        // SAFETY: the checked lease pins the PCI object, the ticket output is
        // exclusive, and all paths below call either end or abandon on this task.
        status(unsafe { nv_rs_pci_gp104_compute_begin(pci, &mut ticket) })?;
        *self.held = Some(ManuallyDrop::new((
            pin,
            Physical {
                ticket,
                cache: self.token,
                id,
                span: layout.grant_range(),
                parked: None,
                drained: false,
                #[cfg(any(not(test), feature = "host"))]
                gr: Default::default(),
            },
        )));
        let result = self
            .take_empty(guard, inventory, ticket)
            .and_then(|_| self.run_parked(guard, inventory, &layout, operation));
        match result {
            Ok(outcome) => {
                self.unpin();
                outcome
            }
            Err(error) => {
                // SAFETY: begin succeeded and the task still holds the pinned
                // reference. Unlock PCI config without releasing any grants.
                status(unsafe { nv_rs_pci_gp104_compute_abandon(pci, ticket) })?;
                Err(error)
            }
        }
    }

    #[inline(never)]
    fn take_empty(
        &mut self,
        guard: &mut LockedGpuRegisters,
        inventory: &Inventory<'_>,
        ticket: u64,
    ) -> Result<(), i32> {
        check_ticket(self.lease, ticket)?;
        let capacity = self.capture_scheduler(guard, inventory, fifo::State::Enabled)?;
        let io = guard.gp104_residency_io().1;
        let mut access = Access {
            lease: self.lease,
            ticket: Some(ticket),
            io,
        };
        let cycle = handoff::protection_cycle(&mut access)?;
        inventory.verify_audit(&ReservationAudit::from_snapshot(capacity, cycle.snapshot))?;
        let cache = self
            .scheduler
            .cache
            .published(self.token)
            .map_err(|_| -116)?;
        let (_, owner) = &mut **self.held.as_mut().ok_or(-16)?;
        owner.parked = Some(handoff::Parked::transfer(
            &mut access,
            &cache,
            &mut self.scheduler.scratch,
            &self.scheduler.topology,
            cycle,
        )?);
        Ok(())
    }
}
