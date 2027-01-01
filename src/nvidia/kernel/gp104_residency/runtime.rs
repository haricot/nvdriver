// SPDX-License-Identifier: MIT
//! Max-Q control engine. One non-replayable transfer from the allocator to
//! the registered PCI lease, then to that lease's powered RM worker.
//! No rights come from module parameters, a boot trial or measured capacity.
#[path = "client_owner.rs"]
mod client_owner;
#[path = "extension.rs"]
mod extension;
#[path = "initial.rs"]
pub(super) mod initial;
#[derive(Clone, Copy)]
enum GrBoundary {
    Bind,
    Channel,
    Retire,
}

#[path = "posted.rs"]
mod posted;
use super::{super::retained::status, cession::Loan, physical::Access, *};
use crate::pci::gp104_window::nv_rs_pci_gp104_runtime_current;
use crate::rmapi_engine::gp104_private::{Probe, Step};
use crate::{gp10x_reservation_audit::ReservationAudit, rmapi_engine::LiveEngine};
use core::{
    ffi::c_void,
    mem::MaybeUninit,
    ptr,
    sync::atomic::{AtomicBool, AtomicPtr, Ordering},
};
use nv_rs_core::gpu::gp104_compute::ContextPrefix;
use nv_rs_core::gpu::gp104_fecs_lifecycle::retained::PmuRelease;
use nv_rs_core::{
    fifo::load::gp104::window::handoff,
    gpu::{gp10x_activation::Binding, gp10x_fecs::Discovery},
    mmu::{engine_cache::State, vram::LegacyVramLayout},
};

unsafe extern "C" {
    fn nv_rs_pci_gp104_runtime_handoff(pci: *mut c_void) -> i32;
    fn nv_rs_pci_gp104_runtime_begin(pci: *mut c_void, screen: *mut scanout::LinuxScreen) -> i32;
    fn nv_rs_pci_gp104_runtime_drain(pci: *mut c_void) -> i32;
    fn nv_rs_pci_gp104_runtime_end(pci: *mut c_void) -> i32;
    fn nv_rs_pci_gp104_compute_revoke(pci: *mut c_void);
    fn nv_rs_is_runtime_kthread() -> bool;
}

pub(super) fn current(lease: &GpuLease) -> Result<(), i32> {
    // SAFETY: the retained worker reference pins this exact adapter.
    status(unsafe { nv_rs_pci_gp104_runtime_current(lease.pci_token()) })
}

/// The platform owner must have a qualified load AND unload protocol
/// for the exact signed images. In particular a bounded PMU trial which
/// already tore down GR cannot implement this contract.
///
/// # Safety
/// Keep the display exclusions, firmware, queues, and recovery capability
/// pinned until verified unload. Report the modes of the current powered
/// Falcons. Discover FECS on this boot, from the supplied projection, after
/// the verified ACR load. No DMA submissions, recursive locks or independent
/// selector users. On uncertainty retain all state for recovery.
pub(crate) unsafe trait FirmwareOwner {
    fn preflight(&self, binding: Binding) -> Result<(), i32>;
    fn preflight_transfer(&self, layout: &Layout) -> Result<(), i32>;
    fn modes(&mut self, guard: &mut LockedGpuRegisters) -> Result<SignatureModes, i32>;
    fn publish_and_reset(
        &mut self,
        guard: &mut LockedGpuRegisters,
        instance: u64,
    ) -> Result<Sec2Preparation, i32>;
    fn start_graphics(
        &mut self,
        guard: &mut LockedGpuRegisters,
        secure: &Reservation,
        binding: Binding,
    ) -> Result<(), i32>;
    fn discovery(&self) -> Result<&Discovery, i32>;
    fn gr_firmware(&mut self) -> &mut nv_rs_core::gpu::gp104_fecs_lifecycle::retained::Firmware;
    fn live_attrib_bytes(&self) -> Option<u32>;
    fn unload(
        &mut self,
        guard: &mut LockedGpuRegisters,
        secure: &mut Reservation,
    ) -> Result<Option<PmuRelease>, i32>;
}

// A native first owner has no departing client or transferable grant.
// Keep the two sources distinct through the last generation check.
enum Origin<'a, 'b> {
    Transfer(&'a cession::Departing<'a>, &'a regions::Source<'b>),
    Initial(&'a initial::Survey),
}

// SD-34. Identify the first failed operation after RM withdrawal. These
// codes do not describe completed stages and never authorize a retry.
#[derive(Clone, Copy)]
#[repr(u16)]
enum Retirement {
    Access = 1,
    Owner = 2,
    GenerationBefore = 3,
    Reservation = 4,
    Firmware = 5,
    PmuRelease = 6,
    Parked = 7,
    Drain = 8,
    Release = 9,
    ReturnLists = 10,
    GenerationAfter = 11,
    End = 12,
    Inventory = 13,
}

struct Resources<'a, 'b> {
    ledger: &'a mut probe::Ledger,
    inventory: &'a mut Inventory<'b>,
    scheduler: &'a mut fifo::Storage,
    origin: Origin<'a, 'b>,
}

/// The issuer allocates this in pinned storage, never on a kernel stack.
pub(crate) struct Runtime<'a, 'b> {
    loan: Resources<'a, 'b>,
    firmware: &'a mut dyn FirmwareOwner,
    pci: *mut c_void,
    transferred: Option<posted::Posted>,
    layout: Option<Layout>,
    context: Option<ContextPrefix>,
    token: Option<Owner>,
    pin: Option<GpuLease>,
    parked: Option<handoff::Parked>,
    secure: Option<Reservation>,
    extension: Option<&'a mut extension::Probe>,
    client_maps: Option<&'a [u32]>,
    client_event: Option<crate::gp104_residency::client_event::Event>,
    hold_gr: bool,
    pfifo: bool,
    execute: bool,
    // Set only by a successful bind on this exclusively borrowed scheduler.
    bound_control: Option<Owner>,
}

impl<'a, 'b> Runtime<'a, 'b> {
    #[inline(always)]
    pub(super) fn new(loan: Loan<'a, 'b>, firmware: &'a mut dyn FirmwareOwner) -> Self {
        Self::from_resources(
            Resources {
                ledger: loan.ledger,
                inventory: loan.inventory,
                scheduler: loan.scheduler,
                origin: Origin::Transfer(loan.sender, loan.records),
            },
            firmware,
        )
    }

    fn from_resources(loan: Resources<'a, 'b>, firmware: &'a mut dyn FirmwareOwner) -> Self {
        Self {
            loan,
            firmware,
            pci: ptr::null_mut(),
            transferred: None,
            layout: None,
            context: None,
            token: None,
            pin: None,
            parked: None,
            secure: None,
            extension: None,
            client_maps: None,
            client_event: None,
            hold_gr: false,
            pfifo: false,
            execute: false,
            bound_control: None,
        }
    }

    #[inline(never)]
    fn admit(&mut self, pdev: *mut c_void, pci: *mut c_void) -> Result<(), i32> {
        self.preflight(pdev)?;
        let layout = self.layout.as_ref().ok_or(-116)?;
        // SAFETY: the calling PCI probe has pinned this exact adapter and
        // its private BAR0. No ticket, device enable or console handoff yet.
        self.transferred = Some(unsafe {
            crate::pci::LinuxPci::with_probe_bar(pci, |io| {
                posted::Posted::transfer(io, self.loan.ledger, self.loan.inventory, layout)
            })?
        });
        self.recheck_offer()?;
        self.loan.ledger.quarantined = true;
        // SAFETY: preflight validated all grant classes, display ranges,
        // lender generation, prior users and recovery before any eviction.
        status(unsafe { nv_rs_pci_gp104_runtime_handoff(pci) })?;
        self.recheck_offer()?;
        self.pci = pci;
        Ok(())
    }

    #[inline(never)]
    fn preflight(&mut self, pdev: *mut c_void) -> Result<(), i32> {
        let Origin::Transfer(sender, records) = self.loan.origin else {
            return Err(-116);
        };
        if pdev.is_null() || sender.pdev != pdev || !self.pci.is_null() {
            return Err(-19);
        }
        if self.loan.scheduler.cache.state() != State::Empty {
            return Err(-16);
        }
        Loan {
            ledger: self.loan.ledger,
            sender,
            records,
            inventory: self.loan.inventory,
            scheduler: self.loan.scheduler,
        }
        .preflight()?;
        self.stage()
    }

    #[inline(never)]
    fn stage(&mut self) -> Result<(), i32> {
        let pending = self.loan.inventory.check_regions();
        let layout = pending.as_ref().map_err(|rc| *rc)?;
        self.loan.inventory.stage_span(layout.grant_range())?;
        match self.loan.origin {
            Origin::Initial(survey) if survey.arena == initial::InitialArena::Control => {
                self.firmware.preflight(layout.binding())?
            }
            Origin::Initial(survey) if matches!(survey.arena, initial::InitialArena::ContextPrefix | initial::InitialArena::ClientGroup) => {
                self.stage_context(survey, layout)?;
                return self.recheck_offer();
            }
            // Same physical placement requirements. The cold issuer proves
            // its range under the scrub lease, never through an SD-33 loan.
            Origin::Initial(_) | Origin::Transfer(..) => {
                self.firmware.preflight_transfer(layout)?
            }
        }
        layout.retain_control(&mut self.layout);
        self.recheck_offer()
    }

    // Keep the complete descriptor in the inventory. Project an independent
    // resident view withholding the entire user prefix for ACR, GR and RM.
    #[inline(never)]
    fn stage_context(&mut self, survey: &initial::Survey, outer: &Layout) -> Result<(), i32> {
        if self.context.is_some() || self.layout.is_some() || self.parked.is_some() {
            return Err(-116);
        }
        let input = &*self.loan.inventory;
        let (withheld, request) = survey.private_input(input)?;
        let snapshot = initial::Survey::narrow(input, withheld);
        let pending = Layout::from_inventory(
            snapshot.capacity,
            input.owner,
            snapshot,
            input.protections,
            input.registers,
            request,
        );
        let resident = pending.as_ref().map_err(|_| -116)?;
        let pages = if survey.arena == initial::InitialArena::ClientGroup {
            ContextPrefix::plan_client(outer, resident, input.regions)
        } else {
            ContextPrefix::plan(outer, resident, input.regions)
        }.map_err(|_| -116)?;
        if !pages.matches(resident, input.scratch) {
            return Err(-116);
        }
        self.firmware.preflight_transfer(resident)?;
        resident.retain_control(&mut self.layout);
        self.context = Some(pages);
        Ok(())
    }

    fn generation(&self) -> Result<(), i32> {
        let layout = self.layout.as_ref().ok_or(-116)?;
        let id = self.loan.inventory.owner.id;
        let range = match self.loan.origin {
            Origin::Transfer(sender, _) => sender.check(id)?,
            Origin::Initial(survey) => survey.check(self.loan.inventory)?,
        };
        if id != layout.binding().id {
            return Err(-116);
        }
        match (&self.context, &self.loan.origin) {
            (Some(pages), Origin::Initial(survey))
                if matches!(survey.arena, initial::InitialArena::ContextPrefix | initial::InitialArena::ClientGroup) =>
            {
                let i = &*self.loan.inventory;
                // During the final handback the lists may have returned
                // while the allocation table is still exclusively held.
                let open =
                    pages.matches_open(layout, i.regions) && pages.matches(layout, i.scratch);
                let sealed =
                    pages.matches(layout, i.regions) && pages.matches_open(layout, i.scratch);
                if range != pages.grant_range() || !(sealed || (open && self.parked.is_none())) {
                    return Err(-116);
                }
            }
            (None, _) if range == layout.grant_range() => {}
            _ => return Err(-116),
        }
        // While parked the mutable table holds the entire grant, including
        // the lower extension. The secure slot covers only its upper tail.
        if self.parked.is_some()
            && !self.loan.inventory.regions.regions().iter().any(|r| {
                r.base == range.start
                    && r.limit == range.end - 1
                    && r.reserved
                    && r.reserved_bytes == range.end - range.start
            })
        {
            return Err(-116);
        }
        Ok(())
    }

    #[inline(never)]
    fn recheck_offer(&self) -> Result<(), i32> {
        self.generation()?;
        if let Origin::Transfer(_, records) = self.loan.origin {
            records.verify(self.loan.inventory)?;
        }
        let pending = self.loan.inventory.check_regions();
        let outer = pending.as_ref().map_err(|rc| *rc)?;
        if let Some(pages) = &self.context {
            let layout = self.layout.as_ref().ok_or(-116)?;
            if !pages.matches_open(layout, self.loan.inventory.regions)
                || outer.maxq_context_user_span(layout, self.loan.inventory.regions)
                    != Some(pages.span())
            {
                return Err(-116);
            }
        } else if Some(outer) != self.layout.as_ref() {
            return Err(-116);
        }
        Ok(())
    }

    #[inline(never)]
    fn park_lists(&mut self, lease: &GpuLease, guard: &mut LockedGpuRegisters) -> Result<(), i32> {
        current(lease)?;
        self.recheck_offer()?;
        let input = &mut *self.loan.inventory;
        let capacity = checked_capacity(lease, guard, input.owner)?;
        if capacity != input.snapshot.capacity {
            return Err(-116);
        }
        let (slot, io) = guard.gp104_residency_io();
        let id = input.owner.id;
        slot.check_generation(id.generation)
            .map_err(reservation_errno)?;
        scanout::check_ranges(io, &input.snapshot)?;
        let s = &mut *self.loan.scheduler;
        let token = s.cache.adopt(GpuId(id.gpu_id)).map_err(|_| -16)?;
        fifo::observe_scheduler(io, &mut s.scratch, &input.snapshot, fifo::State::Enabled)?;
        fifo::record_topology(&mut s.topology, &s.scratch);
        let cache = fifo::publish_scheduler(&mut s.cache, token, &s.topology)?;
        let mut access = Access {
            lease,
            io,
            ticket: None,
        };
        let cycle = handoff::protection_cycle(&mut access)?;
        let posted = match self.loan.origin {
            Origin::Initial(survey) => &survey.posted,
            Origin::Transfer(..) => self.transferred.as_ref().ok_or(-116)?,
        };
        posted.revalidate(access.io, cycle)?;
        input.verify_audit(&ReservationAudit::from_snapshot(capacity, cycle.snapshot))?;
        self.token = Some(token);
        self.parked = Some(handoff::Parked::transfer(
            &mut access,
            &cache,
            &mut s.scratch,
            &s.topology,
            cycle,
        )?);
        // Keep both the whole grant and its original region table through
        // engine teardown. The secure claim uses the SAME residency slot.
        input.regions.exchange_regions(input.scratch);
        if let Some(pages) = &mut self.context {
            pages
                .revalidate(self.layout.as_ref().ok_or(-116)?, input.regions)
                .map_err(|_| -116)?;
        }
        Ok(())
    }

    #[inline(never)]
    fn begin(&mut self, lease: &GpuLease) -> Result<(), i32> {
        self.recheck_offer()?;
        self.pin = Some(Self::begin_pci(lease, self.pci)?);
        Ok(())
    }

    #[inline(never)]
    fn begin_pci(lease: &GpuLease, pci: *mut c_void) -> Result<GpuLease, i32> {
        if !lease.matches_pci(pci)
            || lease.pci_identity()?.gpu_id() != inventory::target_gpu()
            || lease.device()? != 0x1be0
            || lease.pci_identity()?.is_virtfn
        {
            return Err(-19);
        }
        let pin = lease.try_clone()?;
        let mut screen = scanout::LinuxScreen::default();
        // SAFETY: paired with end or revoke on this task, with continuous
        // power and an independently retained lease through quarantine.
        status(unsafe { nv_rs_pci_gp104_runtime_begin(pci, &mut screen) })?;
        Ok(pin)
    }

    #[cfg(test)]
    pub(super) fn exercise_reservation(
        &mut self,
        lease: &GpuLease,
        before_retire: impl FnOnce(),
        step: &mut u16,
    ) -> Result<(), i32> {
        self.exercise_transfer(lease, || {}, before_retire, step)
    }

    #[cfg(test)]
    pub(super) fn exercise_transfer(
        &mut self,
        lease: &GpuLease,
        after_handoff: impl FnOnce(),
        before_retire: impl FnOnce(),
        step: &mut u16,
    ) -> Result<(), i32> {
        self.admit(lease.pci_token(), lease.pci_token())?;
        self.begin(lease)?;
        after_handoff();
        if let Err(rc) = self.reserve(lease) {
            // SAFETY: mirror first_open's revocation on the serial mock.
            unsafe { nv_rs_pci_gp104_compute_revoke(self.pci) };
            return Err(rc);
        }
        // The mock has no authenticated firmware. Verify that an occupied
        // live slot on its own cannot bootstrap the control engine.
        {
            // SAFETY: this test runs on a private host register map.
            let mut guard = unsafe { lease.lock_register_io()? };
            assert!(guard.gp104_residency_io().0.occupied().is_some());
            assert!(self.verified_runtime_layout(&mut guard).is_err());
            assert!(self
                .secure
                .as_ref()
                .unwrap()
                .verified_runtime_layout(&mut guard, 0xeb100)
                .is_err());
        }
        before_retire();
        let mut phase = Retirement::Access;
        let result = self.retire(lease, &mut phase);
        *step = phase as u16;
        if self.loan.ledger.quarantined() {
            // SAFETY: release only the serial fixture's simulated PCI exclusion.
            unsafe { nv_rs_pci_gp104_compute_revoke(self.pci) };
        }
        result
    }

    #[inline(never)]
    fn reserve(&mut self, lease: &GpuLease) -> Result<SignatureModes, i32> {
        // SAFETY: powered first open, outside the node and operation locks.
        let mut guard = unsafe { lease.lock_register_io()? };
        self.park_lists(lease, &mut guard)?;
        self.generation()?;
        let input = &*self.loan.inventory;
        let private;
        let (snapshot, request) = match self.loan.origin {
            Origin::Initial(s) if self.context.is_some() => {
                let (withheld, request) = s.private_input(input)?;
                private = initial::Survey::narrow(input, withheld);
                (&private, request)
            }
            _ => (&input.snapshot, input.request),
        };
        // SAFETY: the exclusive table is installed and all seven lists
        // have been surrendered and physically parked under this guard.
        unsafe {
            Reservation::install(
                &mut self.secure,
                lease,
                &mut guard,
                input.owner,
                snapshot,
                input.protections,
                request,
            )?
        };
        let layout = self.layout.as_ref().ok_or(-116)?;
        let claim = self
            .secure
            .as_ref()
            .and_then(|s| s.claim.as_ref())
            .ok_or(-116)?;
        if !layout.matches_claim(claim) {
            return Err(-116);
        }
        if matches!(self.loan.origin, Origin::Initial(s) if s.arena != initial::InitialArena::Control)
        {
            // SD-34. Only after parking and installing the exact claim.
            // Report half-open physical page bounds, never a DMA verdict.
            let span = layout.grant_range();
            crate::adapter_start::gp104_rm_note(lease, 0x601, (span.start >> 12) as u32);
            crate::adapter_start::gp104_rm_note(lease, 0x602, (span.end >> 12) as u32);
        }
        self.firmware.modes(&mut guard)
    }

    #[inline(never)]
    fn boot(&mut self, lease: &GpuLease, inputs: &mut gp10x_secure::Inputs) -> Result<(), i32> {
        let modes = self.reserve(lease)?;
        crate::adapter_start::gp104_rm_note(lease, 3, 0);
        // SAFETY: still powered, outside the register lock, same generation.
        unsafe {
            self.secure
                .as_mut()
                .ok_or(-116)?
                .prepare_in_place(inputs, modes)?
        };
        // SAFETY: no register lock survived preparation.
        let mut guard = unsafe { lease.lock_register_io()? };
        self.generation()?;
        current(lease)?;
        // CPU preparation released the operation guard. Require the exact
        // parked channels, protection words and cursors again before the
        // first PRAMIN store, even with a still valid PCI ticket.
        self.verify_parked(lease, &mut guard)?;
        self.sample_extension(lease, &mut guard, extension::Pass::BeforeAcr)?;
        let binding = self.layout.as_ref().ok_or(-116)?.binding();
        let secure = self.secure.as_mut().ok_or(-116)?;
        let firmware = &mut *self.firmware;
        // SAFETY: the lender has preflighted its recovery owner. Any
        // unconfirmed write poisons the transfer and retains the pin.
        unsafe {
            secure.start_acr(&mut guard, |g, instance| {
                firmware.publish_and_reset(g, instance)
            })?
        };
        firmware.start_graphics(&mut guard, secure, binding)?;
        let (main, _) = self.verified_runtime_layout(&mut guard)?;
        if self.extension.is_some() || self.hold_gr {
            // Report geometry only. Even a failed projection must leave the
            // live firmware on its regular stop and restitution path.
            let bytes = self.firmware.live_attrib_bytes().unwrap_or(0);
            let group = self.layout.as_ref().and_then(|layout| {
                layout.projected_group_start(self.firmware.discovery().ok()?, bytes)
            });
            crate::adapter_start::gp104_rm_note(lease, 0x616, bytes);
            crate::adapter_start::gp104_rm_note(lease, 0x617, (group.unwrap_or(0) >> 12) as u32);
        }
        crate::adapter_start::gp104_rm_note(lease, 4, main);
        Ok(())
    }

    pub(crate) fn verified_runtime_layout(
        &self,
        guard: &mut LockedGpuRegisters,
    ) -> Result<(u32, LegacyVramLayout), i32> {
        let lease = self.pin.as_ref().ok_or(-19)?;
        if !guard.matches_gpu(lease) || self.parked.is_none() || !lease.matches_pci(self.pci) {
            return Err(-116);
        }
        current(lease)?;
        self.generation()?;
        let held = self.layout.as_ref().ok_or(-116)?;
        let discovery = self.firmware.discovery()?;
        let allocations = discovery.allocations();
        if discovery.id() != held.binding().id {
            return Err(-116);
        }
        let size = allocations.main_context_word();
        let layout = self
            .secure
            .as_ref()
            .ok_or(-116)?
            .verified_runtime_layout(guard, size)
            .map_err(reservation_errno)?;
        let control = held.maxq_control_layout(layout, allocations).ok_or(-116)?;
        Ok((size, control))
    }

    #[inline(never)]
    pub(crate) fn bind_engine(
        &mut self,
        guard: &mut LockedGpuRegisters,
        engine: &mut LiveEngine,
    ) -> Result<(), i32> {
        let (_, control) = self.verified_runtime_layout(guard).map_err(|_| -116)?;
        let layout = self.layout.as_ref().ok_or(-116)?;
        if engine.pci != self.pci || engine.gpu_id != layout.binding().id.gpu_id {
            return Err(-19);
        }
        if engine.vram_floor != control.internal_floor()
            || engine.vram_cursor_init != control.internal_cursor()
        {
            return Err(-116);
        }
        let claim = self
            .secure
            .as_ref()
            .and_then(|s| s.claim.as_ref())
            .ok_or(-116)?;
        let s = &mut *self.loan.scheduler;
        let cache = s
            .cache
            .published(self.token.ok_or(-116)?)
            .map_err(|_| -116)?;
        let (actual, channels) = engine.gp104_memory().map_err(|_| -5)?;
        if self.bound_control.is_some() {
            return Err(-116);
        }
        let state = s.compute.write(Default::default());
        state
            .bind_control(
                layout,
                claim,
                self.firmware.discovery()?,
                actual,
                &cache,
                channels,
            )
            .map_err(|_| -116)?;
        self.generation()?;
        // Only transfer geometry from the current FECS discovery.
        engine.set_gp104_client_geometry(self.firmware.live_attrib_bytes());
        if self.hold_gr {
            self.gr_boundary(guard, engine, GrBoundary::Bind)?;
            if self.client_maps.is_some() {
                // A failed handover may already have retired the temporary
                // instance or allocated DMA. Never take the short rollback.
                self.admit_client_gr(guard, engine).map_err(|_| -116)?;
            }
            self.bound_control = self.token;
        }
        Ok(())
    }

    pub(crate) fn finish_gr(
        &mut self,
        guard: &mut LockedGpuRegisters,
        engine: &mut LiveEngine,
    ) -> Result<(), i32> {
        if self.client_maps.is_some() {
            return self.withdraw_client_gr(guard, engine);
        }
        if self.pfifo {
            return self.finish_private_gr(guard, engine);
        }
        if self.hold_gr {
            self.gr_boundary(guard, engine, GrBoundary::Retire)?;
        }
        Ok(())
    }

    // A failed readiness publication must unwind through the ordinary
    // resident GR exit, without ever touching the private PFIFO slot.
    pub(crate) fn cancel_private_channel(&mut self) {
        self.pfifo = false;
        self.execute = false;
    }

    // Only the first cold owner can select this terminal operation.
    // No continuation or DMA permission is returned to the caller.
    #[inline(never)]
    pub(crate) fn finish_private_gr(
        &mut self,
        guard: &mut LockedGpuRegisters,
        engine: &mut LiveEngine,
    ) -> Result<(), i32> {
        if !core::mem::take(&mut self.pfifo) || !self.hold_gr {
            return Err(-116);
        }
        self.gr_boundary(guard, engine, GrBoundary::Channel)
    }

    // Only the first owner can opt into this experiment. Keep all seven
    // lists parked and the legacy heap closed across the worker sleep.
    #[inline(never)]
    fn gr_boundary(
        &mut self,
        guard: &mut LockedGpuRegisters,
        engine: &mut LiveEngine,
        point: GrBoundary,
    ) -> Result<(), i32> {
        let mut probe = Probe::new();
        let result = self.gr_operation(guard, engine, point, &mut probe);
        if let Err(rc) = result {
            if let Some(lease) = self.pin.as_ref() {
                let code = match point {
                    GrBoundary::Bind => 0x62e,
                    GrBoundary::Channel => {
                        probe.report(|code, value| {
                            crate::adapter_start::gp104_rm_note(lease, code, value)
                        });
                        0x63f
                    }
                    GrBoundary::Retire => 0x62f,
                };
                crate::adapter_start::gp104_rm_note(lease, code, rc as u32);
            }
            // Only -ESTALE excludes all automatic activation rollback.
            return Err(-116);
        }
        Ok(())
    }

    #[inline(never)]
    fn gr_operation(
        &mut self,
        guard: &mut LockedGpuRegisters,
        engine: &mut LiveEngine,
        point: GrBoundary,
        probe: &mut Probe,
    ) -> Result<(), i32> {
        use crate::adapter_start::gp104_rm_note;
        if !matches!(self.loan.origin, Origin::Initial(s) if s.arena != initial::InitialArena::Control)
            || self.extension.is_some()
            || !self.hold_gr
        {
            return Err(-116);
        }
        let (bytes, control, _) = self.gr_parked(guard)?;
        engine.check_gp104_control(self.pci)?;
        let held = self.layout.as_ref().ok_or(-116)?;
        let secure = self.secure.as_ref().ok_or(-116)?;
        let claim = secure.claim.as_ref().ok_or(-116)?;
        let floor = control.internal_floor();
        let initial = self.firmware.discovery()?.allocations();
        if engine.gpu_id != held.binding().id.gpu_id
            || engine.vram_floor != floor
            || engine.vram_cursor_init != control.internal_cursor()
            || engine.gr_ctx_vram != initial.main_context().start
            || engine.gr_ctx_sizes[0].size != u64::from(bytes)
            || engine.vram_cursor
                != match point {
                    GrBoundary::Bind => initial.remaining().end,
                    GrBoundary::Channel | GrBoundary::Retire => floor,
                }
        {
            return Err(-116);
        }
        let mut words = [0; 5];
        let (code, n) = match point {
            GrBoundary::Bind => {
                let files = secure.firmware().ok_or(-116)?.graphics().golden_files()?;
                engine.vram_cursor = floor;
                let bound = self
                    .firmware
                    .gr_firmware()
                    .bind_gr(guard, held, claim, files)?;
                for (word, value) in words.iter_mut().zip(bound) {
                    *word = value;
                }
                (0x620, 4)
            }
            GrBoundary::Channel => {
                words = self.private_channel(guard, engine, probe)?;
                probe.step = Step::GrAfter;
                (0x624, 5)
            }
            GrBoundary::Retire => {
                words = self.firmware.gr_firmware().retire_gr(guard, held, claim)?;
                (0x624, 5)
            }
        };
        let (_, _, pmc) = self.gr_parked(guard)?;
        let lease = self.pin.as_ref().ok_or(-116)?;
        for (i, &word) in words.iter().enumerate().take(n) {
            gp104_rm_note(lease, code + i as u16, word);
        }
        gp104_rm_note(
            lease,
            match point {
                GrBoundary::Bind => 0x629,
                GrBoundary::Channel | GrBoundary::Retire => 0x62a,
            },
            pmc,
        );
        Ok(())
    }

    #[inline(never)]
    fn private_channel(
        &mut self,
        guard: &mut LockedGpuRegisters,
        engine: &mut LiveEngine,
        probe: &mut Probe,
    ) -> Result<[u32; 5], i32> {
        probe.step = Step::Owner;
        let lease = self.pin.as_ref().ok_or(-116)?;
        self.check_stop(lease)?;
        let token = self.bound_control.take().ok_or(-116)?;
        if self.token != Some(token) {
            return Err(-116);
        }
        let held = self.layout.as_ref().ok_or(-116)?;
        let secure = self.secure.as_ref().ok_or(-116)?;
        let claim = secure.claim.as_ref().ok_or(-116)?;
        let parked = self.parked.as_ref().ok_or(-116)?;
        let s = &mut *self.loan.scheduler;
        let cache = s.cache.published(token).map_err(|_| -116)?;
        // SAFETY: bind_engine writes compute before issuing bound_control.
        // This runtime holds the only mutable scheduler loan throughout.
        let state = unsafe { s.compute.assume_init_ref() };
        let attrib = self.firmware.live_attrib_bytes().ok_or(-116)?;
        probe.step = Step::SaveGr;
        let saved = self
            .firmware
            .gr_firmware()
            .prepare_gr_channel(guard, held, claim)?;
        probe.step = Step::Buffers;
        let buffers = state
            .private_buffers(held, claim, &saved, self.firmware.discovery()?, attrib)
            .map_err(|_| -116)?;
        let words = saved.words();
        let mut drain = None;
        probe.execute = core::mem::take(&mut self.execute);
        #[cfg(not(test))]
        {
            unsafe extern "C" {
                fn nv_rs_gp104_rm_context_prefix() -> bool;
            }
            // SAFETY: immutable module policy. The PCI ticket itself is
            // checked under the adapter lock on both sides of each change.
            if unsafe { nv_rs_gp104_rm_context_prefix() } != self.context.is_some() {
                return Err(-116);
            }
        }
        if let Some(pages) = self.context.as_mut() {
            if !probe.execute || !probe.sm61_dma_enabled() || !lease.matches_pci(engine.pci) {
                return Err(-116);
            }
            pages
                .revalidate(held, self.loan.inventory.regions)
                .map_err(|_| -116)?;
            for i in 0..ContextPrefix::PAGES {
                let page = pages.page(i).ok_or(-116)?;
                if page.start != pages.span().start + (i as u64) * (2 << 20)
                    || page.end != page.start + (2 << 20)
                {
                    return Err(-116);
                }
            }
            if pages.span().start != initial::InitialArena::ContextPrefix.span().start
                || pages.span().end != initial::InitialArena::ReserveCompute.span().start
            {
                return Err(-116);
            }
            probe.context_steps = Some(0);
        }
        #[cfg(not(test))]
        let dma = if probe.sm61_dma_enabled() {
            if !probe.execute || !lease.matches_pci(engine.pci) {
                return Err(-116);
            }
            // SAFETY: this closing worker holds the operation guard, the
            // sole published execution ticket and the pinned registration.
            let mut dma = unsafe { lease.take_gp104_dma() }?;
            // SAFETY: bind retains the empty loan only on success.
            if let Err(rc) = unsafe { dma.bind_gp104(lease.pci_token()) } {
                // SAFETY: no pages were allocated and no pointer retained.
                unsafe { lease.return_gp104_dma(dma) }?;
                return Err(rc);
            }
            Some(dma)
        } else {
            None
        };
        // Once bound, a failed cycle deliberately leaves ProbeDma::Loaned.
        // LinuxDma::drop retains the context, device and any mapped pages.
        let observed = crate::rmapi_engine::gp104_private::cycle(
            engine,
            &buffers,
            held.binding().projection.internal().start,
            (words[1], words[2]),
            probe,
            |e, point| {
                current(lease)?;
                if !lease.matches_pci(e.pci)
                    || !state.private_lists_match(cache.owner(), &e.runlist_bufs)
                {
                    return Err(-116);
                }
                parked.verify_live_gr(
                    &mut Access {
                        lease,
                        io: guard.gp104_residency_io().1,
                        ticket: None,
                    },
                    &cache,
                    &mut s.scratch,
                    &s.topology,
                )?;
                if point == crate::rmapi_engine::gp104_private::Boundary::Withdrawn {
                    // SAFETY: this is the pinned worker's exclusive PCI
                    // ticket. Both runlist buffers and GR are still owned.
                    let rc = unsafe { nv_rs_pci_gp104_runtime_drain(lease.pci_token()) };
                    status(rc)?;
                    drain = Some(rc);
                }
                current(lease)
            },
        )?;
        #[cfg(not(test))]
        if let Some(dma) = dma {
            // SAFETY: successful DMA retirement verified the PCI drain,
            // erased the translations and returned an empty context.
            unsafe { lease.return_gp104_dma(dma) }?;
        }
        probe.step = Step::Generation;
        self.generation()?;
        if self.context.is_some()
            && (probe.context_steps != Some(8) || probe.dma_flush_after_ack.is_none())
        {
            return Err(-116);
        }
        probe.step = Step::EraseGr;
        self.firmware
            .gr_firmware()
            .finish_gr_channel(guard, held, claim, saved)?;
        for (index, word) in observed.words(drain.ok_or(-116)?).into_iter().enumerate() {
            crate::adapter_start::gp104_rm_note(lease, 0x630 + index as u16, word);
        }
        if let Some(proof) = &probe.execution {
            for (i, &word) in proof.iter().enumerate() {
                crate::adapter_start::gp104_rm_note(lease, 0x650 + i as u16, word);
            }
            probe
                .report_fifo(|code, value| crate::adapter_start::gp104_rm_note(lease, code, value));
        }
        Ok(words)
    }

    // The pre-ACR WPR and PMU snapshot is comparable only after unload.
    // Revalidate the live FIFO separately, using the original publication.
    #[inline(never)]
    fn gr_parked(
        &mut self,
        guard: &mut LockedGpuRegisters,
    ) -> Result<(u32, LegacyVramLayout, u32), i32> {
        let (bytes, control) = self.verified_runtime_layout(guard)?;
        let lease = self.pin.as_ref().ok_or(-116)?;
        let secure = self.secure.as_ref().ok_or(-116)?;
        secure.check_storage(guard, secure.claim.as_ref().ok_or(-116)?)?;
        let s = &mut *self.loan.scheduler;
        let cache = s
            .cache
            .published(self.token.ok_or(-116)?)
            .map_err(|_| -116)?;
        let parked = self.parked.as_ref().ok_or(-116)?;
        let pmc = parked.verify_live_gr(
            &mut Access {
                lease,
                io: guard.gp104_residency_io().1,
                ticket: None,
            },
            &cache,
            &mut s.scratch,
            &s.topology,
        )?;
        Ok((bytes, control, pmc))
    }

    pub(crate) fn check_stop(&self, lease: &GpuLease) -> Result<(), i32> {
        self.generation()?;
        current(lease)
    }

    #[inline(never)]
    fn verify_parked(&self, lease: &GpuLease, guard: &mut LockedGpuRegisters) -> Result<(), i32> {
        let token = self.token.ok_or(-116)?;
        let parked = self.parked.as_ref().ok_or(-116)?;
        parked.verify_quiescent(
            &mut Access {
                lease,
                io: guard.gp104_residency_io().1,
                ticket: None,
            },
            token,
        )
    }

    #[inline(never)]
    fn retire(&mut self, lease: &GpuLease, phase: &mut Retirement) -> Result<(), i32> {
        // SAFETY: the engine and BAR1 have retired. No node lock held.
        let mut guard = unsafe { lease.lock_register_io()? };
        *phase = Retirement::Owner;
        current(lease)?;
        *phase = Retirement::GenerationBefore;
        self.generation()?;
        *phase = Retirement::Reservation;
        let secure = self.secure.as_mut().ok_or(-116)?;
        *phase = Retirement::Firmware;
        if let Some(release) = self.firmware.unload(&mut guard, secure)? {
            *phase = Retirement::PmuRelease;
            let parked = self.parked.as_mut().ok_or(-116)?;
            let [cpu, dma] = release.controls();
            let after = parked
                .expect_pmu_release(self.loan.inventory.owner.id, release)
                .inspect_err(|_| {
                    crate::adapter_start::gp104_rm_note(lease, 0x403, cpu);
                    crate::adapter_start::gp104_rm_note(lease, 0x404, dma);
                })?;
            *phase = Retirement::Parked;
            after.verify(
                &mut Access {
                    lease,
                    io: guard.gp104_residency_io().1,
                    ticket: None,
                },
                self.token.ok_or(-116)?,
            )?;
        } else {
            *phase = Retirement::Parked;
            self.verify_parked(lease, &mut guard)?;
        }
        self.sample_extension(lease, &mut guard, extension::Pass::AfterUnload)?;
        let token = self.token.ok_or(-116)?;
        let secure = self.secure.as_mut().ok_or(-116)?;
        *phase = Retirement::Drain;
        // SAFETY: same task and PCI pin from begin, no consumer left.
        status(unsafe { nv_rs_pci_gp104_runtime_drain(self.pci) })?;
        *phase = Retirement::Release;
        // SAFETY: verified unload, idle engines, stopped lists, drained PCI.
        unsafe { secure.retire(&mut guard) }.map_err(reservation_errno)?;
        *phase = Retirement::ReturnLists;
        let s = &mut *self.loan.scheduler;
        self.parked.take().ok_or(-116)?.give_back(
            &mut Access {
                lease,
                io: guard.gp104_residency_io().1,
                ticket: None,
            },
            token,
            &mut s.scratch,
            &s.topology,
        )?;
        *phase = Retirement::GenerationAfter;
        self.generation()?;
        *phase = Retirement::End;
        // SAFETY: all seven hardware lists have been returned.
        status(unsafe { nv_rs_pci_gp104_runtime_end(self.pci) })?;
        let input = &mut *self.loan.inventory;
        input.regions.exchange_regions(input.scratch);
        *phase = Retirement::Inventory;
        if let Err(rc) = self.recheck_offer() {
            let input = &mut *self.loan.inventory;
            input.regions.exchange_regions(input.scratch);
            return Err(rc);
        }
        if let Some(pages) = &mut self.context {
            pages.revoke();
        }
        self.secure = None;
        self.pin = None;
        self.loan.ledger.quarantined = false;
        Ok(())
    }
}

// Single targeted Max-Q per module. The only possible writers are the
// in-kernel allocator, the private PCI probe, then its first-open worker.
// Never rearm after a failed handoff or a new probe at the same BDF.
type Deposit = Runtime<'static, 'static>;
static ISSUED: AtomicBool = AtomicBool::new(false);
static OFFER: AtomicPtr<Deposit> = AtomicPtr::new(ptr::null_mut());
static ARMED: AtomicPtr<Deposit> = AtomicPtr::new(ptr::null_mut());

// SD-33. The receiving driver supplies the firmware owner and retains the
// loan in module storage. An allocator cannot install callbacks that would
// reinterpret the boot limits, approve its own firmware or skip unloading.
static mut TRANSFER_FW: MaybeUninit<firmware::MaxqFirmware> = MaybeUninit::uninit();
static mut TRANSFER_OWNER: MaybeUninit<Deposit> = MaybeUninit::uninit();

/// # Safety
/// Only the actual allocator may surrender these resources. Pin the pdev,
/// the previous producer exclusions and all backing storage for this module
/// lifetime, across tasks and even if probe or removal fails. No other user
/// of the storage. The typed Rust entry is not a Linux export or an ioctl.
#[unsafe(no_mangle)]
pub(crate) unsafe fn nv_rs_gp104_runtime_offer(loan: Loan<'static, 'static>) -> Result<(), i32> {
    if ISSUED.swap(true, Ordering::AcqRel) {
        return Err(-16);
    }
    // SAFETY: the unique successful issuer has exclusive access to both
    // slots before publication. Neither can be reinitialized after a failure.
    let owner = unsafe {
        let firmware = firmware::MaxqFirmware::init(&mut *(&raw mut TRANSFER_FW));
        (*(&raw mut TRANSFER_OWNER)).write(Runtime::new(loan, firmware))
    };
    OFFER.store(owner, Ordering::Release);
    Ok(())
}

fn take(slot: &AtomicPtr<Deposit>) -> Result<&'static mut Deposit, i32> {
    let owner = slot.swap(ptr::null_mut(), Ordering::AcqRel);
    // SAFETY: single release-store per slot, never reinstalled. The
    // issuer has ceded exclusive access to pinned, static storage.
    unsafe { owner.as_mut() }.ok_or(-95)
}

/// # Safety
/// The exact private GP104 PCI probe, before registration, with independent
/// opt-in to the firmware console handoff and the device mutex held.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn nv_rs_gp104_runtime_admit(
    pdev: *mut c_void,
    pci: *mut c_void,
) -> i32 {
    if pci.is_null() || pdev.is_null() {
        return -19;
    }
    let result = (|| {
        let owner = take(&OFFER)?;
        owner.admit(pdev, pci)?;
        ARMED.store(owner, Ordering::Release);
        Ok(())
    })();
    result.err().unwrap_or(0)
}

#[inline(never)]
pub(crate) fn first_open(lease: &GpuLease) -> Result<(), i32> {
    // SAFETY: task identity check only, no register or device access.
    if !unsafe { nv_rs_is_runtime_kthread() } {
        return Err(-95);
    }
    let native = initial::take_pending();
    if native.is_some() {
        crate::adapter_start::gp104_rm_note(lease, 0, 0);
    }
    let transfer = if native.is_none() {
        Some(take(&ARMED)?)
    } else {
        None
    };
    // SAFETY: one request on the retained first-open worker, outside
    // the register and PCI configuration locks.
    let mut pending = unsafe { gp10x_secure::first_open_inputs(lease) };
    let inputs = pending.as_mut().map_err(|rc| *rc)?;
    let owner = if let Some(slot) = native {
        slot.start(lease)?
    } else {
        let owner = transfer.ok_or(-95)?;
        owner.begin(lease)?;
        owner
    };
    let result = owner.boot(lease, inputs).and_then(|_| {
        let active = crate::adapter_start::publish_gp104(lease, owner);
        if active == Err(-116) {
            return active;
        }
        let mut phase = Retirement::Access;
        if let Err(rc) = owner.retire(lease, &mut phase) {
            if active.is_ok() {
                crate::adapter_start::gp104_rm_note(lease, 0x100 + phase as u16, rc as u32);
            }
            return Err(rc);
        }
        if active.is_ok() {
            crate::adapter_start::gp104_rm_note(lease, 7, 0);
        }
        active
    });
    if owner.loan.ledger.quarantined() {
        // SAFETY: release the PCI configuration lock only. Keep the
        // physical claim, region table, GPU pin and scheduler on failure.
        unsafe { nv_rs_pci_gp104_compute_revoke(owner.pci) };
    }
    result
}
