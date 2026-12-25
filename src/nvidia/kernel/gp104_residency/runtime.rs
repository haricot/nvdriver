// SPDX-License-Identifier: MIT
//! Max-Q control engine. One non-replayable transfer from the allocator to
//! the registered PCI lease, then to that lease's powered RM worker.
//! No rights come from module parameters, a boot trial or measured capacity.
#[path = "initial.rs"]
pub(super) mod initial;
use super::{super::retained::status, cession::Loan, physical::Access, *};
use crate::pci::gp104_window::nv_rs_pci_gp104_runtime_current;
use crate::{gp10x_reservation_audit::ReservationAudit, rmapi_engine::LiveEngine};
use core::{
    ffi::c_void,
    ptr,
    sync::atomic::{AtomicBool, AtomicPtr, Ordering},
};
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
    layout: Option<Layout>,
    token: Option<Owner>,
    pin: Option<GpuLease>,
    parked: Option<handoff::Parked>,
    secure: Option<Reservation>,
}

impl<'a, 'b> Runtime<'a, 'b> {
    pub(crate) fn new(loan: Loan<'a, 'b>, firmware: &'a mut dyn FirmwareOwner) -> Self {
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
            layout: None,
            token: None,
            pin: None,
            parked: None,
            secure: None,
        }
    }

    #[inline(never)]
    fn admit(&mut self, pdev: *mut c_void, pci: *mut c_void) -> Result<(), i32> {
        self.preflight(pdev)?;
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
        self.firmware.preflight(layout.binding())?;
        layout.retain_control(&mut self.layout);
        self.recheck_offer()
    }

    fn generation(&self) -> Result<(), i32> {
        let layout = self.layout.as_ref().ok_or(-116)?;
        let id = self.loan.inventory.owner.id;
        let range = match self.loan.origin {
            Origin::Transfer(sender, _) => sender.check(id)?,
            Origin::Initial(survey) => survey.check(self.loan.inventory)?,
        };
        if id != layout.binding().id || range != layout.grant_range() {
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
        if Some(self.loan.inventory.check_regions()?) != self.layout {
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
        if let Origin::Initial(survey) = self.loan.origin {
            survey.revalidate(access.io, cycle)?;
        }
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
        self.admit(lease.pci_token(), lease.pci_token())?;
        self.begin(lease)?;
        self.reserve(lease)?;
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
        // SAFETY: the exclusive table is installed and all seven lists
        // have been surrendered and physically parked under this guard.
        unsafe {
            Reservation::install(
                &mut self.secure,
                lease,
                &mut guard,
                input.owner,
                &input.snapshot,
                input.protections,
                input.request,
            )?
        };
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
        let binding = self.layout.as_ref().ok_or(-116)?.binding();
        let discovery = self.firmware.discovery()?;
        let allocations = discovery.allocations();
        if discovery.id() != binding.id || allocations.projection() != binding.projection {
            return Err(-116);
        }
        let size = allocations.main_context_word();
        let layout = self
            .secure
            .as_ref()
            .ok_or(-116)?
            .verified_runtime_layout(guard, size)
            .map_err(reservation_errno)?;
        Ok((size, layout))
    }

    #[inline(never)]
    pub(crate) fn bind_engine(
        &mut self,
        guard: &mut LockedGpuRegisters,
        engine: &mut LiveEngine,
    ) -> Result<(), i32> {
        self.verified_runtime_layout(guard).map_err(|_| -116)?;
        let layout = self.layout.as_ref().ok_or(-116)?;
        if engine.pci != self.pci || engine.gpu_id != layout.binding().id.gpu_id {
            return Err(-19);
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
        self.generation()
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

/// # Safety
/// Only the actual allocator may surrender these resources. Pin the pdev,
/// the previous producer exclusions and all backing storage for this module
/// lifetime, across tasks and even if probe or removal fails. No other user
/// of the storage. The typed Rust entry is not a Linux export or an ioctl.
#[unsafe(no_mangle)]
pub(crate) unsafe fn nv_rs_gp104_runtime_offer(owner: &'static mut Deposit) -> Result<(), i32> {
    if ISSUED.swap(true, Ordering::AcqRel) {
        return Err(-16);
    }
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
