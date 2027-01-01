// SPDX-License-Identifier: MIT
//! First RM on the GX501 firmware display. No import of a previous
//! allocator, diagnostic grant, externally supplied counts or user heap.
use super::*;
use crate::pci::LinuxPci;
use core::{mem::MaybeUninit, num::NonZeroU64};
use nv_rs_core::{
    fifo::load::gp104::window,
    mmu::{
        gp10x_geometry::ReservationInventory,
        gp10x_probe,
        gp10x_reservations::{maxq, CaptureId, Evidence::Confirmed, Wpr1Observation},
        vram::Range,
    },
    rmapi::gp10x_layout::USER_GRANULE,
};
pub(super) use window::InitialArena;

// Stock divergence SD-34. The initial issuer has no departing client.
// Seal a single range before general allocation. The one frame of heap
// geometry is private, even if the outer reservation is larger than boot.
fn resident(arena: InitialArena) -> InitialArena {
    match arena {
        InitialArena::ContextPrefix | InitialArena::ClientGroup => InitialArena::ReserveCompute,
        other => other,
    }
}

fn request(arena: InitialArena) -> GeometryRequest {
    let private = resident(arena).bytes();
    GeometryRequest {
        alignment: USER_GRANULE,
        internal_bytes: private - USER_GRANULE,
        min_user_bytes: USER_GRANULE + (arena.bytes() - private),
    }
}

pub(super) struct Survey {
    pub(super) posted: posted::Posted,
    pub(super) arena: InitialArena,
    reserved: Option<Range>,
    fwsec: Range,
    vpr: Range,
    firmware: [Range; 2],
    withheld: [Range; 2],
    private_withheld: [Range; 2],
}

impl Survey {
    #[inline(never)]
    fn capture<'a>(
        io: &mut LinuxPci,
        arena: InitialArena,
        ledger: &mut probe::Ledger,
        table: &mut RegionTable,
        slot: &'a mut MaybeUninit<Self>,
    ) -> Result<&'a mut Self, i32> {
        let span = arena.span();
        let (posted, original) = posted::Posted::capture(io, ledger)?;
        let capacity = posted.capacity;
        let cycle = posted.cycle;
        let regs = cycle.snapshot;
        let envelope = regs.protection_envelope(maxq::TOP);
        if !cycle.firmware_boot(maxq::TOP)
            || envelope.interval_conflicts(span.start, span.end - span.start)
        {
            return Err(-16);
        }
        let ca8 = envelope.ca8.ok_or(-116)?;
        let fwsec = Range {
            start: ca8.start,
            end: ca8.end + 1,
        };
        // Keep the entire indexed VPR span excluded after the scrubber
        // clears bit four. Refuse ambiguous raw endpoint ordering.
        let raw = gp10x_probe::vpr_decode::indexed([
            regs.vpr_start_word,
            regs.vpr_end_word,
            regs.vpr_info,
        ]);
        let vpr = Range {
            start: raw.start,
            end: raw.last_inclusive + 1,
        };
        if regs.vpr_end_word >> 4 < regs.vpr_start_word >> 4
            || [fwsec, vpr]
                .iter()
                .any(|r| r.end > maxq::TOP || (r.start < span.end && r.end > span.start))
        {
            return Err(-16);
        }
        // Reconstruct the firmware exclusions separately from the table.
        // gp102_ram_new leaves the last MiB to the VBIOS. Keep the 16 MiB
        // staging buffer and the entire console prefix reserved as well.
        // Never present either uncharacterized gap to RM as user memory.
        let top = capacity.addressable_bytes();
        let staging = top
            - gp10x_reservations::VBIOS_GUARD_BYTES
            - nv_rs_core::gpu::gp104_vram_check::GP104_STAGE_BYTES;
        if fwsec.start <= maxq::WORK.end
            || fwsec.end >= span.start
            || staging != span.end
            || staging > maxq::DEST.start
        {
            return Err(-16);
        }
        let firmware = [
            Range {
                start: 0,
                end: maxq::WORK.end,
            },
            Range {
                start: staging,
                end: top,
            },
        ];
        let withheld = [
            Range {
                start: maxq::WORK.end,
                end: fwsec.start,
            },
            Range {
                start: fwsec.end,
                end: span.start,
            },
        ];
        if !table.regions().is_empty() {
            return Err(-116);
        }
        table.push(original).map_err(|_| -28)?;
        // Preserve both sides, including both ends of _nv060399rm's VGA move.
        for r in [
            Range {
                start: 0,
                end: span.start,
            },
            Range {
                start: span.end,
                end: maxq::TOP,
            },
        ] {
            table
                .insert(Region {
                    base: r.start,
                    limit: r.end - 1,
                    reserved_bytes: r.end - r.start,
                    reserved: true,
                    ..original
                })
                .map_err(|_| -28)?;
        }
        // Construct the survey in its final slot. Returning the aggregate
        // through the probe would require a kernel memcpy.
        Ok(slot.write(Self {
            posted,
            arena,
            reserved: None,
            fwsec,
            vpr,
            firmware,
            withheld,
            private_withheld: [
                withheld[0],
                Range {
                    start: fwsec.end,
                    end: resident(arena).span().start,
                },
            ],
        }))
    }

    // The full descriptor stays with PCI. ACR and the engine allocator
    // must independently derive the original bounds, even after parking.
    #[inline(always)]
    pub(super) fn private_input<'a>(
        &'a self,
        input: &'a Inventory<'_>,
    ) -> Result<(&'a [Range], GeometryRequest), i32> {
        self.check(input)?;
        if input.snapshot.inventory.existing_allocations != Some(&self.withheld[..])
            || self.private_withheld[0] != self.withheld[0]
            || self.private_withheld[1].start != self.withheld[1].start
            || self.private_withheld[1].end != resident(self.arena).span().start
            || self.withheld[1].end != self.arena.span().start
        {
            return Err(-116);
        }
        Ok((&self.private_withheld, request(resident(self.arena))))
    }

    // Only the occupied interval changes between the two projections.
    // Keep the six slice descriptors separate from the capture header.
    #[inline(always)]
    pub(super) fn narrow<'a>(
        input: &'a Inventory<'_>,
        withheld: &'a [Range],
    ) -> ReservationSnapshot<'a> {
        ReservationSnapshot {
            inventory: ReservationInventory {
                existing_allocations: Some(withheld),
                ..input.snapshot.inventory
            },
            ..input.snapshot
        }
    }

    fn id(&self) -> CaptureId {
        // ISSUED admits one generation per module lifetime, including
        // rejection and remove. PCI identity is checked again by begin_pci.
        CaptureId {
            gpu_id: inventory::target_gpu(),
            generation: NonZeroU64::MIN,
        }
    }

    pub(super) fn check(&self, input: &Inventory<'_>) -> Result<Range, i32> {
        if input.owner.id != self.id()
            || input.registers != self.posted.cycle.snapshot
            || input.snapshot.capacity != self.posted.capacity
            || input.request != request(self.arena)
            || self.reserved != Some(self.arena.span())
        {
            return Err(-116);
        }
        self.reserved.ok_or(-116)
    }

    // A cold firmware image still has its locked, aligned WPR2/VPR.
    // The full scheduler and both passive cycles must agree before the
    // qualified NVDEC transaction. Rebuild the evidence after its return.
    #[inline(never)]
    fn release_video(
        &mut self,
        lease: &GpuLease,
        samples: &mut [TopologyScratch; 2],
        run: impl FnOnce(InitialArena) -> Result<window::InitialScrubReport, i32>,
    ) -> Result<(), i32> {
        current(lease)?;
        // SAFETY: same task, continuous power and locked PCI configuration
        // since begin_pci. The window does not acquire another GPU guard.
        let mut guard = unsafe { lease.lock_register_io()? };
        if guard.gp10x_recovery_required() {
            return Err(-16);
        }
        let (slot, io) = guard.gp104_residency_io();
        if slot.occupied().is_some() || slot.display_return_pending() {
            return Err(-16);
        }
        slot.check_generation(self.id().generation)
            .map_err(reservation_errno)?;
        window::inspect_initial(samples, |r| RegisterIo::read32(io, r).map_err(|_| -5))?;
        let mut access = Access {
            lease,
            io,
            ticket: None,
        };
        let before = handoff::protection_cycle(&mut access)?;
        self.posted.revalidate(access.io, before)?;
        let window::InitialScrubReport {
            scrub: report,
            vpr,
            reserved,
        } = run(self.arena)?;
        current(lease)?;
        let after = handoff::protection_cycle(&mut access)?;
        if reserved != self.arena.span()
            || report.quarantined
            || !report.halted_cleanly
            || report.mailbox0 != 0
            || !report.pmc_restored
            || report.vpr_locked_after
            || report.wpr2_active_after
            || before.snapshot.fwsec_scratch != Some(report.fwsec_before)
            || after.snapshot.fwsec_scratch != Some(report.fwsec_after)
            || !after.released_from(&before, maxq::TOP, vpr)
        {
            return Err(-116);
        }
        // BootInventory checked its own FIFO token. Its cache generation
        // is distinct from this PCI lease's CaptureId. Retain the endpoints
        // from the same pinned slot through the last generation check.
        self.reserved = Some(reserved);
        self.posted.cycle = after;
        Ok(())
    }

    #[inline(never)]
    fn collect<'a>(
        &'a self,
        lease: &GpuLease,
        samples: &mut [TopologyScratch; 2],
        regions: &'a mut RegionTable,
        scratch: &'a mut RegionTable,
        out: &'a mut MaybeUninit<Inventory<'a>>,
    ) -> Result<&'a mut Inventory<'a>, i32> {
        current(lease)?;
        // SAFETY: powered first open with locked PCI configuration, DMA
        // drained and no other register guard on the worker.
        let mut guard = unsafe { lease.lock_register_io()? };
        let (slot, io) = guard.gp104_residency_io();
        let id = self.id();
        slot.check_generation(id.generation)
            .map_err(reservation_errno)?;
        window::inspect_initial(samples, |r| RegisterIo::read32(io, r).map_err(|_| -5))?;
        let cycle = handoff::protection_cycle(&mut Access {
            lease,
            io,
            ticket: None,
        })?;
        self.posted.revalidate(io, cycle)?;
        if !cycle.inactive() {
            return Err(-16);
        }
        current(lease)?;
        if self.reserved != Some(self.arena.span()) {
            return Err(-116);
        }
        let capacity = self.posted.capacity;
        let registers = cycle.snapshot;
        let vpr = Some(core::slice::from_ref(&self.vpr));
        // Only this fresh allocator can have clients in the boot arena.
        // Firmware display ownership was checked before eviction, BARs
        // are now claimed, and all 4096 channels and seven lists are idle.
        // Check the physical state again in park_lists before committing.
        Ok(out.write(Inventory {
            owner: OwnershipReport {
                id,
                exclusive_driver: Confirmed,
                memory_initialized: Confirmed,
                prior_engines_quiesced: Confirmed,
                display_detached: Confirmed,
                selectors_restored: Confirmed,
                inventory_complete: Confirmed,
            },
            snapshot: ReservationSnapshot {
                id,
                capacity,
                wpr1: Wpr1Observation::DisabledVerified,
                vpr_status: Some(registers.vpr_info),
                inventory: ReservationInventory {
                    wpr: Some(&[]),
                    vpr,
                    existing_allocations: Some(&self.withheld),
                    firmware: Some(&self.firmware),
                    display: Some(&[maxq::SCREEN, maxq::WORK, maxq::DEST]),
                    other: Some(core::slice::from_ref(&self.fwsec)),
                },
            },
            protections: ProtectionEvidence {
                id,
                capacity,
                additional_wpr: Some(&[]),
                vpr,
            },
            registers,
            request: request(self.arena),
            regions,
            scratch,
        }))
    }
}

pub(super) struct Slot {
    pci: *mut c_void,
    ledger: probe::Ledger,
    early_pin: MaybeUninit<GpuLease>,
    survey: MaybeUninit<Survey>,
    samples: [TopologyScratch; 2],
    boot: window::Storage,
    records: [u8; 960],
    scrubber: [u8; 3840],
    scheduler: fifo::Storage,
    regions: RegionTable,
    scratch: RegionTable,
    inventory: MaybeUninit<Inventory<'static>>,
    firmware: MaybeUninit<firmware::MaxqFirmware>,
    owner: MaybeUninit<Deposit>,
    client_gr: bool,
    test_extension: bool,
    hold_gr: bool,
    pfifo: bool,
    execute: bool,
    extension: extension::Probe,
}

impl Slot {
    /// # Safety
    /// One call on exclusively held zeroed static storage under the
    /// selected PCI probe's device lock, before registration.
    unsafe fn admit(&mut self, pci: *mut c_void, arena: InitialArena) -> Result<(), i32> {
        inventory::check_local_vacancy()?;
        // SAFETY: caller provides the private live BAR0 lease through return.
        let survey = unsafe {
            LinuxPci::with_probe_bar(pci, |io| {
                Survey::capture(
                    io,
                    arena,
                    &mut self.ledger,
                    &mut self.regions,
                    &mut self.survey,
                )
            })?
        };
        self.ledger.consume(survey.id().generation.get())?;
        self.ledger.quarantined = true;
        // SAFETY: only the exact, separately requested firmware handoff.
        // The adapter rechecks the primary child before removing it.
        status(unsafe { nv_rs_pci_gp104_runtime_handoff(pci) })?;
        self.pci = pci;
        Ok(())
    }

    #[inline(never)]
    pub(super) fn start(&'static mut self, lease: &GpuLease) -> Result<&'static mut Deposit, i32> {
        let pci = self.pci;
        self.early_pin.write(Runtime::begin_pci(lease, pci)?);
        crate::adapter_start::gp104_rm_note(lease, 1, 0);
        let result = self.initialize(lease);
        if result.is_err() {
            // SAFETY: begin_pci succeeded. Drop only the task lock. Hardware,
            // module and allocator storage stay pinned on uncertain state.
            unsafe { nv_rs_pci_gp104_compute_revoke(pci) };
        }
        result
    }

    #[inline(never)]
    fn initialize(&'static mut self, lease: &GpuLease) -> Result<&'static mut Deposit, i32> {
        // SAFETY: only a successful admit publishes a slot to the worker.
        let survey = unsafe { self.survey.assume_init_mut() };
        survey.release_video(lease, &mut self.samples, |arena| {
            // SAFETY: both signed inputs were pinned before the console
            // handoff. One unused boot inventory, exact drained adapter.
            unsafe {
                crate::pci::gp104_window::initial_scrub(
                    self.pci,
                    &mut self.boot,
                    &self.records,
                    &self.scrubber,
                    arena,
                )
            }
        })?;
        let inventory = survey.collect(
            lease,
            &mut self.samples,
            &mut self.regions,
            &mut self.scratch,
            &mut self.inventory,
        )?;
        let owner = self.owner.write(Runtime::from_resources(
            Resources {
                ledger: &mut self.ledger,
                inventory,
                scheduler: &mut self.scheduler,
                origin: Origin::Initial(survey),
            },
            firmware::MaxqFirmware::init(&mut self.firmware),
        ));
        // SAFETY: begin_pci installed this pin exactly once. Earlier
        // failures leave it in place with all other device resources.
        owner.pin = Some(unsafe { self.early_pin.assume_init_read() });
        owner.pci = self.pci;
        if self.client_gr {
            // SAFETY: the unique initial issuer finished writing the maps
            // before publishing SLOT. No subsequent writer exists.
            owner.client_maps = Some(unsafe { &*(&raw const CLIENT_MAPS) });
        }
        owner.hold_gr = self.hold_gr;
        owner.pfifo = self.pfifo;
        owner.execute = self.execute;
        if self.test_extension {
            owner.extension = Some(&mut self.extension);
        }
        owner.stage()?;
        crate::adapter_start::gp104_rm_note(lease, 2, 0);
        Ok(owner)
    }
}

static mut SLOT: MaybeUninit<Slot> = MaybeUninit::zeroed();
static PENDING: AtomicPtr<Slot> = AtomicPtr::new(ptr::null_mut());

pub(super) fn take_pending() -> Option<&'static mut Slot> {
    // SAFETY: published exactly once after admission and consumed once.
    unsafe { PENDING.swap(ptr::null_mut(), Ordering::AcqRel).as_mut() }
}

// Both DMA profiles require the complete execution path. Only 125
// selects the wider inventory and the additional parked translation check.
fn initial_profile(mode: u32) -> Option<u32> {
    match mode {
        0 | 1 | 3 | 5 | 13 | 29 => Some(mode),
        61 | 125 => Some(29),
        _ => None,
    }
}

#[test]
fn gp104_sm61_dma_initial_admission_requires_the_full_execution_profile() {
    for mode in 0..32 {
        let valid = matches!(mode, 0 | 1 | 3 | 5 | 13 | 29);
        assert_eq!(initial_profile(mode), valid.then_some(mode));
        assert_eq!(initial_profile(mode | 32), (mode == 29).then_some(29));
        assert_eq!(initial_profile(mode | 64), None);
        assert_eq!(initial_profile(mode | 96), (mode == 29).then_some(29));
        assert_eq!(initial_profile(mode | 128), None);
    }
    assert_eq!(initial_profile(u32::MAX), None);
}

/// # Safety
/// The selected private PCI probe only. No DRM/RM predecessor, registered
/// GPU, concurrent binding or access to the boot arena. Never use as a
/// fallback on an unsuccessful transfer. Both immutable firmware slices
/// must have passed the production digest and length checks (960 and
/// 3840 bytes respectively) and be live for this entire callback.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn nv_rs_gp104_initial_admit(
    pdev: *mut c_void,
    pci: *mut c_void,
    records: *const u8,
    scrubber: *const u8,
    reserve_compute: u32,
) -> i32 {
    if pci.is_null() || pdev.is_null() || records.is_null() || scrubber.is_null() {
        return -19;
    }
    if reserve_compute == 133 {
        return -22;
    }
    // SAFETY: same initial probe, without an external client template.
    unsafe { admit(pci, records, scrubber, reserve_compute, ptr::null()) }
}

const MAP_WORDS: usize = 0x100000 / 4;
static mut CLIENT_MAPS: [u32; MAP_WORDS] = [0; MAP_WORDS];

/// # Safety
/// As for nv_rs_gp104_initial_admit. Additionally, maps must be an
/// immutable pair of SHA-256 verified maps for the selected GP104 HAL.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn nv_rs_gp104_client_admit(
    pdev: *mut c_void, pci: *mut c_void, records: *const u8, scrubber: *const u8,
    maps: *const u32,
) -> i32 {
    if pci.is_null() || pdev.is_null() || records.is_null() || scrubber.is_null()
        || maps.is_null() || !maps.is_aligned() {
        return -22;
    }
    // SAFETY: the separate entry point always supplies the complete map pair.
    unsafe { admit(pci, records, scrubber, 133, maps) }
}

unsafe fn admit(pci: *mut c_void, records: *const u8, scrubber: *const u8,
    reserve_compute: u32, maps: *const u32) -> i32 {
    let client = reserve_compute == 133;
    let context = reserve_compute == 125;
    let reserve_compute = if client { 5 } else { reserve_compute };
    let Some(reserve_compute) = initial_profile(reserve_compute) else {
        return -22;
    };
    let arena = if client {
        InitialArena::ClientGroup
    } else if context {
        InitialArena::ContextPrefix
    } else if reserve_compute == 0 {
        InitialArena::Control
    } else {
        InitialArena::ReserveCompute
    };
    if ISSUED.swap(true, Ordering::AcqRel) {
        return -16;
    }
    // SAFETY: unique module-lifetime writer. All-zero is valid for the
    // raw pointer, empty region tables, uninitialized slots, u32 samples
    // and fifo::Storage, false flag and byte-only probe. Construct the ledger in place before borrowing.
    let slot = unsafe {
        let p = (&raw mut SLOT).cast::<Slot>();
        (&raw mut (*p).ledger).write(probe::Ledger::new());
        &mut *p
    };
    slot.client_gr = client;
    if client {
        // SAFETY: ISSUED excludes any other writer. The PCI firmware
        // handles need not remain live after this copy.
        let out = unsafe { &mut *(&raw mut CLIENT_MAPS) };
        for (i, dst) in out.iter_mut().enumerate() {
            *dst = core::hint::black_box(unsafe { maps.add(i).read() });
        }
    }
    slot.test_extension = reserve_compute == 3;
    slot.hold_gr = matches!(reserve_compute, 5 | 13 | 29);
    slot.pfifo = matches!(reserve_compute, 13 | 29);
    slot.execute = reserve_compute == 29;
    // SAFETY: verified, pinned firmware. Do not retain pointers into the
    // probe's Linux firmware handles or emit an out-of-line kernel copy.
    for (dst, src) in [
        (&mut slot.records[..], records),
        (&mut slot.scrubber[..], scrubber),
    ] {
        let bytes = unsafe { core::slice::from_raw_parts(src, dst.len()) };
        nv_rs_core::le::idx::copy(dst, bytes);
    }
    // SAFETY: the caller holds this exact PCI function throughout.
    if let Err(rc) = unsafe { slot.admit(pci, arena) } {
        return rc;
    }
    PENDING.store(slot, Ordering::Release);
    0
}

// Exercise both phases without consuming global module storage in host tests.
#[cfg(test)]
pub(in super::super) fn exercise_initial(
    lease: &GpuLease,
    arena: InitialArena,
    scheduler: &mut fifo::Storage,
    firmware: &mut dyn FirmwareOwner,
    after: impl FnOnce(),
    scrub: impl FnOnce(InitialArena) -> Result<window::InitialScrubReport, i32>,
) -> Result<(), i32> {
    let pci = lease.pci_token();
    inventory::check_local_vacancy()?;
    let mut regions = RegionTable::new();
    let mut scratch = RegionTable::new();
    let mut storage = MaybeUninit::uninit();
    let mut ledger = probe::Ledger::new();
    // SAFETY: synthetic serial device and plain u32 sampling arrays.
    let mut samples = unsafe { MaybeUninit::zeroed().assume_init() };
    let mut slot = MaybeUninit::uninit();
    // SAFETY: this fixture holds the live mock BAR through the capture.
    let survey = unsafe {
        LinuxPci::with_probe_bar(pci, |io| {
            Survey::capture(io, arena, &mut ledger, &mut regions, &mut slot)
        })?
    };
    ledger.consume(survey.id().generation.get())?;
    ledger.quarantined = true;
    // SAFETY: the serial fixture owns the PCI mock for this callback.
    status(unsafe { nv_rs_pci_gp104_runtime_handoff(pci) })?;
    let pin = Runtime::begin_pci(lease, pci)?;
    after();
    survey.release_video(lease, &mut samples, scrub)?;
    let inventory = survey.collect(
        lease,
        &mut samples,
        &mut regions,
        &mut scratch,
        &mut storage,
    )?;
    let mut owner = Runtime::from_resources(
        Resources {
            ledger: &mut ledger,
            inventory,
            scheduler,
            origin: Origin::Initial(survey),
        },
        firmware,
    );
    owner.pin = Some(pin);
    owner.pci = pci;
    owner.stage()?;
    let layout = owner.layout.as_ref().unwrap();
    assert_eq!(layout.grant_range(), resident(arena).span());
    assert_eq!(
        owner.context.is_some(),
        matches!(arena, InitialArena::ContextPrefix | InitialArena::ClientGroup)
    );
    let mut real = MaybeUninit::uninit();
    let check = firmware::MaxqFirmware::init(&mut real);
    match arena {
        InitialArena::Control => check.preflight(layout.binding())?,
        InitialArena::ReserveCompute | InitialArena::ContextPrefix | InitialArena::ClientGroup => {
            assert_eq!(check.preflight(layout.binding()), Err(-116));
            check.preflight_transfer(layout)?;
        }
    }
    assert!(layout.binding().projection.preflight(0xeb100).is_ok());
    owner.reserve(lease)?;
    {
        // SAFETY: host fixture only, outside the register lock.
        let mut guard = unsafe { lease.lock_register_io()? };
        let slot = guard.gp104_residency_io().0;
        let claim = owner.secure.as_ref().unwrap().claim.as_ref().unwrap();
        let held = owner.layout.as_ref().unwrap();
        assert!(slot.extension_range(claim, held, true).is_err());
        let range = slot.extension_range(claim, held, false);
        match arena {
            InitialArena::Control => assert!(range.is_err()),
            InitialArena::ReserveCompute | InitialArena::ContextPrefix | InitialArena::ClientGroup => assert_eq!(
                range.unwrap(),
                Range {
                    start: resident(arena).span().start + USER_GRANULE,
                    end: InitialArena::Control.span().start,
                }
            ),
        }
    }
    assert!(owner
        .loan
        .inventory
        .regions
        .regions()
        .iter()
        .all(|r| r.reserved));
    let mut phase = Retirement::Access;
    owner.retire(lease, &mut phase)?;
    assert!(matches!(phase, Retirement::Inventory));
    assert!(!ledger.quarantined());
    assert_eq!(regions.regions().len(), 3);
    let free = &regions.regions()[1];
    assert!(!free.reserved);
    assert_eq!(
        (free.base, free.limit + 1),
        (arena.span().start, arena.span().end)
    );
    Ok(())
}
