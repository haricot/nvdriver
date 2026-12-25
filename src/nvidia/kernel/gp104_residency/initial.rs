// SPDX-License-Identifier: MIT
//! First RM on the GX501 firmware display. No import of a previous
//! allocator, diagnostic grant, externally supplied counts or user heap.
use super::*;
use crate::pci::LinuxPci;
use core::{mem::MaybeUninit, num::NonZeroU64};
use nv_rs_core::{
    fifo::load::gp104::window,
    gpu::{
        gp104_acr_lifecycle::MaxqAcrReservation, gp104_vram_check::GP104_STAGE_BASE,
        vbios_devinit::gp104_posted_capacity,
    },
    mmu::{
        gp10x_geometry::ReservationInventory,
        gp10x_probe,
        gp10x_reservations::{maxq, CaptureId, Evidence::Confirmed, Wpr1Observation},
        gp10x_vram::Gp10xCapacity,
        placement,
        vram::Range,
    },
    rmapi::gp10x_layout::USER_GRANULE,
};

// Stock divergence SD-34. Keep both sides of the bounded boot arena
// reserved, including both ends of _nv060399rm's potential VGA move.
// The control engine needs one frame of heap geometry. No client can
// allocate that frame and the entire interval remains in the same claim.
const ARENA: Range = Range {
    start: GP104_STAGE_BASE - MaxqAcrReservation::BOOT_BYTES,
    end: GP104_STAGE_BASE,
};
const EXCLUDED: [Range; 2] = [
    Range {
        start: 0,
        end: ARENA.start,
    },
    Range {
        start: ARENA.end,
        end: maxq::TOP,
    },
];
const REQUEST: GeometryRequest = GeometryRequest {
    alignment: USER_GRANULE,
    internal_bytes: MaxqAcrReservation::BOOT_BYTES - USER_GRANULE,
    min_user_bytes: USER_GRANULE,
};

struct Passive<'a>(&'a mut LinuxPci);

impl gp10x_probe::Io for Passive<'_> {
    type Error = i32;
    fn read32(&mut self, offset: u32) -> Result<u32, i32> {
        self.0.read(u64::from(offset))
    }
    fn write32(&mut self, _: u32, _: u32) -> Result<(), i32> {
        Err(-13)
    }
}
impl window::Io for Passive<'_> {
    fn owned(&mut self) -> Result<(), i32> {
        // Exclusive BAR0. The adapter checks PCI, power and configuration
        // inside each read. No access to the framebuffer in this phase.
        gp104_posted_capacity(self.0).map(|_| ())
    }
    fn note(&mut self, _: u32, _: u32) {}
}

pub(super) struct Survey {
    capacity: Gp10xCapacity,
    ltc: u32,
    cycle: handoff::ProtectionCycle,
    fwsec: Range,
    vpr: Range,
    firmware: [Range; 2],
    withheld: [Range; 2],
}

fn descriptor(io: &mut impl RegisterIo) -> Result<(Gp10xCapacity, u32, Region), i32> {
    scanout::check_bases(io).map_err(|_| -116)?;
    let capacity = gp104_posted_capacity(io)?;
    let ltc = io.read32(placement::LTC_COUNT).map_err(|_| -5)?;
    let raw = io.read32(placement::FRAMEBUFFER_RANGE).map_err(|_| -5)?;
    let original = placement::gp104_initial_region(ltc, raw).map_err(|_| -5)?;
    if raw != 0x208
        || capacity.raw() != raw
        || capacity.addressable_bytes() != maxq::TOP
        || original.base != 0
        || original.limit != maxq::TOP - 1
    {
        return Err(-116);
    }
    Ok((capacity, ltc, original))
}

impl Survey {
    #[inline(never)]
    fn capture(io: &mut LinuxPci, table: &mut RegionTable) -> Result<Self, i32> {
        let (capacity, ltc, original) = descriptor(io)?;
        let cycle = handoff::protection_cycle(&mut Passive(io))?;
        let regs = cycle.snapshot;
        let envelope = regs.protection_envelope(maxq::TOP);
        if !cycle.firmware_boot(maxq::TOP)
            || envelope.interval_conflicts(ARENA.start, ARENA.end - ARENA.start)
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
                .any(|r| r.end > maxq::TOP || (r.start < ARENA.end && r.end > ARENA.start))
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
            || fwsec.end >= ARENA.start
            || staging != ARENA.end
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
                end: ARENA.start,
            },
        ];
        if !table.regions().is_empty() {
            return Err(-116);
        }
        table.push(original).map_err(|_| -28)?;
        for r in EXCLUDED {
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
        Ok(Self {
            capacity,
            ltc,
            cycle,
            fwsec,
            vpr,
            firmware,
            withheld,
        })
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
            || input.registers != self.cycle.snapshot
            || input.snapshot.capacity != self.capacity
            || input.request != REQUEST
        {
            return Err(-116);
        }
        Ok(ARENA)
    }

    pub(super) fn revalidate(
        &self,
        io: &mut GpuRegisters,
        cycle: handoff::ProtectionCycle,
    ) -> Result<(), i32> {
        let (capacity, ltc, _) = descriptor(io)?;
        if capacity != self.capacity || self.ltc != ltc || self.cycle != cycle {
            return Err(-116);
        }
        Ok(())
    }

    // A cold firmware image still has its locked, aligned WPR2/VPR.
    // The full scheduler and both passive cycles must agree before the
    // qualified NVDEC transaction. Rebuild the evidence after its return.
    #[inline(never)]
    fn release_video(
        &mut self,
        lease: &GpuLease,
        samples: &mut [TopologyScratch; 2],
        run: impl FnOnce() -> Result<window::InitialScrubReport, i32>,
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
        self.revalidate(access.io, before)?;
        let window::InitialScrubReport { scrub: report, vpr } = run()?;
        current(lease)?;
        let after = handoff::protection_cycle(&mut access)?;
        if report.quarantined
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
        self.cycle = after;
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
        self.revalidate(io, cycle)?;
        if !cycle.inactive() {
            return Err(-16);
        }
        current(lease)?;
        let capacity = self.capacity;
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
            request: REQUEST,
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
}

impl Slot {
    /// # Safety
    /// One call on exclusively held zeroed static storage under the
    /// selected PCI probe's device lock, before registration.
    unsafe fn admit(&mut self, pci: *mut c_void) -> Result<(), i32> {
        inventory::check_local_vacancy()?;
        // SAFETY: caller provides the private live BAR0 lease through return.
        let survey =
            unsafe { LinuxPci::with_probe_bar(pci, |io| Survey::capture(io, &mut self.regions))? };
        self.ledger.consume(survey.id().generation.get())?;
        self.survey.write(survey);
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
        survey.release_video(lease, &mut self.samples, || {
            // SAFETY: both signed inputs were pinned before the console
            // handoff. One unused boot inventory, exact drained adapter.
            unsafe {
                crate::pci::gp104_window::initial_scrub(
                    self.pci,
                    &mut self.boot,
                    &self.records,
                    &self.scrubber,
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
) -> i32 {
    if pci.is_null() || pdev.is_null() || records.is_null() || scrubber.is_null() {
        return -19;
    }
    if ISSUED.swap(true, Ordering::AcqRel) {
        return -16;
    }
    // SAFETY: unique module-lifetime writer. All-zero is valid for the
    // raw pointer, empty region tables, uninitialized slots, u32 samples
    // and fifo::Storage. Construct the ledger in place before borrowing.
    let slot = unsafe {
        let p = (&raw mut SLOT).cast::<Slot>();
        (&raw mut (*p).ledger).write(probe::Ledger::new());
        &mut *p
    };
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
    if let Err(rc) = unsafe { slot.admit(pci) } {
        return rc;
    }
    PENDING.store(slot, Ordering::Release);
    0
}

// Exercise both phases without consuming global module storage in host tests.
#[cfg(test)]
pub(in super::super) fn exercise_initial(
    lease: &GpuLease,
    scheduler: &mut fifo::Storage,
    firmware: &mut dyn FirmwareOwner,
    after: impl FnOnce(),
    scrub: impl FnOnce() -> Result<window::InitialScrubReport, i32>,
) -> Result<(), i32> {
    let pci = lease.pci_token();
    inventory::check_local_vacancy()?;
    let mut regions = RegionTable::new();
    let mut scratch = RegionTable::new();
    let mut storage = MaybeUninit::uninit();
    let mut ledger = probe::Ledger::new();
    // SAFETY: synthetic serial device and plain u32 sampling arrays.
    let mut samples = unsafe { MaybeUninit::zeroed().assume_init() };
    let mut survey =
        unsafe { LinuxPci::with_probe_bar(pci, |io| Survey::capture(io, &mut regions))? };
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
            origin: Origin::Initial(&survey),
        },
        firmware,
    );
    owner.pin = Some(pin);
    owner.pci = pci;
    owner.stage()?;
    let layout = owner.layout.as_ref().unwrap();
    assert_eq!(layout.grant_range(), ARENA);
    let mut real = MaybeUninit::uninit();
    firmware::MaxqFirmware::init(&mut real).preflight(layout.binding())?;
    assert!(layout.binding().projection.preflight(0xeb100).is_ok());
    owner.reserve(lease)?;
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
    assert!(!regions.regions()[1].reserved);
    Ok(())
}
