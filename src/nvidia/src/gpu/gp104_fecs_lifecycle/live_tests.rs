// SPDX-License-Identifier: MIT
//! CPU-only RM lifetime tests. The synthetic rows and simulated SEC2
//! completion never require firmware files, a device or a kernel module.
use super::*;
use crate::{
    gpu::{
        gp104_compute::Layout, gp104_vram_check::GP104_STAGE_BASE,
        gp10x_secure_transport::residency::Claim, legacy_hal::chip::ChipId,
    },
    mmu::{
        gp10x_geometry::{GeometryRequest, ReservationInventory},
        gp10x_reservations::{
            maxq, plan_from_protection_evidence, CaptureId, Evidence::Confirmed, OwnershipReport,
            ProtectionEvidence, ReservationSnapshot, Wpr1Observation,
        },
        gp10x_vram::Gp10xCapacity,
        vram::Range,
    },
    rmapi::gp10x_layout::{Projection, USER_GRANULE},
};

const INSTANCE: u64 = 0x1_fe22_1000;
const GROUP: u64 = 0x1_fe22_c000;
const ATTRIB: u64 = 0x1_fe31_a000;
const MAIN: u64 = 0x1_fe74_d000;
const END: u64 = 0x1_fe83_9000;
const CURRENT: u32 = 0x801f_e221;

fn arena(generation: u64, bytes: u64) -> (Layout, Projection) {
    partition(generation, bytes, USER_GRANULE)
}

fn partition(generation: u64, bytes: u64, user_bytes: u64) -> (Layout, Projection) {
    let id = CaptureId {
        gpu_id: 0x100,
        generation: NonZeroU64::new(generation).unwrap(),
    };
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
    let snap = snap_after_scrub();
    let owner = OwnershipReport {
        id,
        exclusive_driver: Confirmed,
        memory_initialized: Confirmed,
        prior_engines_quiesced: Confirmed,
        display_detached: Confirmed,
        selectors_restored: Confirmed,
        inventory_complete: Confirmed,
    };
    // Grant precisely the measured arena. Exclude the display, FWSEC
    // envelope, upper staging area and every other byte of VRAM.
    let guards = [
        Range {
            start: 0,
            end: GP104_STAGE_BASE - bytes,
        },
        Range {
            start: GP104_STAGE_BASE,
            end: maxq::TOP,
        },
    ];
    let snapshot = ReservationSnapshot {
        id,
        capacity,
        wpr1: Wpr1Observation::DisabledVerified,
        vpr_status: Some(snap.vpr_info),
        inventory: ReservationInventory {
            wpr: Some(&[]),
            vpr: Some(&[]),
            firmware: Some(&guards),
            display: Some(&[maxq::SCREEN, maxq::WORK, maxq::DEST]),
            existing_allocations: Some(&[]),
            other: Some(&[]),
        },
    };
    let evidence = ProtectionEvidence {
        id,
        capacity,
        additional_wpr: Some(&[]),
        vpr: Some(&[]),
    };
    let request = GeometryRequest {
        alignment: USER_GRANULE,
        internal_bytes: bytes - user_bytes,
        min_user_bytes: user_bytes,
    };
    let geometry =
        plan_from_protection_evidence(owner, capacity, snapshot, evidence, request).unwrap();
    let layout =
        Layout::from_inventory(capacity, owner, snapshot, evidence, snap, request).unwrap();
    (layout, Projection::new(geometry).unwrap())
}

fn files() -> GoldenFirmwareSet<'static> {
    GoldenFirmwareSet {
        sw_ctx: &[0x80, 0x88, 0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        sw_bundle_init: &[0; 8],
        sw_method_init: &[0xc0, 0xc1, 0, 0, 0, 0, 0, 0],
    }
}

// Use the existing FECS page walker, mailbox and SEC2 model. Only the
// three PPC masks differ from the default two-PPC topology. Count *all*
// stores to the aperture, including zeroes, while keeping VRAM sparse.
struct LiveIo {
    sim: FecsSim,
    gpc1_masks: [u8; 3],
    zeros: u64,
    ignore_selector: bool,
    drift_on_tables_clear: bool,
}

impl RegisterIo for LiveIo {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        match offset {
            0x50_8c30 | 0x50_8c34 | 0x50_8c38 => Ok(u32::from(
                self.gpc1_masks[((offset - 0x50_8c30) / 4) as usize],
            )),
            0x50_0c30 | 0x51_0c30 | 0x51_8c30 => Ok(3),
            0x50_0c34 | 0x51_0c34 | 0x51_8c34 => Ok(12),
            0x50_0c38 | 0x51_0c38 | 0x51_8c38 => Ok(16),
            _ => self.sim.read32(offset),
        }
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
        if offset == BAR0_WINDOW_REG && self.ignore_selector {
            self.ignore_selector = false;
            return Ok(());
        }
        if (PRAMIN_BASE..PRAMIN_BASE + 0x10_0000).contains(&offset) {
            let addr = (u64::from(self.sim.bar0_window & 0x00ff_ffff) << 16)
                + u64::from(offset - PRAMIN_BASE);
            assert!(
                (INSTANCE..GROUP).contains(&addr) || (ATTRIB..END).contains(&addr),
                "{addr:#x}"
            );
            if value == 0 {
                if self.drift_on_tables_clear && addr == GROUP - 4 {
                    self.sim.vram.insert(MAIN + 0x1000, 0x1234);
                }
                self.zeros += 1;
                self.sim.writes += 1;
                self.sim.vram.remove(&addr);
                return Ok(());
            }
        }
        self.sim.write32(offset, value)
    }
}

impl AcrIo for LiveIo {
    fn delay_us(&mut self, us: u32) {
        self.sim.delay_us(us);
    }
    fn sleep_ms(&mut self, ms: u32) {
        self.sim.sleep_ms(ms);
    }
    fn monotonic_ns(&mut self) -> u64 {
        self.sim.monotonic_ns()
    }
}

struct Trial {
    io: LiveIo,
    fw: retained::Firmware,
    layout: Layout,
    slot: Residency,
    claim: Claim,
}

impl Trial {
    fn start() -> Self {
        let mut rows = [0; 8];
        rows[..4].copy_from_slice(&GPC_MMU_CONTROL.to_le_bytes());
        Self::with_nonctx(&rows)
    }

    fn with_nonctx(rows: &[u8]) -> Self {
        Self::with_gpc1_masks(rows, [3, 12, 16])
    }

    fn with_gpc1_masks(rows: &[u8], gpc1_masks: [u8; 3]) -> Self {
        let (layout, heap) = arena(1, 13 << 20);
        let mut slot = Residency::new();
        let claim = slot.reserve(heap).unwrap();
        let mut fw = retained::Firmware::fresh();
        let mut sim = FecsSim::new();
        sim.fecs_ctx_bytes = 0xeb100;
        fw.preflight_transfer(&layout).unwrap();
        fw.production_pair(&mut sim).unwrap();
        let placement = claim.placement();
        fw.publish(&mut sim, placement.instance)
            .unwrap()
            .check(placement)
            .unwrap();
        sim.write32(SEC2_BASE + 0x100, 2).unwrap();
        let capacity = heap.capacity();
        let (obs, _, _) = read_wpr_observations(&mut sim, capacity).unwrap();
        let verified = verify_wpr_readback(placement, capacity, obs).unwrap();
        let mut io = LiveIo {
            sim,
            gpc1_masks,
            zeros: 0,
            ignore_selector: false,
            drift_on_tables_clear: false,
        };
        fw.start(&mut io, &claim, verified, layout.binding(), rows)
            .unwrap();
        let discovery = fw.discovery().unwrap();
        assert_eq!(discovery.id(), layout.binding().id);
        assert_eq!(discovery.allocations().main_context_word(), 0xeb100);
        assert_eq!(fw.live_attrib_bytes(), Some(0x40f800));
        assert_eq!(
            io.sim.fecs_method_writes,
            [(0x40_9500, 0), (0x40_9504, 0x10)]
        );
        io.sim.fecs_method_writes.clear();
        Self {
            io,
            fw,
            layout,
            slot,
            claim,
        }
    }

    fn bind(&mut self) -> Result<[u32; 4], i32> {
        self.fw
            .bind_gr(&mut self.io, &self.layout, &self.claim, files())
    }

    fn retire(&mut self) -> Result<[u32; 5], i32> {
        self.fw.retire_gr(&mut self.io, &self.layout, &self.claim)
    }

    fn methods(&self, expected: &[u32]) {
        let writes = &self.io.sim.fecs_method_writes;
        assert_eq!(writes.len(), 2 * expected.len(), "{writes:x?}");
        for (&pair, &method) in writes.as_chunks::<2>().0.iter().zip(expected) {
            assert_eq!(pair, [(0x40_9500, CURRENT), (0x40_9504, method)]);
        }
    }

    fn no_shutdown(&mut self) {
        let writes = self.io.sim.writes;
        assert_eq!(self.fw.stop(&mut self.io), Err(-116));
        assert!(self
            .fw
            .unload(&mut self.io, &self.claim, &[0; 512], 0xfd, &[0; 0x4c])
            .is_err());
        assert_eq!(self.io.sim.writes, writes);
        assert!(!self.io.sim.sec2_ls_unload_seen);
        assert_eq!(self.io.sim.pmu_runs, 0);
        assert!(self.slot.occupied().is_some());
    }

    fn interrupted(&mut self) {
        let writes = self.io.sim.writes;
        assert!(self.fw.discovery().is_err());
        assert_eq!(self.retire(), Err(-116));
        assert_eq!(self.bind(), Err(-116));
        self.no_shutdown();
        assert_eq!(self.io.sim.writes, writes);
    }
}

#[test]
fn maxq_control_frame_is_inside_resident_attrib_and_cannot_back_a_2m_video_request() {
    use crate::rmapi::{memory, status};

    let mut t = Trial::start();
    t.bind().unwrap();
    let fecs = t.fw.discovery().unwrap();
    let verified = t.claim.legacy_layout().unwrap();
    let control = t
        .layout
        .maxq_control_layout(verified, fecs.allocations())
        .unwrap();
    let buffers = t
        .layout
        .control_buffers(fecs, t.fw.live_attrib_bytes().unwrap())
        .unwrap();
    let attrib = buffers.globals[2].1;
    let frame = memory::VideoRegion {
        base: control.user_base(),
        last: control.user_last(),
    };
    // The boot projection moves the held frame up into the live GR allocation.
    assert_eq!(verified.user_base(), 0x1_fe20_0000);
    assert_eq!(frame.base, 0x1_fe70_0000);
    assert_eq!(frame.last - frame.base + 1, 64 << 10);
    assert_eq!(attrib.start, ATTRIB);
    assert!(attrib.start <= frame.base && frame.last < attrib.end);

    // Class 0x40, 2 MiB size and alignment, noncontiguous fallback allowed.
    let mut block = [0u8; memory::PARAMS];
    block[..4].copy_from_slice(&0xc1d0_0001u32.to_le_bytes());
    block[8..12].copy_from_slice(&0x1_c101u32.to_le_bytes());
    block[24..28].copy_from_slice(&0x1800_0000u32.to_le_bytes());
    block[64..72].copy_from_slice(&memory::PAGE_2M.to_le_bytes());
    block[72..80].copy_from_slice(&memory::PAGE_2M.to_le_bytes());
    let gpu = fecs.id().gpu_id;
    let mut table: memory::Table = memory::Table::new();
    assert!(table.hold_video(gpu));
    assert_eq!(
        table.video_alloc(gpu, &mut block, &frame),
        Err(status::INSUFFICIENT_RESOURCES)
    );
    // Check geometry independently of the hold, without lifting it. The same
    // request fits an empty, aligned 2 MiB region in the allocator model.
    assert_eq!(
        memory::video_sorted(&mut block, &frame, &[]),
        Err(status::NO_MEMORY)
    );
    // A separate synthetic inventory, preserving the original private
    // floor, the 64 KiB guard, BAR1 metadata and all resident GR buffers.
    // Count the guard as occupied even though it falls in the projection.
    let (candidate, heap) = partition(2, 15 << 20, memory::PAGE_2M + USER_GRANULE);
    let region = heap.user_region();
    let guard = memory::Extent {
        base: verified.user_base(),
        last: verified.user_last(),
    };
    assert_eq!(region.base, 0x1_fe00_0000);
    assert_eq!(region.last, guard.last);
    assert_eq!(guard.last + 1, heap.internal().start);
    assert_eq!(candidate.tables(), t.layout.tables());
    assert_eq!(candidate.userd(), t.layout.userd());
    assert_eq!(candidate.grant_range().end, t.layout.grant_range().end);
    assert_eq!(region.base + memory::PAGE_2M, t.layout.grant_range().start);
    // One occupied page prevents this contiguous request from fitting.
    let used = memory::Extent {
        base: region.base,
        last: region.base + 4095,
    };
    assert_eq!(
        memory::video_sorted(&mut block, &region, &[used, guard]),
        Err(status::NO_MEMORY)
    );
    let grant = memory::video_sorted(&mut block, &region, &[guard]).unwrap();
    assert_eq!((grant.offset, grant.size), (region.base, memory::PAGE_2M));
    assert_eq!(grant.offset + grant.size, guard.base);
    // A successful placement in the model does not authorize the live profile.
    assert_eq!(
        retained::Firmware::fresh().preflight_transfer(&candidate),
        Err(-116)
    );
    assert!(table.video_held(gpu));
    t.retire().unwrap();
}

#[test]
fn live_gr_spans_the_client_and_retires_before_the_firmware() {
    let mut t = Trial::start();
    t.io.sim.bar0_window = 0x8400_0042;
    for addr in [INSTANCE, GROUP - 4, ATTRIB, MAIN - 4, END - 4] {
        t.io.sim.vram.insert(addr, 0xfeed_beef);
    }
    assert_eq!(t.bind(), Ok([0x1f_e74d, 0x1f_e31a, 0x1f_e221, CURRENT]));
    assert_eq!(t.io.sim.bar0_window, 0x8400_0042);
    assert_eq!(t.io.sim.gr_cur_ctx, CURRENT);
    assert_eq!(t.io.sim.vram.get(&(MAIN + 0x1c)), Some(&1));
    assert_eq!(t.io.sim.vram.get(&(INSTANCE + 0xac)), Some(&0x3_0000));
    assert!(t.io.sim.vram.values().all(|&word| word != 0xfeed_beef));
    t.methods(&[3]);
    t.no_shutdown();
    assert_eq!(t.bind(), Err(-116));
    assert_eq!(t.fw.discovery().unwrap().id(), t.layout.binding().id);
    assert_eq!(t.io.sim.pmc, PMC_OFF | SEC2_RESET_BIT | GR_RESET_BIT);
    let zeros = t.io.zeros;
    t.io.sim.bar0_window = 0x42;
    // 128 synthetic FECS words plus the header, excluding MAIN padding.
    assert_eq!(
        t.retire(),
        Ok([CURRENT, 129, 0xff6c_5912, CURRENT & 0x7fff_ffff, 0])
    );
    assert_eq!(t.io.sim.bar0_window, 0x42);
    assert_eq!(t.io.sim.golden_last_saved_phys, MAIN);
    assert_eq!(t.io.sim.gr_cur_ctx, CURRENT & 0x7fff_ffff);
    assert_eq!(4 * (t.io.zeros - zeros), GROUP - INSTANCE + END - ATTRIB);
    assert!(t.io.sim.vram.is_empty());
    t.methods(&[3, 9, 3, 1]);
    assert_eq!(t.retire(), Err(-116));
    assert_eq!(t.bind(), Err(-116));
    t.methods(&[3, 9, 3, 1]);
    t.fw.stop(&mut t.io).unwrap();
    assert!(t.io.sim.sec2_ls_unload_seen);
    assert!(t.fw.discovery().is_err());
    let _release =
        t.fw.unload(&mut t.io, &t.claim, &[0; 512], 0xfd, &[0; 0x4c])
            .unwrap();
    assert_eq!(t.io.sim.pmu_runs, 1);
    assert!(t.slot.occupied().is_some());
}

#[test]
fn live_gr_hands_off_the_final_image_without_sharing_the_old_root() {
    let mut t = Trial::start();
    t.bind().unwrap();
    let before = t.io.zeros;
    t.io.sim.bar0_window = 0x8400_0042;
    t.io.sim.golden_behavior = GoldenBehavior::SaveChangesMain;
    // Attribute, page pool, bundle, last dword of the MAIN allocation.
    let globals = [ATTRIB, MAIN - 0x23000, MAIN - 0x3000, END - 4];
    for addr in globals {
        t.io.sim.vram.insert(addr, 0xa5a5_5a5a);
    }
    let saved =
        t.fw.prepare_gr_channel(&mut t.io, &t.layout, &t.claim)
            .unwrap();
    assert_eq!(saved.id(), t.fw.discovery().unwrap().id());
    assert!(saved.matches(&t.layout, &t.claim));
    let [bound, nonzero, checksum, retired, zero] = saved.words();
    assert_eq!((bound, retired, zero), (CURRENT, CURRENT & 0x7fff_ffff, 0));
    assert_eq!(retired, t.io.sim.gr_cur_ctx);
    assert_eq!(t.io.sim.bar0_window, 0x8400_0042);
    assert_eq!(4 * (t.io.zeros - before), GROUP - INSTANCE);
    assert!(t.io.sim.vram.range(INSTANCE..GROUP).next().is_none());
    for addr in globals {
        assert_eq!(t.io.sim.vram.get(&addr), Some(&0xa5a5_5a5a));
    }
    assert_eq!(t.io.sim.vram.get(&(MAIN + 0x1000)), Some(&0x1234));
    assert_eq!(
        golden_readback_ctx(&mut t.io, MAIN, 0xeb100, |_, _| {}),
        Ok((nonzero, checksum))
    );
    assert_ne!(checksum, 0xff6c_5912);
    t.methods(&[3, 9, 3, 1]);
    let writes = t.io.sim.writes;
    assert!(t
        .fw
        .prepare_gr_channel(&mut t.io, &t.layout, &t.claim)
        .is_err());
    assert_eq!(t.fw.retire_gr(&mut t.io, &t.layout, &t.claim), Err(-116));
    assert_eq!(t.fw.stop(&mut t.io), Err(-116));
    assert_eq!(t.io.sim.writes, writes);

    // The channel owner is responsible for those pages now. Never clear
    // them a second time or invalidate the old PDB on final image release.
    t.io.sim.vram.insert(INSTANCE, 0x1234);
    t.io.sim.golden_tlb_timeout = true;
    t.io.sim.bar0_window = 0x42;
    t.fw.finish_gr_channel(&mut t.io, &t.layout, &t.claim, saved)
        .unwrap();
    assert_eq!(t.io.sim.bar0_window, 0x42);
    assert_eq!(t.io.sim.vram.get(&INSTANCE), Some(&0x1234));
    assert!(t.io.sim.vram.range(ATTRIB..END).next().is_none());
    assert_eq!(4 * (t.io.zeros - before), GROUP - INSTANCE + END - ATTRIB);
    t.methods(&[3, 9, 3, 1]);
    t.fw.stop(&mut t.io).unwrap();
}

#[test]
fn live_gr_client_takes_the_golden_before_ordinary_save_and_preserves_ppc_order() {
    let mut rows = [0; 8];
    rows[..4].copy_from_slice(&GPC_MMU_CONTROL.to_le_bytes());
    let mut t = Trial::with_gpc1_masks(&rows, [1, 6, 24]);
    t.bind().unwrap();
    t.io.sim.golden_behavior = GoldenBehavior::SaveChangesMain;
    t.io.sim.bar0_window = 0x8400_0042;
    t.io.sim.vram.insert(MAIN + 0xeb100, 0xdead_beef);
    let mut golden = std::vec![0xa5a5_5a5a; 0xeb100 / 4];
    let (saved, counts) =
        t.fw.prepare_gr_client(&mut t.io, &t.layout, &t.claim, &mut golden)
            .unwrap();
    assert!(saved.matches(&t.layout, &t.claim));
    assert_eq!(counts, [[2, 2, 1], [1, 2, 2], [2, 2, 1], [2, 2, 1]]);
    let mut expected = std::vec![0; golden.len()];
    expected[0x1c / 4] = 1;
    for (offset, word) in simulated_fecs_words(0, false) {
        expected[offset as usize / 4] = word;
    }
    assert_eq!(golden, expected);
    assert_eq!(golden[0x1000 / 4], 0);
    assert_eq!(t.io.sim.vram.get(&(MAIN + 0x1000)), Some(&0x1234));
    assert_eq!(t.io.sim.vram.get(&(MAIN + 0xeb100)), Some(&0xdead_beef));
    assert_ne!(saved.words()[2], 0xff6c_5912);
    assert!(t.io.sim.vram.range(INSTANCE..GROUP).next().is_none());
    assert_eq!(t.io.sim.bar0_window, 0x8400_0042);
    t.methods(&[3, 9, 3, 1]);
    t.fw.finish_gr_channel(&mut t.io, &t.layout, &t.claim, saved)
        .unwrap();
    assert!(t.io.sim.vram.is_empty());
    assert_eq!(golden, expected);
    let writes = t.io.sim.writes;
    assert!(t
        .fw
        .prepare_gr_client(&mut t.io, &t.layout, &t.claim, &mut golden)
        .is_err());
    assert!(golden.iter().all(|&word| word == 0));
    assert_eq!(t.io.sim.writes, writes);
    t.fw.stop(&mut t.io).unwrap();
}

#[test]
fn live_gr_client_scrubs_every_rejected_capture_including_late_retirement_errors() {
    let (stale, _) = arena(2, 13 << 20);
    for case in [
        "short", "padding", "stale", "sparse", "switched", "drift", "restore",
    ] {
        let mut t = Trial::start();
        t.bind().unwrap();
        let mut layout = &t.layout;
        let mut words = 0xeb100 / 4;
        match case {
            "short" => words -= 1,
            "padding" => words = 0xec000 / 4,
            "stale" => layout = &stale,
            "sparse" => t.io.sim.golden_sparse_readback = true,
            "switched" => t.io.sim.golden_behavior = GoldenBehavior::SwitchedAtSave,
            "drift" => t.io.drift_on_tables_clear = true,
            "restore" => t.io.sim.stick_win_restore = true,
            _ => unreachable!(),
        }
        let mut golden = std::vec![0xdead_beef; words];
        let writes = t.io.sim.writes;
        let err =
            t.fw.prepare_gr_client(&mut t.io, layout, &t.claim, &mut golden)
                .err();
        let expected = match case {
            "short" | "padding" => -22,
            "switched" => -5,
            _ => -116,
        };
        assert_eq!(err, Some(expected), "{case}");
        assert!(golden.iter().all(|&word| word == 0), "{case}");
        if matches!(case, "short" | "padding" | "stale") {
            t.methods(&[3]);
            assert_eq!(t.io.sim.writes, writes);
        }
        t.interrupted();
    }
}

#[test]
fn live_gr_channel_fails_closed_before_lending_the_tables() {
    for case in [
        "power", "switched", "busy", "dirty", "tlb", "drift", "restore",
    ] {
        let mut t = Trial::start();
        t.bind().unwrap();
        let zeros = t.io.zeros;
        match case {
            "power" => t.io.sim.pmc &= !GR_RESET_BIT,
            "switched" => t.io.sim.golden_behavior = GoldenBehavior::SwitchedAtSave,
            "busy" => t.io.sim.gr_status_stuck = true,
            "dirty" => t.io.sim.dirty_read = Some(GROUP - 4),
            "tlb" => t.io.sim.golden_tlb_timeout = true,
            "drift" => t.io.drift_on_tables_clear = true,
            "restore" => t.io.sim.stick_win_restore = true,
            _ => unreachable!(),
        }
        assert!(
            t.fw.prepare_gr_channel(&mut t.io, &t.layout, &t.claim)
                .is_err(),
            "{case}"
        );
        if case == "power" {
            t.methods(&[3]);
        }
        if matches!(case, "power" | "switched" | "busy") {
            assert_eq!(t.io.zeros, zeros);
            assert!(t.io.sim.vram.contains_key(&(INSTANCE + 0x200)));
        }
        assert!(t.io.sim.vram.contains_key(&(MAIN + 0x1c)));
        t.interrupted();
    }
}

#[test]
fn live_gr_abandoned_channel_keeps_the_image_and_blocks_shutdown() {
    let mut t = Trial::start();
    t.bind().unwrap();
    {
        let _saved =
            t.fw.prepare_gr_channel(&mut t.io, &t.layout, &t.claim)
                .unwrap();
        // Channel construction failed without a verified retirement.
    }
    let writes = t.io.sim.writes;
    assert_eq!(t.retire(), Err(-116));
    assert_eq!(t.bind(), Err(-116));
    assert!(t
        .fw
        .prepare_gr_channel(&mut t.io, &t.layout, &t.claim)
        .is_err());
    t.no_shutdown();
    assert!(t.io.sim.vram.contains_key(&(MAIN + 0x1c)));
    assert_eq!(t.io.sim.writes, writes);
}

#[test]
fn live_gr_channel_requires_the_original_claim_and_retired_hardware() {
    let (stale, heap) = arena(2, 13 << 20);
    let mut slot = Residency::new();
    let other = slot.reserve(heap).unwrap();
    for case in [
        "claim",
        "generation",
        "bound",
        "busy",
        "power",
        "dirty",
        "restore",
    ] {
        let mut t = Trial::start();
        t.bind().unwrap();
        let saved =
            t.fw.prepare_gr_channel(&mut t.io, &t.layout, &t.claim)
                .unwrap();
        let zeros = t.io.zeros;
        let writes = t.io.sim.writes;
        let mut layout = &t.layout;
        let mut claim = &t.claim;
        match case {
            "claim" => {
                assert!(layout.matches_claim(&other));
                claim = &other;
            }
            "generation" => layout = &stale,
            "bound" => t.io.sim.gr_cur_ctx = CURRENT ^ 1,
            "busy" => t.io.sim.gr_status_stuck = true,
            "power" => t.io.sim.pmc &= !GR_RESET_BIT,
            "dirty" => t.io.sim.dirty_read = Some(END - 4),
            "restore" => t.io.sim.stick_win_restore = true,
            _ => unreachable!(),
        }
        assert_eq!(
            t.fw.finish_gr_channel(&mut t.io, layout, claim, saved),
            Err(-116),
            "{case}"
        );
        if matches!(case, "claim" | "generation") {
            assert_eq!(t.io.sim.writes, writes);
        }
        if !matches!(case, "dirty" | "restore") {
            assert_eq!(t.io.zeros, zeros);
            assert!(t.io.sim.vram.contains_key(&(MAIN + 0x1c)));
        }
        t.interrupted();
    }
}

// Exercise the full Linux rows where available, keeping the negative
// tests above and below independent of the installed firmware.
#[test]
fn live_gr_replays_host_netlists_under_the_same_claim() {
    let Some(pack) = HostPack::load() else {
        return;
    };
    let mut t = Trial::with_nonctx(&pack.gr_nonctx);
    let linked =
        t.fw.bind_gr(&mut t.io, &t.layout, &t.claim, pack.golden_set())
            .unwrap();
    assert_eq!(linked[3], CURRENT);
    t.methods(&[3]);
    t.no_shutdown();
    assert_eq!(t.retire().unwrap()[0], CURRENT);
    t.methods(&[3, 9, 3, 1]);
    assert!(t.io.sim.vram.is_empty());
    t.fw.stop(&mut t.io).unwrap();
}

#[test]
fn live_gr_rejects_stale_geometry_and_bad_rows_without_writes() {
    let mut t = Trial::start();
    let (stale, _) = arena(2, 13 << 20);
    let (boot, small) = arena(1, MaxqAcrReservation::BOOT_BYTES);
    let mut slot = Residency::new();
    let other = slot.reserve(small).unwrap();
    let writes = t.io.sim.writes;
    for (layout, claim) in [(&stale, &t.claim), (&t.layout, &other), (&boot, &other)] {
        assert_eq!(t.fw.bind_gr(&mut t.io, layout, claim, files()), Err(-116));
    }
    let wrong = GoldenFirmwareSet {
        sw_ctx: &[0; 12],
        ..files()
    };
    assert_eq!(
        t.fw.bind_gr(&mut t.io, &t.layout, &t.claim, wrong),
        Err(-22)
    );
    assert_eq!(t.io.sim.writes, writes);
    t.methods(&[]);
    t.interrupted();
}

#[test]
fn live_gr_selector_and_binding_failures_do_not_allow_shutdown() {
    for (case, expected, pushed) in [
        ("SYS", -116, false),
        ("select", -5, false),
        ("foreign", -116, false),
        ("bind", -5, true),
        ("missing", -116, true),
        ("restore", -116, true),
    ] {
        let mut t = Trial::start();
        match case {
            "SYS" => t.io.sim.bar0_window = 0x0100_0042,
            "select" => t.io.ignore_selector = true,
            "foreign" => t.io.sim.gr_cur_ctx = CURRENT ^ 1,
            "bind" => t.io.sim.golden_bind_fail = true,
            "missing" => t.io.sim.golden_behavior = GoldenBehavior::MissingCurrent,
            "restore" => t.io.sim.stick_win_restore = true,
            _ => unreachable!(),
        }
        let saved = t.io.sim.bar0_window;
        assert_eq!(t.bind(), Err(expected), "{case}");
        assert_eq!(t.io.sim.bar0_window == saved, case != "restore", "{case}");
        if !pushed {
            assert_eq!(t.io.zeros, 0, "{case}");
        }
        t.methods(if pushed { &[3] } else { &[] });
        t.interrupted();
    }
}

#[test]
fn live_gr_rechecks_the_owner_before_save_and_after_unload() {
    let cases: &[(&str, i32, &[u32])] = &[
        ("foreign", -116, &[3]),
        ("instance", -116, &[3]),
        ("attrib", -116, &[3]),
        ("save", -5, &[3, 9]),
        ("sparse", -116, &[3, 9]),
        ("switched", -5, &[3, 9, 3, 1]),
        ("valid", -116, &[3, 9, 3, 1]),
        ("dirty", -116, &[3, 9, 3, 1]),
        ("restore", -116, &[3, 9, 3, 1]),
    ];
    for &(case, expected, commands) in cases {
        let mut t = Trial::start();
        t.bind().unwrap();
        let zeros = t.io.zeros;
        let sim = &mut t.io.sim;
        match case {
            "foreign" => sim.gr_cur_ctx ^= 1,
            "instance" => *sim.vram.get_mut(&(INSTANCE + 0xac)).unwrap() ^= 1,
            // Last populated attribute PTE, beyond the second 2 MiB boundary.
            "attrib" => *sim.vram.get_mut(&(GROUP - 0x3000 + 15 * 8)).unwrap() ^= 0x100,
            "save" => sim.golden_save_fail = true,
            "sparse" => sim.golden_sparse_readback = true,
            "switched" => sim.golden_behavior = GoldenBehavior::SwitchedAtSave,
            "valid" => sim.golden_behavior = GoldenBehavior::StuckValid,
            "dirty" => sim.dirty_read = Some(END - 4),
            "restore" => sim.stick_win_restore = true,
            _ => unreachable!(),
        }
        assert_eq!(t.retire(), Err(expected), "{case}");
        assert_eq!(t.io.sim.bar0_window == 0x42, case != "restore", "{case}");
        t.methods(commands);
        if matches!(case, "foreign" | "switched") {
            assert_eq!(t.io.sim.gr_cur_ctx, CURRENT ^ 1);
        }
        if !matches!(case, "dirty" | "restore") {
            assert_eq!(t.io.zeros, zeros, "{case}");
            assert!(t.io.sim.vram.contains_key(&(INSTANCE + 0x200)));
        }
        t.interrupted();
    }
}
