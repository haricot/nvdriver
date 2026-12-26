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
        internal_bytes: bytes - USER_GRANULE,
        min_user_bytes: USER_GRANULE,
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
    zeros: u64,
    ignore_selector: bool,
}

impl RegisterIo for LiveIo {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        match offset {
            0x50_0c30 | 0x50_8c30 | 0x51_0c30 | 0x51_8c30 => Ok(3),
            0x50_0c34 | 0x50_8c34 | 0x51_0c34 | 0x51_8c34 => Ok(12),
            0x50_0c38 | 0x50_8c38 | 0x51_0c38 | 0x51_8c38 => Ok(16),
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
            zeros: 0,
            ignore_selector: false,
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
