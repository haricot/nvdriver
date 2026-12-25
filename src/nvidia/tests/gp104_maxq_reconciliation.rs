//! Offline regression and fault-injection tests anchored on real ASUS GX501VIK
//! GTX 1080 Max-Q (GP104 `10de:1be0`, subsystem `1043:1bf0`) capture `run-KbKtIptZ`.
//!
//! Offline simulation only: passing these tests never constitutes hardware
//! qualification, VRAM ownership, or cryptographic firmware authentication.

use nv_rs_abi::NvStatus;
use nv_rs_core::fifo::{self, RamfcParameters};
use nv_rs_core::gpu::gp10x_vpr_scrub::{
    self, Error as ScrubError, Io as ScrubIo, ProtectionSnapshot, WprBounds, FWSEC_SCRATCH_BASE,
    FWSEC_SCRATCH_END, TOP_NVDEC, VPR_INFO, WPR_INFO,
};
use nv_rs_core::gpu::legacy_hal::{chip::ChipId, fifo as legacy_fifo, mmu_v2_pascal};
use nv_rs_core::gpu::registers::RegisterIo;
use nv_rs_core::rmapi::channel_image::ramfc_pre_volta_slots;
use nv_rs_core::rmapi::status;

const PMC_ENABLE: u32 = 0x200;
const TOP: u32 = 0x2_2700;
const NVDEC_BASE: u32 = 0x8_4000;
const NVDEC_RESET_BIT: u32 = 1 << 15;

/// Real read-only silicon measurements from `run-KbKtIptZ` (`10de:1be0`).
const MAXQ_BOOT0: u32 = 0x1340_00a1;
const MAXQ_FIFO_PMC: u32 = 0x4000_2121;
const MAXQ_WPR1: [u32; 2] = [0x1fff_fe02, 0x0000_0003];
const MAXQ_WPR2: [u32; 2] = [0x001d_3004, 0x01ef_fe05];
const MAXQ_VPR_START: u32 = 0x001d_3000;
const MAXQ_VPR_END: u32 = 0x01ef_f001;
const MAXQ_VPR_INFO: u32 = 0x0000_003a;
const MAXQ_NVDEC_SCTL: u32 = 0x0000_3000;
const MAXQ_NVDEC_ITFEN: u32 = 0x0000_0004;
const MAXQ_NVDEC_READY_STATE: u32 = 0x0000_0077;
const MAXQ_NVDEC_BASE2_24: u32 = 0x0000_0110;
const MAXQ_NVDEC_CPUCTL: u32 = 0x0000_0010;
const MAXQ_NVDEC_DMACTL: u32 = 0x0000_0001;

struct MaxQScrubMock {
    pmc: u32,
    vpr_index: u32,
    wpr_index: u32,
    vpr_info: u32,
    wpr1: [u32; 2],
    wpr2: [u32; 2],
    fwsec: [u32; 2],
    started: bool,
    halts: bool,
    releases_vpr: bool,
    releases_wpr2: bool,
    mailbox0: u32,
    refuse_shutdown: bool,
    fault_reg: Option<(u32, u32)>,
    top: [u32; 6],
    busy_us: u32,
    slept_ms: u32,
    writes: Vec<(u32, u32)>,
}

impl MaxQScrubMock {
    fn from_kbktiptz() -> Self {
        Self {
            pmc: MAXQ_FIFO_PMC,
            vpr_index: 3,
            wpr_index: 0,
            vpr_info: MAXQ_VPR_INFO,
            wpr1: MAXQ_WPR1,
            wpr2: MAXQ_WPR2,
            fwsec: [0, 0],
            started: false,
            halts: true,
            releases_vpr: true,
            releases_wpr2: true,
            mailbox0: 0,
            refuse_shutdown: false,
            fault_reg: None,
            top: [
                0x8000_0003,
                0x8040_9001,
                0x0000_1836,
                0x8000_0043,
                0x8008_4001,
                0x0020_1e16,
            ],
            busy_us: 0,
            slept_ms: 0,
            writes: Vec::new(),
        }
    }
}

impl RegisterIo for MaxQScrubMock {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        if let Some((reg, word)) = self.fault_reg {
            if offset == reg {
                return Ok(word);
            }
        }
        Ok(match offset {
            0 => MAXQ_BOOT0,
            PMC_ENABLE => self.pmc,
            VPR_INFO if self.vpr_index == 0 => MAXQ_VPR_START,
            VPR_INFO if self.vpr_index == 1 => MAXQ_VPR_END,
            VPR_INFO if self.vpr_index == 2 => self.vpr_info,
            VPR_INFO => self.vpr_index,
            WPR_INFO if self.wpr_index == 2 => self.wpr1[0],
            WPR_INFO if self.wpr_index == 3 => self.wpr1[1],
            WPR_INFO if self.wpr_index == 4 => self.wpr2[0],
            WPR_INFO if self.wpr_index == 5 => self.wpr2[1],
            WPR_INFO => self.wpr_index,
            FWSEC_SCRATCH_BASE => self.fwsec[0],
            FWSEC_SCRATCH_END => self.fwsec[1],
            0x2_2700..0x2_2800 => *self.top.get(((offset - TOP) / 4) as usize).unwrap_or(&0),
            o if o == NVDEC_BASE + 0x100 => {
                if self.started {
                    u32::from(self.halts) << 4
                } else {
                    MAXQ_NVDEC_CPUCTL
                }
            }
            o if o == NVDEC_BASE + 0x10c => {
                if self.started {
                    0
                } else {
                    MAXQ_NVDEC_DMACTL & !6
                }
            }
            o if o == NVDEC_BASE + 0x040 && self.started => self.mailbox0,
            _ => 0,
        })
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
        self.writes.push((offset, value));
        match offset {
            PMC_ENABLE => {
                if !self.refuse_shutdown || value & NVDEC_RESET_BIT != 0 {
                    self.pmc = value;
                }
            }
            VPR_INFO => self.vpr_index = value & 3,
            WPR_INFO => self.wpr_index = value & 0xf,
            o if o == NVDEC_BASE + 0x100 && value == 2 => {
                self.started = true;
                if self.halts {
                    if self.releases_vpr {
                        self.vpr_info &= !0x10;
                    }
                    if self.releases_wpr2 {
                        self.wpr2 = [0x1fff_fe04, 0x0000_0005];
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

impl ScrubIo for MaxQScrubMock {
    fn delay_us(&mut self, microseconds: u32) {
        self.busy_us += microseconds;
    }

    fn sleep_ms(&mut self, milliseconds: u32) {
        self.slept_ms += milliseconds;
    }

    fn monotonic_ns(&mut self) -> u64 {
        u64::from(self.busy_us) * 1000 + u64::from(self.slept_ms) * 1_000_000
    }
}

fn synthetic_scrubber_blob() -> Vec<u8> {
    let secure = 0x100u32;
    let image_bytes = 0x100 + secure + 0x100;
    let mut blob = vec![0u8; 0x200 + image_bytes as usize];
    let mut put = |offset: usize, value: u32| {
        blob[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    for (i, v) in [0x10de, 1, 0x200 + image_bytes, 0x100, 0x200, image_bytes]
        .into_iter()
        .enumerate()
    {
        put(i * 4, v);
    }
    for (i, v) in [0x120, 0x10, 0x130, 0x10, 0x140, 0x144, 0x148, 0x24]
        .into_iter()
        .enumerate()
    {
        put(0x100 + i * 4, v);
    }
    put(0x140, 0x100 + secure);
    put(0x144, 0);
    for (i, v) in [0, 0x100, 0x100 + secure, 0x100, 1, 0x100, secure]
        .into_iter()
        .enumerate()
    {
        put(0x148 + i * 4, v);
    }
    blob
}

#[test]
fn kbktiptz_protection_snapshot_and_selector_restore() {
    // Document measured read-only NVDEC control invariants from run-KbKtIptZ.
    assert_eq!(MAXQ_NVDEC_SCTL, 0x3000);
    assert_eq!(MAXQ_NVDEC_ITFEN, 0x4);
    assert_eq!(MAXQ_NVDEC_READY_STATE, 0x77);
    assert_eq!(MAXQ_NVDEC_BASE2_24, 0x110);
    assert_eq!(MAXQ_NVDEC_CPUCTL, 0x10);
    assert_eq!(MAXQ_NVDEC_DMACTL, 0x1);

    let mut mock = MaxQScrubMock::from_kbktiptz();
    let snap = ProtectionSnapshot::read_with_fwsec(&mut mock, true).unwrap();
    assert!(snap.vpr_locked());
    assert_eq!(snap.wpr1_bounds(), None); // inverted / FIN_NULLE on real Max-Q
    assert_eq!(
        snap.wpr2_bounds(),
        Some(WprBounds {
            start: 0x1d30_0000,
            end: 0x1_efff_ffff,
        })
    );
    assert_eq!(mock.vpr_index, 3);
    assert_eq!(mock.wpr_index, 0);

    // Exact 211 MiB discrepancy measured on run-KbKtIptZ (8192 MiB VRAM):
    // WPR2 == VPR == [0x1d30_0000, 0x1_f000_0000), +ca8 == [0x1d30_0000, 0x1_fd30_0000).
    let mut mock_ca8 = MaxQScrubMock::from_kbktiptz();
    mock_ca8.fwsec = [7680, 0x1d3];
    let snap_ca8 = ProtectionSnapshot::read_with_fwsec(&mut mock_ca8, true).unwrap();
    let env = snap_ca8.protection_envelope(8192u64 * 1024 * 1024);
    assert!(env.vpr_wpr2_aligned);
    assert_eq!(env.ca8_overshoot_bytes, 211u64 * 1024 * 1024);
    assert_eq!(
        env.conservative_protected_range,
        Some((0x1d30_0000, 0x1_fd30_0000))
    );
    // Any allocation touching the 211 MiB overshoot is refused while locked.
    assert!(env.interval_conflicts(0x1_f000_0000, 0x10_0000));
    // Top WPR staging interval (0x1_fef0_0000..0x1_fff0_0000) clears +ca8 by 28 MiB.
    assert!(!env.interval_conflicts(0x1_fef0_0000, 0x0100_0000));
}

#[test]
fn kbktiptz_fault_injection_paths_fail_closed_and_never_promote_auth() {
    let blob = synthetic_scrubber_blob();

    // 1. Clean halt + mailbox 0 + VPR/WPR2 released still never promotes HW auth.
    let mut ok = MaxQScrubMock::from_kbktiptz();
    let outcome = gp10x_vpr_scrub::scrub_with_protection_check(&mut ok, &blob, true).unwrap();
    assert!(outcome.halted_cleanly);
    assert_eq!(outcome.mailbox0, 0);
    assert!(!outcome.vpr_locked_after);
    assert!(!outcome.wpr2_active_after);
    assert!(!outcome.hardware_auth_verified());
    assert_eq!(ok.vpr_index, 3);
    assert_eq!(ok.wpr_index, 0);

    // 2. Non-zero mailbox returns Mailbox error and retires NVDEC.
    let mut mbox = MaxQScrubMock::from_kbktiptz();
    mbox.mailbox0 = 0x2a;
    assert_eq!(
        gp10x_vpr_scrub::scrub_with_protection_check(&mut mbox, &blob, true),
        Err(ScrubError::Mailbox(0x2a))
    );
    assert_eq!(mbox.pmc & NVDEC_RESET_BIT, 0);

    // 3. Timeout returns Timeout after bounded wait and retires NVDEC.
    let mut timeout = MaxQScrubMock::from_kbktiptz();
    timeout.halts = false;
    assert_eq!(
        gp10x_vpr_scrub::scrub_with_protection_check(&mut timeout, &blob, true),
        Err(ScrubError::Timeout)
    );
    assert_eq!((timeout.busy_us, timeout.slept_ms), (1000, 1999));
    assert_eq!(timeout.pmc & NVDEC_RESET_BIT, 0);

    // 4. VPR bit 4 still locked OR WPR2 still active fails closed with StillLocked.
    let mut vpr_stuck = MaxQScrubMock::from_kbktiptz();
    vpr_stuck.releases_vpr = false;
    assert_eq!(
        gp10x_vpr_scrub::scrub_with_protection_check(&mut vpr_stuck, &blob, true),
        Err(ScrubError::StillLocked)
    );
    assert_eq!(vpr_stuck.pmc & NVDEC_RESET_BIT, 0);

    let mut wpr2_stuck = MaxQScrubMock::from_kbktiptz();
    wpr2_stuck.releases_wpr2 = false;
    assert_eq!(
        gp10x_vpr_scrub::scrub_with_protection_check(&mut wpr2_stuck, &blob, true),
        Err(ScrubError::StillLocked)
    );
    assert_eq!(wpr2_stuck.pmc & NVDEC_RESET_BIT, 0);

    // 5. Refused shutdown reports ShutdownUnverified(engine).
    let mut stuck_pmc = MaxQScrubMock::from_kbktiptz();
    stuck_pmc.mailbox0 = 1;
    stuck_pmc.refuse_shutdown = true;
    let err = gp10x_vpr_scrub::scrub_with_protection_check(&mut stuck_pmc, &blob, true);
    assert!(matches!(err, Err(ScrubError::ShutdownUnverified(_))));
    assert_ne!(stuck_pmc.pmc & NVDEC_RESET_BIT, 0);

    // 6. PRI error words on VPR_INFO, WPR_INFO, FWSEC, TOP, PMC_ENABLE fail closed.
    for word in [0xbad0_0200, 0xbadf_1100, u32::MAX] {
        for reg in [VPR_INFO, WPR_INFO, FWSEC_SCRATCH_BASE, FWSEC_SCRATCH_END] {
            let mut pri = MaxQScrubMock::from_kbktiptz();
            pri.fault_reg = Some((reg, word));
            assert_eq!(
                ProtectionSnapshot::read_with_fwsec(&mut pri, true),
                Err(status::INVALID_STATE),
                "reg={reg:#x} word={word:#x}"
            );
            assert_eq!(pri.vpr_index, 3);
            assert_eq!(pri.wpr_index, 0);
        }
        let mut pri_top = MaxQScrubMock::from_kbktiptz();
        pri_top.top[0] = word;
        assert_eq!(
            gp10x_vpr_scrub::top_engine(&mut pri_top, TOP_NVDEC),
            Err(status::INVALID_STATE)
        );
    }
}

#[test]
fn reconciled_pr1607_ramfc_and_pr2246_vram_pte_invariants() {
    let params = RamfcParameters {
        gpfifo_va: 0x0002_0000_0000,
        gpfifo_entries: 1024,
        channel_id: 7,
        veid: 0,
        device_mask: 0,
        default_device: 0,
        acquire_timeout_ms: 0,
        acquire_timeout_enabled: false,
        privileged: false,
        flag_3f9: false,
        engine_mode_84c: Some(2),
        method_buffer: Some(0x1_0000),
    };
    let slots = ramfc_pre_volta_slots(&params).unwrap();
    // Pre-Volta RAMFC must NOT arm Volta's +0xf4 PBENTRY trap or write +0x218/+0x220/+0x224.
    for forbidden in [0xf4, 0x218, 0x220, 0x224] {
        assert!(
            !slots.iter().any(|&(off, _)| off == forbidden),
            "forbidden Volta RAMFC offset {forbidden:#x}"
        );
    }
    assert!(slots.contains(&(0x9c, 0x100)));
    assert!(slots.contains(&(0xac, 0x1f)));
    assert!(slots.contains(&(0xfc, 0x1000_0010)));

    // PR #2246: Pascal hardware VRAM PTE aperture bits [2:1] == 0, Peer == 1.
    let vram_pte = mmu_v2_pascal::encode_pte(mmu_v2_pascal::PteParams {
        valid: true,
        aperture: mmu_v2_pascal::Aperture::VideoMemory,
        volatile: false,
        encrypted: false,
        privilege: false,
        read_only: false,
        atomic_disable: false,
        phys_addr: 0x1000_0000,
        peer_id: 0,
        comptagline: 0,
        kind: 0,
    });
    assert_eq!((vram_pte >> 1) & 3, 0);
    assert_eq!(
        mmu_v2_pascal::decode_pte(vram_pte).aperture,
        mmu_v2_pascal::Aperture::VideoMemory
    );
    let peer_pte = mmu_v2_pascal::encode_pte(mmu_v2_pascal::PteParams {
        valid: true,
        aperture: mmu_v2_pascal::Aperture::Peer,
        volatile: false,
        encrypted: false,
        privilege: false,
        read_only: false,
        atomic_disable: false,
        phys_addr: 0x1000_0000,
        peer_id: 1,
        comptagline: 0,
        kind: 0,
    });
    assert_eq!((peer_pte >> 1) & 3, 1);

    // PR #1607: PTOP discovery applies to GP104 and all Maxwell/Pascal chips.
    assert!(legacy_fifo::copy_runlists_from_ptop(ChipId::Gp104));
    assert!(legacy_fifo::copy_runlists_from_ptop(ChipId::Gp106));
    assert!(legacy_fifo::copy_runlists_from_ptop(ChipId::Gm204));

    // Verify 580-verified CCSR enable/disable bits remain 0x400/0x800 in core fifo.
    assert_eq!(fifo::ccsr_enable_command(0, true), 0x400);
    assert_eq!(fifo::ccsr_enable_command(0, false), 0x800);
}

#[test]
fn maxq_exclusivity_display_and_contract_guards_intact() {
    let rmapi_node_c = include_str!("../../../kernel-open/nvidia/rmapi_node.c");
    assert!(rmapi_node_c.contains("0x1be0"));

    let rmapi_node_rs = include_str!("../kernel/rmapi_node.rs");
    // The control path is now separate. Keep GP104 out of the legacy
    // engine before it can register a UVM device or publish user memory.
    let (control, legacy) = rmapi_node_rs
        .split_once("unsafe fn activate_legacy_runtime(")
        .unwrap();
    let control = control.split_once("fn publish_gp104_control(").unwrap().1;
    assert!(control.contains("facts.pci_device_id != 0x1be0_10de"));
    assert!(control.contains("!memory.hold_video(gpu_id)"));
    assert!(!control.contains("register_live_legacy_gpu("));
    let (guard, activated) = legacy.split_once(").activate_legacy(").unwrap();
    assert!(guard.contains(
        "if profile.id == ChipId::Gp104 || !layout.admits_chip(profile.id) {\n        return Err(-95);"
    ));
    assert!(!guard.contains("register_live_legacy_gpu("));
    assert!(activated.contains("register_live_legacy_gpu("));

    let gp104_wpr = include_str!("../src/gpu/gp104_wpr.rs");
    assert!(gp104_wpr.contains("wpr_blob::stage_gp104"));

    let vpr_scrub = include_str!("../src/gpu/gp10x_vpr_scrub.rs");
    assert!(vpr_scrub
        .contains("pub const fn hardware_auth_verified(&self) -> bool {\n        false\n    }"));
}

#[test]
fn run_wkp1el3k_released_vpr_wpr2_and_envelope_regression() {
    // ASUS GX501VIK run-wkP1EL3K recorded VPR_INFO=0x2a, inverted
    // WPR2=[0x1fff_fe04, 5] and PMC=0x4000_2121 after scrub.
    // WPR1 and the VPR endpoints come from the earlier capture.
    // Keeping them unchanged here is a property of the fixture.
    let mut mock = MaxQScrubMock::from_kbktiptz();
    mock.vpr_info = 0x0000_002a;
    mock.wpr2 = [0x1fff_fe04, 0x0000_0005];
    mock.fwsec = [7680, 0x1d3];
    let snap = ProtectionSnapshot::read_with_fwsec(&mut mock, true).unwrap();
    assert!(!snap.vpr_locked());
    assert!(!snap.wpr2_active());
    assert_eq!(snap.wpr1_bounds(), None);
    assert_eq!(snap.wpr2_bounds(), None);
    assert_eq!(snap.vpr_bounds(), None);

    // Conservative policy: if FwSec +ca8 scratch still reports [0x1d30_0000, 0x1_fd30_0000),
    // the envelope keeps protecting it until a live FwSec readback confirms clearing.
    let stale_env = snap.protection_envelope(8192u64 * 1024 * 1024);
    assert!(stale_env.vpr_wpr2_aligned);
    assert_eq!(
        stale_env.conservative_protected_range,
        Some((0x1d30_0000, 0x1_fd30_0000))
    );
    assert!(stale_env.interval_conflicts(0x1_f000_0000, 0x10_0000));
    assert!(!stale_env.interval_conflicts(0x1000_0000, 0x1_0000));

    // When FwSec +ca8 is cleared ([0, 0]), no protected range remains.
    mock.fwsec = [0, 0];
    let cleared = ProtectionSnapshot::read_with_fwsec(&mut mock, true).unwrap();
    let clear_env = cleared.protection_envelope(8192u64 * 1024 * 1024);
    assert_eq!(clear_env.conservative_protected_range, None);
    assert_eq!(clear_env.ca8_overshoot_bytes, 0);
}

#[test]
fn run_gihopjxt_fwsec_ca8_transition_and_conservative_exclusion() {
    use nv_rs_core::gpu::gp104_vram_check::{
        self, ExclusionKind, VramExclusion, GP104_STAGE_BASE, GP104_STAGE_BYTES,
        LOW_VBIOS_GUARD_BYTES,
    };
    use nv_rs_core::gpu::gp10x_secure_transport::Placement;
    use nv_rs_core::mmu::gp10x_geometry::{GeometryRequest, Gp10xGeometry, ReservationInventory};
    use nv_rs_core::mmu::gp10x_vram::Gp10xCapacity;
    use nv_rs_core::mmu::vram::Range;
    use nv_rs_core::rmapi::gp10x_layout::Projection;

    // Exact silicon FwSec +ca8 scratch words measured on run-giHopjxT:
    // before: 0x00001e00 / 0x206001d3, after: 0x00001e00 / 0x686001d3.
    // Bits 27 and 30 changed (XOR 0x4800_0000); base (0x1d3) and size (0x1e00) stayed intact.
    // Conservative policy: keep +ca8 excluded until freeing it is formally proven.
    let before_base = 0x2060_01d3u32;
    let after_base = 0x6860_01d3u32;
    assert_eq!(before_base ^ after_base, (1 << 27) | (1 << 30));
    assert_eq!(before_base & 0x000f_ffff, after_base & 0x000f_ffff);

    let mut mock = MaxQScrubMock::from_kbktiptz();
    mock.vpr_info = 0x0000_002a;
    mock.wpr2 = [0x1fff_fe04, 0x0000_0005];
    mock.fwsec = [0x0000_1e00, after_base];
    let snap = ProtectionSnapshot::read_with_fwsec(&mut mock, true).unwrap();
    assert!(!snap.vpr_locked());
    assert!(!snap.wpr2_active());

    let total = 8192u64 * 1024 * 1024;
    let env = snap.protection_envelope(total);
    assert_eq!(
        env.conservative_protected_range,
        Some((0x1d30_0000, 0x1_fd30_0000))
    );
    assert!(env.interval_conflicts(0x1_f000_0000, 0x10_0000));

    let extras = [
        VramExclusion {
            base: 0,
            size: LOW_VBIOS_GUARD_BYTES,
            kind: ExclusionKind::DisplayBootFb,
        },
        VramExclusion {
            base: GP104_STAGE_BASE,
            size: GP104_STAGE_BYTES,
            kind: ExclusionKind::EngineStaging,
        },
    ];
    let probe = gp104_vram_check::select_probe_page(total, &env, &extras).unwrap();
    assert_eq!(probe, 0x1000_0000);

    // 8 GiB Max-Q descending 600 KiB + 168 KiB alignment placement stays 27.25 MiB above +ca8 end.
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
    let top_guard = [Range {
        start: GP104_STAGE_BASE,
        end: total,
    }];
    let geometry = Gp10xGeometry::plan(
        capacity,
        ReservationInventory {
            wpr: Some(&[]),
            vpr: Some(&[]),
            firmware: Some(&top_guard),
            display: Some(&[]),
            existing_allocations: Some(&[]),
            other: Some(&[]),
        },
        GeometryRequest {
            alignment: 4096,
            internal_bytes: 8 << 20,
            min_user_bytes: 0x20000,
        },
    )
    .unwrap();
    let projection = Projection::new(geometry).unwrap();
    let (placement, remaining) = Placement::split(projection).unwrap();
    assert_eq!(placement.shadow, 0x1_fee4_0000);
    assert_eq!(placement.protected, 0x1_fee8_0000);
    assert_eq!(remaining.internal().end, placement.shadow);
    assert!(placement.shadow > 0x1_fd30_0000);
    assert_eq!(placement.shadow - 0x1_fd30_0000, 0x01b4_0000); // 27.25 MiB
    assert!(!env.interval_conflicts(placement.shadow, GP104_STAGE_BASE - placement.shadow));
}

#[test]
fn run_zn2m45il_sec2_load_wpr1_and_unload_0xfe_quarantine_regression() {
    use nv_rs_core::gpu::gp104_acr_lifecycle::AcrStageError;
    use nv_rs_core::gpu::gp10x_secure_transport::{verify_wpr_readback, Placement};
    use nv_rs_core::mmu::gp10x_probe::Gp104WprObservations;
    use nv_rs_core::mmu::gp10x_vram::Gp10xCapacity;

    // Real silicon measurements from run-zN2m45il (build b3644139):
    // - Scrub halted cleanly (0x00003002, VPR=0x2a, WPR2 inverted, PMC=0x40002121)
    // - ACR load on SEC2 halted with MAILBOX0=0x0, MAILBOX1=0x0
    // - WPR1 programmed at [0x1_fee8_0000, 0x1_feeb_ffff] (256 KiB), mask 0xc, WPR2 inactive
    // - Attempting linux-firmware ucode_unload on SEC2 left MAILBOX0=0xfe (pre-boot sentinel)
    //   and WPR1 active (0x01fee802, 0x01feea03) -> strict quarantine (-116, stage 18).
    // - PMU remained untouched across all 4 samples (CPUCTL=0x20, HALT=0, HWCFG=0x400e0100).
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
    let placement = Placement {
        shadow: 0x1_fee4_0000,
        protected: 0x1_fee8_0000,
        code: 0x1_feec_0000,
        instance: 0x1_feed_0000,
        end: 0x1_feed_6000,
    };

    // Decode raw indexed WPR words [sel0=0x08000000, sel1=0x080000c1, sel2=0x01fee802, sel3=0x01feea03]
    // matching ACR_WPR1_MASK=0xc and ACR_WPR1_APRES_UNLOAD=01fee802 01feea03.
    let lo_word = 0x01fe_e802u32;
    let hi_word = 0x01fe_ea03u32;
    let wpr1_start = u64::from(lo_word >> 4) << 12;
    let wpr1_end = (u64::from(hi_word >> 4) << 12) + 0x1_ffff;
    assert_eq!(wpr1_start, 0x1_fee8_0000);
    assert_eq!(wpr1_end, 0x1_feeb_ffff);
    assert_eq!(wpr1_end - wpr1_start + 1, 0x4_0000);

    let obs = Gp104WprObservations {
        capacity,
        regions: [
            nv_rs_core::gpu::acr_wpr_region::Region {
                start: wpr1_start,
                end: wpr1_end,
                third: 0,
                fourth: 0xc,
            },
            nv_rs_core::gpu::acr_wpr_region::Region {
                start: 0,
                end: 0,
                third: 0,
                fourth: 0,
            },
        ],
        raw_reads: [
            lo_word,
            hi_word,
            0x0800_0000,
            0x0800_00c1,
            0x1fff_fe04,
            0x0000_0005,
            0x0800_0000,
            0x0800_00c1,
        ],
    };
    let verified = verify_wpr_readback(placement, capacity, obs).unwrap();
    assert_eq!(verified.bounds(), (0x1_fee8_0000, 0x1_feeb_ffff));

    // Confirm real Max-Q PMU snapshot attributes recorded before any PMU access.
    let pmu_hwcfg = 0x400e_0100u32;
    assert_eq!((pmu_hwcfg & 0x1ff) * 256, 65536);
    assert_eq!(((pmu_hwcfg >> 9) & 0x1ff) * 256, 65536);
    let pmu_cpuctl = 0x0000_0020u32;
    assert_eq!(pmu_cpuctl & 0x10, 0);

    // Stage 18 (UnloadMailbox) is distinct from success; real run latched quarantine (-116).
    assert_eq!(AcrStageError::UnloadMailbox as u32, 18);
    assert_eq!(AcrStageError::Wpr1StillActive.errno(), -116);
}

#[test]
fn run_etyxewrz_pmu_allowlist_regression() {
    use nv_rs_core::gpu::gp104_acr_lifecycle::{acr_reg_allowed, AcrStageError};

    // run-etYXeWRz hit stage 23 (PmuDebugOrPreflight) and PMU_CPUCTL_APRES=ffffffff
    // because the kernel MMIO allowlist lacked PMU registers (0x10_ac08, 0x10_a100, ...).
    assert_eq!(AcrStageError::PmuDebugOrPreflight as u32, 23);
    assert!(acr_reg_allowed(0x10_ac08, false));
    assert!(!acr_reg_allowed(0x10_ac08, true));
    assert!(acr_reg_allowed(0x10_a100, false));
    assert!(acr_reg_allowed(0x10_a100, true));
    assert!(acr_reg_allowed(0x10_a0dc, false));
    assert!(!acr_reg_allowed(0x10_a0dc, true));
    assert!(!acr_reg_allowed(0x10_a200, false));
    assert!(!acr_reg_allowed(0x10_a20c, false));
}

#[test]
fn run_wnkzod9c_pmu_unload_0x1d_wpr1_released_regression() {
    use nv_rs_core::gpu::gp104_acr_lifecycle::{
        AcrStageError, AcrUnloadProtocol, LINUX_FW_UNLOAD_MBOX0_OK, PMC_OFF,
    };
    use nv_rs_core::gpu::gp10x_secure_transport::{verify_wpr_readback, Placement};
    use nv_rs_core::mmu::gp10x_probe::Gp104WprObservations;
    use nv_rs_core::mmu::gp10x_vram::Gp10xCapacity;

    // Historic real-silicon PASS from run-wNkZod9C (build 0b698730):
    // - Scrub halted cleanly (0x00003002, VPR=0x2a, WPR2 inverted, PMC=0x40002121)
    // - ACR load on SEC2 PASS (MAILBOX0=0, MAILBOX1=0, WPR1=[0x1fee80000,0x1feebffff], mask=0xc)
    // - ACR unload on PMU (linux-firmware) PASS: MAILBOX0=0x1d, MAILBOX1=0
    // - WPR1 released to [0x00ff_fe02, 0x0000_0003] (BORNES_INVERSEES)
    // - PMU_CPUCTL_APRES=0x10 (start clear, halted), SEC2_PMC_APRES=0x40002121, 7/7 runlists restored.
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
    let placement = Placement {
        shadow: 0x1_fee4_0000,
        protected: 0x1_fee8_0000,
        code: 0x1_feec_0000,
        instance: 0x1_feed_0000,
        end: 0x1_feed_6000,
    };

    // Pre-unload WPR1 matched expected protected 256 KiB span with mask 0xc and WPR2 inactive.
    let active_wpr1 = [0x01fe_e802u32, 0x01fe_ea03u32];
    let wpr1_start = u64::from(active_wpr1[0] >> 4) << 12;
    let wpr1_end = (u64::from(active_wpr1[1] >> 4) << 12) + 0x1_ffff;
    assert_eq!((wpr1_start, wpr1_end), (0x1_fee8_0000, 0x1_feeb_ffff));
    let obs_loaded = Gp104WprObservations {
        capacity,
        regions: [
            nv_rs_core::gpu::acr_wpr_region::Region {
                start: wpr1_start,
                end: wpr1_end,
                third: 0,
                fourth: 0xc,
            },
            nv_rs_core::gpu::acr_wpr_region::Region {
                start: 0,
                end: 0,
                third: 0,
                fourth: 0,
            },
        ],
        raw_reads: [
            active_wpr1[0],
            active_wpr1[1],
            0x0800_0000,
            0x0800_00c1,
            0x1fff_fe04,
            0x0000_0005,
            0x0800_0000,
            0x0800_00c1,
        ],
    };
    assert!(verify_wpr_readback(placement, capacity, obs_loaded).is_ok());

    // Post-unload WPR1 words from run-wNkZod9C decode as BORNES_INVERSEES (released).
    let released_wpr1 = [0x00ff_fe02u32, 0x0000_0003u32];
    assert_eq!(released_wpr1[0] & 0xf, 2);
    assert_eq!(released_wpr1[1] & 0xf, 3);
    assert!((released_wpr1[1] >> 4) < (released_wpr1[0] >> 4));
    // Distinct from run-zN2m45il's still-active WPR1 bounds.
    assert_ne!(released_wpr1, active_wpr1);

    assert_eq!(AcrUnloadProtocol::LinuxFirmwarePmu1d as u32, 1);
    assert_eq!(LINUX_FW_UNLOAD_MBOX0_OK, 0x1d);
    assert_eq!(AcrStageError::None as u32, 0);
    let pmu_cpuctl_after = 0x0000_0010u32;
    assert_eq!(pmu_cpuctl_after & 0x02, 0); // start bit clear
    assert_ne!(pmu_cpuctl_after & 0x10, 0); // halt bit set
    assert_eq!(PMC_OFF, 0x4000_2121);
}
