// SPDX-License-Identifier: MIT
//! Offline Phase 3B readiness tests for the GP104 Max-Q (`10de:1be0`, 8 GiB)
//! `linux-firmware` 3-client WPR/ACR path and SM61 (`0xc1c0`) CUDA pipeline.
//!
//! No MMIO, no kernel module loading, and no hardware authentication claim.
//! Host `/usr/lib/firmware/nvidia/gp104/*.bin.zst` assets are read-only and
//! decompressed into memory with `zstd -qdc`; tests skip cleanly if absent.

use core::num::NonZeroU64;
use std::path::Path;
use std::process::Command;

use nv_rs_abi::NvStatus;
use nv_rs_core::fifo::{self, RunlistChannel};
use nv_rs_core::gpu::acr_wpr_region::Region;
use nv_rs_core::gpu::fecs_mailbox::SubmitIo;
use nv_rs_core::gpu::gp104_acr::AcrFirmware;
use nv_rs_core::gpu::gp104_vram_check::{
    self, ExclusionKind, VramExclusion, GP104_STAGE_BASE, GP104_STAGE_BYTES, LOW_VBIOS_GUARD_BYTES,
};
use nv_rs_core::gpu::gp104_wpr::{self, GraphicsFirmware, Sec2Firmware};
use nv_rs_core::gpu::gp10x_activation::{Binding, Evidence, Plan, PlanError, Requirement};
use nv_rs_core::gpu::gp10x_fecs::{self, BootEvidence, Budget, Gate, MAILBOX0, METHOD_DISCOVER};
use nv_rs_core::gpu::gp10x_firmware::{validate_gr_table, PascalChip, Role};
use nv_rs_core::gpu::gp10x_secure_transport::{
    verify_wpr_readback, Placement, WprReadbackError, INSTANCE_BYTES, REGION,
};
use nv_rs_core::gpu::gp10x_vpr_scrub::ProtectionSnapshot;
use nv_rs_core::gpu::legacy_hal::chip::ChipId;
use nv_rs_core::gpu::registers::RegisterIo;
use nv_rs_core::mmu::gp10x_geometry::{GeometryRequest, Gp10xGeometry, ReservationInventory};
use nv_rs_core::mmu::gp10x_probe::Gp104WprObservations;
use nv_rs_core::mmu::gp10x_reservations::CaptureId;
use nv_rs_core::mmu::gp10x_vram::Gp10xCapacity;
use nv_rs_core::mmu::ramin::Aperture;
use nv_rs_core::mmu::vram::{LegacyVramLayout, Range};
use nv_rs_core::rmapi::gp10x_layout::Projection;
use nv_rs_core::rmapi::providers::class_db::{records_for_arch, Stage};

const FW_ROOT: &str = "/usr/lib/firmware";

fn read_fw_bytes(rel_no_ext: &str) -> Option<Vec<u8>> {
    let base = Path::new(FW_ROOT);
    let zst = base.join(format!("{rel_no_ext}.zst"));
    if zst.is_file() {
        let resolved = std::fs::canonicalize(&zst).expect("canonicalize firmware symlink");
        let out = Command::new("zstd")
            .args(["-qdc", "--"])
            .arg(&resolved)
            .output()
            .expect("run zstd -qdc");
        assert!(out.status.success(), "zstd failed for {}", zst.display());
        return Some(out.stdout);
    }
    let raw = base.join(rel_no_ext);
    raw.is_file()
        .then(|| std::fs::read(&raw).expect("read raw fw"))
}

fn role_rel(role: Role) -> String {
    let raw = PascalChip::Gp104.path(role);
    let trimmed = raw
        .strip_suffix(&[0])
        .expect("NUL-terminated firmware path");
    std::str::from_utf8(trimmed).expect("utf8 path").to_owned()
}

fn maxq_projection() -> Projection {
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
    let total = capacity.addressable_bytes();
    let top_fw = [Range {
        start: total - 0x0110_0000,
        end: total,
    }];
    let geometry = Gp10xGeometry::plan(
        capacity,
        ReservationInventory {
            wpr: Some(&[]),
            vpr: Some(&[]),
            firmware: Some(&top_fw),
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
    Projection::new(geometry).unwrap()
}

#[test]
fn host_linux_firmware_inventory_and_gr_tables() {
    if !Path::new("/usr/lib/firmware/nvidia/gp104").is_dir() {
        eprintln!("SKIP: /usr/lib/firmware/nvidia/gp104 not present");
        return;
    }

    let roles = [
        Role::FecsBoot,
        Role::FecsInstructions,
        Role::FecsData,
        Role::FecsSignature,
        Role::GpccsBoot,
        Role::GpccsInstructions,
        Role::GpccsData,
        Role::GpccsSignature,
        Role::NonContext,
        Role::Context,
        Role::Bundle,
        Role::Method,
        Role::Sec2Descriptor,
        Role::Sec2Image,
        Role::Sec2Signature,
        Role::AcrBoot,
        Role::AcrLoad,
        Role::AcrUnload,
        Role::AcrUnloadBoot,
    ];
    for role in roles {
        let rel = role_rel(role);
        let bytes = read_fw_bytes(&rel).unwrap_or_else(|| panic!("missing host firmware: {rel}"));
        assert!(!bytes.is_empty(), "empty host firmware: {rel}");
        if matches!(
            role,
            Role::NonContext | Role::Context | Role::Bundle | Role::Method
        ) {
            validate_gr_table(role, &bytes)
                .unwrap_or_else(|e| panic!("invalid GR table {rel}: {e:?}"));
        }
    }

    // Extra host files used by NVDEC scrub & legacy SEC2.
    let scrubber = read_fw_bytes("nvidia/gp104/nvdec/scrubber.bin").expect("scrubber present");
    assert_eq!(scrubber.len(), 3840);
    for extra in [
        "nvidia/gp104/sec2/desc.bin",
        "nvidia/gp104/sec2/image.bin",
        "nvidia/gp104/sec2/sig.bin",
    ] {
        assert!(
            read_fw_bytes(extra).is_some(),
            "missing extra host firmware: {extra}"
        );
    }

    // Document optional PR #897 / PMU pack presence without failing when absent.
    let gp10x_fw = Path::new(FW_ROOT).join("nvidia/gp104/gp10x.fw").is_file()
        || Path::new(FW_ROOT).join("gp10x.fw").is_file();
    let pmu_dir = Path::new(FW_ROOT).join("nvidia/gp104/pmu").is_dir();
    eprintln!("INVENTORY: 19/19 roles OK, scrubber=3840 B, gp10x.fw={gp10x_fw}, pmu_dir={pmu_dir}");
}

#[test]
fn host_linux_firmware_composes_3client_wpr_and_prepares_acr_images() {
    if !Path::new("/usr/lib/firmware/nvidia/gp104").is_dir() {
        eprintln!("SKIP: /usr/lib/firmware/nvidia/gp104 not present");
        return;
    }

    let load = |role| read_fw_bytes(&role_rel(role)).expect("host firmware");
    let fecs_bl = load(Role::FecsBoot);
    let fecs_inst = load(Role::FecsInstructions);
    let fecs_data = load(Role::FecsData);
    let fecs_sig = load(Role::FecsSignature);
    let gpccs_bl = load(Role::GpccsBoot);
    let gpccs_inst = load(Role::GpccsInstructions);
    let gpccs_data = load(Role::GpccsData);
    let gpccs_sig = load(Role::GpccsSignature);
    let sec2_desc = load(Role::Sec2Descriptor);
    let sec2_image = load(Role::Sec2Image);
    let sec2_sig = load(Role::Sec2Signature);

    let projection = maxq_projection();
    let (placement, _remaining) = Placement::split(projection).expect("split Max-Q projection");
    assert_eq!(placement.protected & (REGION - 1), 0);

    // Build real 3-client WPR shadow image (FECS=2, GPCCS=3, SEC2=7).
    let mut wpr_buf = vec![0u8; REGION as usize];
    let region_bytes = gp104_wpr::compose(
        GraphicsFirmware {
            bootloader: &fecs_bl,
            instructions: &fecs_inst,
            data: &fecs_data,
            signature: &fecs_sig,
        },
        GraphicsFirmware {
            bootloader: &gpccs_bl,
            instructions: &gpccs_inst,
            data: &gpccs_data,
            signature: &gpccs_sig,
        },
        Sec2Firmware {
            descriptor: &sec2_desc,
            image: &sec2_image,
            signature: &sec2_sig,
        },
        placement.protected,
        &mut wpr_buf,
    )
    .expect("gp104_wpr::compose from host linux-firmware");
    assert_eq!(region_bytes, REGION as u32);

    // Verify WPR table falcon IDs in order: FECS=2, GPCCS=3, SEC2=7, terminator=u32::MAX.
    let wpr_id = |slot: usize| {
        let off = slot * 24;
        u32::from_le_bytes(wpr_buf[off..off + 4].try_into().unwrap())
    };
    assert_eq!(wpr_id(0), 2);
    assert_eq!(wpr_id(1), 3);
    assert_eq!(wpr_id(2), 7);
    assert_eq!(wpr_id(3), u32::MAX);

    // Parse and prepare ACR load/unload images with production signature (debug_device=false).
    let acr_bl = load(Role::AcrBoot);
    let acr_load_bin = load(Role::AcrLoad);
    let acr_load = AcrFirmware::parse(&acr_load_bin, &acr_bl).expect("parse ACR load");
    let mut load_img = vec![0u8; acr_load.image_size()];
    acr_load
        .prepare_load(
            placement.shadow,
            placement.protected,
            region_bytes,
            false,
            &mut load_img,
        )
        .expect("prepare ACR load image (prod)");
    let mut load_desc = vec![0u8; acr_load.boot_descriptor_bytes()];
    acr_load
        .boot_descriptor(0x1_0000, &mut load_desc)
        .expect("ACR load boot descriptor");

    let acr_unload_bl = load(Role::AcrUnloadBoot);
    let acr_unload_bin = load(Role::AcrUnload);
    let acr_unload = AcrFirmware::parse(&acr_unload_bin, &acr_unload_bl).expect("parse ACR unload");
    let mut unload_img = vec![0u8; acr_unload.image_size()];
    acr_unload
        .prepare_unload(false, &mut unload_img)
        .expect("prepare ACR unload image (prod)");
    let mut unload_desc = vec![0u8; acr_unload.boot_descriptor_bytes()];
    acr_unload
        .boot_descriptor(0x1_0000, &mut unload_desc)
        .expect("ACR unload boot descriptor");

    let mut inst = vec![0u8; INSTANCE_BYTES];
    placement
        .instance_image(acr_load.image_size(), &mut inst)
        .expect("ACR instance image");

    eprintln!(
        "WPR/ACR OK: region={region_bytes} B, shadow={:#x}, protected={:#x}, load_img={} B, unload_img={} B",
        placement.shadow,
        placement.protected,
        acr_load.image_size(),
        acr_unload.image_size()
    );
}

#[test]
fn maxq_placement_readback_and_vram_probe_disjointness() {
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
    let total = capacity.addressable_bytes();
    let layout = LegacyVramLayout::from_detected(total, 0).expect("8 GiB Max-Q layout");
    let placement =
        Placement::plan(layout, layout.internal_cursor()).expect("descending ACR placement");

    // WPR readback verification: exact match passes; wrong end/mask/WPR2 fail closed.
    let good_obs = Gp104WprObservations {
        capacity,
        regions: [
            Region {
                start: placement.protected,
                end: placement.code - 1,
                third: 0,
                fourth: 0xc,
            },
            Region {
                start: 0,
                end: 0,
                third: 0,
                fourth: 0,
            },
        ],
        raw_reads: [0; 8],
    };
    let verified = verify_wpr_readback(placement, capacity, good_obs).expect("good WPR readback");
    assert_eq!(verified.bounds(), (placement.protected, placement.code - 1));

    let mut bad_mask = good_obs;
    bad_mask.regions[0].fourth = 0xf;
    assert_eq!(
        verify_wpr_readback(placement, capacity, bad_mask),
        Err(WprReadbackError::Wpr1WriteMask)
    );

    let mut bad_wpr2 = good_obs;
    bad_wpr2.regions[1].fourth = 0x5;
    assert_eq!(
        verify_wpr_readback(placement, capacity, bad_wpr2),
        Err(WprReadbackError::UnexpectedWpr2)
    );

    // Safe VRAM probe page (run-KbKtIptZ 211 MiB +ca8 overshoot envelope) must stay
    // strictly disjoint from the ACR/WPR placement.
    let snap = ProtectionSnapshot {
        vpr_start_word: 0x001d_3000,
        vpr_end_word: 0x01ef_f001,
        vpr_info: 0x0000_003a,
        wpr1: [0x1fff_fe02, 0x0000_0003],
        wpr2: [0x001d_3004, 0x01ef_fe05],
        fwsec_scratch: Some([0x1e00, 0x2060_01d3]),
    };
    let env = snap.protection_envelope(total);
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
    let probe = gp104_vram_check::select_probe_page(total, &env, &extras).expect("safe probe");
    assert_eq!(probe, 0x1000_0000);
    assert!(probe + gp104_vram_check::WINDOW_ALIGN <= placement.shadow);
}

struct MockFecsIo {
    now: u64,
    mailbox: u32,
    submitted: bool,
}

impl RegisterIo for MockFecsIo {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        Ok(match offset {
            MAILBOX0 if !self.submitted => self.mailbox,
            MAILBOX0 => 0x0004_0000, // 256 KiB main GR context image
            _ => 0,
        })
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
        if offset == MAILBOX0 {
            self.mailbox = value;
        } else if offset == 0x409500 {
            assert_eq!(value, 0);
        } else if offset == 0x409504 {
            assert_eq!(value, METHOD_DISCOVER);
            self.submitted = true;
        }
        Ok(())
    }
}

impl SubmitIo for MockFecsIo {
    type Unavailable = NvStatus;
    fn prepare_submit(&mut self, raw_method: u32) -> Result<(), NvStatus> {
        assert_eq!(raw_method, METHOD_DISCOVER);
        Ok(())
    }
}

impl gp10x_fecs::Io for MockFecsIo {
    fn now_us(&mut self) -> Result<u64, NvStatus> {
        self.now += 10;
        Ok(self.now)
    }

    fn yield_poll(&mut self) -> Result<(), NvStatus> {
        Ok(())
    }
}

#[test]
fn fecs_gate_activation_fail_closed_and_sm61_channel_readiness() {
    let projection = maxq_projection();
    let id = CaptureId {
        gpu_id: 0x10de_1be0,
        generation: NonZeroU64::new(1).unwrap(),
    };
    let mut gate = Gate::new(id, projection).expect("FECS gate");
    let mut io = MockFecsIo {
        now: 0,
        mailbox: 1,
        submitted: false,
    };
    let discovery = gate
        .discover(
            &mut io,
            BootEvidence {
                id,
                mailbox_cleared_before_start: true,
                falcons_started: true,
                firmware_protocol_established: true,
                exclusive_method_access: true,
            },
            Budget {
                timeout_us: 1000,
                max_polls: 16,
            },
        )
        .expect("FECS discovery");
    assert_eq!(io.mailbox, 0);

    // Activation plan must fail closed on every single missing requirement.
    let binding = Binding { id, projection };
    let full = Evidence {
        binding,
        ownership_and_continuity: true,
        reservations_closed: true,
        recovery_clear: true,
        firmware_protocol_ready: true,
        native_scrub_and_retirement: true,
        memory_and_mapping_abi: true,
        power_policy: true,
    };
    assert!(Plan::new(binding, discovery, full).is_ok());

    for req in [
        Requirement::OwnershipAndContinuity,
        Requirement::ReservationsClosed,
        Requirement::RecoveryClear,
        Requirement::FirmwareProtocolReady,
        Requirement::NativeScrubAndRetirement,
        Requirement::MemoryAndMappingAbi,
        Requirement::PowerPolicy,
    ] {
        let mut incomplete = full;
        match req {
            Requirement::OwnershipAndContinuity => incomplete.ownership_and_continuity = false,
            Requirement::ReservationsClosed => incomplete.reservations_closed = false,
            Requirement::RecoveryClear => incomplete.recovery_clear = false,
            Requirement::FirmwareProtocolReady => incomplete.firmware_protocol_ready = false,
            Requirement::NativeScrubAndRetirement => incomplete.native_scrub_and_retirement = false,
            Requirement::MemoryAndMappingAbi => incomplete.memory_and_mapping_abi = false,
            Requirement::PowerPolicy => incomplete.power_policy = false,
        }
        assert_eq!(
            Plan::new(binding, discovery, incomplete).err(),
            Some(PlanError::Missing(req))
        );
    }

    // SM61 PASCAL_COMPUTE_A (0xc1c0) must be present in the GP104 class DB.
    let has_sm61 = records_for_arch([0x130, 4, 0], Stage::Constructed).any(|(c, _)| c == 0xc1c0);
    assert!(has_sm61, "GP104 class DB missing PASCAL_COMPUTE_A (0xc1c0)");

    // Single-channel runlist encoding with valid VID_MEM addresses.
    let entry = fifo::single_channel_runlist(RunlistChannel {
        tsg: 1,
        channel: 2,
        runqueue: 0,
        instance_address: 0x1000_0000,
        instance_aperture: Aperture::Video,
        userd_address: 0x1000_2000,
        userd_aperture: Aperture::Video,
        timeslice_scale: 3,
        timeslice_timeout: 128,
    })
    .expect("single_channel_runlist");
    assert_eq!(entry[0] & 1, 1);
    assert_eq!(entry[2], 1);
}
