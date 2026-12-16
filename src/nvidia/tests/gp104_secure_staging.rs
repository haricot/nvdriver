//! Byte-addressed PRAMIN model. Exercises the transfer and verifies that the
//! firmware and graphics footprints remain disjoint. No hardware required.
use nv_rs_abi::NvStatus;
use nv_rs_core::{
    gpu::{
        gp10x_secure_transport::{stage, Image, Placement, StageError, INSTANCE_BYTES, REGION},
        legacy_hal::chip::ChipId,
    },
    mmu::{
        gp10x_geometry::{GeometryRequest, Gp10xGeometry, ReservationInventory},
        gp10x_vram::Gp10xCapacity,
        pramin::{Error, Registers, Window},
    },
    rmapi::gp10x_layout::Projection,
};

fn projection(chip: ChipId, bytes: u64) -> Projection {
    let inventory = ReservationInventory {
        wpr: Some(&[]),
        vpr: Some(&[]),
        firmware: Some(&[]),
        display: Some(&[]),
        existing_allocations: Some(&[]),
        other: Some(&[]),
    };
    let geometry = Gp10xGeometry::plan(
        Gp10xCapacity::from_register(chip, 0x208).unwrap(),
        inventory,
        GeometryRequest {
            alignment: 4096,
            internal_bytes: bytes,
            min_user_bytes: 0x20000,
        },
    )
    .unwrap();
    Projection::new(geometry).unwrap()
}

#[test]
fn firmware_tail_excluded_from_all_graphics_allocations() {
    let full = projection(ChipId::Gp104, 8 << 20);
    let (p, gr) = Placement::split(full).unwrap();
    assert!(p.end <= full.internal().end);
    assert_eq!(gr.user_region(), full.user_region());
    assert_eq!(gr.internal().start, full.internal().start);
    assert_eq!(gr.internal().end, p.shadow);
    let allocations = gr.preflight(0xb8b00).unwrap();
    assert_eq!(allocations.dummy().end, p.shadow);
    for range in allocations
        .runlists()
        .iter()
        .flatten()
        .chain([&allocations.main_context()])
    {
        assert!(range.start >= gr.internal().start && range.end <= p.shadow);
    }
    assert!(Placement::split(projection(ChipId::Gp106, 8 << 20)).is_none());
    assert!(Placement::split(projection(ChipId::Gp104, REGION)).is_none());
    let tight = projection(ChipId::Gp104, 5 << 20);
    assert!(tight.preflight(0xb8b00).is_ok());
    assert!(Placement::split(tight)
        .unwrap()
        .1
        .preflight(0xb8b00)
        .is_err());
}

struct Memory {
    base: u64,
    bytes: Vec<u8>,
    raw: u32,
    accesses: usize,
    corrupt: Option<u64>,
    alias: Option<(u64, u64)>,
    fail_store: Option<u64>,
    fail_selector_write: bool,
}

impl Memory {
    fn new(p: Placement) -> Self {
        Self {
            base: p.shadow,
            bytes: vec![0xcc; (p.end - p.shadow) as usize],
            raw: 0x20,
            accesses: 0,
            corrupt: None,
            alias: None,
            fail_store: None,
            fail_selector_write: false,
        }
    }

    fn physical(&self, reg: u32) -> u64 {
        assert!((0x700000..0x800000).contains(&reg));
        (u64::from(self.raw & 0xffffff) << 16) + u64::from(reg - 0x700000)
    }

    fn at(&self, address: u64, size: usize) -> &[u8] {
        let start = (address - self.base) as usize;
        &self.bytes[start..start + size]
    }
}

impl Registers for Memory {
    fn read32(&mut self, reg: u32) -> Result<u32, NvStatus> {
        self.accesses += 1;
        if reg == 0x1700 {
            return Ok(self.raw);
        }
        let physical = self.physical(reg);
        let value = u32::from_le_bytes(self.at(physical, 4).try_into().unwrap());
        Ok(if self.corrupt == Some(physical) {
            value ^ 1
        } else {
            value
        })
    }
    fn write32(&mut self, reg: u32, value: u32) -> Result<(), NvStatus> {
        self.accesses += 1;
        if reg == 0x1700 {
            if self.fail_selector_write {
                return Err(NvStatus(0x65));
            }
            self.raw = value;
            return Ok(());
        }
        let physical = self.physical(reg);
        if self.fail_store == Some(physical) {
            return Err(NvStatus(0x65));
        }
        if let Some((source, victim)) = self.alias {
            if source == physical {
                self.bytes[(victim - self.base) as usize] ^= 1;
            }
        }
        let offset = (physical - self.base) as usize;
        self.bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        Ok(())
    }
}

fn placement() -> Placement {
    Placement::split(projection(ChipId::Gp104, 8 << 20))
        .unwrap()
        .0
}

#[test]
fn upload_and_unload_refresh_the_mapping_without_touching_protected_vram() {
    let p = placement();
    let mut device = Memory::new(p);
    let mut window = Window::new();
    let mut tables = vec![0; INSTANCE_BYTES];
    let shadow: Vec<_> = (0..REGION).map(|i| (i >> 3) as u8).collect();
    let code = vec![0x71; 4100];
    stage(
        p,
        Image::Load {
            shadow: &shadow,
            code: &code,
        },
        &mut tables,
        &mut window,
        &mut device,
    )
    .unwrap();
    assert_eq!(device.at(p.shadow, shadow.len()), shadow);
    assert_eq!(device.at(p.code, code.len()), code);
    assert_eq!(device.at(p.instance, INSTANCE_BYTES), tables);
    assert_ne!(device.at(p.instance + 0x5088, 8), [0; 8]);
    assert_eq!(device.raw, 0x20);
    stage(
        p,
        Image::Unload { code: &[0x42; 4] },
        &mut tables,
        &mut window,
        &mut device,
    )
    .unwrap();
    assert_eq!(device.at(p.instance + 0x5088, 8), [0; 8]);
    assert_eq!(device.at(p.code, 4), [0x42; 4]);
    assert!(device.at(p.code + 4, 4092).iter().all(|&b| b == 0));
    assert_eq!(device.at(p.shadow, shadow.len()), shadow);
    assert!(device
        .at(p.protected, REGION as usize)
        .iter()
        .all(|&b| b == 0xcc));
    assert_eq!(device.raw, 0x20);
}

#[test]
fn invalid_inputs_leave_registers_untouched() {
    let p = placement();
    let mut device = Memory::new(p);
    let mut window = Window::new();
    let mut tables = vec![0; INSTANCE_BYTES];
    for image in [
        Image::Unload { code: &[] },
        Image::Unload { code: &[0; 3] },
        Image::Load {
            shadow: &[],
            code: &[0; 4],
        },
    ] {
        assert_eq!(
            stage(p, image, &mut tables, &mut window, &mut device),
            Err(StageError::Image)
        );
    }
    assert_eq!(device.accesses, 0);
}

#[test]
fn readback_mismatch_stops_before_publishing_instance_tables() {
    let p = placement();
    let mut device = Memory::new(p);
    device.corrupt = Some(p.code + 256);
    let mut window = Window::new();
    let mut tables = vec![0; INSTANCE_BYTES];
    assert_eq!(
        stage(
            p,
            Image::Unload { code: &[0x44; 260] },
            &mut tables,
            &mut window,
            &mut device
        ),
        Err(StageError::Mismatch {
            address: p.code + 256
        })
    );
    assert_eq!(device.at(p.instance, 4), [0xcc; 4]);
    assert_eq!(device.raw, 0x20);
}

#[test]
fn last_table_write_corrupting_an_earlier_segment_quarantines_the_claim() {
    use nv_rs_core::gpu::gp10x_secure_transport::residency::{Error as R, Residency};
    let heap = projection(ChipId::Gp104, 8 << 20);
    let p = placement();
    let last = p.instance + INSTANCE_BYTES as u64 - 4;
    for address in [p.shadow + REGION - 1, p.code + 3, p.code + 4095, last - 1] {
        let mut slot = Residency::new();
        let claim = slot.reserve(heap).unwrap();
        let mut device = Memory::new(p);
        device.alias = Some((last, address));
        let shadow = vec![0x31; REGION as usize];
        let image = Image::Load {
            shadow: &shadow,
            code: &[7; 4],
        };
        let mut tables = vec![0; INSTANCE_BYTES];
        assert_eq!(
            slot.stage(&claim, image, &mut tables, &mut device),
            Err(R::Transfer(StageError::Mismatch { address }))
        );
        assert_eq!(device.raw, 0x20);
        assert_eq!(slot.check_load(&claim), Err(R::Sequence));
        assert!(matches!(slot.reserve(heap), Err(R::Busy)));
    }
}

#[test]
fn interrupted_copy_keeps_window_recoverable() {
    let p = placement();
    let mut device = Memory::new(p);
    device.fail_store = Some(p.code + 4);
    let mut window = Window::new();
    let mut tables = vec![0; INSTANCE_BYTES];
    let mut attempt = |w: &mut Window, d: &mut Memory| {
        stage(p, Image::Unload { code: &[0x77; 8] }, &mut tables, w, d)
    };
    assert_eq!(
        attempt(&mut window, &mut device),
        Err(StageError::Window(Error::Register(NvStatus(0x65))))
    );
    assert_eq!(
        device.at(p.code, 8),
        [0x77, 0x77, 0x77, 0x77, 0xcc, 0xcc, 0xcc, 0xcc]
    );
    assert_eq!(
        attempt(&mut window, &mut device),
        Err(StageError::Window(Error::Busy))
    );
    device.fail_store = None;
    window.recover(&mut device).unwrap();
    assert_eq!(device.raw, 0x20);
    attempt(&mut window, &mut device).unwrap();
}

#[test]
#[ignore = "requires installed Linux GP104 firmware"]
fn installed_gp104_images_round_trip_through_the_transport() {
    use nv_rs_core::gpu::{
        gp107_acr::AcrFirmware,
        gp107_wpr::{self, GraphicsFirmware, Sec2Firmware},
        gp10x_firmware::{PascalChip, Role::*},
    };
    use std::{ffi::CStr, fs, path::PathBuf, process::Command};

    let root = std::env::var_os("NV_RS_LINUX_FIRMWARE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/lib/firmware"));
    let firmware = |role| {
        let path = root.join(
            CStr::from_bytes_with_nul(PascalChip::Gp104.path(role))
                .unwrap()
                .to_str()
                .unwrap(),
        );
        if path.is_file() {
            return fs::read(&path).unwrap();
        }
        let compressed = path
            .with_extension("bin.zst")
            .canonicalize()
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let zstd = Command::new("zstd")
            .args(["-qdc", "--"])
            .arg(compressed)
            .output()
            .unwrap();
        assert!(zstd.status.success(), "{}", path.display());
        zstd.stdout
    };
    let fecs = [FecsBoot, FecsInstructions, FecsData, FecsSignature].map(firmware);
    let gpccs = [GpccsBoot, GpccsInstructions, GpccsData, GpccsSignature].map(firmware);
    fn graphics(assets: &[Vec<u8>; 4]) -> GraphicsFirmware<'_> {
        GraphicsFirmware {
            bootloader: &assets[0],
            instructions: &assets[1],
            data: &assets[2],
            signature: &assets[3],
        }
    }
    let p = placement();
    let mut shadow = vec![0; REGION as usize];
    let sec2 = Sec2Firmware {
        descriptor: &firmware(Sec2Descriptor),
        image: &firmware(Sec2Image),
        signature: &firmware(Sec2Signature),
    };
    let assemble = |size| {
        gp107_wpr::RelativeShadow::assemble(
            graphics(&fecs),
            graphics(&gpccs),
            sec2,
            vec![0xa5; size],
        )
    };
    let len = REGION as usize;
    for size in [len - 1, len + 1] {
        assert!(matches!(assemble(size), Err(gp107_wpr::Error::Output)));
    }
    for bad in [p.protected + 1, 0u64.wrapping_sub(REGION)] {
        assert!(matches!(
            assemble(len).unwrap().bind(bad),
            Err(gp107_wpr::Error::Placement)
        ));
    }
    // Same 256 KiB, including all six 64-bit addresses and every padding
    // byte, as the one-pass serializer with the final address already known.
    for address in [0x40000, 0xfffc_0000, 0x1_0000_0000, p.protected] {
        let region = gp107_wpr::compose(
            graphics(&fecs),
            graphics(&gpccs),
            sec2,
            address,
            &mut shadow,
        )
        .unwrap();
        assert_eq!(u64::from(region), REGION);
        let rebound = assemble(len).unwrap().bind(address).unwrap();
        assert!(rebound == shadow, "relative image at {address:#x}");
    }
    let region = REGION as u32;
    let [loader, boot, unloader, unload_boot] =
        [AcrLoad, AcrBoot, AcrUnload, AcrUnloadBoot].map(firmware);
    let load = AcrFirmware::parse(&loader, &boot).unwrap();
    let unload = AcrFirmware::parse(&unloader, &unload_boot).unwrap();
    let mut tables = vec![0; INSTANCE_BYTES];
    let mut device = Memory::new(p);
    let mut window = Window::new();
    for sec2_debug in [false, true] {
        let mut code = vec![0; load.image_size()];
        load.prepare_load(p.shadow, p.protected, region, sec2_debug, &mut code)
            .unwrap();
        stage(
            p,
            Image::Load {
                shadow: &shadow,
                code: &code,
            },
            &mut tables,
            &mut window,
            &mut device,
        )
        .unwrap();
        assert_eq!(device.at(p.shadow, shadow.len()), shadow);
        assert_eq!(device.at(p.code, code.len()), code);
        let mut code = vec![0; unload.image_size()];
        unload.prepare_unload(!sec2_debug, &mut code).unwrap();
        stage(
            p,
            Image::Unload { code: &code },
            &mut tables,
            &mut window,
            &mut device,
        )
        .unwrap();
        assert_eq!(device.at(p.code, code.len()), code);
        assert_eq!(device.raw, 0x20);
    }
}

#[test]
fn residency_rejects_duplicate_foreign_and_retired_claims_before_io() {
    use nv_rs_core::gpu::gp10x_secure_transport::residency::{Error as R, Residency};
    let heap = projection(ChipId::Gp104, 8 << 20);
    let mut slot = Residency::new();
    let mut peer = Residency::new();
    assert!(matches!(
        slot.reserve(projection(ChipId::Gp106, 8 << 20)),
        Err(R::Geometry)
    ));
    let claim = slot.reserve(heap).unwrap();
    let foreign = peer.reserve(heap).unwrap();
    let p = claim.placement();
    let span = slot.occupied().unwrap();
    assert_eq!((span.start, span.end), (p.shadow, heap.internal().end));
    assert!(span.end > p.end);
    assert_eq!(claim.graphics().internal().end, span.start);
    assert!(matches!(slot.reserve(heap), Err(R::Busy)));
    let mut device = Memory::new(p);
    let mut tables = vec![0; INSTANCE_BYTES];
    let shadow = vec![0x31; REGION as usize];
    let load = || Image::Load {
        shadow: &shadow,
        code: &[0x21; 8],
    };
    let unload = || Image::Unload { code: &[0x45; 8] };
    assert_eq!(
        slot.retire_after_quiescence(&foreign, &mut device),
        Err(R::Foreign)
    );
    assert_eq!(
        slot.stage(&foreign, load(), &mut tables, &mut device),
        Err(R::Foreign)
    );
    assert_eq!(
        slot.stage(&claim, unload(), &mut tables, &mut device),
        Err(R::Sequence)
    );
    assert_eq!(device.accesses, 0);
    slot.stage(&claim, load(), &mut tables, &mut device)
        .unwrap();
    slot.check_load(&claim).unwrap();
    assert_eq!(
        slot.stage(&claim, load(), &mut tables, &mut device),
        Err(R::Sequence)
    );
    slot.stage(&claim, unload(), &mut tables, &mut device)
        .unwrap();
    assert_eq!(slot.check_load(&claim), Err(R::Sequence));
    assert_eq!(
        slot.stage(&claim, unload(), &mut tables, &mut device),
        Err(R::Sequence)
    );
    slot.retire_after_quiescence(&claim, &mut device).unwrap();
    let replacement = slot.reserve(heap).unwrap();
    assert_eq!(slot.check_load(&claim), Err(R::Foreign));
    assert_eq!(
        slot.retire_after_quiescence(&claim, &mut device),
        Err(R::Foreign)
    );
    slot.retire_after_quiescence(&replacement, &mut device)
        .unwrap();
    assert_eq!(slot.occupied(), None);
}

#[test]
fn partial_stage_and_failed_retirement_keep_the_span_and_window() {
    use nv_rs_core::gpu::gp10x_secure_transport::residency::{Error as R, Residency};
    let heap = projection(ChipId::Gp104, 8 << 20);
    let mut slot = Residency::new();
    let claim = slot.reserve(heap).unwrap();
    let p = claim.placement();
    let span = slot.occupied();
    let mut device = Memory::new(p);
    let raw = device.raw;
    device.fail_store = Some(p.shadow + 4);
    let shadow = vec![0x31; REGION as usize];
    let load = || Image::Load {
        shadow: &shadow,
        code: &[7; 8],
    };
    let mut tables = vec![0; INSTANCE_BYTES];
    assert!(matches!(
        slot.stage(&claim, load(), &mut tables, &mut device),
        Err(R::Transfer(_))
    ));
    assert_ne!(device.raw, raw);
    let accesses = device.accesses;
    assert_eq!(
        slot.stage(&claim, load(), &mut tables, &mut device),
        Err(R::Sequence)
    );
    assert_eq!(device.accesses, accesses);
    device.fail_selector_write = true;
    assert!(matches!(
        slot.retire_after_quiescence(&claim, &mut device),
        Err(R::Restore(_))
    ));
    assert_eq!(slot.occupied(), span);
    assert!(matches!(slot.reserve(heap), Err(R::Busy)));
    device.fail_selector_write = false;
    slot.retire_after_quiescence(&claim, &mut device).unwrap();
    assert_eq!(device.raw, raw);
    assert_eq!(slot.occupied(), None);
}

#[test]
fn discarding_the_claim_preserves_exclusion() {
    use nv_rs_core::gpu::gp10x_secure_transport::residency::{Error as R, Residency};
    let heap = projection(ChipId::Gp104, 8 << 20);
    let mut slot = Residency::new();
    {
        let _owner = slot.reserve(heap).unwrap();
    }
    assert!(matches!(slot.reserve(heap), Err(R::Busy)));
}
