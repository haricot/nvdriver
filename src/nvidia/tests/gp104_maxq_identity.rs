//! NV0A.1: host-only GP104BM identity regression tests.
//! Synthetic boot words, not measurements from a physical GPU.
use nv_rs_core::{
    gpu::{chip_arch::{ArchFamily, BootId}, legacy_hal::chip},
    hardware::{self, Route, CHIPS},
};

const DEVICE: u16 = 0x1be0;
const SUBVENDOR: u16 = 0x1043;
const SUBDEVICE: u16 = 0x1bf0;
const BOOT: u32 = 0x1340_0000;
const SLOT: usize = 0x1f;

#[test]
fn exact_board_product_and_pci_admission() {
    let p = hardware::product(DEVICE, SUBVENDOR, SUBDEVICE).unwrap();
    assert_eq!(p.device, DEVICE);
    assert_eq!(p.subvendor, Some(SUBVENDOR));
    assert_eq!(p.subdevice, Some(SUBDEVICE));
    assert_eq!(p.name, "NVIDIA GeForce GTX 1080 with Max-Q Design");
    assert_eq!(p.route, Route::Proprietary);
    assert!(hardware::pci_admitted(3, 0, 0x10de, DEVICE, SUBVENDOR, SUBDEVICE));
    assert!(!hardware::pci_admitted(3, 0, 0x1234, DEVICE, SUBVENDOR, SUBDEVICE));
    assert!(!hardware::pci_admitted(4, 3, 0x10de, 0x10f0, SUBVENDOR, SUBDEVICE));
    let generic = hardware::product(DEVICE, SUBVENDOR, 0xffff).unwrap();
    assert_eq!(generic.subdevice, None);
    assert_eq!(generic.subvendor, None);
    assert_ne!(generic.name, p.name);
}

#[test]
fn exact_tuple_and_factory_slot() {
    let matches: Vec<_> = CHIPS.iter().enumerate()
        .filter(|(_, t)| t.architecture == 0x13 && t.implementation == 4 && t.soc == 0)
        .map(|(i, _)| i).collect();
    assert_eq!(matches, vec![SLOT]);
    let mut slots = [false; 113];
    assert_eq!(hardware::chip_dispatch(BOOT, BOOT, &slots), None);
    slots[SLOT] = true;
    assert_eq!(hardware::chip_dispatch(BOOT, BOOT, &slots), Some(SLOT));
    assert_eq!(hardware::chip_dispatch(BOOT, 0, &slots), None);
    for other in [0x1300_0000, 0x1320_0000, 0x1360_0000, 0x13f0_0000, 0x1400_0000, 0xffff_ffff] {
        assert_eq!(hardware::chip_dispatch(BOOT, other, &slots), None);
    }
    slots[SLOT] = false;
    slots[SLOT + 1] = true;
    assert_eq!(hardware::chip_dispatch(BOOT, BOOT, &slots), None);
}

#[test]
fn exact_pre_gsp_hal_and_classes() {
    let id = BootId::decode(BOOT, BOOT);
    assert_eq!(id.boot42_arch(), 0x13);
    assert_eq!(id.implementation, 4);
    assert_eq!(id.chip_id, 0x134);
    assert_eq!(id.arch_family(), Some(ArchFamily::Pascal));
    assert!(!id.arch_family().unwrap().uses_gsp_rm());
    let generic = id.profile().unwrap();
    assert!(!generic.gsp_supported);
    assert!(!generic.gsp_default);
    assert!(generic.gsp_firmware.is_none());
    let profile = chip::profile_for_pmc_boot(BOOT, BOOT).unwrap();
    assert_eq!(profile.id, chip::ChipId::Gp104);
    assert_eq!(profile.hal_index, SLOT as u32);
    assert_eq!(profile.arch, 0x13);
    assert_eq!(profile.impl_id, 4);
    assert_eq!(profile.mmu_version, chip::MmuVersion::V2);
    assert_eq!(profile.va_bits, 49);
    assert_eq!(profile.acr_target, chip::AcrFalconTarget::Sec2);
    assert_eq!(profile.compute_class, 0xc1c0);
    assert_eq!(profile.gr_class, 0xc197);
    assert_eq!(profile.copy_class, 0xc1b5);
    assert_eq!(profile.gpfifo_class, 0xc06f);
    assert_eq!(u32::from(generic.compute_class), profile.compute_class);
    assert_eq!(u32::from(generic.three_d_class), profile.gr_class);
    assert_eq!(u32::from(generic.copy_engine_class), profile.copy_class);
    assert_eq!(u32::from(generic.channel_class), profile.gpfifo_class);
    assert_eq!(chip::profile_for_hal_index(SLOT as u32).unwrap(), profile);
    assert_eq!(chip::profile_for_arch_impl(0x13, 4).unwrap(), profile);
}

#[test]
fn document_unclosed_identity_boundaries() {
    // These are observations of upstream behavior, NOT safety approvals.
    // Product lookup and HAL selection accept independent inputs.
    assert!(hardware::product(DEVICE, SUBVENDOR, SUBDEVICE).is_some());
    assert_eq!(chip::profile_for_pmc_boot(BOOT, 0x1320_0000).unwrap().id,
               chip::ChipId::Gp102);
    // Legacy helper accepts BOOT_0 fallback, unlike the discrete factory gate.
    assert_eq!(chip::profile_for_pmc_boot(BOOT, 0).unwrap().id, chip::ChipId::Gp104);
    // Family-level metadata is not exact tuple admission.
    assert!(nv_rs_core::gpu::chip_arch::profile_for(0x13, 15).is_some());
    assert!(chip::profile_for_arch_impl(0x13, 15).is_none());
}
