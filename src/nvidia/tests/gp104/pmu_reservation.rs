use super::*;
use crate::gp104_residency::PmuReservation;
use nv_rs_core::gpu::{
    firmware_pack::Pack,
    firmware_unpack::Workspace,
    gp104_pmu,
    gp10x_secure_transport::residency::{
        pmu::{PrepareError, Storage},
        Error,
    },
    wpr_blob::{Composed, Firmware, Inputs},
};

fn fixture() -> Loader {
    Loader {
        calls: 0,
        fail_at: None,
        corrupt_method: false,
        malformed: None,
    }
}

#[test]
fn both_firmware_profiles_share_ownership_and_generation() {
    let mut origin = fixture();
    let mut foreign = fixture();
    let ReservationFixture {
        mut guard,
        owner,
        snapshot,
        protections,
        request,
    } = posted_gp104(&mut origin);
    let mut peer = posted_gp104(&mut foreign).guard;
    let gpu = guard.gpu;
    let reserve = |guard: &mut gpu::LockedGpuRegisters, owner, protections| unsafe {
        PmuReservation::acquire(&gpu, guard, owner, snapshot, protections, request)
    };
    let linux = |guard: &mut gpu::LockedGpuRegisters| unsafe {
        Reservation::acquire(&gpu, guard, owner, snapshot, protections, request)
    };
    let mut partial = owner;
    partial.prior_engines_quiesced = Evidence::Unknown;
    assert!(matches!(
        reserve(&mut guard, partial, protections),
        Err(-22)
    ));
    partial = owner;
    partial.display_detached = Evidence::Refused;
    assert!(matches!(
        reserve(&mut guard, partial, protections),
        Err(-22)
    ));
    let mut absent = protections;
    absent.additional_wpr = None;
    assert!(reserve(&mut guard, owner, absent).is_err());
    assert!(guard.slot.occupied().is_none());
    let mut pmu = reserve(&mut guard, owner, protections).ok().unwrap();
    let layout = *pmu.claim().layout();
    assert_eq!(guard.slot.occupied(), Some(layout.excluded));
    assert_eq!(layout.primary.start, 0x1ffe00000);
    assert_eq!(layout.primary.end - layout.primary.start, 896 << 10);
    assert_eq!(layout.shadow.end, layout.primary.start);
    assert_eq!(layout.graphics.internal().end, layout.excluded.start);
    assert_eq!(layout.excluded.end, (8 << 30) - VBIOS_GUARD_BYTES);
    assert!(matches!(linux(&mut guard), Err(-16)));
    assert!(matches!(reserve(&mut guard, owner, protections), Err(-16)));
    assert_eq!(pmu.cancel(&mut peer), Err(Error::Foreign));
    assert_eq!(guard.slot.occupied(), Some(layout.excluded));
    pmu.cancel(&mut guard).unwrap();
    assert_eq!(pmu.cancel(&mut guard), Err(Error::Foreign));
    assert!(guard.slot.occupied().is_none());
    assert!(matches!(linux(&mut guard), Err(-116)));
    assert!(matches!(reserve(&mut guard, owner, protections), Err(-116)));
    let mut fresh = posted_gp104(&mut origin).guard;
    let mut held = linux(&mut fresh).ok().unwrap();
    assert!(matches!(reserve(&mut fresh, owner, protections), Err(-16)));
    unsafe { held.retire(&mut fresh) }.unwrap();
    assert!(matches!(reserve(&mut fresh, owner, protections), Err(-116)));
}

#[test]
#[ignore = "requires both private GP104 firmware packs"]
fn resident_claim_binds_the_primary_and_rejects_mismatched_payloads() {
    let read = |key| fs::read(std::env::var_os(key).unwrap()).unwrap();
    let firmware = read("NV_RS_GP104_WPR_FIRMWARE");
    let single = read("NV_RS_GP104_PMU_PACK");
    let mut origin = fixture();
    let ReservationFixture {
        mut guard,
        owner,
        snapshot,
        protections,
        request,
    } = posted_gp104(&mut origin);
    let gpu = guard.gpu;
    let mut pmu =
        unsafe { PmuReservation::acquire(&gpu, &mut guard, owner, snapshot, protections, request) }
            .ok()
            .unwrap();
    let pack = Pack::parse(&firmware).unwrap();
    let mut workspace = Box::new(Workspace::new());
    let mut buf = vec![0; gp104_pmu::SCRATCH_BYTES];
    let mut resident =
        gp104_pmu::prepare(&Pack::parse(&single).unwrap(), &mut buf, &mut workspace).unwrap();
    let mut inputs = Inputs {
        region_base: u64::MAX,
        nvdec_select_word: 1,
        pmu_debug_word: 0,
        pmu_hwcfg: 0x400e0100,
        sec2_hwcfg: 0x20420100,
    };
    let mut scratch = vec![0; Firmware::Gp104.scratch_bytes(&pack, 1).unwrap()];
    let mut output = vec![0xa5; 0xe0000];
    let mut image = Composed::EMPTY;
    macro_rules! build {
        () => {
            pmu.claim().compose(
                &pack,
                &inputs,
                &resident,
                Storage {
                    workspace: &mut workspace,
                    scratch: &mut scratch,
                    output: &mut output,
                    composed: &mut image,
                },
            )
        };
    }
    inputs.pmu_debug_word = 1 << 20;
    assert!(matches!(build!(), Err(PrepareError::Profile)));
    inputs.pmu_debug_word = 0;
    for invalid in [0xbad00001, u32::MAX] {
        inputs.nvdec_select_word = invalid;
        assert!(matches!(build!(), Err(PrepareError::Profile)));
    }
    inputs.nvdec_select_word = 1;
    let payload = resident.image;
    resident.image = &payload[1..];
    assert!(matches!(build!(), Err(PrepareError::ResidentMismatch)));
    assert_eq!(guard.slot.occupied(), Some(pmu.claim().layout().excluded));
    resident.image = payload;
    let prepared = build!().unwrap();
    assert_eq!(prepared.request().bytes, 0xc6000);
    assert_eq!(prepared.request().masks, [12, 12]);
    assert_eq!(prepared.bytes().len(), 0xc6000);
    assert_eq!(prepared.layout().primary.start, 0x1ffe00000);
    assert!(output[0xc6000..].iter().all(|b| *b == 0xa5));
    pmu.cancel(&mut guard).unwrap();
    assert!(matches!(build!(), Err(PrepareError::Retired)));
}
