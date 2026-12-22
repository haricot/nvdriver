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
    assert_eq!(layout.graphics.user_region().base, 0x2100000);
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
        nvdec_select_word: Some(1),
        pmu_debug_word: 0,
        pmu_hwcfg: 0x400e0100,
        sec2_hwcfg: 0x20420100,
    };
    let mut scratch = vec![0; Firmware::Gp104.scratch_bytes(&pack, Some(1)).unwrap()];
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
        inputs.nvdec_select_word = Some(invalid);
        assert!(matches!(build!(), Err(PrepareError::Profile)));
    }
    inputs.nvdec_select_word = Some(1);
    let payload = resident.image;
    resident.image = &payload[1..];
    assert!(matches!(build!(), Err(PrepareError::ResidentMismatch)));
    assert_eq!(guard.slot.occupied(), Some(pmu.claim().layout().excluded));
    resident.image = payload;
    resident.loader.app_start ^= 256;
    assert!(matches!(build!(), Err(PrepareError::ResidentMismatch)));
    resident.loader.app_start ^= 256;
    resident.words.boot_vector ^= 1;
    assert!(matches!(build!(), Err(PrepareError::ResidentMismatch)));
    resident.words.boot_vector ^= 1;
    let original = resident.signature;
    let mut changed = original.bytes().to_vec();
    changed[0] ^= 1;
    resident.signature = nv_rs_core::gpu::lsf_image::Signature::parse(&changed).unwrap();
    assert!(matches!(build!(), Err(PrepareError::ResidentMismatch)));
    resident.signature = original;
    let prepared = build!().unwrap();
    assert_eq!(prepared.request().bytes, 0xc6000);
    assert_eq!(prepared.request().masks, [12, 12]);
    assert_eq!(prepared.bytes().len(), 0xc6000);
    assert_eq!(prepared.layout().primary.start, 0x1ffe00000);
    assert!(output[0xc6000..].iter().all(|b| *b == 0xa5));
    pmu.cancel(&mut guard).unwrap();
    assert!(matches!(build!(), Err(PrepareError::Retired)));
}

#[test]
fn firmware_grants_refuse_partial_scanout_and_unparked_lists_without_io_writes() {
    let mut origin = fixture();
    let f = posted_gp104(&mut origin);
    let mut guard = f.guard;
    let lease = guard.gpu;
    let mut refuse = |snapshot: ReservationSnapshot<'_>, reg: Option<(u32, u32)>| {
        let regs = guard.io.registers.clone();
        if let Some((r, v)) = reg {
            guard.io.registers.insert(r, v);
        }
        let before = guard.io.clone();
        unsafe {
            assert!(PmuReservation::acquire(
                &lease,
                &mut guard,
                f.owner,
                snapshot,
                f.protections,
                f.request
            )
            .is_err());
            assert!(Reservation::acquire(
                &lease,
                &mut guard,
                f.owner,
                snapshot,
                f.protections,
                f.request
            )
            .is_err());
        }
        assert_eq!(guard.io, before);
        assert!(guard.slot.occupied().is_none());
        guard.io.registers = regs;
    };
    let mut display = f.snapshot.inventory.display.unwrap().to_vec();
    for index in 0..2 {
        display[index].end -= 1;
        let mut snapshot = f.snapshot;
        snapshot.inventory.display = Some(&display);
        refuse(snapshot, None);
        display[index].end += 1;
    }
    for (r, v) in [
        (0x619f00, 0x109),
        (0x619f04, 0x1fffe09),
        (0x2630, 0),
        (0x2638, 1),
        (0x239c, 0x18),
        (0x22700, 0x8020003e),
        (0x22700 + 12 * 8, 0),
        (0x2640, 0xbad00001),
        (0x3080, u32::MAX),
    ] {
        refuse(f.snapshot, Some((r, v)));
    }
    for list in 0..7 {
        refuse(f.snapshot, Some((0x2630, 0x7f ^ (1 << list))));
    }
    for tag in 0..9 {
        for bit in [13, 14, 15, 31] {
            refuse(f.snapshot, Some((0x2640 + tag * 8, 1 << bit)));
        }
    }
    for lane in 0..4 {
        refuse(f.snapshot, Some((0x3080 + lane * 4, 1 << 15)));
    }
}

#[test]
fn parked_readback_rejects_late_activity_or_an_incomplete_transaction() {
    use nv_rs_core::gpu::{
        gp104_fifo_observe::check_parked, gp104_nvdec_ownership::TopologyScratch,
    };
    let mut origin = fixture();
    let io = posted_gp104(&mut origin).guard.io;
    let scratch = &mut TopologyScratch {
        masks: [0; 16],
        words: [0; 64],
    };
    let mut sequence = Vec::new();
    check_parked(scratch, |reg| {
        sequence.push(reg);
        Ok(*io.registers.get(&reg).unwrap_or(&0))
    })
    .unwrap();
    assert_eq!(sequence.len(), 187);
    for (i, &reg) in sequence.iter().enumerate() {
        let mut index = 0;
        let result = check_parked(scratch, |r| {
            assert_eq!(r, sequence[index]);
            index += 1;
            if index != i + 1 {
                return Ok(*io.registers.get(&r).unwrap_or(&0));
            }
            match reg {
                0x2630 => Ok(0x7e),
                0x2638 => Ok(1),
                0x2640..=0x2680 => Ok(1 << 31),
                0x3080..=0x308c => Ok(1 << 15),
                _ => Err(-5),
            }
        });
        assert!(result.is_err(), "read {i}");
        assert!(index <= i + 2, "read {i}");
    }
}

#[test]
#[ignore = "requires both private GP104 firmware packs"]
fn shadow_transfer_is_bounded_verified_and_never_grants_a_start() {
    use nv_rs_core::gpu::registers::RegisterIo;
    let read = |key| fs::read(std::env::var_os(key).unwrap()).unwrap();
    let firmware = read("NV_RS_GP104_WPR_FIRMWARE");
    let single = read("NV_RS_GP104_PMU_PACK");
    let pack = Pack::parse(&firmware).unwrap();
    let mut workspace = Box::new(Workspace::new());
    let mut buf = vec![0; gp104_pmu::SCRATCH_BYTES];
    let resident =
        gp104_pmu::prepare(&Pack::parse(&single).unwrap(), &mut buf, &mut workspace).unwrap();
    let mut origin = fixture();
    let mut peer = fixture();
    let mut foreign = posted_gp104(&mut peer).guard;
    for fault in ["ignored", "partial", "mismatch", "ok"] {
        let ReservationFixture {
            mut guard,
            owner,
            snapshot,
            protections,
            request,
        } = posted_gp104(&mut origin);
        let gpu = guard.gpu;
        let mut pmu = unsafe {
            PmuReservation::acquire(&gpu, &mut guard, owner, snapshot, protections, request)
        }
        .ok()
        .unwrap();
        let layout = *pmu.claim().layout();
        let shadow = layout.shadow;
        let inputs = Inputs {
            region_base: 0,
            nvdec_select_word: Some(1),
            pmu_debug_word: 0,
            pmu_hwcfg: 0x400e0100,
            sec2_hwcfg: 0x20420100,
        };
        let mut scratch = vec![0; Firmware::Gp104.scratch_bytes(&pack, Some(1)).unwrap()];
        let mut output = vec![0xa5; 0xe0000];
        let mut composed = Composed::EMPTY;
        let prepared = pmu
            .claim()
            .compose(
                &pack,
                &inputs,
                &resident,
                Storage {
                    workspace: &mut workspace,
                    scratch: &mut scratch,
                    output: &mut output,
                    composed: &mut composed,
                },
            )
            .unwrap();
        assert_eq!(prepared.inputs().region_base, layout.primary.start);
        guard.io.registers.extend([
            (0x10ac08, 0),
            (0x21644, 1),
            (0x10a108, inputs.pmu_hwcfg),
            (0x87108, inputs.sec2_hwcfg),
            (0x10a100, 0x10),
            (0x87100, 0x10),
        ]);
        assert_eq!(
            unsafe { pmu.stage_shadow(&mut foreign, &prepared) },
            Err(-19)
        );
        for (reg, bad, rc) in [
            (0x2630, 0, -16),
            (0x619f04, 0x1fffe09, -116),
            (0x10ac08, 1 << 20, -116),
            (0x21644, 0, -116),
            (0x10a108, 0, -116),
            (0x87108, 0, -116),
            (0x10a100, 0x20, -16),
            (0x87100, 0, -16),
            (0x10a100, u32::MAX, -5),
        ] {
            let prev = guard.io.registers.insert(reg, bad).unwrap();
            let before = guard.io.clone();
            assert_eq!(unsafe { pmu.stage_shadow(&mut guard, &prepared) }, Err(rc));
            assert_eq!(guard.io, before);
            guard.io.registers.insert(reg, prev);
        }
        guard.io.write32(0x1700, 0x301).unwrap();
        guard.io.ignore_window = fault == "ignored";
        guard.io.fail_pramin_readback = fault == "mismatch";
        if fault == "partial" {
            guard.io.fail_video_store = Some(shadow.start + 4);
        }
        let result = unsafe { pmu.stage_shadow(&mut guard, &prepared) };
        assert_eq!(
            result,
            if fault == "ok" { Ok(()) } else { Err(-5) },
            "{fault}"
        );
        assert_eq!(guard.io.read32(0x1700).unwrap(), 0x301);
        assert_eq!(guard.io.word_at(shadow.start - 4), None);
        assert_eq!(guard.io.word_at(layout.primary.start), None);
        assert_eq!(guard.io.word_at(layout.acr_code.start), None);
        match fault {
            "ignored" => {
                assert_eq!(guard.io.word_at(shadow.start), None);
                assert_eq!(guard.io.word_at(0x3010000), None);
            }
            "partial" => {
                assert!(guard.io.word_at(shadow.start + 4).is_some());
                assert_eq!(guard.io.word_at(shadow.start + 8), None);
            }
            "ok" => {
                for (i, word) in prepared.bytes().as_chunks::<4>().0.iter().enumerate() {
                    assert_eq!(
                        guard.io.word_at(shadow.start + 4 * i as u64),
                        Some(u32::from_le_bytes(*word))
                    );
                }
                for address in (shadow.start + prepared.bytes().len() as u64..shadow.end).step_by(4)
                {
                    assert_eq!(guard.io.word_at(address), Some(0));
                }
            }
            _ => {}
        }
        assert_eq!(unsafe { pmu.stage_shadow(&mut guard, &prepared) }, Err(-16));
        assert_eq!(guard.io.starts, 0);
        assert!(guard.io.wpr_queries.is_empty());
        assert_eq!(pmu.cancel(&mut guard), Err(Error::Busy));
        assert_eq!(unsafe { pmu.retire(&mut foreign) }, Err(Error::Foreign));
        assert_eq!(guard.slot.occupied(), Some(layout.excluded));
        unsafe { pmu.retire(&mut guard) }.unwrap();
        assert!(guard.slot.occupied().is_none());
    }
}

use crate::gp104_residency::fifo::{Scheduler, Storage as SchedulerStorage};
use nv_rs_core::gpu::nvdec_hs_run::gp104::{BASE, SIZE};

fn scheduler_storage() -> Box<SchedulerStorage> {
    // Match the driver's zeroed private per-device allocation. Storage
    // permits zero even for the unpublished cache and topology fields.
    unsafe { Box::new_zeroed().assume_init() }
}

fn enabled(loader: &mut Loader) -> ReservationFixture {
    let mut f = posted_gp104(loader);
    let regs = &mut f.guard.io.registers;
    regs.extend([(0x2630, 0), (0x2008, 4096), (SIZE, 0), (BASE, u32::MAX)]);
    // Distinct instances for the Max-Q NVENC and copy engines.
    for (tag, instance) in [(4, 1), (5, 2), (6, 3), (8, 1)] {
        regs.insert(0x22708 + tag * 12, 5 | instance << 26);
    }
    f
}

fn schedule<'a>(
    f: &mut ReservationFixture,
    cache: &'a mut SchedulerStorage,
) -> Result<Scheduler<'a>, i32> {
    let lease = f.guard.gpu;
    unsafe {
        Scheduler::acquire(
            &lease,
            &mut f.guard,
            f.owner,
            f.snapshot,
            f.protections,
            f.request,
            cache,
        )
    }
}

#[test]
fn fifo_generation_owns_all_buffers_and_the_pmu_tail() {
    let mut origin = fixture();
    let mut other = fixture();
    let mut f = enabled(&mut origin);
    let mut peer = enabled(&mut other);
    let mut cache = scheduler_storage();
    let before = f.guard.io.clone();
    let mut held = schedule(&mut f, &mut cache).unwrap();
    assert_eq!(f.guard.io, before);
    let span = f.guard.slot.occupied().unwrap();
    assert_eq!(span.end, (8 << 30) - VBIOS_GUARD_BYTES);
    assert_eq!(held.records().len(), 10);
    f.guard.io.registers.insert(0x2630, 0x7f);
    assert!(matches!(held.pmu(&mut f.guard), Err(-16)));
    assert!(matches!(held.pmu(&mut peer.guard), Err(-19)));
    f.guard.io.registers.insert(0x2630, 0);
    let buffers = held.spans();
    assert_eq!(buffers.len(), 14);
    for (i, b) in buffers.iter().enumerate() {
        assert_eq!(b.end - b.start, 65536);
        assert!(b.start >= span.start && b.end < 0x1ffe00000);
        for prev in &buffers[..i] {
            assert!(prev.end <= b.start || b.end <= prev.start);
        }
    }
    assert_eq!(span.start, buffers.iter().map(|b| b.start).min().unwrap());
    assert_eq!(held.cancel(&mut peer.guard), Err(Error::Foreign));
    let mut fresh = scheduler_storage();
    assert!(matches!(schedule(&mut f, &mut fresh), Err(-16)));
    let gpu = f.guard.gpu;
    assert!(matches!(
        unsafe {
            PmuReservation::acquire(
                &gpu,
                &mut f.guard,
                f.owner,
                f.snapshot,
                f.protections,
                f.request,
            )
        },
        Err(-16)
    ));
    assert_eq!(f.guard.slot.occupied(), Some(span));
    held.cancel(&mut f.guard).unwrap();
    assert_eq!(held.cancel(&mut f.guard), Err(Error::Foreign));
    assert_eq!(f.guard.slot.occupied(), None);
    assert!(matches!(schedule(&mut f, &mut fresh), Err(-116)));
    assert_eq!(f.guard.slot.occupied(), None);
}

#[test]
fn fifo_reservation_requires_an_independent_inventory_and_a_live_lease() {
    let mut origin = fixture();
    let mut other = fixture();
    let mut f = enabled(&mut origin);
    let lease = enabled(&mut other).guard.gpu;
    let mut cache = scheduler_storage();
    assert!(matches!(
        unsafe {
            Scheduler::acquire(
                &lease,
                &mut f.guard,
                f.owner,
                f.snapshot,
                f.protections,
                f.request,
                &mut cache,
            )
        },
        Err(-19)
    ));
    for fault in 0..15 {
        let mut f = enabled(&mut origin);
        let mut cache = scheduler_storage();
        let regs = &mut f.guard.io.registers;
        match fault {
            0 => f.owner.prior_engines_quiesced = Evidence::Unknown,
            1 => f.protections.id.generation = 2.try_into().unwrap(),
            2 => f.snapshot.id.gpu_id += 1,
            3 => f.snapshot.inventory.display = Some(&[]),
            4 => f.snapshot.wpr1 = Wpr1Observation::Unknown,
            5 => f.snapshot.vpr_status = Some(0x3a),
            6 => f.protections.additional_wpr = None,
            7 => f.request.internal_bytes = 4 << 20,
            8 => {
                regs.insert(0x2630, 0x7f);
            }
            9 => {
                regs.insert(0x2008, 4095);
            }
            10 => {
                regs.insert(SIZE, 0xbad00001);
            }
            11 => {
                regs.insert(SIZE, 1);
            }
            12 => {
                regs.extend([(SIZE, 1), (BASE, 128)]);
            }
            13 => {
                regs.insert(0x2638, 1);
            }
            _ => {
                regs.insert(0x22700, 0);
            }
        }
        let before = f.guard.io.clone();
        assert!(schedule(&mut f, &mut cache).is_err(), "fault {fault}");
        assert_eq!(f.guard.io, before);
        assert_eq!(f.guard.slot.occupied(), None);
    }
}

#[test]
fn fifo_range_requires_coverage_of_the_inclusive_last_byte() {
    let mut origin = fixture();
    let mut f = enabled(&mut origin);
    let mut cache = scheduler_storage();
    f.guard.io.registers.extend([(SIZE, 1), (BASE, 128)]);
    f.snapshot.inventory.other = Some(&[Range {
        start: 128 << 20,
        end: (129 << 20) - 1,
    }]);
    assert!(matches!(schedule(&mut f, &mut cache), Err(-16)));
    f.snapshot.inventory.other = Some(&[Range {
        start: 128 << 20,
        end: 129 << 20,
    }]);
    let mut held = schedule(&mut f, &mut cache).unwrap();
    assert!(held.spans().iter().all(|b| b.start >= 129 << 20));
    held.cancel(&mut f.guard).unwrap();
}
