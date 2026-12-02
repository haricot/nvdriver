use nv_rs_core::{
    gpu::legacy_hal::chip::ChipId,
    mmu::{
        gp10x_geometry::{GeometryError, GeometryRequest, ReservationInventory, ReservationKind},
        gp10x_reservations::{
            decode_wpr1, plan_from_snapshot, require_vpr_ready, CaptureId, Evidence, OwnershipGate,
            OwnershipReport, RegisterWord, ReservationError, ReservationSnapshot, Wpr1Observation,
            VBIOS_GUARD_BYTES, VGA_GUARD_BYTES,
        },
        gp10x_vram::Gp10xCapacity,
        vram::Range,
    },
};
use std::num::NonZeroU64;

const GIB: u64 = 1 << 30;
const MIB: u64 = 1 << 20;
const FIRMWARE: [Range; 2] = [
    Range {
        start: 0,
        end: VGA_GUARD_BYTES,
    },
    Range {
        start: 8 * GIB - VBIOS_GUARD_BYTES,
        end: 8 * GIB,
    },
];
const WPR: [Range; 1] = [Range {
    start: 4 * GIB,
    end: 4 * GIB + 0x20000,
}];

fn capacity() -> Gp10xCapacity {
    Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap()
}

fn owner() -> OwnershipReport {
    OwnershipReport {
        id: CaptureId {
            gpu_id: 0x100,
            generation: NonZeroU64::new(1).unwrap(),
        },
        exclusive_driver: Evidence::Confirmed,
        memory_initialized: Evidence::Confirmed,
        prior_engines_quiesced: Evidence::Confirmed,
        display_detached: Evidence::Confirmed,
        selectors_restored: Evidence::Confirmed,
        inventory_complete: Evidence::Confirmed,
    }
}

fn snapshot() -> ReservationSnapshot<'static> {
    ReservationSnapshot {
        id: owner().id,
        capacity: capacity(),
        wpr1: Wpr1Observation::Bounds {
            start_word: 0x0100_0002,
            last_word: 0x0100_0003,
        },
        vpr_status: Some(2),
        inventory: ReservationInventory {
            wpr: Some(&WPR),
            vpr: Some(&[]),
            firmware: Some(&FIRMWARE),
            display: Some(&[]),
            existing_allocations: Some(&[]),
            other: Some(&[]),
        },
    }
}

fn request() -> GeometryRequest {
    GeometryRequest {
        alignment: 4096,
        internal_bytes: 64 * MIB,
        min_user_bytes: GIB,
    }
}

#[test]
fn wpr1_independent_nouveau_address_vectors() {
    // Hand-derived vectors for bits 31:8 and the 128 KiB exclusive end.
    // Low 8 bits deliberately differ from the GV100 bits 31:4 decoder.
    for chip in [
        ChipId::Gp102,
        ChipId::Gp104,
        ChipId::Gp106,
        ChipId::Gp107,
        ChipId::Gp108,
    ] {
        let c = Gp10xCapacity::from_register(chip, 0x208).unwrap();
        for (lo, hi, start, end) in [
            (0x0000_0002, 0x0000_0003, 0, 0x20000),
            (0x0000_01f2, 0x0000_03a3, 0x10000, 0x50000),
            (0x0100_0002, 0x0100_0003, 4 * GIB, 4 * GIB + 0x20000),
            (0x01ff_fe02, 0x01ff_fe03, 8 * GIB - 0x20000, 8 * GIB),
        ] {
            assert_eq!(
                decode_wpr1(
                    c,
                    Wpr1Observation::Bounds {
                        start_word: lo,
                        last_word: hi,
                    }
                ),
                Ok(Some(Range { start, end }))
            );
        }
    }
}

#[test]
fn wpr1_unknown_disabled_and_zero_are_distinct() {
    let c = capacity();
    assert_eq!(
        decode_wpr1(c, Wpr1Observation::Unknown),
        Err(ReservationError::UnknownWpr1)
    );
    assert_eq!(decode_wpr1(c, Wpr1Observation::DisabledVerified), Ok(None));
    assert_eq!(
        decode_wpr1(
            c,
            Wpr1Observation::Bounds {
                start_word: 0,
                last_word: 0,
            }
        ),
        Ok(Some(Range {
            start: 0,
            end: 0x20000
        }))
    );
}

#[test]
fn wpr1_malformed_and_ecc_outside_bounds() {
    let c = capacity();
    for (lo, hi) in [(0x0100_0102, 0x0100_0003), (0x0200_0002, 0x0200_0003)] {
        assert_eq!(
            decode_wpr1(
                c,
                Wpr1Observation::Bounds {
                    start_word: lo,
                    last_word: hi,
                }
            ),
            Err(ReservationError::InvalidWpr1Bounds)
        );
    }
    let ecc = Gp10xCapacity::from_register(ChipId::Gp104, 0x4000_0208).unwrap();
    assert_eq!(
        decode_wpr1(
            ecc,
            Wpr1Observation::Bounds {
                start_word: 0x01ff_fe02,
                last_word: 0x01ff_fe03,
            }
        ),
        Err(ReservationError::InvalidWpr1Bounds)
    );
}

#[test]
fn reject_transport_sentinels_before_decoding() {
    for raw in [u32::MAX, 0xbadf_1201] {
        assert_eq!(
            decode_wpr1(
                capacity(),
                Wpr1Observation::Bounds {
                    start_word: raw,
                    last_word: 0,
                }
            ),
            Err(ReservationError::InvalidRegister {
                register: RegisterWord::Wpr1Start,
                raw
            })
        );
        assert_eq!(
            decode_wpr1(
                capacity(),
                Wpr1Observation::Bounds {
                    start_word: 0,
                    last_word: raw,
                }
            ),
            Err(ReservationError::InvalidRegister {
                register: RegisterWord::Wpr1Last,
                raw
            })
        );
        assert_eq!(
            require_vpr_ready(Some(raw)),
            Err(ReservationError::InvalidRegister {
                register: RegisterWord::VprStatus,
                raw
            })
        );
    }
}

#[test]
fn vpr_status_must_be_known_and_clear() {
    assert_eq!(
        require_vpr_ready(None),
        Err(ReservationError::UnknownVprStatus)
    );
    assert_eq!(
        require_vpr_ready(Some(0x12)),
        Err(ReservationError::VprScrubRequired)
    );
    assert_eq!(require_vpr_ready(Some(2)), Ok(()));
    let mut s = snapshot();
    s.inventory.vpr = None;
    assert_eq!(
        plan_from_snapshot(owner(), capacity(), s, request()),
        Err(ReservationError::Geometry(
            GeometryError::UnknownReservations(ReservationKind::Vpr)
        ))
    );
}

#[test]
fn reject_every_unestablished_ownership_gate() {
    use OwnershipGate::*;
    for evidence in [Evidence::Unknown, Evidence::Refused] {
        for (o, gate) in [
            (
                OwnershipReport {
                    exclusive_driver: evidence,
                    ..owner()
                },
                ExclusiveDriver,
            ),
            (
                OwnershipReport {
                    memory_initialized: evidence,
                    ..owner()
                },
                MemoryInitialized,
            ),
            (
                OwnershipReport {
                    prior_engines_quiesced: evidence,
                    ..owner()
                },
                PriorEnginesQuiesced,
            ),
            (
                OwnershipReport {
                    display_detached: evidence,
                    ..owner()
                },
                DisplayDetached,
            ),
            (
                OwnershipReport {
                    selectors_restored: evidence,
                    ..owner()
                },
                SerializedSelectorsRestored,
            ),
            (
                OwnershipReport {
                    inventory_complete: evidence,
                    ..owner()
                },
                CompleteReservationInventory,
            ),
        ] {
            assert_eq!(
                plan_from_snapshot(o, capacity(), snapshot(), request()),
                Err(ReservationError::Ownership { gate, evidence })
            );
        }
    }
}

#[test]
fn reject_mismatched_gpu_generation_or_capacity() {
    for id in [
        CaptureId {
            gpu_id: 0x200,
            ..owner().id
        },
        CaptureId {
            generation: NonZeroU64::new(2).unwrap(),
            ..owner().id
        },
    ] {
        assert_eq!(
            plan_from_snapshot(
                OwnershipReport { id, ..owner() },
                capacity(),
                snapshot(),
                request()
            ),
            Err(ReservationError::CaptureMismatch)
        );
    }
    for (chip, raw) in [
        (ChipId::Gp106, 0x208),
        (ChipId::Gp104, 0x108),
        (ChipId::Gp104, 0x4000_0208),
    ] {
        let c = Gp10xCapacity::from_register(chip, raw).unwrap();
        assert_eq!(
            plan_from_snapshot(owner(), c, snapshot(), request()),
            Err(ReservationError::CapacityMismatch)
        );
    }
}

#[test]
fn wpr1_must_be_covered_in_the_inventory() {
    let mut s = snapshot();
    s.inventory.wpr = Some(&[]);
    assert_eq!(
        plan_from_snapshot(owner(), capacity(), s, request()),
        Err(ReservationError::Wpr1NotCovered)
    );
    let short = [Range {
        start: WPR[0].start,
        end: WPR[0].end - 1,
    }];
    s.inventory.wpr = Some(&short);
    assert_eq!(
        plan_from_snapshot(owner(), capacity(), s, request()),
        Err(ReservationError::Wpr1NotCovered)
    );
}

#[test]
fn firmware_guards_must_be_explicit() {
    let mut s = snapshot();
    s.inventory.firmware = Some(&FIRMWARE[1..]);
    assert_eq!(
        plan_from_snapshot(owner(), capacity(), s, request()),
        Err(ReservationError::VgaGuardNotCovered)
    );
    s.inventory.firmware = Some(&FIRMWARE[..1]);
    assert_eq!(
        plan_from_snapshot(owner(), capacity(), s, request()),
        Err(ReservationError::VbiosGuardNotCovered)
    );
}

#[test]
fn complete_synthetic_snapshot_produces_bounded_geometry() {
    let p = plan_from_snapshot(owner(), capacity(), snapshot(), request()).unwrap();
    assert_eq!(p.capacity(), capacity());
    for r in [p.user(), p.internal()] {
        assert!(r.start < r.end && r.end <= 8 * GIB);
        for reserved in WPR.into_iter().chain(FIRMWARE) {
            assert!(r.end <= reserved.start || reserved.end <= r.start);
        }
    }
    assert_eq!(p.internal().end - p.internal().start, 64 * MIB);
    let mut s = snapshot();
    s.wpr1 = Wpr1Observation::DisabledVerified;
    s.inventory.wpr = Some(&[]);
    let p = plan_from_snapshot(owner(), capacity(), s, request()).unwrap();
    assert_eq!(p.user().start, VGA_GUARD_BYTES);
    assert_eq!(p.internal().end, 8 * GIB - VBIOS_GUARD_BYTES);
}

use nv_rs_core::mmu::gp10x_reservations::{
    plan_from_protection_evidence, ProtectionClosureError, ProtectionEvidence, ProtectionKind,
};

fn protection() -> ProtectionEvidence<'static> {
    ProtectionEvidence {
        id: owner().id,
        capacity: capacity(),
        additional_wpr: Some(&[]),
        vpr: Some(&[]),
    }
}

#[test]
fn protection_closure_requires_explicit_independent_observations() {
    for (evidence, kind) in [
        (
            ProtectionEvidence {
                additional_wpr: None,
                ..protection()
            },
            ProtectionKind::AdditionalWpr,
        ),
        (
            ProtectionEvidence {
                vpr: None,
                ..protection()
            },
            ProtectionKind::Vpr,
        ),
    ] {
        assert_eq!(
            plan_from_protection_evidence(owner(), capacity(), snapshot(), evidence, request()),
            Err(ProtectionClosureError::Unknown(kind))
        );
    }
    assert!(plan_from_protection_evidence(
        owner(),
        capacity(),
        snapshot(),
        protection(),
        request()
    )
    .is_ok());
}

#[test]
fn protection_closure_rejects_mismatched_capture_and_capacity() {
    let e = ProtectionEvidence {
        id: CaptureId {
            generation: NonZeroU64::new(2).unwrap(),
            ..owner().id
        },
        ..protection()
    };
    assert_eq!(
        plan_from_protection_evidence(owner(), capacity(), snapshot(), e, request()),
        Err(ProtectionClosureError::CaptureMismatch)
    );
    let e = ProtectionEvidence {
        capacity: Gp10xCapacity::from_register(ChipId::Gp104, 0x108).unwrap(),
        ..protection()
    };
    assert_eq!(
        plan_from_protection_evidence(owner(), capacity(), snapshot(), e, request()),
        Err(ProtectionClosureError::CapacityMismatch)
    );
}

#[test]
fn protection_closure_requires_coverage_for_additional_wpr_and_vpr() {
    let region = Range {
        start: 2 * GIB,
        end: 2 * GIB + MIB,
    };
    let ranges = [region];
    for (evidence, kind) in [
        (
            ProtectionEvidence {
                additional_wpr: Some(&ranges),
                ..protection()
            },
            ProtectionKind::AdditionalWpr,
        ),
        (
            ProtectionEvidence {
                vpr: Some(&ranges),
                ..protection()
            },
            ProtectionKind::Vpr,
        ),
    ] {
        assert_eq!(
            plan_from_protection_evidence(owner(), capacity(), snapshot(), evidence, request()),
            Err(ProtectionClosureError::MissingCoverage {
                kind,
                index: 0,
                range: region
            })
        );
    }
    let all_wpr = [WPR[0], region];
    let mut s = snapshot();
    s.inventory.wpr = Some(&all_wpr);
    s.inventory.vpr = Some(&ranges);
    let p = plan_from_protection_evidence(
        owner(),
        capacity(),
        s,
        ProtectionEvidence {
            additional_wpr: Some(&ranges),
            vpr: Some(&ranges),
            ..protection()
        },
        request(),
    )
    .unwrap();
    for r in [p.user(), p.internal()] {
        assert!(r.end <= region.start || region.end <= r.start);
    }
}

#[test]
fn protection_closure_rejects_malformed_and_excess_evidence() {
    let region = Range { start: 0, end: 0 };
    let ranges = [region];
    let e = ProtectionEvidence {
        vpr: Some(&ranges),
        ..protection()
    };
    assert_eq!(
        plan_from_protection_evidence(owner(), capacity(), snapshot(), e, request()),
        Err(ProtectionClosureError::InvalidRange {
            kind: ProtectionKind::Vpr,
            index: 0,
            range: region
        })
    );
    let many = [WPR[0]; 64];
    let one = [WPR[0]];
    let e = ProtectionEvidence {
        additional_wpr: Some(&many),
        vpr: Some(&one),
        ..protection()
    };
    assert_eq!(
        plan_from_protection_evidence(owner(), capacity(), snapshot(), e, request()),
        Err(ProtectionClosureError::TooManyRegions)
    );
}
