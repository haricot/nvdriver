//! Offline negative and positive controls on the real GP10x VRAM planner.
use nv_rs_core::{
    gpu::legacy_hal::chip::ChipId,
    mmu::{
        gp10x_geometry::{GeometryRequest, ReservationInventory},
        gp10x_reservations::{
            plan_from_protection_evidence, CaptureId, Evidence, OwnershipGate, OwnershipReport,
            ProtectionClosureError, ProtectionEvidence, ReservationError, ReservationSnapshot,
            Wpr1Observation, VBIOS_GUARD_BYTES, VGA_GUARD_BYTES,
        },
        gp10x_vram::Gp10xCapacity,
        vram::Range,
    },
};
use std::num::NonZeroU64;

pub(super) fn check(evidence: Evidence) {
    assert_ne!(evidence, Evidence::Confirmed);
    // All *other* gates are deliberately satisfied in this counterexample.
    // The real report also lacks runlist ownership and a complete inventory.
    let id = CaptureId {
        gpu_id: 1,
        generation: NonZeroU64::MIN,
    };
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
    let top = capacity.addressable_bytes();
    let guards = [
        Range {
            start: 0,
            end: VGA_GUARD_BYTES,
        },
        Range {
            start: top - VBIOS_GUARD_BYTES,
            end: top,
        },
    ];
    let owner = OwnershipReport {
        id,
        exclusive_driver: Evidence::Confirmed,
        memory_initialized: Evidence::Confirmed,
        prior_engines_quiesced: Evidence::Confirmed,
        display_detached: evidence,
        selectors_restored: Evidence::Confirmed,
        inventory_complete: Evidence::Confirmed,
    };
    let snapshot = ReservationSnapshot {
        id,
        capacity,
        wpr1: Wpr1Observation::DisabledVerified,
        vpr_status: Some(0),
        inventory: ReservationInventory {
            wpr: Some(&[]),
            vpr: Some(&[]),
            firmware: Some(&guards),
            display: Some(&[]),
            existing_allocations: Some(&[]),
            other: Some(&[]),
        },
    };
    let protection = ProtectionEvidence {
        id,
        capacity,
        additional_wpr: Some(&[]),
        vpr: Some(&[]),
    };
    let request = GeometryRequest {
        alignment: 0x20000,
        internal_bytes: 16 << 20,
        min_user_bytes: 0x20000,
    };
    let plan = |o| plan_from_protection_evidence(o, capacity, snapshot, protection, request);
    assert_eq!(
        plan(owner),
        Err(ProtectionClosureError::Reservation(
            ReservationError::Ownership {
                gate: OwnershipGate::DisplayDetached,
                evidence,
            }
        ))
    );
    // Positive control, fictional complete hardware proof only.
    assert!(plan(OwnershipReport {
        display_detached: Evidence::Confirmed,
        ..owner
    })
    .is_ok());
}
