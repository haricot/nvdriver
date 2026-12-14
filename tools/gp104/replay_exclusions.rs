//! Offline negative checks for an inherited CCSR capture. No device handles.
//! No address from this program is exported as an allocation candidate.
use nv_rs_core::{
    fifo::ccsr_binding,
    gpu::legacy_hal::chip::ChipId,
    mmu::{
        gp10x_geometry::{
            GeometryError, GeometryRequest, Gp10xGeometry, ReservationInventory, ReservationKind,
        },
        gp10x_reservations::{
            plan_from_snapshot, CaptureId, Evidence, OwnershipGate, OwnershipReport,
            ReservationError, ReservationSnapshot, Wpr1Observation, VBIOS_GUARD_BYTES,
            VGA_GUARD_BYTES,
        },
        gp10x_vram::Gp10xCapacity,
        ramin::Aperture,
        vram::Range,
    },
};
use std::num::NonZeroU64;

fn main() {
    let mut args = std::env::args()
        .skip(1)
        .map(|s| u32::from_str_radix(&s, 16).unwrap());
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, args.next().unwrap()).unwrap();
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
    let mut pages = Vec::new();
    let mut system = 0;
    let mut unknown = 0;
    for raw in args {
        // Only the address of the first page is known. Its entire extent,
        // other allocations, page tables and engine buffers remain unknown.
        let start = u64::from(raw & 0x0fff_ffff) << 12;
        let end = start + 4096;
        let aperture = match raw >> 28 {
            8 if end <= top => Aperture::Video,
            10 => Aperture::SystemCoherent,
            11 => Aperture::SystemNoncoherent,
            _ => {
                unknown += 1;
                continue;
            }
        };
        assert_eq!(ccsr_binding(start, aperture).unwrap(), raw);
        if matches!(aperture, Aperture::Video) {
            pages.push(Range { start, end });
        } else {
            system += 1;
        }
    }
    let request = GeometryRequest {
        alignment: 0x20000,
        internal_bytes: 16 << 20,
        min_user_bytes: 0x20000,
    };
    let inventory = ReservationInventory {
        wpr: None,
        vpr: None,
        firmware: None,
        display: None,
        existing_allocations: None,
        other: None,
    };
    // A correlation ID in this process only. The private probe has no GPU
    // owner to supply a generation, complete inventory or stop certificate.
    let id = CaptureId {
        gpu_id: 1,
        generation: NonZeroU64::MIN,
    };
    let owner = OwnershipReport {
        id,
        exclusive_driver: Evidence::Unknown,
        memory_initialized: Evidence::Unknown,
        prior_engines_quiesced: Evidence::Unknown,
        display_detached: Evidence::Unknown,
        selectors_restored: Evidence::Unknown,
        inventory_complete: Evidence::Unknown,
    };
    let snapshot = ReservationSnapshot {
        id,
        capacity,
        wpr1: Wpr1Observation::Unknown,
        vpr_status: None,
        inventory,
    };
    assert_eq!(
        plan_from_snapshot(owner, capacity, snapshot, request),
        Err(ReservationError::Ownership {
            gate: OwnershipGate::ExclusiveDriver,
            evidence: Evidence::Unknown,
        })
    );

    // A separate geometry-only counterexample. Even if every other group
    // were known, an unresolved display or prior owner must block planning.
    let modeled = ReservationInventory {
        wpr: Some(&[]),
        vpr: Some(&[]),
        firmware: Some(&guards),
        display: Some(&[]),
        existing_allocations: Some(&pages),
        other: Some(&[]),
    };
    for (field, incomplete) in [
        (
            ReservationKind::Display,
            ReservationInventory {
                display: None,
                ..modeled
            },
        ),
        (
            ReservationKind::ExistingAllocations,
            ReservationInventory {
                existing_allocations: None,
                ..modeled
            },
        ),
    ] {
        assert_eq!(
            Gp10xGeometry::plan(capacity, incomplete, request),
            Err(GeometryError::UnknownReservations(field))
        );
    }
    // With at most sixteen different observed words, the 8-GiB fixture
    // always has a free gap. Reject any overlap, including partial overlap.
    let geometry = Gp10xGeometry::plan(capacity, modeled, request).unwrap();
    for span in [geometry.user(), geometry.internal()] {
        for page in pages.iter().chain(&guards) {
            assert!(span.end <= page.start || page.end <= span.start);
        }
    }
    println!(
        "VRAM_ADMISSION=REFUSEE EXCLUSIONS_MODELE=PASS PAGES_VIDEO={} SYSTEME={} INDETERMINEES={}",
        pages.len(),
        system,
        unknown
    );
}
