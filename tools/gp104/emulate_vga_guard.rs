//! Counterexample for the GP104 VESA profile. No input, address provider
//! or device. Only synthetic layouts. Nothing here issues a reservation.
use nv_rs_core::{
    gpu::legacy_hal::chip::ChipId,
    mmu::{
        gp10x_geometry::{
            GeometryError, GeometryRequest, Gp10xGeometry, ReservationInventory, ReservationKind,
        },
        gp10x_reservations::{VBIOS_GUARD_BYTES, VGA_GUARD_BYTES},
        gp10x_vram::Gp10xCapacity,
        vram::Range,
    },
};

fn main() {
    assert_eq!(std::env::args_os().count(), 1);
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
    // Suppose the console were in local memory starting at the decoded
    // VGA base, with the Linux branch's 64 KiB rounding. The BAR3 offset
    // is deliberately absent. Actual mapping and length remain unknown.
    let console = Range {
        start: 0,
        end: (7680_u64 * 1080).next_multiple_of(65536),
    };
    let workspace_point = 0x020e_0000;
    let request = GeometryRequest {
        alignment: 0x20000,
        internal_bytes: 16 << 20,
        min_user_bytes: 0x20000,
    };
    let model = ReservationInventory {
        wpr: Some(&[]),
        vpr: Some(&[]),
        firmware: Some(&guards),
        display: None,
        existing_allocations: Some(&[]),
        other: Some(&[]),
    };
    assert_eq!(
        Gp10xGeometry::plan(capacity, model, request),
        Err(GeometryError::UnknownReservations(ReservationKind::Display))
    );

    // Show specifically what would go wrong if an unknown display set
    // were supplied as an empty one, or just the console were excluded.
    let plan = |ranges: &[Range]| {
        Gp10xGeometry::plan(
            capacity,
            ReservationInventory {
                display: Some(ranges),
                ..model
            },
            request,
        )
        .unwrap()
    };
    let empty = plan(&[]).user();
    let overlap = empty
        .end
        .min(console.end)
        .saturating_sub(empty.start.max(console.start));
    assert_eq!(overlap, 8_060_928);
    let partial = plan(&[console]).user();
    assert!(
        partial.start >= console.end && (partial.start..partial.end).contains(&workspace_point)
    );

    // No length is inferred for the workspace. Exercise different
    // synthetic lengths, including a one-byte overlap and the top guard.
    let mut cases = 0;
    for length in [1, 0x10000, 0x20001, 0x7f0000, top - workspace_point] {
        let work = Range {
            start: workspace_point,
            end: workspace_point + length,
        };
        for display in [[work, console], [console, work]] {
            let layout = plan(&display);
            for span in [layout.user(), layout.internal()] {
                for reserved in display.iter().chain(guards.iter()) {
                    assert!(span.end <= reserved.start || reserved.end <= span.start);
                }
            }
            cases += 1;
        }
    }
    println!("MODELE_VESA=PASS CHEVAUCHEMENT_HYPOTHETIQUE={overlap} POINT_TRAVAIL_EXPOSE=OUI EXCLUSIONS={cases} PROPRIETE_VRAM=NON_ETABLIE");
}
