use nv_rs_core::{
    gpu::legacy_hal::chip::ChipId,
    mmu::{
        gp10x_geometry::{
            GeometryError, GeometryRequest, Gp10xGeometry, ReservationInventory, ReservationKind,
            MAX_RESERVATIONS,
        },
        gp10x_vram::Gp10xCapacity,
        vram::Range,
    },
};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
const PAGE: u64 = 4096;

fn capacity(chip: ChipId, raw: u32) -> Gp10xCapacity {
    Gp10xCapacity::from_register(chip, raw).unwrap()
}

fn empty() -> ReservationInventory<'static> {
    ReservationInventory {
        wpr: Some(&[]),
        vpr: Some(&[]),
        firmware: Some(&[]),
        display: Some(&[]),
        existing_allocations: Some(&[]),
        other: Some(&[]),
    }
}

fn req(internal_bytes: u64, min_user_bytes: u64) -> GeometryRequest {
    GeometryRequest {
        alignment: PAGE,
        internal_bytes,
        min_user_bytes,
    }
}

fn gp104() -> Gp10xCapacity {
    capacity(ChipId::Gp104, 0x208)
}

#[test]
fn allocation_coverage_matches_byte_map_across_adjacent_and_overlapping_claims() {
    // Enumerate every pattern of holes, present the spans in reverse order
    // and add an overlapping, differently classified exclusion.
    for mask in 0u32..256 {
        let spans: Vec<_> = (0..8)
            .rev()
            .filter(|&bit| mask & (1 << bit) != 0)
            .map(|start| Range {
                start,
                end: start + 1,
            })
            .collect();
        let inventory = ReservationInventory {
            existing_allocations: Some(&spans),
            display: Some(&[Range { start: 3, end: 5 }]),
            ..empty()
        };
        for start in 0..8 {
            for end in start + 1..=8 {
                let expected = (start..end).all(|i| (mask | 0x18) & (1 << i) != 0);
                assert_eq!(
                    inventory.covers_claims(gp104(), [Range { start, end }]),
                    Ok(expected),
                    "{mask:#x} [{start}, {end})"
                );
            }
        }
    }
}

#[test]
fn allocation_coverage_refuses_unknown_invalid_and_excess_evidence_even_with_no_claims() {
    let c = gp104();
    let top = c.addressable_bytes();
    let full = Range { start: 0, end: top };
    let excess = [full; MAX_RESERVATIONS + 1];
    let unknown = ReservationInventory {
        other: None,
        ..empty()
    };
    let invalid = ReservationInventory {
        other: Some(&[Range { start: 0, end: 0 }]),
        ..empty()
    };
    let too_many = ReservationInventory {
        other: Some(&excess),
        ..empty()
    };
    for inventory in [unknown, invalid, too_many] {
        assert_eq!(
            inventory.covers_claims(c, []).unwrap_err(),
            Gp10xGeometry::plan(c, inventory, req(PAGE, PAGE)).unwrap_err()
        );
    }
    let ranges = [full];
    let inventory = ReservationInventory {
        firmware: Some(&ranges),
        ..empty()
    };
    assert_eq!(inventory.covers_claims(c, [full]), Ok(true));
    for claim in [
        Range { start: 1, end: 1 },
        Range { start: 1, end: 0 },
        Range {
            start: top - 1,
            end: top + 1,
        },
    ] {
        assert_eq!(inventory.covers_claims(c, [full, claim]), Ok(false));
    }
}

fn overlaps(a: Range, b: Range) -> bool {
    a.start < b.end && b.start < a.end
}

fn assert_invariants(plan: Gp10xGeometry, request: GeometryRequest, reserved: &[Range]) {
    let user = plan.user();
    let internal = plan.internal();
    assert_eq!(plan.alignment(), request.alignment);
    assert!(user.end - user.start >= request.min_user_bytes);
    assert_eq!(internal.end - internal.start, request.internal_bytes);
    assert_eq!(user.end, internal.start);
    assert!(!overlaps(user, internal));
    for r in [user, internal] {
        assert!(r.start < r.end);
        assert!(r.end <= plan.capacity().addressable_bytes());
        assert_eq!(r.start % request.alignment, 0);
        assert_eq!(r.end % request.alignment, 0);
        for &protected in reserved {
            assert!(!overlaps(r, protected));
        }
    }
}

#[test]
fn dynamic_geometry_across_sixty_chip_capacity_pairs() {
    for chip in [
        ChipId::Gp102,
        ChipId::Gp104,
        ChipId::Gp106,
        ChipId::Gp107,
        ChipId::Gp108,
    ] {
        for raw in [
            0x048, 0x088, 0x0c8, 0x108, 0x148, 0x188, 0x208, 0x2c8, 0x308, 0x209, 0x309, 0x20a,
        ] {
            let c = capacity(chip, raw);
            let reserved = [
                Range {
                    start: 0,
                    end: 256 * 1024,
                },
                Range {
                    start: c.addressable_bytes() - 48 * MIB,
                    end: c.addressable_bytes(),
                },
            ];
            let request = req(464 * MIB, 128 * MIB);
            let p = Gp10xGeometry::plan(
                c,
                ReservationInventory {
                    firmware: Some(&reserved),
                    ..empty()
                },
                request,
            )
            .unwrap();
            assert_invariants(p, request, &reserved);
            assert_eq!(p.capacity(), c);
            assert_eq!(p.user().start, 256 * 1024);
            assert_eq!(p.internal().end, c.addressable_bytes() - 48 * MIB);
            assert_eq!(p.internal().start, c.addressable_bytes() - 512 * MIB);
        }
    }
}

#[test]
fn gp104_eight_gib_example_and_ecc_limit() {
    let top = Range {
        start: 8 * GIB - 48 * MIB,
        end: 8 * GIB,
    };
    let request = req(464 * MIB, GIB);
    let p = Gp10xGeometry::plan(
        gp104(),
        ReservationInventory {
            firmware: Some(&[top]),
            ..empty()
        },
        request,
    )
    .unwrap();
    assert_eq!(
        p.internal(),
        Range {
            start: 0x1_e000_0000,
            end: 0x1_fd00_0000
        }
    );
    assert_invariants(p, request, &[top]);

    let ecc = capacity(ChipId::Gp104, (1 << 30) | 0x208);
    let p = Gp10xGeometry::plan(ecc, empty(), request).unwrap();
    assert_eq!(p.internal().end, 7680 * MIB);
    assert_eq!(p.capacity().reported_bytes(), 8 * GIB);
    assert_invariants(p, request, &[]);
    assert_eq!(
        Gp10xGeometry::plan(
            ecc,
            ReservationInventory {
                firmware: Some(&[top]),
                ..empty()
            },
            request,
        ),
        Err(GeometryError::InvalidReservation {
            kind: ReservationKind::Firmware,
            index: 0,
            range: top,
        })
    );
}

#[test]
fn every_unknown_reservation_category_refuses_geometry() {
    use ReservationKind::*;
    let request = req(MIB, MIB);
    for (inventory, kind) in [
        (
            ReservationInventory {
                wpr: None,
                ..empty()
            },
            Wpr,
        ),
        (
            ReservationInventory {
                vpr: None,
                ..empty()
            },
            Vpr,
        ),
        (
            ReservationInventory {
                firmware: None,
                ..empty()
            },
            Firmware,
        ),
        (
            ReservationInventory {
                display: None,
                ..empty()
            },
            Display,
        ),
        (
            ReservationInventory {
                existing_allocations: None,
                ..empty()
            },
            ExistingAllocations,
        ),
        (
            ReservationInventory {
                other: None,
                ..empty()
            },
            Other,
        ),
    ] {
        assert_eq!(
            Gp10xGeometry::plan(gp104(), inventory, request),
            Err(GeometryError::UnknownReservations(kind))
        );
    }
}

#[test]
fn union_of_unsorted_nested_adjacent_reservations() {
    let wpr = [
        Range {
            start: 4 * GIB,
            end: 5 * GIB,
        },
        Range { start: 0, end: GIB },
        Range {
            start: GIB / 2,
            end: 3 * GIB / 4,
        },
    ];
    let display = [
        Range {
            start: 5 * GIB,
            end: 6 * GIB,
        },
        Range {
            start: 3 * GIB / 4,
            end: 2 * GIB,
        },
    ];
    let request = req(256 * MIB, GIB);
    let p = Gp10xGeometry::plan(
        gp104(),
        ReservationInventory {
            wpr: Some(&wpr),
            display: Some(&display),
            ..empty()
        },
        request,
    )
    .unwrap();
    // Two equal 2 GiB gaps: pick the lower one, independent of input order.
    assert_eq!(p.user().start, 2 * GIB);
    assert_eq!(p.internal().end, 4 * GIB);
    assert_invariants(p, request, &wpr);
    assert_invariants(p, request, &display);
    let mut reversed = wpr;
    reversed.reverse();
    let other = Gp10xGeometry::plan(
        gp104(),
        ReservationInventory {
            wpr: Some(&reversed),
            display: Some(&display),
            ..empty()
        },
        request,
    )
    .unwrap();
    assert_eq!(p, other);
}

#[test]
fn reservations_align_inward_and_choose_largest_gap() {
    let r = [
        Range { start: 0, end: 1 },
        Range {
            start: GIB + 1,
            end: 2 * GIB + 1,
        },
        Range {
            start: 8 * GIB - 1,
            end: 8 * GIB,
        },
    ];
    let request = GeometryRequest {
        alignment: 2 * MIB,
        internal_bytes: 64 * MIB,
        min_user_bytes: MIB * 128,
    };
    let p = Gp10xGeometry::plan(
        gp104(),
        ReservationInventory {
            other: Some(&r),
            ..empty()
        },
        request,
    )
    .unwrap();
    assert_eq!(p.user().start, 2 * GIB + 2 * MIB);
    assert_eq!(p.internal().end, 8 * GIB - 2 * MIB);
    assert_invariants(p, request, &r);
}

#[test]
fn disjoint_free_space_cannot_be_combined_across_a_hole() {
    let r = [Range {
        start: 3 * GIB,
        end: 5 * GIB,
    }];
    assert_eq!(
        Gp10xGeometry::plan(
            gp104(),
            ReservationInventory {
                vpr: Some(&r),
                ..empty()
            },
            req(2 * GIB, 2 * GIB),
        ),
        Err(GeometryError::NoSpace)
    );
    let full = [Range {
        start: 0,
        end: 8 * GIB,
    }];
    assert_eq!(
        Gp10xGeometry::plan(
            gp104(),
            ReservationInventory {
                existing_allocations: Some(&full),
                ..empty()
            },
            req(MIB, MIB),
        ),
        Err(GeometryError::NoSpace)
    );
}

#[test]
fn invalid_reservations_are_not_clamped_or_discarded() {
    for range in [
        Range { start: 0, end: 0 },
        Range {
            start: PAGE,
            end: 0,
        },
        Range {
            start: 8 * GIB,
            end: 8 * GIB + 1,
        },
        Range {
            start: 1,
            end: u64::MAX,
        },
    ] {
        assert_eq!(
            Gp10xGeometry::plan(
                gp104(),
                ReservationInventory {
                    existing_allocations: Some(&[range]),
                    ..empty()
                },
                req(MIB, MIB),
            ),
            Err(GeometryError::InvalidReservation {
                kind: ReservationKind::ExistingAllocations,
                index: 0,
                range,
            })
        );
    }
}

#[test]
fn rejects_bad_requests_and_overflow() {
    for alignment in [0, 1, 2048, 6144] {
        assert_eq!(
            Gp10xGeometry::plan(
                gp104(),
                empty(),
                GeometryRequest {
                    alignment,
                    ..req(MIB, MIB)
                },
            ),
            Err(GeometryError::InvalidAlignment)
        );
    }
    for request in [req(0, MIB), req(MIB, 0), req(1, MIB), req(MIB, 1)] {
        assert_eq!(
            Gp10xGeometry::plan(gp104(), empty(), request),
            Err(GeometryError::InvalidRequest)
        );
    }
    assert_eq!(
        Gp10xGeometry::plan(gp104(), empty(), req(!(PAGE - 1), PAGE)),
        Err(GeometryError::RequestOverflow)
    );
    assert_eq!(
        Gp10xGeometry::plan(gp104(), empty(), req(8 * GIB, PAGE)),
        Err(GeometryError::NoSpace)
    );
}

#[test]
fn reservation_count_is_bounded_across_categories() {
    let r = Range {
        start: 0,
        end: PAGE,
    };
    let entries = [r; MAX_RESERVATIONS];
    assert!(Gp10xGeometry::plan(
        gp104(),
        ReservationInventory {
            wpr: Some(&entries),
            ..empty()
        },
        req(MIB, MIB),
    )
    .is_ok());
    assert_eq!(
        Gp10xGeometry::plan(
            gp104(),
            ReservationInventory {
                wpr: Some(&entries),
                vpr: Some(&[r]),
                ..empty()
            },
            req(MIB, MIB),
        ),
        Err(GeometryError::TooManyReservations)
    );
}

#[test]
fn exact_fit_and_independent_plans() {
    let request = req(2 * GIB, 2 * GIB);
    let small = capacity(ChipId::Gp104, 0x108);
    let big = gp104();
    let a = Gp10xGeometry::plan(small, empty(), request).unwrap();
    let b = Gp10xGeometry::plan(big, empty(), request).unwrap();
    assert_eq!(
        a.user(),
        Range {
            start: 0,
            end: 2 * GIB
        }
    );
    assert_eq!(a.internal().end, 4 * GIB);
    assert_eq!(b.internal().end, 8 * GIB);
    assert_invariants(a, request, &[]);
    assert_invariants(b, request, &[]);
    assert_ne!(a, b);
}

// Independently construct a free-page bitmap in a small synthetic window.
// Exhaust every reservation mask; compare the chosen interval to a reference
// scan of page runs. This tests selection rather than repeating interval math.
#[test]
fn exhaustive_small_window_bitmap_oracle() {
    const PAGES: usize = 8;
    let c = gp104();
    let top = [Range {
        start: PAGES as u64 * PAGE,
        end: c.addressable_bytes(),
    }];
    for mask in 0u32..(1 << PAGES) {
        let reserved: Vec<_> = (0..PAGES)
            .filter(|&i| mask & (1 << i) != 0)
            .map(|i| Range {
                start: i as u64 * PAGE,
                end: (i + 1) as u64 * PAGE,
            })
            .collect();
        let mut best = (0usize, 0usize);
        let mut i = 0;
        while i < PAGES {
            if mask & (1 << i) != 0 {
                i += 1;
                continue;
            }
            let start = i;
            while i < PAGES && mask & (1 << i) == 0 {
                i += 1;
            }
            if i - start > best.1 - best.0 {
                best = (start, i);
            }
        }
        for internal in 1..=4 {
            for user in 1..=4 {
                let request = req(internal as u64 * PAGE, user as u64 * PAGE);
                let actual = Gp10xGeometry::plan(
                    c,
                    ReservationInventory {
                        wpr: Some(&reserved),
                        other: Some(&top),
                        ..empty()
                    },
                    request,
                );
                if best.1 - best.0 < internal + user {
                    assert_eq!(actual, Err(GeometryError::NoSpace), "mask={mask:#x}");
                } else {
                    let p = actual.unwrap();
                    assert_eq!(p.user().start, best.0 as u64 * PAGE);
                    assert_eq!(p.internal().end, best.1 as u64 * PAGE);
                    assert_invariants(p, request, &reserved);
                    assert_invariants(p, request, &top);
                }
            }
        }
    }
}
