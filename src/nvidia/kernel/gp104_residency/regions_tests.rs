// SPDX-License-Identifier: MIT
//! Host-only source of independently mutable serialized records.
use super::*;
use nv_rs_core::gpu::gp104_nvdec_ownership::Origin;

fn evidence<T>(id: CaptureId, value: T) -> Observation<T> {
    Observation::Supplied {
        id,
        origin: Origin::OwnerAssertion,
        value,
    }
}

fn encode(regions: &[Region]) -> Vec<u8> {
    let mut bytes = vec![0; HEADER + STRIDE * regions.len()];
    idx::put_u32(&mut bytes, 0, regions.len() as u32);
    for (r, row) in regions.iter().zip(bytes[HEADER..].chunks_exact_mut(STRIDE)) {
        idx::put_u64(row, 0, r.base);
        idx::put_u64(row, 8, r.limit);
        idx::put_u64(row, 0x10, r.reserved_bytes);
        row[0x18] = r.reserved as u8;
        idx::put_u32(row, 0x1c, r.performance);
        row[0x20] = r.compressed as u8;
        row[0x21] = r.iso as u8;
        row[0x22] = r.protected as u8;
        row[0x23] = r.internal_heap as u8;
        row[0x24] = r.lost_on_suspend as u8;
    }
    bytes
}

impl<'a> Source<'a> {
    pub(crate) fn for_test(input: &Inventory<'a>) -> Self {
        use ReservationKind::*;
        let id = input.owner.id;
        let i = input.snapshot.inventory;
        let list = |kind, ranges: Option<&'a [Range]>| match ranges {
            Some(ranges) => evidence(
                id,
                List {
                    kind,
                    count: ranges.len() as u32,
                    ranges,
                },
            ),
            None => Observation::Unknown,
        };
        Self {
            capacity: evidence(id, input.snapshot.capacity.raw()),
            descriptors: evidence(id, Descriptors::Fixture(encode(input.regions.regions()))),
            lists: [
                list(Wpr, i.wpr),
                list(Vpr, i.vpr),
                list(Firmware, i.firmware),
                list(Display, i.display),
                list(ExistingAllocations, i.existing_allocations),
                list(Other, i.other),
            ],
        }
    }
}

use super::super::{
    tests::{inventory as prepare, table},
    RegionTable,
};

#[test]
fn raw_table_and_lists_supply_missing_report_without_mutating_allocator() {
    let mut allocator = table();
    let mut scratch = RegionTable::new();
    let raw = encode(allocator.regions());
    let mut input = prepare(&mut allocator, &mut scratch);
    let mut source = Source::for_test(&input);
    source.descriptors = evidence(input.owner.id, Descriptors::Captured(&raw));
    input.owner.inventory_complete = Evidence::Unknown;
    input.snapshot.inventory = ReservationInventory {
        wpr: None,
        vpr: None,
        firmware: None,
        display: None,
        existing_allocations: None,
        other: None,
    };
    assert!(source.verify(&input).is_err());
    source.collect(&mut input).unwrap();
    assert_eq!(input.owner.inventory_complete, Evidence::Confirmed);
    assert_eq!(input.snapshot.inventory.wpr, Some([].as_slice()));
    assert_eq!(input.snapshot.inventory.display.unwrap().len(), 3);
    assert_eq!(input.regions, &table());
    assert_eq!(input.scratch, &RegionTable::new());
    source.verify(&input).unwrap();
    input.snapshot.inventory.other = None;
    assert!(source.verify(&input).is_err());
    assert!(input.snapshot.inventory.other.is_none());
}

#[test]
fn all_six_lists_require_their_own_owner_and_exact_count() {
    for index in 0..6 {
        for failure in 0..7 {
            let mut allocator = table();
            let mut scratch = RegionTable::new();
            let mut input = prepare(&mut allocator, &mut scratch);
            let mut source = Source::for_test(&input);
            let list = &mut source.lists[index];
            let Observation::Supplied { id, origin, value } = list else {
                panic!()
            };
            match failure {
                0 => *list = Observation::Unknown,
                1 => *list = Observation::Refused,
                2 => *origin = Origin::PhysicalDiagnostic,
                3 => *origin = Origin::Synthetic,
                4 => id.generation = 2.try_into().unwrap(),
                5 => value.count += 1,
                _ => source.lists.swap(index, (index + 1) % 6),
            }
            assert!(source.collect(&mut input).is_err(), "{index} {failure}");
            assert_eq!(input.owner.inventory_complete, Evidence::Unknown);
            assert!(input.stage_regions().is_err());
            assert_eq!(input.regions, &table());
            assert_eq!(input.scratch, &RegionTable::new());
        }
    }
}

#[test]
fn capacity_labels_and_explicit_refusals_cannot_be_promoted() {
    for failure in 0..9 {
        let mut allocator = table();
        let mut scratch = RegionTable::new();
        let mut input = prepare(&mut allocator, &mut scratch);
        let mut source = Source::for_test(&input);
        let id = input.owner.id;
        match failure {
            0 => source.capacity = Observation::Unknown,
            1 => source.descriptors = Observation::Refused,
            2 => {
                let Observation::Supplied { id, .. } = &mut source.descriptors else {
                    panic!()
                };
                id.gpu_id += 1;
            }
            // Same decoded capacity, different original register word.
            3 => source.capacity = evidence(id, input.snapshot.capacity.raw() ^ (1 << 20)),
            4 => input.owner.inventory_complete = Evidence::Refused,
            5 => input.owner.memory_initialized = Evidence::Unknown,
            6 => input.protections.vpr = None,
            7 => {
                input.snapshot.wpr1 = nv_rs_core::mmu::gp10x_reservations::Wpr1Observation::Unknown
            }
            _ => input.snapshot.inventory.firmware = Some(&[]),
        }
        assert!(source.collect(&mut input).is_err());
        assert_ne!(input.owner.inventory_complete, Evidence::Confirmed);
        if failure == 4 {
            assert_eq!(input.owner.inventory_complete, Evidence::Refused);
        }
        assert!(source.verify(&input).is_err());
    }
}

#[test]
fn every_region_byte_is_compared_except_c_padding() {
    let table = table();
    let rows = table.regions();
    let mut bytes = encode(rows);
    for end in 0..bytes.len() {
        assert!(compare_descriptors(&bytes[..end], rows).is_err());
    }
    for i in 0..bytes.len() {
        let padding = if i < HEADER {
            i >= 4
        } else {
            matches!((i - HEADER) % STRIDE, 0x19..=0x1b | 0x25..=0x27)
        };
        bytes[i] ^= 0x80;
        assert_eq!(compare_descriptors(&bytes, rows).is_ok(), padding, "{i}");
        bytes[i] ^= 0x80;
    }
    bytes.push(0);
    assert!(compare_descriptors(&bytes, rows).is_err());
    for n in [0, 1, MAX_REGIONS, MAX_REGIONS + 1] {
        let rows = vec![Region::default(); n];
        assert_eq!(
            compare_descriptors(&encode(&rows), &rows).is_ok(),
            (1..=MAX_REGIONS).contains(&n)
        );
    }
}

#[test]
fn matching_raw_table_alone_cannot_cover_a_gap_or_hide_an_allocation() {
    for failure in 0..8 {
        let mut rows = table().regions().to_vec();
        let mut scratch = RegionTable::new();
        match failure {
            0 => rows[0].base = 1,
            1 => rows[0].limit -= 1,
            2 => rows[1].base -= 1,
            3 => rows[1].reserved_bytes = 1,
            4 => rows[2].limit -= 1,
            5 => rows[2].reserved = false,
            6 => rows[1].internal_heap = true,
            _ => {
                // Add an unexplained claim outside the original reservation.
                rows[1].limit -= 1;
                rows[2].base -= 1;
            }
        }
        let mut allocator = RegionTable::from_regions(&rows).unwrap();
        let mut input = prepare(&mut allocator, &mut scratch);
        let source = Source::for_test(&input);
        assert!(source.collect(&mut input).is_err(), "{failure}");
        assert_eq!(input.owner.inventory_complete, Evidence::Unknown);
        assert_eq!(input.regions.regions(), &rows);
    }
}

#[test]
fn retirement_requires_unchanged_descriptor_attributes_and_unmodified_claims() {
    let mut allocator = table();
    let mut scratch = RegionTable::new();
    let mut input = prepare(&mut allocator, &mut scratch);
    let source = Source::for_test(&input);
    source.collect(&mut input).unwrap();
    input.stage_regions().unwrap();
    input.regions.exchange_regions(input.scratch);
    assert!(source.verify(&input).is_err());
    input.regions.exchange_regions(input.scratch);
    source.verify(&input).unwrap();
    let mut outside = input.regions.regions()[2];
    outside.performance ^= 1;
    input.regions.insert(outside).unwrap();
    assert!(input.check_regions().is_ok());
    assert_eq!(source.verify(&input), Err(-116));
    *input.regions = table();
    input.snapshot.inventory.other = Some(&[]);
    assert_eq!(source.verify(&input), Err(-116));
}

#[test]
fn aggregate_coverage_never_hides_a_missing_display_or_fwsec_exclusion() {
    use nv_rs_core::mmu::gp10x_reservations::{maxq, VGA_GUARD_BYTES};
    for failure in 0..3 {
        let mut allocator = table();
        let mut scratch = RegionTable::new();
        let high = Range {
            start: allocator.regions()[2].base,
            end: maxq::TOP,
        };
        let firmware = [
            Range {
                start: 0,
                end: VGA_GUARD_BYTES,
            },
            high,
        ];
        let other = [
            Range {
                start: VGA_GUARD_BYTES,
                end: maxq::WORK.end,
            },
            Range {
                start: high.start,
                end: 0x1_fd30_0000 - u64::from(failure == 2),
            },
        ];
        let mut input = prepare(&mut allocator, &mut scratch);
        input.snapshot.inventory.firmware = Some(&firmware);
        input.snapshot.inventory.other = Some(&other);
        if failure == 1 {
            input.snapshot.inventory.display = Some(&[maxq::SCREEN]);
        }
        let source = Source::for_test(&input);
        // The global claims and free interval are identical in all three cases.
        assert!(input.check_regions().is_ok());
        if failure == 0 {
            source.collect(&mut input).unwrap();
            source.verify(&input).unwrap();
        } else {
            assert_eq!(source.collect(&mut input), Err(-16));
            assert_eq!(input.owner.inventory_complete, Evidence::Unknown);
            assert_eq!(input.scratch, &RegionTable::new());
        }
    }
}
