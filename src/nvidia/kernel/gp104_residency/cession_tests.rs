// SPDX-License-Identifier: MIT
// The lender in these cases owns an in-memory board, never an OS device.
use cession::{nv_rs_gp104_cede, Departing, Loan};
use core::sync::atomic::{AtomicU64, Ordering};
use regions::Source;

fn departing<'a>(
    pdev: *mut c_void,
    grants: &'a Grants,
    layout: Layout,
    generation: &'a AtomicU64,
) -> Departing<'a> {
    let id = layout.binding().id;
    let zero = Observation::Supplied {
        id,
        origin: Origin::OwnerAssertion,
        value: 0,
    };
    Departing {
        pdev,
        generation,
        grants,
        clients: zero,
        bar1: zero,
        userd: zero,
        uvm: zero,
        exports: zero,
        dma: zero,
        mappings: zero,
        span: Observation::Supplied {
            id,
            origin: Origin::OwnerAssertion,
            value: layout.grant_range(),
        },
    }
}

use nv_rs_core::{
    gpu::{gp104_acr_lifecycle::MaxqAcrReservation, gp104_vram_check::GP104_STAGE_BASE},
    rmapi::gp10x_layout::USER_GRANULE,
};

// Same bounds as the simulated resident channel. This fixture owns
// the whole interval, including the extra frames below the boot arena.
const RESIDENT: Range = Range {
    start: 0x1_fe20_0000,
    end: GP104_STAGE_BASE,
};
const OUTSIDE: [Range; 2] = [
    Range {
        start: 0,
        end: RESIDENT.start,
    },
    Range {
        start: RESIDENT.end,
        end: maxq::TOP,
    },
];

fn resident_table() -> RegionTable {
    let original = nv_rs_core::mmu::placement::gp104_initial_region(4, 0x208).unwrap();
    let mut whole = RegionTable::from_regions(&[original]).unwrap();
    for r in OUTSIDE {
        whole
            .insert(Region {
                base: r.start,
                limit: r.end - 1,
                reserved: true,
                ..Region::default()
            })
            .unwrap();
    }
    whole
}

fn resident_inventory<'a>(
    allocator: &'a mut RegionTable,
    scratch: &'a mut RegionTable,
) -> Inventory<'a> {
    let mut input = inventory(allocator, scratch);
    input.snapshot.inventory.firmware = Some(&OUTSIDE);
    input.request = GeometryRequest {
        alignment: USER_GRANULE,
        internal_bytes: RESIDENT.end - RESIDENT.start - USER_GRANULE,
        min_user_bytes: USER_GRANULE,
    };
    input
}

pub(crate) fn with_test_cession(
    operation: impl FnOnce(&mut probe::RetainedGpu<'_, '_>, Layout, *mut c_void) -> Result<(), i32>,
) -> Result<(), i32> {
    let mut result = Err(-19);
    crate::rmapi_node::with_vacant_node_for_test(|| {
        with_board(14, 0, |pci, scheduler, _, _| {
            let mut allocator = resident_table();
            let original = allocator;
            let mut scratch = RegionTable::new();
            let input = &mut resident_inventory(&mut allocator, &mut scratch);
            let layout = input.stage_regions().unwrap();
            assert_eq!(layout.grant_range(), RESIDENT);
            let mut ledger = Ledger::new();
            let rights = grants();
            let generation = AtomicU64::new(1);
            let records = Source::for_test(input);
            input.owner.inventory_complete = Evidence::Unknown;
            input.snapshot.inventory.existing_allocations = None;
            let sender = departing(pci, &rights, layout, &generation);
            let mut loan = Loan {
                ledger: &mut ledger,
                sender: &sender,
                records: &records,
                inventory: input,
                scheduler,
            };
            let mut operation = Some(operation);
            // SAFETY: the serial fixture owns this device and all records.
            unsafe {
                result = nv_rs_gp104_cede(&mut loan, &mut |held| {
                    operation.take().unwrap()(held, layout, pci)
                });
                assert_eq!(fixture_probe_opened(), 1);
                assert_eq!(nv_rs_gp104_cede(&mut loan, &mut |_| panic!()), Err(-116));
            }
            assert!(operation.is_none());
            assert!(!ledger.quarantined());
            assert_eq!(input.regions.regions(), original.regions());
            assert_eq!(input.owner.inventory_complete, Confirmed);
            records.verify(input).unwrap();
            outcome(1, 14);
        });
    });
    result
}

#[test]
fn sender_error_survives_verified_restitution() {
    assert_eq!(
        with_test_cession(|held, _, _| {
            held.release_after_quiescence().unwrap();
            Err(-61)
        }),
        Err(-61)
    );
}

#[test]
fn cession_requires_one_descriptor_for_the_full_resident_grant_before_pci() {
    let span = RESIDENT;
    let boot = span.end - MaxqAcrReservation::BOOT_BYTES;
    let whole = resident_table();

    crate::rmapi_node::with_vacant_node_for_test(|| {
        with_board(0, 0, |pci, scheduler, _, _| {
            // SAFETY: this test owns the isolated PCI fixture.
            let before = unsafe { fixture_register_accesses() };
            for block in [
                None,
                Some(span.start),
                Some(boot - USER_GRANULE),
                Some(span.end - USER_GRANULE),
            ] {
                let mut allocator = whole;
                if let Some(base) = block {
                    // Carve out one *free* frame. Aggregate inventory and
                    // the plan are unchanged, but no single row contains it.
                    allocator
                        .insert(Region {
                            base,
                            limit: base + USER_GRANULE - 1,
                            ..Region::default()
                        })
                        .unwrap();
                }
                let original = allocator;
                let mut scratch = table();
                let mut input = resident_inventory(&mut allocator, &mut scratch);
                let layout = input.check_regions().unwrap();
                assert_eq!(layout.grant_range(), span);
                let rights = grants();
                let generation = AtomicU64::new(1);
                let sender = departing(pci, &rights, layout, &generation);
                let records = Source::for_test(&input);
                let mut ledger = Ledger::new();
                let mut loan = Loan {
                    ledger: &mut ledger,
                    sender: &sender,
                    records: &records,
                    inventory: &mut input,
                    scheduler,
                };
                let result = loan.preflight();
                if block.is_some() {
                    assert_eq!(result, Err(-16));
                    assert_eq!(input.owner.inventory_complete, Evidence::Unknown);
                } else {
                    result.unwrap();
                    records.verify(&input).unwrap();
                }
                assert_eq!(*input.regions, original);
                assert_eq!(*input.scratch, table());
            }
            // SAFETY: only the serial fixture's counters are read.
            unsafe {
                assert_eq!(fixture_register_accesses(), before);
                assert_eq!(fixture_probe_opened(), 0);
            }
        });
    });
}

#[test]
fn sender_requires_each_class_before_linux_and_consumes_refusals() {
    crate::rmapi_node::with_vacant_node_for_test(|| {
        with_board(0, 0, |pci, scheduler, input, layout| {
            let rights = grants();
            let generation = AtomicU64::new(1);
            let id = input.owner.id;
            for fault in 0..14 {
                let mut records = Source::for_test(input);
                let mut sender = departing(pci, &rights, layout, &generation);
                let mut ledger = Ledger::new();
                let busy = Observation::Supplied {
                    id,
                    origin: Origin::OwnerAssertion,
                    value: 1,
                };
                match fault {
                    0 => sender.clients = busy,
                    1 => sender.bar1 = busy,
                    2 => sender.userd = busy,
                    3 => sender.uvm = busy,
                    4 => sender.exports = busy,
                    5 => sender.dma = busy,
                    6 => sender.mappings = busy,
                    7 => sender.dma = Observation::Unknown,
                    8 => {
                        sender.clients = Observation::Supplied {
                            id,
                            origin: Origin::PhysicalDiagnostic,
                            value: 0,
                        }
                    }
                    9 => sender.span = Observation::Refused,
                    10 => generation.store(2, Ordering::Release),
                    11 => records.lists[4] = Observation::Unknown,
                    12 => records.descriptors = Observation::Refused,
                    _ => {
                        if let Observation::Supplied { value, .. } = &mut sender.span {
                            value.start += 1
                        }
                    }
                }
                let mut loan = Loan {
                    ledger: &mut ledger,
                    sender: &sender,
                    records: &records,
                    inventory: input,
                    scheduler,
                };
                // SAFETY: no hardware, all fixture storage outlives each attempt.
                unsafe {
                    let before = fixture_register_accesses();
                    assert!(nv_rs_gp104_cede(&mut loan, &mut |_| panic!()).is_err());
                    generation.store(1, Ordering::Release);
                    assert_eq!(nv_rs_gp104_cede(&mut loan, &mut |_| panic!()), Err(-116));
                    assert_eq!(fixture_register_accesses(), before);
                    assert_eq!(fixture_probe_opened(), 0);
                }
                assert!(!ledger.quarantined());
                assert_eq!(input.regions.regions(), table().regions());
            }
            outcome(0, 0);
        });
    });
}

#[test]
fn sender_distinguishes_declined_missing_duplicated_and_revoked_dispatch() {
    crate::rmapi_node::with_vacant_node_for_test(|| {
        for fault in 9..=14 {
            let writes = if fault >= 12 { 14 } else { 0 };
            with_board(writes, fault, |pci, scheduler, input, layout| {
                let mut ledger = Ledger::new();
                let rights = grants();
                let generation = AtomicU64::new(1);
                let records = Source::for_test(input);
                let sender = departing(pci, &rights, layout, &generation);
                let mut loan = Loan {
                    ledger: &mut ledger,
                    sender: &sender,
                    records: &records,
                    inventory: input,
                    scheduler,
                };
                let mut invoked = false;
                // SAFETY: isolated synthetic device and simulated loss of the source.
                let rc = unsafe {
                    nv_rs_gp104_cede(&mut loan, &mut |held| {
                        assert!(!core::mem::replace(&mut invoked, true));
                        held.release_after_quiescence().unwrap();
                        if fault == 14 {
                            generation.store(2, Ordering::Release);
                        }
                        Ok(())
                    })
                };
                assert_eq!(rc, Err(if fault == 9 { -16 } else { -116 }));
                assert_eq!(invoked, fault >= 12);
                assert_eq!(ledger.quarantined(), matches!(fault, 10 | 12..=14));
                outcome(u32::from(invoked), writes as usize);
            });
        }
    });
}

#[test]
fn unretired_dma_blocks_reuse_even_after_a_clean_idle_sample() {
    crate::rmapi_node::with_vacant_node_for_test(|| {
        with_board(7, 0, |pci, scheduler, input, layout| {
            let mut ledger = Ledger::new();
            let rights = grants();
            let generation = AtomicU64::new(1);
            let records = Source::for_test(input);
            let sender = departing(pci, &rights, layout, &generation);
            let mut loan = Loan {
                ledger: &mut ledger,
                sender: &sender,
                records: &records,
                inventory: input,
                scheduler,
            };
            // SAFETY: this mock has no real pending DMA. Force the condition
            // that a lost device-side retirement handle must leave behind.
            let rc = unsafe {
                nv_rs_gp104_cede(&mut loan, &mut |held| {
                    held.quarantine_dma();
                    assert!(held.release_after_quiescence().is_err());
                    assert!(held.bound_layout().is_none());
                    Err(-16)
                })
            };
            assert_eq!(rc, Err(-16));
            assert!(ledger.quarantined());
            outcome(2, 7);
            assert_ne!(input.regions.regions(), table().regions());
            ledger.destroy_mock_device();
        });
    });
}
