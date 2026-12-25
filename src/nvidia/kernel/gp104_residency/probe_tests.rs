// SPDX-License-Identifier: MIT
//! Host-only delivery from the PCI probe through the physical transfer.
use super::*;
use probe::{Handover, Ledger};

include!("cession_tests.rs");
#[path = "runtime_tests.rs"]
mod runtime_tests;

unsafe extern "C" {
    fn fixture_probe_gpu(gpu: *mut c_void, fault: u32);
    fn fixture_probe_opened() -> u32;
}

fn offer<'a, 'b>(
    pdev: *mut c_void,
    scheduler: &'a mut fifo::Storage,
    inventory: &'a mut Inventory<'b>,
    grants: &'a Grants,
    layout: Layout,
) -> Handover<'a, 'b> {
    let empty = Observation::Supplied {
        id: inventory.owner.id,
        origin: Origin::OwnerAssertion,
        value: 0,
    };
    Handover {
        pdev,
        clients: empty,
        mappings: empty,
        grants,
        range: layout.grant_range(),
        scheduler,
        inventory,
    }
}

fn with_board(
    writes: u32,
    fault: u32,
    check: impl FnOnce(*mut c_void, &mut fifo::Storage, &mut Inventory<'_>, Layout),
) {
    board_unlocked(writes, |pci, gpu| {
        let mut scheduler = scheduler();
        let mut regions = table();
        let mut scratch = RegionTable::new();
        let mut input = inventory(&mut regions, &mut scratch);
        let layout = input.stage_regions().unwrap();
        configure(0, input.registers);
        // SAFETY: the serial fixture owns the synthetic device through check.
        unsafe { fixture_probe_gpu(gpu.cast(), fault) };
        check(pci, &mut scheduler, &mut input, layout);
    });
}

pub(crate) fn with_test_probe(
    operation: impl FnOnce(&mut probe::RetainedGpu<'_, '_>, Layout, *mut c_void) -> Result<(), i32>,
) -> Result<(), i32> {
    let mut result = Err(-19);
    crate::rmapi_node::with_vacant_node_for_test(|| {
        with_board(14, 0, |pci, scheduler, input, layout| {
            let mut ledger = Ledger::new();
            // SAFETY: this test is the sole owner until synchronous retirement.
            unsafe {
                result = probe::run(
                    &mut ledger,
                    offer(pci, scheduler, input, &grants(), layout),
                    |held| operation(held, layout, pci),
                );
                assert!(!ledger.quarantined());
                assert_eq!(fixture_probe_opened(), 1);
            }
            outcome(1, 14);
            assert_eq!(input.regions.regions(), table().regions());
        });
    });
    result
}

#[test]
fn operation_error_after_verified_retirement_is_preserved() {
    assert_eq!(
        with_test_probe(|held, _, _| {
            assert!(held.bound_layout().is_some());
            held.release_after_quiescence().unwrap();
            Err(-5)
        }),
        Err(-5)
    );
}

#[test]
fn incomplete_cession_never_opens_pci_even_with_a_vacant_local_node() {
    crate::rmapi_node::with_vacant_node_for_test(|| {
        with_board(0, 0, |pci, scheduler, input, layout| {
            for case in 0..15 {
                let mut ledger = Ledger::new();
                let mut rights = grants();
                if case < 7 {
                    rights.fifo[case] = None;
                }
                let mut request = offer(pci, scheduler, input, &rights, layout);
                let id = request.inventory.owner.id;
                match case {
                    0..=6 => {}
                    7 => request.clients = Observation::Unknown,
                    8 => request.mappings = Observation::Refused,
                    9 => {
                        request.clients = Observation::Supplied {
                            id,
                            origin: Origin::OwnerAssertion,
                            value: 1,
                        }
                    }
                    10 => {
                        request.mappings = Observation::Supplied {
                            id,
                            origin: Origin::PhysicalDiagnostic,
                            value: 0,
                        }
                    }
                    11 => {
                        request.clients = Observation::Supplied {
                            id: CaptureId {
                                generation: 2u64.try_into().unwrap(),
                                ..id
                            },
                            origin: Origin::OwnerAssertion,
                            value: 0,
                        }
                    }
                    12 => request.range.end -= 1,
                    13 => request.inventory.owner.display_detached = Evidence::Unknown,
                    _ => {
                        request.inventory.owner.display_detached = Confirmed;
                        request.inventory.snapshot.inventory.existing_allocations = None;
                    }
                }
                // SAFETY: all evidence is synthetic and the fixture is exclusive.
                unsafe {
                    assert!(probe::run(&mut ledger, request, |_| panic!()).is_err());
                    assert_eq!(fixture_probe_opened(), 0);
                }
                assert!(!ledger.quarantined());
            }
            outcome(0, 0);
            assert_eq!(input.regions.regions(), table().regions());
        });
    });
}

#[test]
fn wrong_device_missing_duplicate_or_reordered_callbacks_cannot_admit_a_client() {
    crate::rmapi_node::with_vacant_node_for_test(|| {
        for fault in 1..=7 {
            with_board(0, fault, |pci, scheduler, input, layout| {
                let mut ledger = Ledger::new();
                // SAFETY: only the synthetic C callback order and tokens vary.
                unsafe {
                    let rights = grants();
                    let request = offer(pci, scheduler, input, &rights, layout);
                    assert!(probe::run(&mut ledger, request, |_| panic!()).is_err());
                    assert_eq!(fixture_probe_opened(), u32::from(fault >= 6));
                }
                assert_eq!(ledger.quarantined(), matches!(fault, 2 | 5 | 7));
                outcome(0, 0);
            });
        }
    });
}

#[test]
fn consumed_generation_and_teardown_failure_survive_new_gpu_storage() {
    crate::rmapi_node::with_vacant_node_for_test(|| {
        for fault in [0, 8] {
            let mut ledger = Ledger::new();
            for replay in [false, true] {
                with_board(
                    if replay { 0 } else { 14 },
                    fault,
                    |pci, scheduler, input, layout| {
                        // SAFETY: fresh fixture, same allocator ledger and capture ID.
                        unsafe {
                            let rights = grants();
                            let request = offer(pci, scheduler, input, &rights, layout);
                            let result = probe::run(&mut ledger, request, |held| {
                                assert!(!replay);
                                held.release_after_quiescence().unwrap();
                                Ok(())
                            });
                            assert_eq!(fixture_probe_opened(), u32::from(!replay));
                            assert_eq!(
                                result,
                                match (fault, replay) {
                                    (0, false) => Ok(()),
                                    (8, true) => Err(-16),
                                    _ => Err(-116),
                                }
                            );
                        }
                        assert_eq!(ledger.quarantined(), fault == 8);
                        assert_eq!(input.regions.regions(), table().regions());
                    },
                );
            }
        }
    });
}

#[test]
fn no_release_keeps_gpu_and_regions_pinned_beyond_the_probe() {
    crate::rmapi_node::with_vacant_node_for_test(|| {
        with_board(7, 0, |pci, scheduler, input, layout| {
            let mut ledger = Ledger::new();
            // SAFETY: only synthetic pins survive the callback.
            unsafe {
                let pins = fixture_module_pins();
                let rights = grants();
                let request = offer(pci, scheduler, input, &rights, layout);
                assert_eq!(probe::run(&mut ledger, request, |_| Ok(())), Err(-16));
                assert_eq!(fixture_module_pins(), pins + 1);
            }
            assert!(ledger.quarantined());
            outcome(2, 7);
            assert_ne!(input.regions.regions(), table().regions());
            ledger.destroy_mock_device();
        });
    });
}
