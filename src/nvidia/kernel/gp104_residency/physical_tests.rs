// SPDX-License-Identifier: MIT
//! Real Rust transfer on the registered-GPU mock. No PCI device is opened.
use super::*;
use physical::Physical;

#[path = "probe_tests.rs"]
mod probe_tests;
pub(crate) use probe_tests::with_test_probe;
pub(crate) use probe_tests::with_test_cession;

fn grants() -> Grants {
    let id = CaptureId {
        gpu_id: 0x100,
        generation: 1u64.try_into().unwrap(),
    };
    Grants {
        vram: Some(id),
        fifo: [Some(id); 7],
    }
}

const ORDER: [u32; 14] = [
    1, 0x21, 0x23, 0x2b, 0x2f, 0x3f, 0x7f, 0x3f, 0x2f, 0x2b, 0x23, 0x21, 1, 0,
];

fn configure(ignore: u32, snap: ProtectionSnapshot) {
    for (reg, value) in [
        (SCHEDULING_DISABLE, 0),
        (0xa00, 0x134a1000),
        (0x6194e8, 0x803),
        (0x610490, 0x48070088),
        (0x10a3c4, 0x10),
        (0x87100, 0x10),
    ] {
        set(reg, value);
    }
    let mut wpr: [u32; 16] = core::array::from_fn(|i| i as u32);
    wpr[2..4].copy_from_slice(&snap.wpr1);
    wpr[4..6].copy_from_slice(&snap.wpr2);
    let vpr = [snap.vpr_start_word, snap.vpr_end_word, snap.vpr_info, 3];
    // SAFETY: the serial fixture copies both fixed-size buffers immediately.
    unsafe { fixture_transfer_init(wpr.as_ptr(), vpr.as_ptr(), ignore) };
}

fn outcome(code: u32, count: usize) {
    let mut writes = [0; 14];
    // SAFETY: the fixture copies exactly fourteen words into local storage.
    assert_eq!(
        unsafe { fixture_transfer_result(writes.as_mut_ptr()) },
        code
    );
    assert_eq!(writes[..count], ORDER[..count]);
}

fn discard_synthetic_pin(storage: &mut Storage<'_, Physical>) {
    // The test runner tears down a synthetic device. A live quarantined
    // device has no unpin path after an abandoned handoff.
    drop(ManuallyDrop::into_inner(storage.held.take().unwrap()));
}

#[test]
fn each_grant_is_needed_before_the_first_register_access() {
    board(|lease, guard| {
        let mut scheduler = scheduler();
        let mut pin = None;
        let mut storage = Storage::<Physical>::adopt(lease, &mut scheduler, &mut pin).unwrap();
        let mut regions = table();
        let mut scratch = RegionTable::new();
        for i in 0..8 {
            for old in [
                None,
                Some(CaptureId {
                    gpu_id: 0x100,
                    generation: 2u64.try_into().unwrap(),
                }),
            ] {
                let mut missing = grants();
                if i == 7 {
                    missing.vram = old;
                } else {
                    missing.fifo[i] = old;
                }
                let mut input = inventory(&mut regions, &mut scratch);
                configure(0, input.registers);
                // SAFETY: synthetic grants and an exclusively held mock.
                unsafe {
                    let before = fixture_register_accesses();
                    let result: Result<(), i32> =
                        storage.with_transfer(guard, &missing, &mut input, |_| panic!());
                    assert_eq!(result, Err(-116));
                    assert_eq!(fixture_register_accesses(), before);
                }
                assert!(storage.held.is_none());
                assert_eq!(regions.regions(), table().regions());
            }
        }
    });
}

#[test]
fn partial_or_rotated_cycle_invalidates_the_receipt_even_after_recovery() {
    for case in 0..3 {
        board_with_writes(7, |lease, guard| {
            let mut scheduler = scheduler();
            let mut pin = None;
            let mut storage = Storage::<Physical>::adopt(lease, &mut scheduler, &mut pin).unwrap();
            let mut regions = table();
            let mut scratch = RegionTable::new();
            let mut input = inventory(&mut regions, &mut scratch);
            configure(0, input.registers);
            // SAFETY: the serial mock can inject a read failure or rotate
            // the cursor independently of the payload.
            let result = unsafe {
                storage.with_transfer(guard, &grants(), &mut input, |held| {
                    match case {
                        0 => fixture_mmio_fail_read(0x100cd0),
                        1 => fixture_transfer_rotate(1, 0),
                        _ => fixture_transfer_rotate(0, 1),
                    }
                    assert!(held.release_after_quiescence().is_err());
                    fixture_mmio_fail_read(u64::MAX);
                    if case == 2 {
                        fixture_transfer_rotate(0, 3);
                    } else {
                        fixture_transfer_rotate(15, 0);
                    }
                    assert!(held.release_after_quiescence().is_err());
                    Ok(())
                })
            };
            assert_eq!(result, Err(-16));
            outcome(2, 7);
            assert!(guard.gp104_residency_io().0.occupied().is_some());
            discard_synthetic_pin(&mut storage);
        });
    }
}

#[test]
fn same_owner_park_borrow_drain_resume_and_return_client_error() {
    board_with_writes(14, |lease, guard| {
        let mut scheduler = scheduler();
        let mut pin = None;
        let mut storage = Storage::<Physical>::adopt(lease, &mut scheduler, &mut pin).unwrap();
        let mut regions = table();
        let mut scratch = RegionTable::new();
        let mut input = inventory(&mut regions, &mut scratch);
        configure(0, input.registers);
        // SAFETY: exclusive test owner, synthetic empty lists and in-memory allocator.
        let result: Result<(), i32> = unsafe {
            storage.with_transfer(guard, &grants(), &mut input, |held| {
                assert!(held.bound_layout().is_some());
                outcome(0, 7);
                fixture_set_dma_pending(true);
                let busy = held.release_after_quiescence();
                fixture_set_dma_pending(false);
                assert!(busy.is_err());
                assert!(held.bound_layout().is_none());
                held.release_after_quiescence().unwrap();
                outcome(0, 7);
                Err(-5)
            })
        };
        assert_eq!(result, Err(-5));
        assert_eq!(regions.regions(), table().regions());
        assert!(guard.gp104_residency_io().0.occupied().is_none());
        assert!(storage.held.is_none());
        outcome(1, 14);
        // SAFETY: same test device, deliberately replaying a consumed transfer.
        let replay: Result<(), i32> = unsafe {
            storage.with_transfer(
                guard,
                &grants(),
                &mut inventory(&mut regions, &mut scratch),
                |_| panic!(),
            )
        };
        assert_eq!(replay, Err(-16));
    });
}

#[test]
fn ignored_write_at_every_step_keeps_the_exclusions_and_stops() {
    for step in 1..=14 {
        board_with_writes(step, |lease, guard| {
            let mut scheduler = scheduler();
            let mut pin = None;
            let mut storage = Storage::<Physical>::adopt(lease, &mut scheduler, &mut pin).unwrap();
            let mut regions = table();
            let mut scratch = RegionTable::new();
            let mut input = inventory(&mut regions, &mut scratch);
            configure(step, input.registers);
            // SAFETY: failures affect only this synthetic lease and register map.
            let result = unsafe {
                storage.with_transfer(guard, &grants(), &mut input, |held| {
                    assert!(step > 7);
                    held.release_after_quiescence().unwrap();
                    Ok(())
                })
            };
            assert_eq!(result, Err(-116), "step {step}");
            outcome(2, step as usize);
            assert_eq!(regions.regions() == table().regions(), step <= 7);
            discard_synthetic_pin(&mut storage);
        });
    }
}

#[test]
fn deny_unregistered_console_partial_inventory_changed_protection_and_live_channel() {
    for case in 0..6 {
        board(|lease, guard| {
            let mut scheduler = scheduler();
            let mut pin = None;
            let mut storage = Storage::<Physical>::adopt(lease, &mut scheduler, &mut pin).unwrap();
            let mut regions = table();
            let mut scratch = RegionTable::new();
            let mut input = inventory(&mut regions, &mut scratch);
            if case != 0 {
                let mut hw = input.registers;
                match case {
                    1 => input.owner.display_detached = Evidence::Unknown,
                    2 => input.owner.inventory_complete = Evidence::Unknown,
                    3 => hw.wpr1[0] ^= 0x10,
                    4 => set(0x800004 + 4095 * 8, 1),
                    _ => hw.vpr_info |= 0x10,
                }
                configure(0, hw);
            }
            // SAFETY: fixtures only. No consumer may run in these cases.
            let result: Result<(), i32> =
                unsafe { storage.with_transfer(guard, &grants(), &mut input, |_| panic!()) };
            assert!(result.is_err());
            assert_eq!(regions.regions(), table().regions());
            if case < 3 {
                assert!(storage.held.is_none());
                outcome(0, 0);
            } else {
                outcome(2, 0);
                discard_synthetic_pin(&mut storage);
            }
        });
    }
}

#[test]
fn abandonment_revocation_and_late_channel_never_resume() {
    for case in 0..4 {
        board_with_writes(7, |lease, guard| {
            let mut scheduler = scheduler();
            let mut pin = None;
            let mut storage = Storage::<Physical>::adopt(lease, &mut scheduler, &mut pin).unwrap();
            let mut regions = table();
            let mut scratch = RegionTable::new();
            let mut input = inventory(&mut regions, &mut scratch);
            configure(0, input.registers);
            // SAFETY: no device, concurrent actor or external caller in the test.
            let result = unsafe {
                storage.with_transfer(guard, &grants(), &mut input, |held| {
                    match case {
                        0 => return Ok(()),
                        1 => fixture_transfer_revoke(),
                        2 => set(0x800000 + 4095 * 8, 1),
                        _ => set(0x10e5fc, 0x206001d3),
                    }
                    assert!(held.release_after_quiescence().is_err());
                    Ok(())
                })
            };
            assert_eq!(result, Err(-16));
            outcome(2, 7);
            assert!(guard.gp104_residency_io().0.occupied().is_some());
            assert_ne!(regions.regions(), table().regions());
            discard_synthetic_pin(&mut storage);
        });
    }
}
