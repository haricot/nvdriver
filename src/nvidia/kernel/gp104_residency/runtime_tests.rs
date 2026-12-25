// SPDX-License-Identifier: MIT
//! Host-only test of the registered GPU transfer, stopping before ACR.
use super::*;
use nv_rs_core::gpu::{gp10x_activation::Binding, gp10x_fecs::Discovery};
use runtime::{FirmwareOwner, Runtime};

struct NoLaunch(bool);

// SAFETY: no hardware, firmware or actual grant can reach this fixture.
// It refuses discovery and panics if asked to launch either engine.
unsafe impl FirmwareOwner for NoLaunch {
    fn preflight(&self, _: Binding) -> Result<(), i32> {
        if self.0 {
            Ok(())
        } else {
            Err(-95)
        }
    }
    fn modes(&mut self, _: &mut LockedGpuRegisters) -> Result<SignatureModes, i32> {
        Ok(SignatureModes {
            sec2_debug: false,
            pmu_debug: false,
        })
    }
    fn publish_and_reset(
        &mut self,
        _: &mut LockedGpuRegisters,
        _: u64,
    ) -> Result<Sec2Preparation, i32> {
        panic!("no firmware in this test")
    }
    fn start_graphics(
        &mut self,
        _: &mut LockedGpuRegisters,
        _: &Reservation,
        _: Binding,
    ) -> Result<(), i32> {
        panic!("no graphics launch in this test")
    }
    fn discovery(&self) -> Result<&Discovery, i32> {
        Err(-95)
    }
    fn unload(
        &mut self,
        _: &mut LockedGpuRegisters,
        secure: &mut Reservation,
    ) -> Result<Option<nv_rs_core::gpu::gp104_fecs_lifecycle::retained::PmuRelease>, i32> {
        assert!(secure.firmware().is_none());
        Ok(None)
    }
}

#[test]
fn runtime_rejects_missing_owner_without_display_or_master_changes() {
    with_board(0, 0, |pci, _, _, _| {
        // SAFETY: the serial test device is pinned, with no pending issuer.
        unsafe {
            assert_eq!(runtime::nv_rs_gp104_runtime_admit(pci, pci), -95);
            assert_eq!(fixture_probe_opened(), 0);
        }
    });
}

#[test]
fn runtime_checks_each_grant_and_recovery_before_handoff_then_parks_once() {
    crate::rmapi_node::with_vacant_node_for_test(|| {
        for case in 0..=15 {
            let accepted = case == 12;
            let writes = match case {
                12 => 14,
                13..=15 => 7,
                _ => 0,
            };
            board_unlocked(writes, |pci, raw| {
                // SAFETY: the serial fixture owns the GPU through this callback.
                let lease = unsafe { GpuLease::acquire_pinned(raw) }.unwrap();
                let mut scheduler = scheduler();
                let mut regions = table();
                let mut scratch = RegionTable::new();
                let mut input = inventory(&mut regions, &mut scratch);
                let layout = input.stage_regions().unwrap();
                configure(0, input.registers);
                set(0x10a100, 0x20);
                let mut ledger = Ledger::new();
                let mut rights = grants();
                let generation = AtomicU64::new(1);
                match case {
                    0..=6 => rights.fifo[case] = None,
                    7 => rights.vram = None,
                    8 => generation.store(2, Ordering::Release),
                    9 => input.owner.display_detached = Evidence::Unknown,
                    _ => {}
                }
                let mut records = Source::for_test(&input);
                if case == 10 {
                    records.lists[2] = Observation::Unknown;
                }
                let sender = departing(pci, &rights, layout, &generation);
                let loan = Loan {
                    ledger: &mut ledger,
                    sender: &sender,
                    records: &records,
                    inventory: &mut input,
                    scheduler: &mut scheduler,
                };
                let mut firmware = NoLaunch(case != 11);
                let mut held = Runtime::new(loan, &mut firmware);
                let mut step = 0;
                let result = held.exercise_reservation(
                    &lease,
                    || match case {
                        // Synthetic register changes after parking. No final
                        // sample was recorded by the gOstfP1b module.
                        13 => set(0x10a100, 0x10),
                        14 => set(0x87100, 0x50),
                        // XfMMfQy8 without the firmware owner's receipt.
                        15 => {
                            set(0x10a100, 0x10);
                            set(0x10a10c, 1);
                        }
                        _ => {}
                    },
                    &mut step,
                );
                assert_eq!(result.is_ok(), accepted, "case {case}: {result:?}");
                if case >= 13 {
                    assert_eq!(result, Err(-116));
                    assert_eq!(step, 7);
                    assert!(ledger.quarantined());
                    outcome(2, 7);
                    return;
                }
                assert_eq!(step, if accepted { 13 } else { 0 });
                assert!(held.exercise_reservation(&lease, || {}, &mut step).is_err());
                // SAFETY: read the serial mock's handoff counter only.
                assert_eq!(unsafe { fixture_probe_opened() }, u32::from(accepted));
                assert!(!ledger.quarantined());
                assert_eq!(input.regions.regions(), table().regions());
                if accepted {
                    outcome(1, 14);
                }
            });
        }
    });
}

#[test]
fn runtime_initial_samples_before_display_then_again_under_the_drained_lease() {
    crate::rmapi_node::with_vacant_node_for_test(|| {
        for case in 0..=24 {
            let accepted = matches!(case, 20 | 22);
            board_unlocked(if accepted { 14 } else { 0 }, |_, raw| {
                // SAFETY: no physical PCI device and only this test has access.
                let lease = unsafe { GpuLease::acquire_pinned(raw) }.unwrap();
                let mut snap = snap_after_scrub();
                snap.vpr_info |= 0x10;
                snap.wpr2 = [0x001d_3004, 0x01ef_fe05];
                set(0x10e5fc, 0x2060_01d3);
                set(0x12006c, 4);
                match case {
                    0 => set(0x2240c, 0),
                    1 => set(0x12006c, 0),
                    2 => set(0x100ce0, 0x207),
                    3 => set(0x619f04, 0x1fffe09),
                    4 => snap.vpr_info &= !0x10,
                    5 => snap.wpr1[0] = 2,
                    6 => snap.wpr2[0] = 4,
                    7 => set(0x10e5f4, 0x1e1c),
                    8 => snap.vpr_end_word = 0x01fe_f001,
                    21 => set(0x100ce0, 0x109),
                    _ => {}
                }
                configure(0, snap);
                let result = runtime::initial::exercise_initial(
                    &lease,
                    &mut scheduler(),
                    &mut NoLaunch(true),
                    || match case {
                        9 => set(0x12006c, 5),
                        10 => set(0x10e5fc, 0x6860_01d3),
                        // SAFETY: synthetic selector and task transitions.
                        11 => unsafe { fixture_transfer_rotate(1, 0) },
                        12 => unsafe { fixture_transfer_revoke() },
                        _ => {}
                    },
                    || {
                        assert!(case >= 13);
                        let mut updated = snap_after_scrub();
                        use nv_rs_core::fifo::load::gp104::window::{
                            InitialScrubReport, ScrubTrialReport,
                        };
                        let mut vpr = [
                            updated.vpr_start_word,
                            updated.vpr_end_word,
                            updated.vpr_info,
                        ];
                        let mut result = ScrubTrialReport {
                            halted_cleanly: true,
                            mailbox0: 0,
                            vpr_locked_after: false,
                            wpr2_active_after: false,
                            pmc_restored: true,
                            quarantined: false,
                            fwsec_before: [0x1e00, 0x2060_01d3],
                            fwsec_after: [0x1e00, 0x6860_01d3],
                        };
                        match case {
                            13 => result.pmc_restored = false,
                            14 => result.quarantined = true,
                            15 => result.fwsec_before[1] = 0x6860_01d3,
                            16 => updated.vpr_info |= 0x10,
                            17 => updated.wpr2 = snap.wpr2,
                            18 => updated.wpr1[0] = 2,
                            19 => result.mailbox0 = 1,
                            22 | 23 => {
                                // Keep the entire old video range reserved, even when
                                // the firmware invalidates both live bounds.
                                updated.vpr_start_word = 0x00ff_0000;
                                updated.vpr_end_word = 1;
                                if case == 22 {
                                    vpr = [0x00ff_0000, 1, 0x2a];
                                }
                            }
                            24 => vpr[2] ^= 0x20,
                            _ => {}
                        }
                        configure(0, updated);
                        set(0x10e5fc, result.fwsec_after[1]);
                        Ok(InitialScrubReport { scrub: result, vpr })
                    },
                );
                assert_eq!(result.is_ok(), accepted, "case {case}: {result:?}");
                // SAFETY: read the serial mock's handoff counter only.
                assert_eq!(
                    unsafe { fixture_probe_opened() },
                    u32::from((9..=20).contains(&case) || case >= 22),
                    "case {case}"
                );
                if accepted {
                    outcome(1, 14);
                }
            });
        }
    });
}
