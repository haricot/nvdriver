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
    fn preflight_transfer(&self, layout: &Layout) -> Result<(), i32> {
        self.preflight(layout.binding())?;
        firmware::MaxqFirmware::init(&mut MaybeUninit::uninit()).preflight_transfer(layout)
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
    fn gr_firmware(&mut self) -> &mut nv_rs_core::gpu::gp104_fecs_lifecycle::retained::Firmware {
        panic!("no physical GR")
    }
    fn live_attrib_bytes(&self) -> Option<u32> {
        None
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
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum SampleDrift {
        Ltc,
        Posted,
        Capacity,
        FwSec,
        Wpr,
        Vpr,
        Scanout,
        Unreadable,
        InterruptedVpr,
        InvalidCursor,
        Generation,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum TransferCase {
        Fifo(usize),
        Vram,
        Display,
        FirmwareList,
        NoRecovery,
        Before(SampleDrift),
        After(SampleDrift),
        RotateWpr,
        RotateVpr,
        Revoked,
        Success,
        RetireGeneration,
        Pmu,
        Sec2,
        PmuDma,
    }
    use TransferCase::*;
    // Repeat the same discrepancies on either side of the PCI handoff.
    // Only the second set must retain the lease in quarantine.
    let samples = [
        SampleDrift::Ltc,
        SampleDrift::Posted,
        SampleDrift::Capacity,
        SampleDrift::FwSec,
        SampleDrift::Wpr,
        SampleDrift::Vpr,
        SampleDrift::Scanout,
        SampleDrift::Unreadable,
        SampleDrift::InterruptedVpr,
        SampleDrift::InvalidCursor,
        SampleDrift::Generation,
    ];
    let cases = (0..7)
        .map(Fifo)
        .chain([
            Vram,
            Display,
            FirmwareList,
            NoRecovery,
            RotateWpr,
            RotateVpr,
            Revoked,
            Success,
            RetireGeneration,
            Pmu,
            Sec2,
            PmuDma,
        ])
        .chain(samples.into_iter().flat_map(|x| [Before(x), After(x)]));
    crate::rmapi_node::with_vacant_node_for_test(|| {
        for case in cases {
            let (opened, writes, expected_step) = match case {
                Success => (1, 14, 13),
                RetireGeneration => (1, 7, 3),
                Pmu | Sec2 | PmuDma => (1, 7, 7),
                After(_) | RotateWpr | RotateVpr | Revoked => (1, 0, 0),
                _ => (0, 0, 0),
            };
            board_unlocked(writes, |pci, raw| {
                // SAFETY: the serial fixture owns the GPU through this callback.
                let lease = unsafe { GpuLease::acquire_pinned(raw) }.unwrap();
                let mut scheduler = scheduler();
                let mut regions = resident_table();
                let original = regions;
                let mut scratch = RegionTable::new();
                let mut input = resident_inventory(&mut regions, &mut scratch);
                let layout = input.stage_regions().unwrap();
                assert_eq!(layout.grant_range(), RESIDENT);
                assert_eq!(RESIDENT.end - RESIDENT.start, 13 << 20);
                configure(0, input.registers);
                set(0x12006c, 4);
                set(0x10a100, 0x20);
                let mut ledger = Ledger::new();
                let mut rights = grants();
                let generation = AtomicU64::new(1);
                let disturb = |change| match change {
                    SampleDrift::Ltc => set(0x12006c, 5),
                    SampleDrift::Posted => set(0x2240c, 0),
                    SampleDrift::Capacity => set(0x100ce0, 0x109),
                    // Same decoded FwSec extent, different raw base word.
                    SampleDrift::FwSec => set(0x10e5fc, 0x2060_01d3),
                    SampleDrift::Wpr | SampleDrift::Vpr => {
                        let mut snap = snap_after_scrub();
                        if change == SampleDrift::Wpr {
                            snap.wpr1[0] = 0x00ff_fe02;
                        } else {
                            snap.vpr_info |= 0x10;
                        }
                        configure(0, snap);
                    }
                    SampleDrift::Scanout => set(0x619f04, 0x1fffe09),
                    // SAFETY: inject a BAR0 read failure on the synthetic device.
                    SampleDrift::Unreadable => unsafe { fixture_mmio_fail_read(0x100cd4) },
                    // SAFETY: WPR has advanced on this mock when the VPR read fails.
                    SampleDrift::InterruptedVpr => unsafe { fixture_mmio_fail_read(0x100cd0) },
                    // SAFETY: only the serial PCI fixture's WPR position changes.
                    SampleDrift::InvalidCursor => unsafe { fixture_transfer_rotate(6, 0) },
                    SampleDrift::Generation => generation.store(2, Ordering::Release),
                };
                match case {
                    Fifo(i) => rights.fifo[i] = None,
                    Vram => rights.vram = None,
                    Before(change) => disturb(change),
                    Display => input.owner.display_detached = Evidence::Unknown,
                    _ => {}
                }
                let mut records = Source::for_test(&input);
                if case == FirmwareList {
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
                let mut firmware = NoLaunch(case != NoRecovery);
                let mut held = Runtime::new(loan, &mut firmware);
                let mut step = 0;
                let result = held.exercise_transfer(
                    &lease,
                    || {
                        assert_eq!(opened, 1, "{case:?}");
                        // SAFETY: this test is the only user of the mock BAR.
                        assert_eq!(unsafe { fixture_mmio_writes() }, 0, "{case:?}");
                        match case {
                            After(change) => disturb(change),
                            // SAFETY: only the serial mock's PCI state changes.
                            RotateWpr => unsafe { fixture_transfer_rotate(1, 0) },
                            RotateVpr => unsafe { fixture_transfer_rotate(0, 1) },
                            Revoked => unsafe { fixture_transfer_revoke() },
                            _ => {}
                        }
                    },
                    || match case {
                        RetireGeneration => disturb(SampleDrift::Generation),
                        // Synthetic register changes after parking. No final
                        // sample was recorded by the gOstfP1b module.
                        Pmu => set(0x10a100, 0x10),
                        Sec2 => set(0x87100, 0x50),
                        // XfMMfQy8 without the firmware owner's receipt.
                        PmuDma => {
                            set(0x10a100, 0x10);
                            set(0x10a10c, 1);
                        }
                        _ => {}
                    },
                    &mut step,
                );
                assert_eq!(result.is_ok(), case == Success, "{case:?}: {result:?}");
                assert_eq!(step, expected_step, "{case:?}");
                if case == NoRecovery {
                    assert_eq!(result, Err(-95));
                }
                if writes == 7 {
                    assert_eq!(result, Err(-116), "{case:?}");
                }
                if opened == 0 || case == Success {
                    assert!(held.exercise_reservation(&lease, || {}, &mut step).is_err());
                }
                // SAFETY: read the serial mock's handoff counter only.
                assert_eq!(unsafe { fixture_probe_opened() }, opened, "{case:?}");
                let incomplete_cycle = matches!(
                    case,
                    Before(
                        SampleDrift::Unreadable
                            | SampleDrift::InterruptedVpr
                            | SampleDrift::InvalidCursor
                    )
                );
                assert_eq!(
                    ledger.quarantined(),
                    incomplete_cycle || (opened == 1 && case != Success),
                    "{case:?}"
                );
                if writes == 7 {
                    assert!(input.regions.regions().iter().all(|r| r.reserved));
                } else {
                    assert_eq!(input.regions.regions(), original.regions(), "{case:?}");
                }
                outcome(
                    if opened == 1 && ledger.quarantined() {
                        2
                    } else {
                        opened
                    },
                    writes as usize,
                );
            });
        }
    });
}

#[test]
fn runtime_initial_samples_before_display_then_again_under_the_drained_lease() {
    use nv_rs_core::fifo::load::gp104::window::InitialArena::{ClientGroup, ContextPrefix, Control, ReserveCompute};
    crate::rmapi_node::with_vacant_node_for_test(|| {
        for (arena, case) in [Control, ReserveCompute, ContextPrefix, ClientGroup]
            .into_iter()
            .flat_map(|a| (0..=33).map(move |c| (a, c)))
        {
            // 0x1e10 puts the last MiB of FwSec inside the extension. An
            // adjacent FwSec limit also leaves no space for the withheld gap.
            let size = match case {
                27 => 0x1e10,
                28 => 0x1e0f,
                29 => 0x1e0e,
                30 => 0x1e14,
                31 => 0x1e06,
                32 => 0x1e07,
                33 => 0x1e08,
                _ => 0x1e00,
            };
            let accepted = matches!(case, 20 | 22) || (case == 31 && arena != ClientGroup)
                || (arena == Control && matches!(case, 27 | 28))
                || (matches!(arena, Control | ReserveCompute) && matches!(case, 29 | 32 | 33));
            board_unlocked(if accepted { 14 } else { 0 }, |_, raw| {
                // SAFETY: no physical PCI device and only this test has access.
                let lease = unsafe { GpuLease::acquire_pinned(raw) }.unwrap();
                let mut snap = snap_after_scrub();
                snap.vpr_info |= 0x10;
                snap.wpr2 = [0x001d_3004, 0x01ef_fe05];
                set(0x10e5fc, 0x2060_01d3);
                set(0x10e5f4, size);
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
                    arena,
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
                    |selected| {
                        assert!(case >= 13);
                        assert_eq!(selected, arena);
                        let mut reserved = selected.span();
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
                            fwsec_before: [size, 0x2060_01d3],
                            fwsec_after: [size, 0x6860_01d3],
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
                            25 => {
                                reserved = if selected == Control {
                                    ReserveCompute.span()
                                } else {
                                    Control.span()
                                }
                            }
                            26 => reserved.end -= 4096,
                            _ => {}
                        }
                        configure(0, updated);
                        set(0x10e5fc, result.fwsec_after[1]);
                        Ok(InitialScrubReport {
                            scrub: result,
                            vpr,
                            reserved,
                        })
                    },
                );
                assert_eq!(
                    result.is_ok(),
                    accepted,
                    "{arena:?} case {case}: {result:?}"
                );
                if matches!(case, 25 | 26) {
                    assert_eq!(result, Err(-116));
                }
                // SAFETY: read the serial mock's handoff counter only.
                assert_eq!(
                    unsafe { fixture_probe_opened() },
                    u32::from(matches!(case,9..=20|22..=26) || accepted),
                    "case {case}"
                );
                if accepted {
                    outcome(1, 14);
                }
            });
        }
    });
}
