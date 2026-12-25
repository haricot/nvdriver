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
    fn unload(&mut self, _: &mut LockedGpuRegisters, secure: &mut Reservation) -> Result<(), i32> {
        assert!(secure.firmware().is_none());
        Ok(())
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
        for case in 0..=12 {
            let accepted = case == 12;
            board_unlocked(if accepted { 14 } else { 0 }, |pci, raw| {
                // SAFETY: the serial fixture owns the GPU through this callback.
                let lease = unsafe { GpuLease::acquire_pinned(raw) }.unwrap();
                let mut scheduler = scheduler();
                let mut regions = table();
                let mut scratch = RegionTable::new();
                let mut input = inventory(&mut regions, &mut scratch);
                let layout = input.stage_regions().unwrap();
                configure(0, input.registers);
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
                let result = held.exercise_reservation(&lease);
                assert_eq!(result.is_ok(), accepted, "case {case}: {result:?}");
                assert!(held.exercise_reservation(&lease).is_err());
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
