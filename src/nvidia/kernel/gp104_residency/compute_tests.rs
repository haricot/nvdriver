// SPDX-License-Identifier: MIT
// Host-only GPU reference, region table and register-map tests.
use super::*;
use crate::gpu::{self, ProbeInfo};
use core::{cell::Cell, ffi::c_void, mem::MaybeUninit};
use nv_rs_core::{
    fifo::load::SCHEDULING_DISABLE,
    gpu::{gp104_compute::Grants, gp104_nvdec_ownership::Origin},
    mmu::{
        gp10x_geometry::ReservationInventory,
        gp10x_reservations::{
            maxq, CaptureId,
            Evidence::{self, Confirmed},
            Wpr1Observation,
        },
        gp10x_vram::Gp10xCapacity,
        vram::Range,
    },
};
use std::rc::Rc;

include!("../../tests/gp104/fifo_fixture.rs");
include!("../../tests/gp104/fecs_fixture.rs");

// The private devinit unit fixture cannot supply a registered PCI identity
// before taking its first lease. Use the same host C map with our own probe.
unsafe extern "C" {
    fn fixture_pci_create() -> *mut c_void;
    fn fixture_pci_close(pci: *mut c_void) -> i32;
    fn fixture_mmio_enable();
    fn fixture_mmio_disable();
    fn fixture_mmio_set(offset: u64, value: u32);
    fn fixture_mmio_writes() -> u32;
    fn fixture_register_accesses() -> u32;
    fn fixture_module_pins() -> u32;
    fn fixture_transfer_init(wpr: *const u32, vpr: *const u32, ignore: u32);
    fn fixture_transfer_revoke();
    fn fixture_transfer_rotate(wpr: u32, vpr: u32);
    fn fixture_mmio_fail_read(offset: u64);
    fn fixture_transfer_result(out: *mut u32) -> u32;
    fn fixture_set_dma_pending(pending: bool);
}

fn set(reg: u32, value: u32) {
    // SAFETY: test_kernel_unit runs with a single, isolated mock PCI device.
    unsafe { fixture_mmio_set(u64::from(reg), value) }
}

fn board(f: impl FnOnce(&GpuLease, &mut LockedGpuRegisters)) {
    board_with_writes(0, f)
}

fn board_with_writes(expected: u32, f: impl FnOnce(&GpuLease, &mut LockedGpuRegisters)) {
    board_unlocked(expected, |_, raw| {
        // SAFETY: the serial fixture owns the GPU through this callback.
        let lease = unsafe { GpuLease::acquire_pinned(raw) }.unwrap();
        let mut guard = unsafe { lease.lock_register_io() }.unwrap();
        f(&lease, &mut guard);
    });
}

fn board_unlocked(expected: u32, f: impl FnOnce(*mut c_void, *mut gpu::KernelGpu)) {
    unsafe extern "C" fn lock(_: *mut c_void) -> i32 {
        0
    }
    unsafe extern "C" fn unlock(_: *mut c_void) {}
    unsafe extern "C" fn retry(_: *mut c_void) {
        std::process::abort()
    }
    let mut storage = MaybeUninit::uninit();
    let raw = storage.as_mut_ptr();
    let info = ProbeInfo {
        vendor: 0x10de,
        device: 0x1be0,
        subvendor: 0x1043,
        subdevice: 0,
        boot0: 0x134000a1,
        boot1: 0,
        boot42: 0x13400000,
    };
    // SAFETY: the fixture retains the base reference through the callback.
    // The test runner serializes this C fixture. No kernel module is loaded.
    unsafe {
        let pci = fixture_pci_create();
        assert!(!pci.is_null());
        assert_eq!(
            gpu::nv_rs_gpu_prepare_owned(
                pci,
                &info,
                raw,
                pci,
                Some(unlock),
                Some(retry),
                Some(lock),
                Some(unlock)
            ),
            0
        );
        assert_eq!(gpu::nv_rs_gpu_set_probe_identity(raw, 0, 1, 0, 0, 0), 0);
        fixture_mmio_enable();
        for (reg, value) in [
            (0, info.boot0),
            (0x2240c, 2),
            (0x100ce0, 0x208),
            (0x2008, 4096),
            (0x2004, 4),
            (0x200, 0x40002121),
            (SCHEDULING_DISABLE, 0x7f),
            (0x619f00, 9),
            (0x619f04, 0x20e09),
            (0x10e5f4, 0x1e00),
            (0x10e5fc, 0x6860_01d3),
        ] {
            set(reg, value);
        }
        let topology = gp104_fifo_topology();
        for (base, words) in [
            (0x2390, &topology.runlist_masks[..]),
            (0x22700, &topology.device_words[..]),
        ] {
            for (i, &word) in words.iter().enumerate() {
                set(base + 4 * i as u32, word);
            }
        }
        let pins = fixture_module_pins();
        f(pci, raw);
        assert_eq!(fixture_module_pins(), pins);
        assert_eq!(fixture_mmio_writes(), expected);
        gpu::nv_rs_gpu_release_driver(raw);
        fixture_mmio_disable();
        assert_eq!(fixture_pci_close(pci), 0);
    }
}

const HIGH: u64 = 0x1d30_0000;

pub(super) fn table() -> RegionTable {
    RegionTable::from_regions(&[
        Region {
            base: 0,
            limit: maxq::WORK.end - 1,
            reserved: true,
            ..Region::default()
        },
        Region {
            base: maxq::WORK.end,
            limit: HIGH - 1,
            ..Region::default()
        },
        Region {
            base: HIGH,
            limit: maxq::TOP - 1,
            reserved: true,
            ..Region::default()
        },
    ])
    .unwrap()
}

pub(super) fn inventory<'a>(
    regions: &'a mut RegionTable,
    scratch: &'a mut RegionTable,
) -> Inventory<'a> {
    let id = CaptureId {
        gpu_id: 0x100,
        generation: 1u64.try_into().unwrap(),
    };
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
    let registers = snap_after_scrub();
    Inventory {
        owner: OwnershipReport {
            id,
            exclusive_driver: Confirmed,
            memory_initialized: Confirmed,
            prior_engines_quiesced: Confirmed,
            display_detached: Confirmed,
            selectors_restored: Confirmed,
            inventory_complete: Confirmed,
        },
        snapshot: ReservationSnapshot {
            id,
            capacity,
            wpr1: Wpr1Observation::DisabledVerified,
            vpr_status: Some(registers.vpr_info),
            inventory: ReservationInventory {
                wpr: Some(&[]),
                vpr: Some(&[]),
                existing_allocations: Some(&[]),
                display: Some(&[maxq::SCREEN, maxq::WORK, maxq::DEST]),
                firmware: Some(&[
                    Range {
                        start: 0,
                        end: maxq::WORK.end,
                    },
                    Range {
                        start: HIGH,
                        end: maxq::TOP,
                    },
                ]),
                other: Some(&[Range {
                    start: HIGH,
                    end: 0x1_fd30_0000,
                }]),
            },
        },
        protections: ProtectionEvidence {
            id,
            capacity,
            additional_wpr: Some(&[]),
            vpr: Some(&[]),
        },
        request: GeometryRequest {
            alignment: 0x20000,
            internal_bytes: 32 << 20,
            min_user_bytes: 0x20_0000,
        },
        registers,
        regions,
        scratch,
    }
}

struct Mock {
    id: CaptureId,
    coverage: Coverage,
    origin: Origin,
    lost: Rc<Cell<bool>>,
    drained: Rc<Cell<bool>>,
    dropped: Rc<Cell<bool>>,
}

impl Mock {
    fn new(cache: Owner, layout: Layout) -> Self {
        let id = layout.binding().id;
        Self {
            id,
            origin: Origin::OwnerAssertion,
            coverage: Coverage {
                grants: Grants {
                    vram: Some(id),
                    fifo: [Some(id); 7],
                },
                vram: layout.grant_range(),
                cache,
                exclusive_pci: Confirmed,
                d0_pinned: Confirmed,
                serialized: Confirmed,
                recovery_clear: Confirmed,
            },
            lost: Rc::new(Cell::new(false)),
            drained: Rc::new(Cell::new(true)),
            dropped: Rc::new(Cell::new(false)),
        }
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.dropped.set(true);
    }
}

// SAFETY: this test double models an isolated in-memory device exclusively.
unsafe impl Exclusion for Mock {
    fn current(&mut self, _: &GpuLease) -> Observation<Coverage> {
        if self.lost.get() {
            return Observation::Refused;
        }
        Observation::Supplied {
            id: self.id,
            origin: self.origin,
            value: self.coverage,
        }
    }
    fn finish(
        &mut self,
        _: &GpuLease,
        _: &mut GpuRegisters,
        _: &mut TopologyScratch,
        _: &Topology,
    ) -> Result<(), i32> {
        Ok(())
    }
    fn drain(&mut self, _: &GpuLease, _: &mut GpuRegisters) -> Observation<Quiescence> {
        Observation::Supplied {
            id: self.id,
            origin: self.origin,
            value: Quiescence {
                cache: self.coverage.cache,
                clients_drained: Confirmed,
                lists_parked: Confirmed,
                engines_idle: Confirmed,
                dma_drained: if self.drained.get() {
                    Confirmed
                } else {
                    Evidence::Unknown
                },
                wpr_released: Confirmed,
            },
        }
    }
}

// SAFETY: fifo::Storage's documented zero representation leaves its cache empty.
fn scheduler() -> fifo::Storage {
    unsafe { core::mem::zeroed() }
}

#[test]
fn explicit_drain_only_and_generation_cannot_be_replayed() {
    board(|lease, guard| {
        let mut regions = table();
        let mut scratch = RegionTable::new();
        for first in [true, false] {
            let mut scheduler = scheduler();
            let mut pin = None;
            let mut storage = Storage::adopt(lease, &mut scheduler, &mut pin).unwrap();
            let mut input = inventory(&mut regions, &mut scratch);
            let owner = Mock::new(storage.token(), input.stage_regions().unwrap());
            let dropped = owner.dropped.clone();
            let drained = owner.drained.clone();
            let result = unsafe {
                storage.with_compute(guard, input, owner, |held| {
                    assert!(first);
                    assert!(held.bound_layout().is_some());
                    drained.set(false);
                    assert!(held.release_after_quiescence().is_err());
                    assert!(held.bound_layout().is_none());
                    drained.set(true);
                    held.release_after_quiescence().unwrap();
                    Ok(())
                })
            };
            assert_eq!(result, if first { Ok(()) } else { Err(-116) });
            assert!(dropped.get());
            assert!(storage.held.is_none());
            assert_eq!(regions.regions(), table().regions());
            assert_eq!(guard.gp104_residency_io().0.occupied(), None);
        }
    });
}

#[test]
fn nonowner_or_incomplete_list_grant_precedes_all_register_access() {
    board(|lease, guard| {
        let mut regions = table();
        let mut scratch = RegionTable::new();
        for i in 0..11 {
            let mut scheduler = scheduler();
            let mut pin = None;
            let mut storage = Storage::adopt(lease, &mut scheduler, &mut pin).unwrap();
            let mut input = inventory(&mut regions, &mut scratch);
            let mut owner = Mock::new(storage.token(), input.stage_regions().unwrap());
            match i {
                7 => owner.origin = Origin::PhysicalDiagnostic,
                8 => owner.coverage.vram.end -= 1,
                9 => owner.coverage.d0_pinned = Evidence::Unknown,
                10 => owner.id.generation = 2u64.try_into().unwrap(),
                _ => owner.coverage.grants.fifo[i] = None,
            }
            let before = unsafe { fixture_register_accesses() };
            let result: Result<(), i32> =
                unsafe { storage.with_compute(guard, input, owner, |_| panic!()) };
            assert_eq!(result, Err(-116));
            assert_eq!(unsafe { fixture_register_accesses() }, before);
            assert_eq!(regions.regions(), table().regions());
            assert_eq!(guard.gp104_residency_io().0.occupied(), None);
        }
    });
}

#[test]
fn abandonment_retains_gpu_slot_table_and_independent_owner() {
    board(|lease, guard| {
        let mut regions = table();
        let mut scratch = RegionTable::new();
        let mut scheduler = scheduler();
        let mut pin = None;
        let mut storage = Storage::adopt(lease, &mut scheduler, &mut pin).unwrap();
        let mut input = inventory(&mut regions, &mut scratch);
        let layout = input.stage_regions().unwrap();
        let owner = Mock::new(storage.token(), layout);
        let dropped = owner.dropped.clone();
        let lost = owner.lost.clone();
        let pins = unsafe { fixture_module_pins() };
        let result = unsafe {
            storage.with_compute(guard, input, owner, |held| {
                assert!(held.bound_layout().is_some());
                lost.set(true);
                assert!(held.bound_layout().is_none());
                assert!(held.release_after_quiescence().is_err());
                Ok(())
            })
        };
        assert_eq!(result, Err(-16));
        assert_eq!(unsafe { fixture_module_pins() }, pins + 1);
        assert!(!dropped.get());
        assert!(guard.gp104_residency_io().0.occupied().is_some());
        let span = layout.grant_range();
        assert!(regions.regions().iter().any(|r| r.reserved
            && r.base == span.start
            && r.limit == span.end - 1
            && r.reserved_bytes == span.end - span.start));
        // Destroy the synthetic device. A live abandoned owner has no such path.
        drop(ManuallyDrop::into_inner(storage.held.take().unwrap()));
    });
}

#[test]
fn allocator_and_inventory_must_independently_exclude_live_regions() {
    let mut regions = table();
    let mut scratch = RegionTable::new();
    let span = inventory(&mut regions, &mut scratch)
        .stage_regions()
        .unwrap()
        .grant_range();
    let mut occupied = regions;
    occupied
        .insert(Region {
            base: span.end - 1,
            limit: span.end - 1,
            reserved: true,
            ..Region::default()
        })
        .unwrap();
    // Even the last byte of the secure tail is non-reusable.
    assert_eq!(
        inventory(&mut occupied, &mut scratch).stage_regions(),
        Err(-16)
    );
    // Conversely the firmware owner may have a claim outside the chosen
    // grant. The allocator must not describe it as free either.
    regions
        .insert(Region {
            base: 0,
            limit: maxq::SCREEN.end - 1,
            ..Region::default()
        })
        .unwrap();
    assert_eq!(
        inventory(&mut regions, &mut scratch).stage_regions(),
        Err(-16)
    );
    board(|lease, guard| {
        let mut scheduler = scheduler();
        let mut pin = None;
        let mut storage = Storage::adopt(lease, &mut scheduler, &mut pin).unwrap();
        let mut regions = table();
        let mut input = inventory(&mut regions, &mut scratch);
        input.snapshot.inventory.other = Some(&[]);
        let owner = Mock::new(storage.token(), input.stage_regions().unwrap());
        // Firmware covers the area but no distinct CA8 reservation exists.
        let result: Result<(), i32> =
            unsafe { storage.with_compute(guard, input, owner, |_| panic!()) };
        assert_eq!(result, Err(-16));
        assert_eq!(regions.regions(), table().regions());
        assert_eq!(guard.gp104_residency_io().0.occupied(), None);
    });
}

mod inventory_checks {
    use super::*;
    use crate::gp10x_reservation_audit::ReservationAudit;

    #[test]
    fn even_one_unreported_allocator_byte_outside_the_grant_refuses_staging() {
        let start = maxq::SCREEN.end;
        let end = start + 4096;
        let firmware = [
            Range {
                start: 0,
                end: start,
            },
            Range {
                start: end,
                end: maxq::WORK.end,
            },
            Range {
                start: HIGH,
                end: maxq::TOP,
            },
        ];
        let partial = [Range {
            start,
            end: end - 1,
        }];
        let complete = [Range { start, end }];
        for protected in [false, true] {
            let mut regions = table();
            regions
                .insert(Region {
                    base: start,
                    limit: end - 1,
                    protected,
                    reserved: !protected,
                    ..Region::default()
                })
                .unwrap();
            let old = regions;
            let mut scratch = RegionTable::new();
            let mut input = inventory(&mut regions, &mut scratch);
            input.snapshot.inventory.firmware = Some(&firmware);
            input.snapshot.inventory.existing_allocations = Some(&partial);
            // The grant still fits, and all known exclusions avoid free
            // memory. Only the reverse check can detect the missing byte.
            assert_eq!(
                validate_regions(input.regions, &input.snapshot, maxq::TOP),
                Ok(())
            );
            assert_eq!(input.stage_regions(), Err(-16));
            assert!(input.scratch.regions().is_empty());
            input.snapshot.inventory.existing_allocations = Some(&complete);
            assert!(input.stage_regions().is_ok());
            assert_eq!(regions, old);
        }
    }

    #[test]
    fn audit_checks_raw_words_even_if_capacity_or_protection_bounds_are_identical() {
        let mut regions = table();
        let mut scratch = RegionTable::new();
        let input = inventory(&mut regions, &mut scratch);
        let snapshot = snap_after_scrub();
        let audit = ReservationAudit {
            capacity: input.snapshot.capacity,
            snapshot,
            envelope: snapshot.protection_envelope(maxq::TOP),
            vpr_locked: false,
            wpr2_active: false,
        };
        assert_eq!(input.verify_audit(&audit), Ok(()));
        for case in 0..10 {
            let mut stale = audit;
            match case {
                0 => {
                    stale.capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x109).unwrap();
                    assert_eq!(stale.capacity.addressable_bytes(), maxq::TOP);
                }
                1 => {
                    stale.snapshot.fwsec_scratch = Some([0x1e00, 0x2060_01d3]);
                    assert_eq!(
                        stale.snapshot.protection_envelope(maxq::TOP),
                        audit.envelope
                    );
                }
                2 => stale.snapshot.fwsec_scratch = None,
                3 => stale.snapshot.vpr_start_word ^= 0x10,
                4 => stale.snapshot.vpr_end_word ^= 0x10,
                5 => stale.snapshot.wpr1[0] ^= 0x10,
                6 => stale.snapshot.wpr2[1] ^= 0x10,
                7 => stale.vpr_locked = true,
                8 => stale.wpr2_active = true,
                _ => stale.envelope.ca8 = None,
            }
            assert_eq!(input.verify_audit(&stale), Err(-116), "case {case}");
        }
    }
}

#[test]
fn rechecks_parked_routes_and_scratch_while_held() {
    for case in 0..4 {
        board(|lease, guard| {
            let mut scheduler = scheduler();
            let mut pin = None;
            let mut storage = Storage::adopt(lease, &mut scheduler, &mut pin).unwrap();
            let mut regions = table();
            let mut scratch = RegionTable::new();
            let mut input = inventory(&mut regions, &mut scratch);
            let owner = Mock::new(storage.token(), input.stage_regions().unwrap());
            let words = gp104_fifo_topology().device_words;
            let mutate = |stale: bool| match case {
                0 => set(SCHEDULING_DISABLE, if stale { 0x3f } else { 0x7f }),
                1 => set(0x10e5fc, if stale { 0x2060_01d3 } else { 0x6860_01d3 }),
                2 => set(0x619f00, if stale { 0 } else { 9 }),
                _ => {
                    // Swap two same-list CE tags while retaining all nine
                    // engine tags and the original PBDMA routing.
                    set(0x2270c, words[if stale { 6 } else { 3 }]);
                    set(0x22718, words[if stale { 3 } else { 6 }]);
                }
            };
            let result = unsafe {
                storage.with_compute(guard, input, owner, |held| {
                    assert!(held.bound_layout().is_some());
                    mutate(true);
                    assert!(held.bound_layout().is_none());
                    assert!(held.release_after_quiescence().is_err());
                    mutate(false);
                    assert!(held.bound_layout().is_none());
                    held.release_after_quiescence().unwrap();
                    Ok(())
                })
            };
            assert_eq!(result, Ok(()));
            assert_eq!(regions.regions(), table().regions());
            assert_eq!(guard.gp104_residency_io().0.occupied(), None);
        });
    }
}

#[path = "physical_tests.rs"]
pub(crate) mod transfer;
