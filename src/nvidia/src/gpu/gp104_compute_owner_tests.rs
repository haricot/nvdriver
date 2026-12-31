// SPDX-License-Identifier: MIT
use super::*;
use crate::{
    gpu::{gp104_fixture::snap_after_scrub, timeout::GpuId},
    mmu::{
        engine_cache::EngineCache, engine_discovery::Topology, gp10x_geometry::ReservationInventory,
    },
};
use nv_rs_abi::NvStatus;
use Evidence::{Confirmed, Refused, Unknown};

mod fixture {
    use crate as nv_rs_core;
    include!("../../tests/gp104/compute_fixture.rs");
}
include!("../../tests/gp104/fifo_fixture.rs");

const GPU: u32 = 0x10de_1be0;

#[test]
fn private_image_saved_words_are_exact_and_scoped() {
    for (area, off, initial, saved) in [
        (Area::Instance, 0xac, 0, 0x0300_0000),
        (Area::Ramfc, 0x84, 0x2040_0000, 0x6040_0000),
    ] {
        for phase in [PrivateImage::Initial, PrivateImage::Executed] {
            let read = |value| phase.check_word(area, off, 0x1000 + u64::from(off), initial, value);
            assert_eq!(read(None).unwrap_err().kind, image::Kind::Unreadable);
            for base in [initial, saved] {
                for mask in core::iter::once(0).chain((0..32).map(|bit| 1u32 << bit)) {
                    let raw = base ^ mask;
                    let result = read(Some(raw));
                    if raw == initial || (phase == PrivateImage::Executed && raw == saved) {
                        assert_eq!(result, Ok(()));
                    } else {
                        let error = result.unwrap_err();
                        assert_eq!(error.kind, image::Kind::Mismatch);
                        assert_eq!((error.area, error.offset), (area, off));
                        assert_eq!(error.expected, u64::from(initial));
                        assert_eq!(error.observed, u64::from(raw));
                    }
                }
            }
            for (other, pos) in [(Area::Userd, off), (Area::Ring, off), (area, off + 4)] {
                assert!(phase
                    .check_word(other, pos, 0, initial, Some(saved))
                    .is_err());
            }
        }
    }
}

#[test]
fn private_image_executed_ce_accepts_only_ce0_tag_7() {
    let addr = 0x10ac;
    // Initial and non-CE Executed must reject CE0 tag 7.
    for phase in [PrivateImage::Initial, PrivateImage::Executed] {
        assert_eq!(
            phase
                .check_word(Area::Instance, 0xac, addr, 0, Some(0x0000_0007))
                .unwrap_err()
                .kind,
            image::Kind::Mismatch
        );
    }
    // ExecutedCe accepts 0, 0x0300_0000, and 0x0000_0007 on INSTANCE +0xac,
    // and 0x2040_0000 / 0x6040_0000 on RAMFC +0x84.
    for ok_word in [0u32, 0x0300_0000, 0x0000_0007] {
        assert_eq!(
            PrivateImage::ExecutedCe.check_word(Area::Instance, 0xac, addr, 0, Some(ok_word)),
            Ok(())
        );
    }
    for ok_pb in [0x2040_0000u32, 0x6040_0000] {
        assert_eq!(
            PrivateImage::ExecutedCe.check_word(
                Area::Ramfc,
                0x84,
                0x1084,
                0x2040_0000,
                Some(ok_pb)
            ),
            Ok(())
        );
    }
    // Unreadable read is refused.
    assert_eq!(
        PrivateImage::ExecutedCe
            .check_word(Area::Instance, 0xac, addr, 0, None)
            .unwrap_err()
            .kind,
        image::Kind::Unreadable
    );
    // Every single-bit flip of 0x0000_0007 (including 0x0000_0006, 0x8000_0007, 0x0300_0007)
    // and CE1 tag 0x0000_0008 must be rejected.
    for bad in (0..32)
        .map(|b| 0x0000_0007u32 ^ (1u32 << b))
        .chain([0x0000_0008, 0x0300_0007])
    {
        let err = PrivateImage::ExecutedCe
            .check_word(Area::Instance, 0xac, addr, 0, Some(bad))
            .unwrap_err();
        assert_eq!(err.kind, image::Kind::Mismatch);
        assert_eq!((err.area, err.offset), (Area::Instance, 0xac));
        assert_eq!(err.expected, 0);
        assert_eq!(err.observed, u64::from(bad));
    }
    for (other, pos) in [
        (Area::Userd, 0xac),
        (Area::Ring, 0xac),
        (Area::Instance, 0xb0),
    ] {
        assert!(PrivateImage::ExecutedCe
            .check_word(other, pos, 0, 0, Some(0x0000_0007))
            .is_err());
    }
}

#[test]
fn private_image_executed_ce_accepts_only_hce_subchsw_0x10() {
    let addr = 0x10e4;
    // Initial and non-CE Executed must reject HCE_SUBCHSW (0x0000_0010).
    for phase in [PrivateImage::Initial, PrivateImage::Executed] {
        let err = phase
            .check_word(Area::Ramfc, 0xe4, addr, 0, Some(0x0000_0010))
            .unwrap_err();
        assert_eq!(err.kind, image::Kind::Mismatch);
        assert_eq!((err.area, err.offset), (Area::Ramfc, 0xe4));
        assert_eq!(err.expected, 0);
        assert_eq!(err.observed, 0x0000_0010);
    }
    // ExecutedCe accepts strictly 0x0000_0000 or 0x0000_0010 on RAMFC +0xe4.
    for ok_word in [0u32, 0x0000_0010] {
        assert_eq!(
            PrivateImage::ExecutedCe.check_word(Area::Ramfc, 0xe4, addr, 0, Some(ok_word)),
            Ok(())
        );
    }
    // Unreadable read is refused.
    assert_eq!(
        PrivateImage::ExecutedCe
            .check_word(Area::Ramfc, 0xe4, addr, 0, None)
            .unwrap_err()
            .kind,
        image::Kind::Unreadable
    );
    // Every single-bit flip of 0x10 (except 0) and of 0 (except 0x10), plus multi-bit combos.
    for bad in (0..32)
        .map(|b| 0x0000_0010u32 ^ (1u32 << b))
        .chain((0..32).map(|b| 1u32 << b))
        .chain([
            0x0000_0011,
            0x0000_0014,
            0x0000_0020,
            0x0000_0030,
            0x8000_0010,
            0xffff_ffff,
        ])
        .filter(|&v| v != 0 && v != 0x0000_0010)
    {
        let err = PrivateImage::ExecutedCe
            .check_word(Area::Ramfc, 0xe4, addr, 0, Some(bad))
            .unwrap_err();
        assert_eq!(err.kind, image::Kind::Mismatch);
        assert_eq!((err.area, err.offset), (Area::Ramfc, 0xe4));
        assert_eq!(err.expected, 0);
        assert_eq!(err.observed, u64::from(bad));
    }
    for (other, pos) in [
        (Area::Instance, 0xe4),
        (Area::Userd, 0xe4),
        (Area::Ring, 0xe4),
        (Area::Ramfc, 0xe0),
        (Area::Ramfc, 0xe8),
        (Area::Ramfc, 0xf4),
        (Area::Ramfc, 0xf8),
    ] {
        assert!(PrivateImage::ExecutedCe
            .check_word(other, pos, 0, 0, Some(0x0000_0010))
            .is_err());
    }
}

#[test]
fn private_image_executed_ce_keeps_last_three_ramfc_words_strict() {
    for (off, expected) in [(0xe8u32, 0u32), (0xf4, 0), (0xf8, 0x1000_3080)] {
        let addr = 0x1000 + u64::from(off);
        assert_eq!(
            PrivateImage::ExecutedCe.check_word(Area::Ramfc, off, addr, expected, Some(expected)),
            Ok(())
        );
        assert_eq!(
            PrivateImage::ExecutedCe
                .check_word(Area::Ramfc, off, addr, expected, None)
                .unwrap_err()
                .kind,
            image::Kind::Unreadable
        );
        for bit in 0..32 {
            let bad = expected ^ (1u32 << bit);
            let err = PrivateImage::ExecutedCe
                .check_word(Area::Ramfc, off, addr, expected, Some(bad))
                .unwrap_err();
            assert_eq!(err.kind, image::Kind::Mismatch);
            assert_eq!((err.area, err.offset), (Area::Ramfc, off));
            assert_eq!(err.expected, u64::from(expected));
            assert_eq!(err.observed, u64::from(bad));
        }
    }

    // ExecutedSm61 allows HOST TARGET/FIRST and HCE_SUBCHSW (RAMFC +0xe4 = 0x10),
    // while strictly refusing CE0 engine tag (INSTANCE +0xac = 0x7) and other bits.
    assert_eq!(
        PrivateImage::ExecutedSm61.check_word(
            Area::Instance,
            0xac,
            0x1fe2_1c0ac,
            0,
            Some(0x0300_0000)
        ),
        Ok(())
    );
    assert_eq!(
        PrivateImage::ExecutedSm61.check_word(
            Area::Ramfc,
            0x84,
            0x1fe2_1c084,
            0x2040_0000,
            Some(0x6040_0000),
        ),
        Ok(())
    );
    assert_eq!(
        PrivateImage::ExecutedSm61.check_word(
            Area::Ramfc,
            0xe4,
            0x1fe2_1c0e4,
            0,
            Some(0x0000_0010),
        ),
        Ok(())
    );
    assert_eq!(
        PrivateImage::ExecutedSm61
            .check_word(Area::Instance, 0xac, 0x1fe2_1c0ac, 0, Some(0x0000_0007))
            .unwrap_err()
            .kind,
        image::Kind::Mismatch
    );
    assert_eq!(
        PrivateImage::ExecutedSm61
            .check_word(Area::Ramfc, 0xe4, 0x1fe2_1c0e4, 0, Some(0x0000_0020))
            .unwrap_err()
            .kind,
        image::Kind::Mismatch
    );
    assert_eq!(
        PrivateImage::ExecutedSm61
            .check_word(Area::Ramfc, 0xe4, 0x1fe2_1c0e4, 0, None)
            .unwrap_err()
            .kind,
        image::Kind::Unreadable
    );
}

fn layout(generation: u64) -> Layout {
    let id = CaptureId {
        gpu_id: GPU,
        generation: generation.try_into().unwrap(),
    };
    let registers = snap_after_scrub();
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
    // Keep only the lower interval and exclude everything above it, including
    // all potential firmware reservations and the retained console workspace.
    let firmware = [
        Range {
            start: 0,
            end: maxq::WORK.end,
        },
        Range {
            start: 0x1d30_0000,
            end: maxq::TOP,
        },
    ];
    Layout::from_inventory(
        capacity,
        OwnershipReport {
            id,
            exclusive_driver: Confirmed,
            memory_initialized: Confirmed,
            prior_engines_quiesced: Confirmed,
            display_detached: Confirmed,
            selectors_restored: Confirmed,
            inventory_complete: Confirmed,
        },
        ReservationSnapshot {
            id,
            capacity,
            wpr1: reservations::Wpr1Observation::DisabledVerified,
            vpr_status: Some(registers.vpr_info),
            inventory: ReservationInventory {
                wpr: Some(&[]),
                vpr: Some(&[]),
                firmware: Some(&firmware),
                display: Some(&[maxq::SCREEN, maxq::WORK, maxq::DEST]),
                existing_allocations: Some(&[]),
                other: Some(&[]),
            },
        },
        ProtectionEvidence {
            id,
            capacity,
            additional_wpr: Some(&[]),
            vpr: Some(&[]),
        },
        registers,
        GeometryRequest {
            alignment: 0x20000,
            internal_bytes: 32 << 20,
            min_user_bytes: 0x20_0000,
        },
    )
    .unwrap()
}

fn cache() -> EngineCache<10> {
    let mut c = EngineCache::new(GpuId(GPU)).unwrap();
    c.construct_gp104(c.owner(), &gp104_fifo_topology())
        .unwrap();
    c
}

// This test double supplies the current-owner case only to exercise the
// contract. It cannot grant access to any device or selector.
struct Provider {
    id: CaptureId,
    origin: Origin,
    coverage: Coverage,
    drain: Quiescence,
    lost_in_drain: bool,
    drains: u32,
}

impl Provider {
    fn new(layout: Layout, cache: engine_cache::Owner) -> Self {
        let id = layout.binding.id;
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
            drain: Quiescence {
                cache,
                clients_drained: Confirmed,
                lists_parked: Confirmed,
                engines_idle: Confirmed,
                dma_drained: Confirmed,
                wpr_released: Confirmed,
            },
            lost_in_drain: false,
            drains: 0,
        }
    }

    fn observe<T>(&self, value: T) -> Observation<T> {
        Observation::Supplied {
            id: self.id,
            origin: self.origin,
            value,
        }
    }
}

impl pramin::Registers for Provider {
    fn read32(&mut self, _: u32) -> Result<u32, NvStatus> {
        unreachable!()
    }
    fn write32(&mut self, _: u32, _: u32) -> Result<(), NvStatus> {
        unreachable!()
    }
}

impl RetainedProvider for Provider {
    fn current_exclusion(&mut self) -> Observation<Coverage> {
        self.observe(self.coverage)
    }
    fn drain_compute(&mut self) -> Observation<Quiescence> {
        self.drains += 1;
        if self.lost_in_drain {
            self.coverage.grants.fifo[6] = None;
        }
        self.observe(self.drain)
    }
}

#[test]
fn retained_refuses_diagnostics_even_with_a_successful_golden_report() {
    let mut golden = gr::GoldenTrialReport::empty();
    golden.flags = gr::GOLDEN_FLAGS_ALL_OK;
    golden.outcome_step = 7;
    golden.nonzero_dwords = gr::GOLDEN_MIN_NONZERO_DWORDS;
    assert!(golden.golden_context_built());
    assert!(!golden.grants_vram_ownership() && !golden.grants_runlist_ownership());
    let layout = layout(1);
    let cache = cache();
    let mut provider = Provider::new(layout, cache.owner());
    let mut slot = residency::Residency::new();
    let mut state = DeviceState::default();
    for origin in [Origin::Synthetic, Origin::PhysicalDiagnostic] {
        provider.origin = origin;
        assert_eq!(
            Retained::acquire(
                &mut state,
                &mut slot,
                &mut provider,
                cache.published(cache.owner()).unwrap(),
                &layout
            )
            .err(),
            Some(Error::Grants)
        );
        assert!(slot.occupied().is_none());
    }
}

#[test]
fn retained_requires_full_exclusion_same_cache_and_current_generation() {
    let first = layout(1);
    let c = cache();
    let mut slot = residency::Residency::new();
    let mut state = DeviceState::default();
    let view = || c.published(c.owner()).unwrap();
    for case in 0..10 {
        let mut provider = Provider::new(first, c.owner());
        match case {
            0 => provider.coverage.vram.start += 0x1000,
            1 => provider.coverage.vram.end = first.binding.projection.internal().end,
            2 => provider.coverage.cache = cache().owner(),
            3 => provider.coverage.grants.fifo[1] = None,
            4 => provider.coverage.exclusive_pci = Refused,
            5 => provider.coverage.d0_pinned = Unknown,
            6 => provider.coverage.serialized = Refused,
            7 => provider.coverage.recovery_clear = Unknown,
            8 => provider.id = layout(2).binding.id,
            _ => provider.coverage.grants.vram = Some(layout(2).binding.id),
        }
        assert_eq!(
            Retained::acquire(&mut state, &mut slot, &mut provider, view(), &first).err(),
            Some(Error::Grants)
        );
        assert!(slot.occupied().is_none());
    }
    let mut p = Provider::new(first, c.owner());
    {
        let mut held = Retained::acquire(&mut state, &mut slot, &mut p, view(), &first).unwrap();
        assert!(held.bound_layout().is_some());
        held.release_after_quiescence().unwrap();
        assert_eq!(held.release_after_quiescence(), Err(Error::Binding));
    }
    assert_eq!(p.drains, 1);
    assert_eq!(
        Retained::acquire(&mut state, &mut slot, &mut p, view(), &first).err(),
        Some(Error::Residency(residency::Error::StaleCapture))
    );
    let fresh = layout(2);
    let mut p = Provider::new(fresh, c.owner());
    {
        let _lost = Retained::acquire(&mut state, &mut slot, &mut p, view(), &fresh).unwrap();
    }
    assert!(slot.occupied().is_some());
    assert_eq!(p.drains, 0);
    let mut state = DeviceState::default();
    let next = layout(3);
    let mut p = Provider::new(next, c.owner());
    assert_eq!(
        Retained::acquire(&mut state, &mut slot, &mut p, view(), &next).err(),
        Some(Error::Residency(residency::Error::Busy))
    );
}

#[test]
fn retained_keeps_all_claims_until_complete_drain_and_revalidation() {
    let layout = layout(1);
    let c = cache();
    let mut p = Provider::new(layout, c.owner());
    let mut slot = residency::Residency::new();
    let mut state = DeviceState::default();
    let ready = p.drain;
    let mut held = Retained::acquire(
        &mut state,
        &mut slot,
        &mut p,
        c.published(c.owner()).unwrap(),
        &layout,
    )
    .unwrap();
    for case in 0..6 {
        let mut q = ready;
        match case {
            0 => q.clients_drained = Unknown,
            1 => q.lists_parked = Refused,
            2 => q.engines_idle = Unknown,
            3 => q.dma_drained = Refused,
            4 => q.wpr_released = Unknown,
            _ => q.cache = cache().owner(),
        }
        held.provider.drain = q;
        assert_eq!(held.release_after_quiescence(), Err(Error::Busy));
        assert!(held.bound_layout().is_none() && held.owner.occupied());
    }
    held.provider.drain = ready;
    held.provider.lost_in_drain = true;
    assert_eq!(held.release_after_quiescence(), Err(Error::Grants));
    assert!(held.owner.occupied());
    held.provider.lost_in_drain = false;
    held.provider.coverage.grants.fifo[6] = Some(layout.binding.id);
    assert!(held.bound_layout().is_none());
    held.release_after_quiescence().unwrap();
    assert!(slot.occupied().is_none());
}

fn bind_test_fifo(held: &mut Retained<'_, Provider>) -> [[u64; RUNLIST_BUFFERS]; RUNLIST_COUNT] {
    let layout = held.layout;
    let binding = layout.binding;
    let (d, e) = fixture::discovery(binding, 0xeb100);
    let plan = Plan::new(binding, d, e).unwrap();
    let a = plan.allocations();
    let mut bases = a.runlists().map(|pair| pair.map(|r| r.start));
    held.bind_runtime_memory(
        &plan,
        EngineMemory {
            userd: layout.userd,
            dummy: a.dummy().start,
            runlists: &mut bases,
            main: a.main_context().start,
            main_bytes: u64::from(a.main_context_word()),
            cursor: a.remaining().end,
        },
        4096,
    )
    .unwrap();
    bases
}

#[test]
fn retained_rechecks_the_provider_before_each_fifo_use_and_latches_loss() {
    let layout = layout(1);
    let c = cache();
    let mut provider = Provider::new(layout, c.owner());
    let mut slot = residency::Residency::new();
    let mut state = DeviceState::default();
    let mut held = Retained::acquire(
        &mut state,
        &mut slot,
        &mut provider,
        c.published(c.owner()).unwrap(),
        &layout,
    )
    .unwrap();
    let bases = bind_test_fifo(&mut held);
    assert!(held.fifo_matches(&bases));
    held.provider.coverage.grants.fifo[0] = None;
    assert!(!held.fifo_matches(&bases));
    assert_eq!(held.release_after_quiescence(), Err(Error::Grants));
    assert_eq!(held.provider.drains, 0);
    held.provider.coverage.grants.fifo[0] = Some(layout.binding.id);
    assert!(!held.fifo_matches(&bases));
    assert!(held.owner.state.fifo.is_some());
    held.release_after_quiescence().unwrap();
    assert!(slot.occupied().is_none());
}

#[test]
fn retained_closes_producers_and_waits_for_the_published_release() {
    use roundtrip::{Completion, Request};
    let layout = layout(1);
    let c = cache();
    let pages = roundtrip::bindings(0x2_0040_0000).unwrap();
    let packet = Request::Transport(pages.launch(32, 1, 7).unwrap());
    for (stage, publish) in [(Err(()), Ok(())), (Ok(()), Err(())), (Ok(()), Ok(()))] {
        let mut provider = Provider::new(layout, c.owner());
        let mut slot = residency::Residency::new();
        let mut state = DeviceState::default();
        let mut held = Retained::acquire(
            &mut state,
            &mut slot,
            &mut provider,
            c.published(c.owner()).unwrap(),
            &layout,
        )
        .unwrap();
        bind_test_fifo(&mut held);
        let sample = (0, 0, 0);
        let fifo = held.owner.state.fifo.as_ref().unwrap();
        let result = fifo.issue(&packet, sample, |_| stage.map(|_| sample), |_| publish);
        assert_eq!(result, stage.and(publish).map(|()| Some(0)));
        if stage.is_err() {
            // No PUT was attempted. The reservation alone cannot own DMA.
            held.release_after_quiescence().unwrap();
            assert_eq!(held.provider.drains, 1);
            continue;
        }
        assert_eq!(held.release_after_quiescence(), Err(Error::Busy));
        assert!(held.bound_layout().is_none() && held.owner.occupied());
        assert_eq!(held.provider.drains, 0);
        let fifo = held.owner.state.fifo.as_ref().unwrap();
        let consume = |signal| fifo.consume(&packet, (1, 1, signal), |_, _| unreachable!());
        assert_eq!(consume(0), None);
        let completed = consume(packet.launch().payload());
        if publish.is_err() {
            // Even a matching word cannot retire uncertain publication.
            assert_eq!(completed, None);
            assert_eq!(held.release_after_quiescence(), Err(Error::Busy));
            assert!(held.owner.occupied());
            assert_eq!(held.provider.drains, 0);
            continue;
        }
        assert_eq!(completed, Some(Completion::Transport));
        let next = Request::Transport(pages.launch(32, 2, 7).unwrap());
        let ready = (1, 1, packet.launch().payload());
        assert_eq!(
            fifo.issue::<()>(&next, ready, |_| unreachable!(), |_| unreachable!()),
            Ok(None)
        );
        held.release_after_quiescence().unwrap();
        assert_eq!(held.provider.drains, 1);
        assert!(!held.owner.occupied());
    }
}

#[test]
fn rm_control_binds_the_secure_claim_once_and_rejects_foreign_fecs() {
    let offered = layout(1);
    let mut slot = residency::Residency::new();
    let claim = slot
        .reserve_capture(offered.heap, offered.binding.id.generation)
        .unwrap();
    let mut state = DeviceState::default();
    let c = cache();
    let cache = c.published(c.owner()).unwrap();
    let (observed, _) = fixture::discovery(offered.binding, 0xeb100);
    let (stale, _) = fixture::discovery(layout(2).binding, 0xeb100);
    let a = observed.allocations();
    let initial = a.runlists().map(|pair| pair.map(|r| r.start));
    let mut bases = initial;
    let mut bind = |words| {
        state.bind_control(
            &offered,
            &claim,
            words,
            EngineMemory {
                userd: offered.userd,
                dummy: a.dummy().start,
                runlists: &mut bases,
                main: a.main_context().start,
                main_bytes: u64::from(a.main_context_word()),
                cursor: a.remaining().end,
            },
            &cache,
            4096,
        )
    };
    assert_eq!(bind(&stale), Err(Error::Binding));
    assert_eq!(bind(&observed), Ok(()));
    assert_eq!(bind(&observed), Err(Error::Busy));
    assert!(slot.occupied().is_some());
    assert!(state.current.is_none());
    assert!(bases[..7].iter().flatten().all(|&address| address != 0));
    assert!(bases[7..].iter().flatten().all(|&address| address == 0));
}
