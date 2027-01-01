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

// The survey leaves the same BAR1 and secure tail in both projections.
// These synthetic observations are never submitted to an actual GPU.
mod maxq_context {
    use super::*;
    use crate::mmu::placement::{gp104_initial_region, Region, RegionTable};
    use crate::rmapi::gp10x_layout::USER_GRANULE;
    use crate::rmapi::memory::{self, PAGE_2M};

    fn plan(extra: u64) -> Result<Layout, Error> {
        let id = CaptureId {
            gpu_id: GPU,
            generation: 1.try_into().unwrap(),
        };
        let registers = snap_after_scrub();
        let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
        let start = GP104_STAGE_BASE - Layout::RESIDENT_BYTES - extra;
        let fwsec = registers.protection_envelope(maxq::TOP).ca8.unwrap();
        // Keep the entire FWSEC interval and the uncharacterized gap
        // above it excluded, as in the cold PCI survey.
        if fwsec.end + 1 >= start {
            return Err(Error::Protection);
        }
        // The scrubber unlocked VPR. Preserve the entire indexed span
        // from the survey even though the active bounds now read None.
        let raw = crate::mmu::gp10x_probe::vpr_decode::indexed([
            registers.vpr_start_word,
            registers.vpr_end_word,
            registers.vpr_info,
        ]);
        let vpr = &[Range {
            start: raw.start,
            end: raw.last_inclusive + 1,
        }];
        let firmware = &[
            Range {
                start: 0,
                end: maxq::WORK.end,
            },
            Range {
                start: GP104_STAGE_BASE,
                end: maxq::TOP,
            },
        ];
        let withheld = &[
            Range {
                start: maxq::WORK.end,
                end: fwsec.start,
            },
            Range {
                start: fwsec.end + 1,
                end: start,
            },
        ];
        let inventory = ReservationInventory {
            wpr: Some(&[]),
            vpr: Some(vpr),
            firmware: Some(firmware),
            display: Some(&[maxq::SCREEN, maxq::WORK, maxq::DEST]),
            existing_allocations: Some(withheld),
            other: Some(&[Range {
                start: fwsec.start,
                end: fwsec.end + 1,
            }]),
        };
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
                inventory,
            },
            ProtectionEvidence {
                id,
                capacity,
                additional_wpr: Some(&[]),
                vpr: Some(vpr),
            },
            registers,
            GeometryRequest {
                alignment: USER_GRANULE,
                internal_bytes: Layout::RESIDENT_BYTES - USER_GRANULE,
                min_user_bytes: USER_GRANULE + extra,
            },
        )
    }

    fn survey(span: Range) -> RegionTable {
        let original = gp104_initial_region(8, 0x208).unwrap();
        let mut table = RegionTable::from_regions(&[original]).unwrap();
        for (base, limit) in [(0, span.start - 1), (span.end, maxq::TOP - 1)] {
            table
                .insert(Region {
                    base,
                    limit,
                    reserved_bytes: limit + 1 - base,
                    reserved: true,
                    ..original
                })
                .unwrap();
        }
        table
    }

    #[test]
    fn maxq_context_prefix_excludes_guard_until_last_client_and_dma_retire() {
        let resident = plan(0).unwrap();
        let fwsec = snap_after_scrub()
            .protection_envelope(maxq::TOP)
            .ca8
            .unwrap();
        assert_eq!(resident.grant_range().start - (fwsec.end + 1), 15 << 20);
        let (_, graphics) = Placement::split(resident.heap).unwrap();
        let private = LegacyVramLayout::from_gp104_projection(graphics).unwrap();
        let initial = resident.binding.projection.preflight(0xeb100).unwrap();
        let boot = resident.maxq_control_layout(private, &initial).unwrap();
        assert_eq!(boot.internal_floor(), Layout::BOOT_FLOOR);
        for count in 1..=7 {
            let layout = plan(count * PAGE_2M).unwrap();
            let span = layout.grant_range();
            let mut table = survey(span);
            let user = layout.maxq_context_user_span(&resident, &table).unwrap();
            assert_eq!(user.end - user.start, count * PAGE_2M);
            assert_eq!(user.end + USER_GRANULE, layout.heap.internal().start);
            assert!(!layout.maxq_transfer());
            let mut staged = table;
            staged
                .insert(Region {
                    reserved_bytes: span.end - span.start,
                    reserved: true,
                    ..table.regions()[1]
                })
                .unwrap();
            let c = cache();
            let mut p = Provider::new(layout, c.owner());
            let mut slot = residency::Residency::new();
            let mut state = DeviceState::default();
            let view = || c.published(c.owner()).unwrap();
            // The previous control grant, even with the same capture
            // identity, cannot cover the new pages.
            p.coverage.vram = resident.grant_range();
            assert_eq!(
                Retained::acquire(&mut state, &mut slot, &mut p, view(), &layout).err(),
                Some(Error::Grants)
            );
            assert!(slot.occupied().is_none());
            p.coverage.vram = span;
            let mut held =
                Retained::acquire(&mut state, &mut slot, &mut p, view(), &layout).unwrap();
            table.exchange_regions(&mut staged);
            let bases = bind_test_fifo(&mut held);
            assert!(held.fifo_matches(&bases));
            let bound = held.bound_layout().unwrap();
            let projected = layout.binding.projection.preflight(0xeb100).unwrap();
            assert_eq!(projected.main_context(), initial.main_context());
            assert_eq!(projected.runlists(), initial.runlists());
            assert_eq!(layout.maxq_control_layout(bound, &projected), None);
            assert_eq!(bound.user_base(), user.start);
            assert_eq!(bound.user_last() + 1, user.end + USER_GRANULE);
            let region = memory::VideoRegion {
                base: user.start,
                last: user.end - 1,
            };
            assert_eq!(region.last + 1, resident.grant_range().start);
            // After consuming the prefix even a 64 KiB allocation must
            // fail. A raw projection would still expose one guard frame.
            let mut block = [0u8; memory::PARAMS];
            block[..4].copy_from_slice(&0xc1d0_0001u32.to_le_bytes());
            block[8..12].copy_from_slice(&0x1_c101u32.to_le_bytes());
            block[24..28].copy_from_slice(&0x1800_0000u32.to_le_bytes());
            // The four 580.178.04 and 580.196.11 context allocations all
            // request the same size, alignment and flags. Re-run each
            // placement against the previous objects, including the small
            // grants where cuCtxCreate cannot reach the first group.
            block[64..72].copy_from_slice(&PAGE_2M.to_le_bytes());
            block[72..80].copy_from_slice(&PAGE_2M.to_le_bytes());
            let mut used = [memory::Extent { base: 0, last: 0 }; 7];
            let used = &mut used[..count as usize];
            for index in 0..used.len() {
                let mut request = block;
                let allocation =
                    memory::video_sorted(&mut request, &region, &used[..index]).unwrap();
                assert_eq!(allocation.offset, region.base + index as u64 * PAGE_2M);
                assert_eq!(allocation.size, PAGE_2M);
                used[index] = memory::Extent {
                    base: allocation.offset,
                    last: allocation.offset + allocation.size - 1,
                };
            }
            assert_eq!(used.last().unwrap().last + 1, user.end);
            assert_eq!(
                memory::video_sorted(&mut { block }, &region, used),
                Err(crate::rmapi::status::NO_MEMORY)
            );
            block[64..72].copy_from_slice(&USER_GRANULE.to_le_bytes());
            block[72..80].copy_from_slice(&USER_GRANULE.to_le_bytes());
            assert_eq!(
                memory::video_sorted(&mut block, &region, used),
                Err(crate::rmapi::status::NO_MEMORY)
            );
            let raw = layout.heap.user_region();
            assert_eq!(
                memory::video_sorted(&mut block, &raw, used).unwrap().offset,
                user.end
            );

            held.provider.drain.clients_drained = Unknown;
            assert_eq!(held.release_after_quiescence(), Err(Error::Busy));
            held.provider.drain.clients_drained = Confirmed;
            held.provider.drain.dma_drained = Refused;
            assert_eq!(held.release_after_quiescence(), Err(Error::Busy));
            assert!(table.regions().iter().all(|r| r.reserved));
            assert!(held.owner.occupied());
            held.provider.drain.dma_drained = Confirmed;
            held.release_after_quiescence().unwrap();
            assert!(slot.occupied().is_none());
            table.exchange_regions(&mut staged);
            assert_eq!(table, survey(span));
        }
        // An eighth 2 MiB page would cross the independent FwSec exclusion.
        let start = resident.grant_range().start - 8 * PAGE_2M;
        assert_eq!(fwsec.end + 1 - start, 1 << 20);
        assert!(snap_after_scrub()
            .protection_envelope(maxq::TOP)
            .interval_conflicts(start, GP104_STAGE_BASE - start));
        assert_eq!(plan(8 * PAGE_2M), Err(Error::Protection));
    }

    fn install(mut original: RegionTable) -> RegionTable {
        let middle = original.regions()[1];
        original
            .insert(Region {
                reserved_bytes: middle.limit - middle.base + 1,
                reserved: true,
                ..middle
            })
            .unwrap();
        original
    }

    #[test]
    fn maxq_context_pages_need_one_held_21_mib_grant() {
        let resident = plan(0).unwrap();
        for count in 1..=7 {
            let extended = plan(count * PAGE_2M).unwrap();
            let original = survey(extended.grant_range());
            let held = install(original);
            let result = ContextPrefix::plan(&extended, &resident, &original);
            if count != 4 {
                assert_eq!(result.unwrap_err(), Error::AllocationMismatch);
                continue;
            }
            let mut prefix = result.unwrap();
            assert!(core::mem::size_of::<ContextPrefix>() <= 32);
            assert_eq!(prefix.grant_range(), extended.grant_range());
            assert_eq!(prefix.span().start, 0x1_fda0_0000);
            assert_eq!(prefix.span().end, 0x1_fe20_0000);
            assert_eq!(
                prefix.span().end + USER_GRANULE,
                extended.heap.internal().start
            );
            assert_eq!(prefix.page(0), None);
            assert!(prefix.matches_open(&resident, &original));
            assert!(prefix.matches_projection(&extended, &resident, &original));
            assert!(!prefix.matches_projection(&extended, &resident, &held));
            assert!(!prefix.matches(&resident, &original));
            assert!(!prefix.matches_open(&resident, &held));
            assert!(prefix.matches(&resident, &held));
            assert_eq!(prefix.page(0), None);
            assert!(ContextPrefix::plan(&extended, &resident, &held).is_err());
            prefix.revalidate(&resident, &held).unwrap();
            assert_eq!(prefix.client_heap(), None);
            let mut cursor = prefix.span().start;
            for index in 0..4 {
                let page = prefix.page(index).unwrap();
                assert_eq!(page.start, cursor);
                cursor += PAGE_2M;
                assert_eq!(page.end, cursor);
            }
            assert_eq!(cursor, resident.grant_range().start);
            assert_eq!(prefix.page(4), None);
            assert_eq!(prefix.page(usize::MAX), None);
            prefix.revalidate(&resident, &held).unwrap();
            prefix.revoke();
            prefix.revoke();
            assert_eq!(prefix.page(0), None);
            assert!(!prefix.matches(&resident, &held));
            assert!(!prefix.matches_open(&resident, &original));
            assert_eq!(prefix.revalidate(&resident, &held), Err(Error::Grants));
        }
    }

    #[test]
    fn maxq_client_group_keeps_kernel_heap_apart_from_user_pages_and_private_tail() {
        use crate::fifo::load::gp104::window::InitialArena;
        let resident = plan(0).unwrap();
        let extended = plan(ContextPrefix::BYTES + ContextPrefix::CLIENT_HEAP_BYTES).unwrap();
        let grant = extended.grant_range();
        assert_eq!(grant, InitialArena::ClientGroup.span());
        assert_eq!(grant.start, 0x1_fd38_0000);
        assert_eq!(grant.end, 0x1_fef0_0000);
        let fwsec = snap_after_scrub()
            .protection_envelope(maxq::TOP)
            .ca8
            .unwrap();
        assert_eq!(grant.start - (fwsec.end + 1), 0x8_0000);
        let original = survey(grant);
        let held = install(original);
        assert_eq!(extended.maxq_context_user_span(&resident, &original), None);
        assert!(ContextPrefix::plan(&extended, &resident, &original).is_err());
        assert!(ContextPrefix::plan_client(&extended, &resident, &held).is_err());
        let mut prefix = ContextPrefix::plan_client(&extended, &resident, &original).unwrap();
        assert!(prefix.matches_open(&resident, &original));
        assert!(prefix.matches_projection(&extended, &resident, &original));
        assert!(!prefix.matches_projection(&extended, &resident, &held));
        assert!(prefix.matches(&resident, &held));
        assert_eq!(prefix.grant_range(), grant);
        assert_eq!(prefix.client_heap(), None);
        assert_eq!(prefix.page(0), None);
        prefix.revalidate(&resident, &held).unwrap();
        let heap = prefix.client_heap().unwrap();
        assert_eq!(heap.start, grant.start);
        assert_eq!(heap.end, 0x1_fda0_0000);
        assert_eq!(heap.end - (heap.start + USER_GRANULE), 0x67_0000);
        assert_eq!(heap.end, prefix.span().start);
        for i in 0..4 {
            let page = prefix.page(i).unwrap();
            assert_eq!(page.start, heap.end + i as u64 * PAGE_2M);
            assert_eq!(page.end, page.start + PAGE_2M);
        }
        assert_eq!(prefix.page(4), None);
        assert_eq!(prefix.page(3).unwrap().end, prefix.span().end);
        assert_eq!(prefix.span().end, resident.grant_range().start);
        assert_eq!(
            prefix.span().end + USER_GRANULE,
            extended.heap.internal().start
        );
        prefix.revoke();
        assert!(!prefix.matches_projection(&extended, &resident, &original));
        assert_eq!(prefix.client_heap(), None);
        assert_eq!(prefix.page(0), None);
    }

    #[test]
    fn maxq_client_group_rejects_replaced_or_incomplete_reservations() {
        let mut resident = plan(0).unwrap();
        let extra = ContextPrefix::BYTES + ContextPrefix::CLIENT_HEAP_BYTES;
        let full = plan(extra).unwrap();
        let original = survey(full.grant_range());
        let held = install(original);
        for size in [
            ContextPrefix::BYTES,
            extra - USER_GRANULE,
            extra + USER_GRANULE,
        ] {
            let other = plan(size).unwrap();
            let replacement = survey(other.grant_range());
            assert!(ContextPrefix::plan_client(&other, &resident, &replacement).is_err());
            assert!(ContextPrefix::plan_client(&full, &resident, &replacement).is_err());
            let mut prefix = ContextPrefix::plan_client(&full, &resident, &original).unwrap();
            assert!(!prefix.matches_projection(&other, &resident, &original));
            assert!(!prefix.matches_projection(&other, &resident, &replacement));
            prefix.revalidate(&resident, &held).unwrap();
            assert_eq!(
                prefix.revalidate(&resident, &install(replacement)),
                Err(Error::Grants)
            );
            assert_eq!(prefix.client_heap(), None);
            assert_eq!(prefix.page(3), None);
            assert_eq!(prefix.revalidate(&resident, &held), Err(Error::Grants));
        }
        // Even exact adjacency to FWSEC is forbidden in the PCI inventory.
        assert_eq!(plan(extra + 0x8_0000), Err(Error::Protection));
        let mut prefix = ContextPrefix::plan_client(&full, &resident, &original).unwrap();
        prefix.revalidate(&resident, &held).unwrap();
        resident.binding.id.generation = 2.try_into().unwrap();
        assert!(ContextPrefix::plan_client(&full, &resident, &original).is_err());
        assert_eq!(prefix.revalidate(&resident, &held), Err(Error::Grants));
        assert_eq!(prefix.client_heap(), None);
        assert_eq!(prefix.page(0), None);
    }

    #[test]
    fn maxq_context_grant_loss_is_sticky_for_every_descriptor() {
        let mut resident = plan(0).unwrap();
        let extended = plan(ContextPrefix::BYTES).unwrap();
        let original = survey(extended.grant_range());
        let held = install(original);
        for index in 0..3 {
            for field in 0..10 {
                let mut prefix = ContextPrefix::plan(&extended, &resident, &original).unwrap();
                prefix.revalidate(&resident, &held).unwrap();
                let mut rows = [Region::default(); 3];
                rows.copy_from_slice(held.regions());
                let row = &mut rows[index];
                match field {
                    0 => row.base += 1,
                    1 => row.limit -= 1,
                    2 => row.reserved_bytes -= 1,
                    3 => row.reserved = false,
                    4 => row.performance -= 1,
                    5 => row.iso = false,
                    6 => row.compressed = false,
                    7 => row.protected = true,
                    8 => row.internal_heap = true,
                    _ => row.lost_on_suspend = true,
                }
                let changed = RegionTable::<3>::from_regions(&rows).unwrap();
                assert_eq!(prefix.revalidate(&resident, &changed), Err(Error::Grants));
                assert_eq!(prefix.page(3), None);
                assert_eq!(prefix.revalidate(&resident, &held), Err(Error::Grants));
            }
        }
        let mut prefix = ContextPrefix::plan(&extended, &resident, &original).unwrap();
        let mut rows = [Region::default(); 3];
        rows.copy_from_slice(held.regions());
        // A self-consistent full table from a different LTC survey.
        for row in &mut rows {
            row.performance = 7;
        }
        assert!(!prefix.matches(&resident, &RegionTable::<3>::from_regions(&rows).unwrap()));
        assert!(!prefix.matches(&resident, &install(survey(resident.grant_range()))));
        resident.binding.id.generation = 2.try_into().unwrap();
        assert_eq!(prefix.revalidate(&resident, &held), Err(Error::Grants));
        assert_eq!(prefix.page(0), None);
    }

    #[test]
    fn maxq_context_prefix_rejects_split_stale_or_partial_grants() {
        let mut resident = plan(0).unwrap();
        let layout = plan(PAGE_2M).unwrap();
        let span = layout.grant_range();
        let mut table = survey(span);
        let old = survey(resident.grant_range());
        assert_eq!(layout.maxq_context_user_span(&resident, &old), None);
        for length in [0, USER_GRANULE, PAGE_2M - USER_GRANULE] {
            let short = plan(length).unwrap();
            assert_eq!(
                short.maxq_context_user_span(&resident, &survey(short.grant_range())),
                None
            );
        }
        resident.binding.id.generation = 2.try_into().unwrap();
        assert_eq!(layout.maxq_context_user_span(&resident, &table), None);
        let resident = plan(0).unwrap();
        table
            .insert(Region {
                limit: resident.grant_range().start - 1,
                ..table.regions()[1]
            })
            .unwrap();
        assert_eq!(table.regions().len(), 4);
        assert_eq!(layout.maxq_context_user_span(&resident, &table), None);
        let clean = survey(span);
        for case in 0..4 {
            let mut changed = clean;
            let mut row = changed.regions()[1];
            match case {
                0 => row.reserved = true,
                1 => row.protected = true,
                2 => row.internal_heap = true,
                _ => row.reserved_bytes = 1,
            }
            changed.insert(row).unwrap();
            assert_eq!(layout.maxq_context_user_span(&resident, &changed), None);
        }
    }
}
