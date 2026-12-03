use core::num::NonZeroU64;
use nv_rs_core::{
    gpu::legacy_hal::chip::{profile_for_chip, ChipId},
    mmu::{
        gp10x_geometry::{GeometryRequest, Gp10xGeometry, ReservationInventory},
        gp10x_reservations::CaptureId,
        gp10x_vram::Gp10xCapacity,
        vram::Range,
    },
    rmapi::{
        gp10x_layout::Projection,
        gp10x_scrub::{Chunk, Completion, Error, Gate, Phase, MAX_CHUNK_BYTES},
        memory::{Video, FRAME},
    },
};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

fn projection(chip: ChipId) -> Projection {
    let reserved = [
        Range {
            start: 0,
            end: 4 * GIB,
        },
        Range {
            start: 7 * GIB,
            end: 8 * GIB,
        },
    ];
    Projection::new(
        Gp10xGeometry::plan(
            Gp10xCapacity::from_register(chip, 0x208).unwrap(),
            ReservationInventory {
                wpr: Some(&reserved),
                vpr: Some(&[]),
                firmware: Some(&[]),
                display: Some(&[]),
                existing_allocations: Some(&[]),
                other: Some(&[]),
            },
            GeometryRequest {
                alignment: FRAME,
                internal_bytes: 64 * MIB,
                min_user_bytes: GIB,
            },
        )
        .unwrap(),
    )
    .unwrap()
}
fn owner(gpu_id: u32, generation: u64) -> CaptureId {
    CaptureId {
        gpu_id,
        generation: NonZeroU64::new(generation).unwrap(),
    }
}
fn gate() -> Gate {
    Gate::new(owner(1, 1), projection(ChipId::Gp104)).unwrap()
}
fn video(offset: u64, size: u64) -> Video {
    Video {
        offset,
        size,
        page: FRAME,
        pte_kind: 0,
        scatter_id: 0,
    }
}
fn done(chunk: Chunk) -> Completion {
    Completion {
        chunk,
        semaphore_payload: chunk.sequence(),
        visibility_confirmed: true,
        no_fault: true,
    }
}

#[test]
fn exact_pascal_packet_vectors_for_five_chips() {
    // Independent literal vector from NVIDIA C1B5 field definitions and
    // Maxwell memset_8 / Pascal semaphore_release source. Not a hardware trace.
    for chip in [
        ChipId::Gp102,
        ChipId::Gp104,
        ChipId::Gp106,
        ChipId::Gp107,
        ChipId::Gp108,
    ] {
        assert_eq!(profile_for_chip(chip).copy_class, 0xc1b5);
        let mut g = Gate::new(owner(1, 1), projection(chip)).unwrap();
        g.begin(video(4 * GIB, FRAME)).unwrap();
        let c = g.next_chunk().unwrap();
        assert_eq!(
            c.transfer(),
            [
                0x2001_8000,
                0xc1b5,
                0x2001_8099,
                0,
                0x2003_81c0,
                0,
                0,
                0x0103_0054,
                0x2002_8102,
                1,
                0,
                0x2001_8106,
                8192,
                0x2001_80c0,
                0x2582,
            ]
        );
        assert_eq!(
            c.release(0x1_0000_1000),
            Ok([0x2003_8090, 1, 0x1000, 1, 0x2001_80c0, 0xc,])
        );
    }
}

#[test]
fn semaphore_address_constraints() {
    let mut g = gate();
    g.begin(video(4 * GIB, FRAME)).unwrap();
    let c = g.next_chunk().unwrap();
    for va in [0, 1, 0x1002, 1 << 49, u64::MAX] {
        assert_eq!(c.release(va), Err(Error::InvalidSemaphore));
    }
    assert!(c.release((1 << 49) - 4).is_ok());
}

#[test]
fn bounds_and_overflow_refused_before_any_submission() {
    let mut g = gate();
    let p = projection(ChipId::Gp104);
    for v in [
        video(4 * GIB, 0),
        video(4 * GIB - FRAME, FRAME),
        video(p.user_region().last + 1, FRAME),
        video(p.user_region().last + 1 - FRAME, 2 * FRAME),
        video(4 * GIB + 1, FRAME),
        video(4 * GIB, FRAME - 1),
        video(u64::MAX - FRAME + 1, FRAME),
    ] {
        assert_eq!(g.begin(v), Err(Error::InvalidRange));
        assert_eq!(g.phase(), Phase::Idle);
        assert_eq!(g.next_chunk(), Err(Error::NotReady));
    }
}

#[test]
fn noncontiguous_video_refused_before_any_submission() {
    let mut g = gate();
    let contiguous = video(4 * GIB, FRAME);
    for scatter_id in [1, u32::MAX] {
        let scatter = Video {
            scatter_id,
            ..contiguous
        };
        assert_eq!(g.begin(scatter), Err(Error::InvalidRange));
        assert_eq!(g.phase(), Phase::Idle);
        assert_eq!(g.next_chunk(), Err(Error::NotReady));
        assert_eq!(g.take_clean(), Err(Error::NotReady));
    }
    g.begin(contiguous).unwrap();
    assert_eq!(g.next_chunk().unwrap().sequence(), 1);
}

#[test]
fn multichunk_exact_coverage_no_early_publication() {
    let mut g = gate();
    let v = video(4 * GIB, 2 * MAX_CHUNK_BYTES + FRAME);
    g.begin(v).unwrap();
    let mut cursor = v.offset;
    for i in 0..3u32 {
        assert_eq!(g.phase(), Phase::Dirty);
        assert_eq!(g.take_clean(), Err(Error::NotReady));
        let c = g.next_chunk().unwrap();
        assert_eq!(c.owner(), owner(1, 1));
        assert_eq!(c.sequence(), i + 1);
        assert_eq!(c.range().start, cursor);
        let n = if i < 2 { MAX_CHUNK_BYTES } else { FRAME };
        assert_eq!(c.range().end - c.range().start, n);
        assert_eq!(u64::from(c.transfer()[12]) * 8, n);
        assert_eq!(g.next_chunk(), Err(Error::NotReady));
        assert_eq!(g.take_clean(), Err(Error::NotReady));
        assert_eq!(g.begin(v), Err(Error::Busy));
        g.complete(done(c)).unwrap();
        cursor += n;
    }
    assert_eq!(cursor, v.offset + v.size);
    assert_eq!(g.phase(), Phase::Clean);
    assert_eq!(g.take_clean(), Ok(v));
    assert_eq!(g.take_clean(), Err(Error::NotReady));
    assert_eq!(g.phase(), Phase::Idle);
}

#[test]
fn stale_foreign_or_wrong_payload_cannot_complete() {
    let mut g = gate();
    let v = video(4 * GIB, MAX_CHUNK_BYTES + FRAME);
    g.begin(v).unwrap();
    let first = g.next_chunk().unwrap();
    g.complete(done(first)).unwrap();
    let next = g.next_chunk().unwrap();
    for id in [owner(2, 1), owner(1, 2)] {
        let mut other = Gate::new(id, projection(ChipId::Gp104)).unwrap();
        other.begin(v).unwrap();
        let foreign = other.next_chunk().unwrap();
        assert_eq!(g.complete(done(foreign)), Err(Error::MismatchedCompletion));
    }
    assert_eq!(g.complete(done(first)), Err(Error::MismatchedCompletion));
    assert_eq!(
        g.complete(Completion {
            semaphore_payload: 0,
            ..done(next)
        }),
        Err(Error::MismatchedCompletion)
    );
    assert_eq!(g.phase(), Phase::InFlight);
    g.complete(done(next)).unwrap();
    assert_eq!(g.take_clean(), Ok(v));
}

#[test]
fn timeout_requires_retirement_and_whole_range_rescrub() {
    let mut g = gate();
    let v = video(4 * GIB, MAX_CHUNK_BYTES + FRAME);
    g.begin(v).unwrap();
    let first = g.next_chunk().unwrap();
    g.complete(done(first)).unwrap();
    let last = g.next_chunk().unwrap();
    g.fail(last).unwrap();
    assert_eq!(g.phase(), Phase::Quarantined);
    assert_eq!(g.complete(done(last)), Err(Error::NotReady));
    assert_eq!(g.take_clean(), Err(Error::NotReady));
    assert_eq!(g.next_chunk(), Err(Error::NotReady));
    assert_eq!(g.begin(v), Err(Error::Busy));
    assert_eq!(
        g.retire_failed(first, true),
        Err(Error::MismatchedCompletion)
    );
    assert_eq!(g.retire_failed(last, false), Err(Error::RetirementUnproven));
    g.retire_failed(last, true).unwrap();
    assert_eq!(g.take_clean(), Err(Error::NotReady));
    g.begin(v).unwrap();
    let again = g.next_chunk().unwrap();
    assert_eq!(again.range(), first.range());
    assert_eq!(again.sequence(), last.sequence() + 1);
    assert_eq!(g.complete(done(first)), Err(Error::MismatchedCompletion));
}

#[test]
fn completion_without_visibility_or_fault_free_status_quarantines() {
    for (visibility_confirmed, no_fault) in [(false, true), (true, false), (false, false)] {
        let mut g = gate();
        g.begin(video(4 * GIB, FRAME)).unwrap();
        let c = g.next_chunk().unwrap();
        assert_eq!(
            g.complete(Completion {
                visibility_confirmed,
                no_fault,
                ..done(c)
            }),
            Err(Error::CompletionUnproven)
        );
        assert_eq!(g.phase(), Phase::Quarantined);
        assert_eq!(g.take_clean(), Err(Error::NotReady));
    }
}

#[test]
fn clean_admission_does_not_authorize_next_allocation() {
    let mut g = gate();
    let v = video(4 * GIB, FRAME);
    g.begin(v).unwrap();
    let c = g.next_chunk().unwrap();
    g.complete(done(c)).unwrap();
    assert_eq!(g.begin(v), Err(Error::Busy));
    assert_eq!(g.take_clean(), Ok(v));
    g.begin(v).unwrap();
    let next = g.next_chunk().unwrap();
    assert_eq!(next.sequence(), 2);
    assert_eq!(g.complete(done(c)), Err(Error::MismatchedCompletion));
    assert_eq!(g.take_clean(), Err(Error::NotReady));
}

#[test]
fn wave7_runtime_remains_distinct_from_qualified_scrub() {
    // Wave 7 permits native Pascal video allocations.
    // This does not establish parity with the qualified scrub model.
    // Preserve upstream admission while qualifying the native transport.
    let engine = include_str!("../kernel/rmapi_engine.rs");
    assert!(!engine.contains("gp10x_scrub"));
}
