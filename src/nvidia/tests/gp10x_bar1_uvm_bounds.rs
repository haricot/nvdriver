use core::num::NonZeroU64;
use nv_rs_core::{
    gpu::legacy_hal::chip::ChipId,
    mmu::{
        gp10x_geometry::{GeometryRequest, Gp10xGeometry, ReservationInventory},
        gp10x_reservations::CaptureId,
        gp10x_vram::Gp10xCapacity,
        vram::Range,
    },
    rmapi::{
        gp10x_bounds::{Error, Ledger, State, Window, MAX_RECORDS},
        gp10x_layout::Projection,
        memory::{first_fit, FRAME},
    },
};
const M: u64 = 1 << 20;
const G: u64 = 1 << 30;
fn id(gpu: u32, generation: u64) -> CaptureId {
    CaptureId {
        gpu_id: gpu,
        generation: NonZeroU64::new(generation).unwrap(),
    }
}
fn p(raw: u32) -> Projection {
    let c = Gp10xCapacity::from_register(ChipId::Gp104, raw).unwrap();
    let r = [
        Range {
            start: 0,
            end: G / 2,
        },
        Range {
            start: c.addressable_bytes() - M,
            end: c.addressable_bytes(),
        },
    ];
    Projection::new(
        Gp10xGeometry::plan(
            c,
            ReservationInventory {
                wpr: Some(&r),
                vpr: Some(&[]),
                firmware: Some(&[]),
                display: Some(&[]),
                existing_allocations: Some(&[]),
                other: Some(&[]),
            },
            GeometryRequest {
                alignment: FRAME,
                internal_bytes: 64 * M,
                min_user_bytes: FRAME,
            },
        )
        .unwrap(),
    )
    .unwrap()
}
fn range(start: u64, bytes: u64) -> Range {
    Range {
        start,
        end: start + bytes,
    }
}
fn ledger() -> Ledger {
    Ledger::new(id(1, 1), p(0x208))
}
const BUS: u64 = 0x1000_0000_0000;
fn window() -> Window {
    Window::new(
        id(1, 1),
        p(0x208),
        range(G / 2, 128 * M),
        64 * M,
        BUS,
        256 * M,
    )
    .unwrap()
}
#[test]
fn shared_extent_view_uses_real_rmapi_first_fit() {
    let mut l = ledger();
    let a = l.reserve_rmapi(1, range(G / 2, 2 * M)).unwrap();
    let b = l.reserve_pma(2, 2 * M, 2).unwrap();
    assert_eq!(b.range(), range(G / 2 + 2 * M, 4 * M));
    let v = p(0x208).user_region();
    let start = first_fit(v.base, v.last, 2 * M, 2 * M, &|i| l.extent(i)).unwrap();
    assert_eq!(start, G / 2 + 6 * M);
    assert_eq!(l.reserve_rmapi(3, b.range()), Err(Error::NoSpace));
    assert_eq!(l.usage().unavailable_bytes, 6 * M);
    l.quarantine(1, a).unwrap();
    assert_eq!(l.usage().unavailable_bytes, 6 * M);
    assert_eq!(l.retire(1, a, false), Err(Error::EvidenceMissing));
    l.retire(1, a, true).unwrap();
    assert_eq!(l.reserve_pma(4, 2 * M, 1).unwrap().range(), a.range());
}
#[test]
fn pma_output_is_atomic_and_requires_clean_exact_batch() {
    let mut l = ledger();
    let t = l.reserve_pma(1, 2 * M, 3).unwrap();
    let mut out = [u64::MAX; 3];
    assert_eq!(l.pma_pages(1, t, 2 * M, &mut out), Err(Error::InvalidState));
    assert_eq!(out, [u64::MAX; 3]);
    l.confirm_clean(1, t, true).unwrap();
    assert_eq!(l.pma_pages(1, t, M, &mut out), Err(Error::InvalidRange));
    assert_eq!(
        l.pma_pages(2, t, 2 * M, &mut out),
        Err(Error::ForeignOrStale)
    );
    assert_eq!(out, [u64::MAX; 3]);
    l.pma_pages(1, t, 2 * M, &mut out).unwrap();
    assert_eq!(out, [G / 2, G / 2 + 2 * M, G / 2 + 4 * M]);
    let mut wrong = [7; 6];
    assert_eq!(l.pma_pages(1, t, M, &mut wrong), Err(Error::InvalidRange));
    assert_eq!(wrong, [7; 6]);
}
#[test]
fn bounds_exhaustion_and_overflow_are_atomic() {
    let mut l = ledger();
    let proj = p(0x208);
    let r = proj.user_region();
    for x in [
        range(r.base - FRAME, FRAME),
        range(r.last + 1, FRAME),
        range(r.base, 0),
        range(r.base + 1, FRAME),
    ] {
        assert_eq!(l.reserve_rmapi(1, x), Err(Error::InvalidRange));
    }
    assert_eq!(l.reserve_pma(1, 4096, 1), Err(Error::InvalidAlignment));
    assert_eq!(l.reserve_pma(1, FRAME, u64::MAX), Err(Error::InvalidRange));
    assert_eq!(l.reserve_pma(1, FRAME, 0), Err(Error::InvalidRange));
    assert_eq!(
        l.reserve_pma(1, FRAME, proj.user_bytes() / FRAME + 1),
        Err(Error::NoSpace)
    );
    assert_eq!(l.usage().unavailable_bytes, 0);
    l.reserve_pma(1, FRAME, proj.user_bytes() / FRAME).unwrap();
    assert_eq!(l.reserve_pma(1, FRAME, 1), Err(Error::NoSpace));
    assert_eq!(l.usage().unavailable_bytes, proj.user_bytes());
}
#[test]
fn quarantine_and_stale_tickets_cannot_authorize_reuse() {
    let mut l = ledger();
    let t = l.reserve_pma(1, FRAME, 1).unwrap();
    assert_eq!(l.confirm_clean(1, t, false), Err(Error::EvidenceMissing));
    assert_eq!(l.state(1, t), Ok(State::Quarantined));
    assert_eq!(l.confirm_clean(1, t, true), Err(Error::InvalidState));
    l.retire(1, t, true).unwrap();
    let next = l.reserve_pma(1, FRAME, 1).unwrap();
    assert_ne!(t, next);
    assert_eq!(t.range(), next.range());
    assert_eq!(l.state(1, t), Err(Error::ForeignOrStale));
    assert_eq!(l.state(1, next), Ok(State::Pending));
}
#[test]
fn separate_gpu_and_generation() {
    let mut a = ledger();
    let t = a.reserve_pma(1, FRAME, 1).unwrap();
    for owner in [id(2, 1), id(1, 2)] {
        let mut b = Ledger::new(owner, p(0x208));
        let next = b.reserve_pma(1, FRAME, 1).unwrap();
        assert_eq!(next.range(), t.range());
        assert_eq!(b.state(1, t), Err(Error::ForeignOrStale));
    }
}
#[test]
fn table_limit_does_not_consume_space() {
    let mut l = ledger();
    let first = l.reserve_pma(1, FRAME, 1).unwrap();
    for _ in 1..MAX_RECORDS {
        l.reserve_pma(1, FRAME, 1).unwrap();
    }
    assert_eq!(l.reserve_pma(1, FRAME, 1), Err(Error::TableFull));
    assert_eq!(l.usage().unavailable_bytes, MAX_RECORDS as u64 * FRAME);
    l.retire(1, first, true).unwrap();
    assert_eq!(l.reserve_pma(1, FRAME, 1).unwrap().range(), first.range());
}
#[test]
fn bar1_nonzero_window_and_subpage_mapping() {
    let mut l = ledger();
    let t = l.reserve_rmapi(1, range(G / 2, FRAME)).unwrap();
    assert_eq!(
        l.map(1, t, window(), id(1, 1), 0x200, 0x200),
        Err(Error::InvalidState)
    );
    l.confirm_clean(1, t, true).unwrap();
    let m = l.map(1, t, window(), id(1, 1), 0x200, 0x200).unwrap();
    assert_eq!(m.aperture_offset, 64 * M + 0x200);
    assert_eq!(m.bus_address, BUS + 64 * M + 0x200);
    assert_eq!(m.aligned_bus_address, BUS + 64 * M);
    assert_eq!(m.aligned_bytes, 4096);
    let end = l.map(1, t, window(), id(1, 1), FRAME - 1, 1).unwrap();
    assert_eq!(end.aligned_bytes, 4096);
    assert_eq!(
        l.map(1, t, window(), id(1, 1), FRAME - 1, 2),
        Err(Error::InvalidRange)
    );
    assert_eq!(
        l.map(1, t, window(), id(1, 1), u64::MAX, 1),
        Err(Error::AddressOverflow)
    );
    l.quarantine(1, t).unwrap();
    assert_eq!(
        l.map(1, t, window(), id(1, 1), 0, 1),
        Err(Error::InvalidState)
    );
}
#[test]
fn bar1_cannot_map_other_gpu_client_or_geometry() {
    let mut l = ledger();
    let t = l.reserve_rmapi(1, range(G / 2, FRAME)).unwrap();
    l.confirm_clean(1, t, true).unwrap();
    assert_eq!(
        l.map(2, t, window(), id(1, 1), 0, 1),
        Err(Error::ForeignOrStale)
    );
    assert_eq!(
        l.map(1, t, window(), id(2, 1), 0, 1),
        Err(Error::ForeignOrStale)
    );
    for (owner, proj) in [(id(1, 2), p(0x208)), (id(1, 1), p(0x108))] {
        let w = Window::new(owner, proj, range(G / 2, M), 0, BUS, 256 * M).unwrap();
        assert_eq!(l.map(1, t, w, id(1, 1), 0, 1), Err(Error::ForeignOrStale));
    }
}
#[test]
fn bar1_bounds_not_total_vram() {
    let mut l = ledger();
    let t = l.reserve_rmapi(1, range(2 * G, FRAME)).unwrap();
    l.confirm_clean(1, t, true).unwrap();
    assert_eq!(
        l.map(1, t, window(), id(1, 1), 0, 1),
        Err(Error::OutsideWindow)
    );
    for (r, off, base, bytes) in [
        (range(G / 2, 256 * M), M, BUS, 256 * M),
        (range(G / 2 + 1, M), 0, BUS, 256 * M),
        (range(8 * G, M), 0, BUS, 256 * M),
        (range(G / 2, M), 0, 0, 256 * M),
    ] {
        assert_eq!(
            Window::new(id(1, 1), p(0x208), r, off, base, bytes),
            Err(Error::InvalidWindow)
        );
    }
    assert_eq!(
        Window::new(id(1, 1), p(0x208), range(G / 2, M), 0, !4095u64, 256 * M),
        Err(Error::AddressOverflow)
    );
}
#[test]
fn ecc_and_capacity_bounds_across_reports() {
    for raw in [0x088, 0x108, 0x188, 0x208, 0x309, 0x4000_0208] {
        let proj = p(raw);
        let mut l = Ledger::new(id(1, 1), proj);
        let t = l.reserve_pma(1, FRAME, proj.user_bytes() / FRAME).unwrap();
        assert_eq!(t.range().end, proj.internal().start);
        assert!(t.range().end <= proj.capacity().addressable_bytes());
        assert_eq!(l.reserve_pma(2, FRAME, 1), Err(Error::NoSpace));
    }
}
