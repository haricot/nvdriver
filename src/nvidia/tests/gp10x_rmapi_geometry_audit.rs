//! Audit of existing RMAPI consumers with synthetic GP10x geometry.
//! These are CPU-side tests of the existing GV100-derived memory API, not
//! admission of Pascal allocations, ABI parity or physical VRAM access.
use nv_rs_core::{
    gpu::legacy_hal::chip::ChipId,
    mmu::{
        gp10x_geometry::{GeometryRequest, Gp10xGeometry, ReservationInventory},
        gp10x_vram::Gp10xCapacity,
        vram::Range,
    },
    rmapi::{
        gpu::{fb_info_v2_with_usable, PciBars},
        memory::{self, Extent, VideoRegion},
        status,
    },
};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

fn geometry() -> Gp10xGeometry {
    // Deliberately nonzero base and a different top reservation from GV100.
    // These are synthetic inputs, not a physical board map.
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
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
    Gp10xGeometry::plan(
        capacity,
        ReservationInventory {
            wpr: Some(&reserved),
            vpr: Some(&[]),
            firmware: Some(&[]),
            display: Some(&[]),
            existing_allocations: Some(&[]),
            other: Some(&[]),
        },
        GeometryRequest {
            alignment: 2 * MIB,
            internal_bytes: 64 * MIB,
            min_user_bytes: GIB,
        },
    )
    .unwrap()
}

// Test-only translation: production integration must keep explicit capacity.
fn region(g: Gp10xGeometry) -> VideoRegion {
    let r = g.user();
    VideoRegion {
        base: r.start,
        last: r.end - 1,
    }
}

fn put32(b: &mut [u8], offset: usize, value: u32) {
    b[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(b: &mut [u8], offset: usize, value: u64) {
    b[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
fn get32(b: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(b[offset..offset + 4].try_into().unwrap())
}

fn request(extra_flags: u32) -> [u8; memory::PARAMS] {
    // Upstream memory.rs::tests::workload_video_request fixture.
    let mut b = [0u8; memory::PARAMS];
    put32(&mut b, 0, 0xc1d0_0001);
    put32(&mut b, 8, 0x1_c101 | extra_flags);
    put32(&mut b, 24, 0x1800_0000);
    put64(&mut b, 64, 0x28_0000);
    put64(&mut b, 72, 0x20_0000);
    b
}

fn assert_in_region(v: memory::Video, r: VideoRegion) {
    assert!(v.size > 0);
    assert!(v.offset >= r.base);
    assert!(v.offset.checked_add(v.size - 1).unwrap() <= r.last);
}

#[test]
fn half_open_geometry_to_inclusive_rmapi_region() {
    let g = geometry();
    let r = region(g);
    assert_eq!(r.base, 4 * GIB);
    assert_eq!(r.last + 1, g.internal().start);
    assert_eq!(r.last - r.base + 1, g.user().end - g.user().start);
    assert_eq!(g.capacity().addressable_bytes(), 8 * GIB);
    assert_ne!(r.last + 1 + 512 * MIB, g.capacity().addressable_bytes());
}

#[test]
fn actual_video_allocators_respect_nonzero_base() {
    let r = region(geometry());
    let held = [Extent {
        base: r.base,
        last: r.base + 4 * MIB - 1,
    }];
    let mut a = request(0);
    let mut b = a;
    let v = memory::video(&mut a, &r, &|i| held.get(i).copied()).unwrap();
    let sorted = memory::video_sorted(&mut b, &r, &held).unwrap();
    assert_eq!(v, sorted);
    assert_eq!(a, b);
    assert_eq!(v.offset, r.base + 4 * MIB);
    assert_eq!(v.size, 4 * MIB);
    assert_in_region(v, r);
}

#[test]
fn actual_reverse_allocators_respect_exclusive_end() {
    let r = region(geometry());
    let held = [Extent {
        base: r.last + 1 - 4 * MIB,
        last: r.last,
    }];
    let mut a = request(memory::FLAG_REVERSE);
    let mut b = a;
    let v = memory::video(&mut a, &r, &|i| held.get(i).copied()).unwrap();
    let sorted = memory::video_sorted(&mut b, &r, &held).unwrap();
    assert_eq!(v, sorted);
    assert_eq!(a, b);
    assert_eq!(v.offset, r.last + 1 - 8 * MIB);
    assert_in_region(v, r);
}

#[test]
fn fixed_outside_heap_is_refused_without_reply_mutation() {
    let r = region(geometry());
    for offset in [r.base - 4 * MIB, r.last + 1] {
        let mut b = request(memory::FLAG_FIXED);
        put64(&mut b, 80, offset);
        let before = b;
        assert_eq!(
            memory::video_sorted(&mut b, &r, &[]),
            Err(status::INVALID_STATE)
        );
        assert_eq!(b, before);
    }
}

#[test]
fn fully_occupied_user_heap_cannot_spill_into_internal_heap() {
    let r = region(geometry());
    let used = [Extent {
        base: r.base,
        last: r.last,
    }];
    for flags in [0, memory::FLAG_REVERSE] {
        let mut b = request(flags);
        assert_eq!(
            memory::video_sorted(&mut b, &r, &used),
            Err(status::NO_MEMORY)
        );
    }
}

#[test]
fn current_fb_reporting_is_not_geometry_accounting() {
    let g = geometry();
    let bars = PciBars {
        bar0: 0,
        bar0_size: 16 * MIB,
        bar1: 0,
        bar1_size: 256 * MIB,
        bar2: 0,
        bar2_size: 0,
    };
    let mut b = [0u8; 1028];
    let ids = [0x5, 0x8, 0x9, 0x16, 0xb, 0xd];
    put32(&mut b, 0, ids.len() as u32);
    for (i, id) in ids.into_iter().enumerate() {
        put32(&mut b, 4 + 8 * i, id);
    }
    assert_eq!(
        fb_info_v2_with_usable(&bars, g.capacity().addressable_bytes(), 4 * MIB, &mut b),
        status::OK
    );
    let values = |i: usize| get32(&b, 8 + 8 * i);
    assert_eq!(values(0), 256 * 1024);
    assert_eq!(values(1), 8 * 1024 * 1024);
    // Document the existing implementation, not desired Pascal behavior.
    assert_eq!(values(2), values(1) - 0x4_4780);
    assert_eq!(values(3), values(2) - 4096);
    assert_ne!(u64::from(values(2)) * 1024, g.user().end - g.user().start);
    assert_eq!(values(4), 4096); // V100 bus width
    assert_eq!(values(5), 0xf); // HBM2
}
