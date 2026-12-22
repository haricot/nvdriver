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
        gp10x_framebuffer::{
            Bar1, Error, Facts, HeapUsage, LocalRam, Observations, RamType, Topology, PARAM_BYTES,
        },
        gp10x_layout::Projection,
        status,
    },
};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;

fn id() -> CaptureId {
    CaptureId {
        gpu_id: 1,
        generation: NonZeroU64::new(1).unwrap(),
    }
}

fn projection(chip: ChipId, raw: u32) -> Projection {
    let c = Gp10xCapacity::from_register(chip, raw).unwrap();
    let top = c.addressable_bytes();
    let reserved = [
        Range {
            start: 0,
            end: GIB / 2,
        },
        Range {
            start: top - MIB,
            end: top,
        },
    ];
    Projection::new(
        Gp10xGeometry::plan(
            c,
            ReservationInventory {
                wpr: Some(&reserved),
                vpr: Some(&[]),
                firmware: Some(&[]),
                display: Some(&[]),
                existing_allocations: Some(&[]),
                other: Some(&[]),
            },
            GeometryRequest {
                alignment: 65536,
                internal_bytes: 64 * MIB,
                min_user_bytes: 128 * MIB,
            },
        )
        .unwrap(),
    )
    .unwrap()
}

fn observations(p: Projection) -> Observations {
    // All topology/accounting values below are synthetic, not a board probe.
    let c = p.capacity();
    Observations {
        id: id(),
        projection: p,
        local_ram: Some(LocalRam {
            physical_bytes: c.reported_bytes(),
            total_bytes: c.reported_bytes(),
            usable_bytes: c.addressable_bytes(),
        }),
        heap: Some(HeapUsage {
            unavailable_bytes: 4 * MIB,
        }),
        bar1: Some(Bar1 {
            bytes: 256 * MIB,
            available_bytes: Some(200 * MIB),
            max_contiguous_bytes: Some(128 * MIB),
        }),
        topology: Topology {
            ram_type: Some(RamType::Gddr5x),
            bus_width_bits: Some(256),
            fbpa_count: Some(4),
            fbpa_mask: Some(0x55),
            fbp_count: Some(8),
            fbp_mask: Some(0xff),
            ltc_count: Some(8),
            ltc_mask: Some(0xff),
            lts_count: Some(16),
            l2_bytes: Some(2 * MIB as u32),
        },
    }
}

fn gp104() -> Projection {
    projection(ChipId::Gp104, 0x208)
}

fn put(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn get(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn query(indices: &[u32]) -> [u8; PARAM_BYTES] {
    let mut b = [0xa5; PARAM_BYTES];
    put(&mut b, 0, indices.len() as u32);
    for (i, &v) in indices.iter().enumerate() {
        put(&mut b, 4 + 8 * i, v);
    }
    b
}
fn reply(b: &[u8], index: usize) -> u32 {
    get(b, 8 + 8 * index)
}

#[test]
fn explicit_gp104_framebuffer_values_and_units() {
    let p = gp104();
    let f = Facts::new(id(), p, observations(p)).unwrap();
    let indices = [
        0x05, 0x07, 0x08, 0x09, 0x16, 0x1e, 0x20, 0x0b, 0x0d, 0x1b, 0x1d, 0x1f,
    ];
    let mut b = query(&indices);
    let before = b;
    assert_eq!(f.encode(id(), p, &mut b), status::OK);
    let expected = [
        256 * 1024,
        8 * 1024 * 1024,
        8 * 1024 * 1024,
        (8192 - 512 - 1 - 64) * 1024,
        (8192 - 512 - 1 - 64 - 4) * 1024,
        512 * 1024,
        8 * 1024 * 1024,
        256,
        0x10,
        2 * 1024 * 1024,
        200 * 1024,
        128 * 1024,
    ];
    for (i, &value) in expected.iter().enumerate() {
        assert_eq!(reply(&b, i), value);
        assert_eq!(get(&b, 4 + 8 * i), indices[i]);
    }
    assert_eq!(b[4 + 8 * indices.len()..], before[4 + 8 * indices.len()..]);
    assert_eq!(get(&b, 0), indices.len() as u32);
}

#[test]
fn topology_indices_are_distinct_and_masks_keep_high_words() {
    let p = gp104();
    let mut o = observations(p);
    o.topology.fbpa_mask = Some(0x1_0000_0015);
    o.topology.ltc_mask = Some(0x3_0000_003f);
    let f = Facts::new(id(), p, o).unwrap();
    let mut b = query(&[0x04, 0x14, 0x37, 0x19, 0x1a, 0x22, 0x23, 0x2b, 0x38]);
    assert_eq!(f.encode(id(), p, &mut b), status::OK);
    for (i, v) in [4, 0x15, 1, 8, 0xff, 8, 16, 0x3f, 3]
        .into_iter()
        .enumerate()
    {
        assert_eq!(reply(&b, i), v);
    }
}

#[test]
fn unknown_is_not_zero_and_mixed_query_is_atomic() {
    let p = gp104();
    let o = Observations {
        topology: Topology::default(),
        local_ram: None,
        heap: None,
        bar1: Some(Bar1 {
            bytes: 256 * MIB,
            available_bytes: None,
            max_contiguous_bytes: None,
        }),
        ..observations(p)
    };
    let f = Facts::new(id(), p, o).unwrap();
    for unknown in [
        0x06, 0x07, 0x08, 0x09, 0x0b, 0x0d, 0x16, 0x19, 0x1b, 0x1d, 0x1e, 0x1f, 0x20, 0x22, 0x23,
        0x2b, 0x3b,
    ] {
        let mut b = query(&[0x05, unknown]);
        let before = b;
        assert_eq!(f.encode(id(), p, &mut b), status::NOT_SUPPORTED);
        assert_eq!(b, before);
    }
    let mut b = query(&[0x05]);
    assert_eq!(f.encode(id(), p, &mut b), status::OK);
    assert_eq!(reply(&b, 0), 256 * 1024);
}

#[test]
fn explicit_zero_available_is_not_unknown() {
    let p = gp104();
    let mut o = observations(p);
    o.heap = Some(HeapUsage {
        unavailable_bytes: p.user_bytes(),
    });
    o.bar1 = Some(Bar1 {
        bytes: 256 * MIB,
        available_bytes: Some(0),
        max_contiguous_bytes: Some(0),
    });
    let f = Facts::new(id(), p, o).unwrap();
    let mut b = query(&[0x16, 0x1d, 0x1f]);
    assert_eq!(f.encode(id(), p, &mut b), status::OK);
    for i in 0..3 {
        assert_eq!(reply(&b, i), 0);
    }
}

#[test]
fn ecc_physical_total_and_usable_remain_separate() {
    let p = projection(ChipId::Gp104, 0x4000_0208);
    let f = Facts::new(id(), p, observations(p)).unwrap();
    let mut b = query(&[0x07, 0x08, 0x20, 0x09, 0x16]);
    assert_eq!(f.encode(id(), p, &mut b), status::OK);
    assert_eq!(reply(&b, 0), 8192 * 1024);
    assert_eq!(reply(&b, 1), 8192 * 1024);
    assert_eq!(reply(&b, 2), 7680 * 1024);
    assert_eq!(reply(&b, 3), (7680 - 512 - 1 - 64) * 1024);
    assert_eq!(reply(&b, 4), (7680 - 512 - 1 - 64 - 4) * 1024);
}

#[test]
fn board_type_is_not_inferred_from_chip() {
    let p = gp104();
    for (kind, code) in [
        (RamType::Gddr5, 8),
        (RamType::Gddr5x, 16),
        (RamType::Ddr4, 12),
    ] {
        let mut o = observations(p);
        o.topology.ram_type = Some(kind);
        let f = Facts::new(id(), p, o).unwrap();
        let mut b = query(&[0x0d]);
        assert_eq!(f.encode(id(), p, &mut b), status::OK);
        assert_eq!(reply(&b, 0), code);
    }
}

#[test]
fn rejects_inconsistent_capacity_heap_and_bar1() {
    let p = gp104();
    let o = observations(p);
    let mut bad = o;
    bad.local_ram.as_mut().unwrap().total_bytes += MIB;
    assert_eq!(Facts::new(id(), p, bad), Err(Error::CapacityMismatch));
    for n in [p.user_bytes() + 65536, 1] {
        assert_eq!(
            Facts::new(
                id(),
                p,
                Observations {
                    heap: Some(HeapUsage {
                        unavailable_bytes: n
                    }),
                    ..o
                }
            ),
            Err(Error::InvalidHeapUsage)
        );
    }
    for bar in [
        Bar1 {
            bytes: 0,
            available_bytes: None,
            max_contiguous_bytes: None,
        },
        Bar1 {
            bytes: MIB,
            available_bytes: Some(2 * MIB),
            max_contiguous_bytes: None,
        },
        Bar1 {
            bytes: MIB,
            available_bytes: Some(0),
            max_contiguous_bytes: Some(MIB),
        },
        Bar1 {
            bytes: MIB,
            available_bytes: None,
            max_contiguous_bytes: Some(2 * MIB),
        },
    ] {
        assert_eq!(
            Facts::new(
                id(),
                p,
                Observations {
                    bar1: Some(bar),
                    ..o
                }
            ),
            Err(Error::InvalidBar1)
        );
    }
    for bytes in [MIB + 1, (u64::from(u32::MAX) + 1) * 1024] {
        let bar = Bar1 {
            bytes,
            available_bytes: None,
            max_contiguous_bytes: None,
        };
        assert_eq!(
            Facts::new(
                id(),
                p,
                Observations {
                    bar1: Some(bar),
                    ..o
                }
            ),
            Err(Error::UnrepresentableSize)
        );
    }
}

#[test]
fn rejects_inconsistent_topology() {
    let p = gp104();
    let o = observations(p);
    for topology in [
        Topology {
            bus_width_bits: Some(255),
            ..o.topology
        },
        Topology {
            fbpa_count: Some(5),
            ..o.topology
        },
        Topology {
            fbp_mask: Some(1),
            ..o.topology
        },
        Topology {
            ltc_count: Some(4),
            ..o.topology
        },
        Topology {
            lts_count: Some(1),
            ..o.topology
        },
    ] {
        assert_eq!(
            Facts::new(id(), p, Observations { topology, ..o }),
            Err(Error::InvalidTopology)
        );
    }
}

#[test]
fn stale_foreign_or_changed_geometry_refuses_reply() {
    let p = gp104();
    let o = observations(p);
    let f = Facts::new(id(), p, o).unwrap();
    let other = CaptureId { gpu_id: 2, ..id() };
    let stale = CaptureId {
        generation: NonZeroU64::new(2).unwrap(),
        ..id()
    };
    for current in [other, stale] {
        assert_eq!(Facts::new(current, p, o), Err(Error::ForeignCapture));
        let mut b = query(&[0x05]);
        let before = b;
        assert_eq!(f.encode(current, p, &mut b), status::INVALID_STATE);
        assert_eq!(b, before);
    }
    let changed = projection(ChipId::Gp104, 0x108);
    assert_eq!(Facts::new(id(), changed, o), Err(Error::GeometryMismatch));
    let mut b = query(&[0x05]);
    let before = b;
    assert_eq!(f.encode(id(), changed, &mut b), status::INVALID_STATE);
    assert_eq!(b, before);
}

#[test]
fn malformed_and_maximum_query_lengths_are_safe() {
    let p = gp104();
    let f = Facts::new(id(), p, observations(p)).unwrap();
    for n in [0, 3, PARAM_BYTES - 1, PARAM_BYTES + 1] {
        let mut b = vec![0xa5; n];
        let before = b.clone();
        assert_eq!(f.encode(id(), p, &mut b), status::INVALID_PARAM_STRUCT);
        assert_eq!(b, before);
    }
    for count in [0, 129, u32::MAX] {
        let mut b = query(&[0x05]);
        put(&mut b, 0, count);
        let before = b;
        assert_eq!(f.encode(id(), p, &mut b), status::INVALID_ARGUMENT);
        assert_eq!(b, before);
    }
    let mut b = query(&[0x05, 0x3c]);
    let before = b;
    assert_eq!(f.encode(id(), p, &mut b), status::INVALID_ARGUMENT);
    assert_eq!(b, before);
    let mut b = query(&[0x05; 128]);
    assert_eq!(f.encode(id(), p, &mut b), status::OK);
    for i in 0..128 {
        assert_eq!(reply(&b, i), 256 * 1024);
    }
}

#[test]
fn independent_gpu_capacity_reports_and_existing_dispatch_unchanged() {
    for (chip, raw, mib) in [
        (ChipId::Gp102, 0x309, 24576u32),
        (ChipId::Gp104, 0x208, 8192),
        (ChipId::Gp106, 0x188, 6144),
        (ChipId::Gp107, 0x108, 4096),
        (ChipId::Gp108, 0x088, 2048),
    ] {
        let p = projection(chip, raw);
        let mut o = observations(p);
        o.topology = Topology::default();
        let f = Facts::new(id(), p, o).unwrap();
        let mut b = query(&[0x08, 0x20, 0x09, 0x05]);
        assert_eq!(f.encode(id(), p, &mut b), status::OK);
        assert_eq!(reply(&b, 0), mib * 1024);
        assert_eq!(reply(&b, 1), mib * 1024);
        assert_eq!(reply(&b, 2), (mib - 512 - 1 - 64) * 1024);
        assert_eq!(reply(&b, 3), 256 * 1024);
    }
    let source = include_str!("../src/rmapi/gpu.rs");
    assert!(!source.contains("gp10x_framebuffer"));
    // Wave 8: explicit detected/clamped bytes take precedence over the
    // old video-heap-plus-512-MiB compatibility fallback.
    let normalized = source.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(normalized.contains("if gpu.vram_total_bytes != 0"));
    // Wave 10: upstream now supplies largest-free statistics for both ABI
    // versions. The detected capacity and explicit heap must still flow
    // into the actual dispatch, not just the compatibility wrapper.
    assert!(normalized.contains("CMD_FB_INFO_V1 | CMD_FB_INFO_V2 => dispatch_fb_info("));
    assert!(normalized.contains("Ok((used, heap_stats)) =>"));
    assert!(normalized.contains(
        "fb_info_v1_with_stats( bars, fb_topology_for_gpu(gpu, gpu.fb_geo), Some(gpu.props.cache_only_mode), usable_vram, explicit_heap, used, heap_stats, bar1_stats, params, nested, )"
    ));
    assert!(normalized.contains(
        "fb_info_v2_for_gpu_with_explicit_heap_and_stats( gpu, bars, gpu.fb_geo, usable_vram, explicit_heap, used,"
    ));
    assert!(normalized.contains("v.last.saturating_add(1).saturating_add(0x2000_0000)"));
}
