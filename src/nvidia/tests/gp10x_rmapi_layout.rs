//! Exercise the real typed projection and preflight, without a GPU.
use nv_rs_core::{
    gpu::legacy_hal::chip::ChipId,
    mmu::{
        gp10x_geometry::{GeometryRequest, Gp10xGeometry, ReservationInventory},
        gp10x_vram::Gp10xCapacity,
        vram::Range,
    },
    rmapi::gp10x_layout::{
        Error, InitialAllocations, Projection, Resource, DUMMY_BYTES, INTERNAL_GRANULE,
        RUNLIST_BUFFERS, RUNLIST_BYTES, RUNLIST_COUNT, USER_GRANULE,
    },
};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;
const PAGE: u64 = 4096;
const FIXED: u64 = PAGE + 32 * 128 * KIB;

fn geometry(
    chip: ChipId,
    raw: u32,
    reserved: &[Range],
    internal_bytes: u64,
    alignment: u64,
) -> Gp10xGeometry {
    Gp10xGeometry::plan(
        Gp10xCapacity::from_register(chip, raw).unwrap(),
        ReservationInventory {
            wpr: Some(reserved),
            vpr: Some(&[]),
            firmware: Some(&[]),
            display: Some(&[]),
            existing_allocations: Some(&[]),
            other: Some(&[]),
        },
        GeometryRequest {
            alignment,
            internal_bytes,
            min_user_bytes: USER_GRANULE.max(alignment),
        },
    )
    .unwrap()
}

fn projected(internal_bytes: u64) -> Projection {
    Projection::new(geometry(ChipId::Gp104, 0x208, &[], internal_bytes, PAGE)).unwrap()
}

fn assert_layout(p: Projection, a: &InitialAllocations) {
    let heap = p.internal();
    let user = p.user_region();
    assert_eq!(a.projection(), p);
    let mut cursor = heap.end;
    let mut count = 0;
    for r in core::iter::once(a.dummy())
        .chain(a.runlists().iter().flatten().copied())
        .chain(core::iter::once(a.main_context()))
    {
        assert!(r.start < r.end);
        assert!(r.start >= heap.start && r.end <= heap.end);
        assert!(r.start > user.last);
        assert_eq!(r.start % PAGE, 0);
        assert_eq!(r.end, cursor);
        cursor = r.start;
        count += 1;
    }
    assert_eq!(count, 34);
    assert_eq!(a.dummy().end - a.dummy().start, PAGE);
    for r in a.runlists().iter().flatten() {
        assert_eq!(r.end - r.start, 128 * KIB);
    }
    assert_eq!(
        a.remaining(),
        Range {
            start: heap.start,
            end: cursor
        }
    );
    assert_eq!(a.consumed_bytes(), heap.end - cursor);
    assert_eq!(
        a.main_context().end - a.main_context().start,
        u64::from(a.main_context_word()).div_ceil(PAGE) * PAGE
    );
}

#[test]
fn projects_nonzero_user_base_and_explicit_capacity() {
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
    let g = geometry(ChipId::Gp104, 0x208, &reserved, 64 * MIB, 2 * MIB);
    let p = Projection::new(g).unwrap();
    assert_eq!(p.capacity(), g.capacity());
    assert_eq!(p.capacity().addressable_bytes(), 8 * GIB);
    assert_eq!(p.user_region().base, 4 * GIB);
    assert_eq!(p.user_region().last, 7 * GIB - 64 * MIB - 1);
    assert_eq!(p.user_bytes(), 3 * GIB - 64 * MIB);
    assert_eq!(p.internal(), g.internal());
    assert_eq!(p.outside_heaps_bytes(), 5 * GIB);
    let a = p.preflight(0x18_0000).unwrap();
    assert_layout(p, &a);
}

#[test]
fn rejects_partial_rmapi_frames_without_changing_geometry() {
    let leading = [Range {
        start: 0,
        end: PAGE,
    }];
    let g = geometry(ChipId::Gp104, 0x208, &leading, 64 * MIB, PAGE);
    assert_eq!(g.user().start, PAGE);
    assert_eq!(Projection::new(g), Err(Error::UserAlignment));
    let g = geometry(ChipId::Gp104, 0x208, &[], 64 * MIB + PAGE, PAGE);
    assert_eq!(g.user().start, 0);
    assert_eq!(Projection::new(g), Err(Error::UserAlignment));
}

#[test]
fn all_initial_blocks_match_independent_descending_arithmetic() {
    let p = projected(64 * MIB);
    let a = p.preflight(0x18_0000).unwrap();
    let top = 8 * GIB;
    assert_eq!(RUNLIST_COUNT, 16);
    assert_eq!(RUNLIST_BUFFERS, 2);
    assert_eq!(RUNLIST_BYTES, 128 * KIB);
    assert_eq!(DUMMY_BYTES, PAGE);
    assert_eq!(INTERNAL_GRANULE, PAGE);
    assert_eq!(
        a.dummy(),
        Range {
            start: top - PAGE,
            end: top
        }
    );
    for i in 0..16usize {
        for j in 0..2usize {
            let n = (i * 2 + j) as u64;
            assert_eq!(
                a.runlists()[i][j],
                Range {
                    start: top - PAGE - (n + 1) * 128 * KIB,
                    end: top - PAGE - n * 128 * KIB,
                }
            );
        }
    }
    assert_eq!(
        a.main_context(),
        Range {
            start: top - FIXED - 0x18_0000,
            end: top - FIXED,
        }
    );
    assert_eq!(a.consumed_bytes(), FIXED + 0x18_0000);
    assert_layout(p, &a);
}

#[test]
fn exact_fit_and_context_padding() {
    // The total is a whole RMAPI frame; leave zero internal space.
    let p = projected(5 * MIB);
    let context = (5 * MIB - FIXED - 1) as u32;
    let a = p.preflight(context).unwrap();
    assert_eq!(a.main_context_word(), context);
    assert_eq!(
        a.main_context().end - a.main_context().start,
        u64::from(context) + 1
    );
    assert_eq!(a.consumed_bytes(), 5 * MIB);
    assert_eq!(a.remaining().start, a.remaining().end);
    assert_layout(p, &a);
}

#[test]
fn failure_identifies_first_missing_resource_without_partial_result() {
    let p = projected(USER_GRANULE);
    assert_eq!(
        p.preflight(4096),
        Err(Error::InsufficientSpace {
            resource: Resource::Runlist {
                index: 0,
                buffer: 0
            },
            required_bytes: 128 * KIB,
            remaining_bytes: USER_GRANULE - PAGE,
        })
    );
    let p = projected(4 * MIB);
    assert_eq!(
        p.preflight(4096),
        Err(Error::InsufficientSpace {
            resource: Resource::Runlist {
                index: 15,
                buffer: 1
            },
            required_bytes: 128 * KIB,
            remaining_bytes: 128 * KIB - PAGE,
        })
    );
    let p = projected(5 * MIB);
    assert_eq!(
        p.preflight((5 * MIB - FIXED + 1) as u32),
        Err(Error::InsufficientSpace {
            resource: Resource::MainContext,
            required_bytes: 5 * MIB - FIXED + PAGE,
            remaining_bytes: 5 * MIB - FIXED,
        })
    );
    // A previous failure cannot consume the projected heap.
    assert!(p.preflight(4096).is_ok());
}

#[test]
fn invalid_fecs_words_do_not_use_fallback() {
    let p = projected(64 * MIB);
    for word in [0, 1, 4095, 0xbad0_1000, 0xbadf_1201, u32::MAX] {
        assert_eq!(p.preflight(word), Err(Error::InvalidContextWord(word)));
    }
    // A large non-sentinel value is still rejected if the heap cannot fit it.
    assert!(matches!(
        p.preflight(0xffff_fffe),
        Err(Error::InsufficientSpace {
            resource: Resource::MainContext,
            required_bytes: 0x1_0000_0000,
            ..
        })
    ));
}

#[test]
fn sixty_chip_capacity_pairs_use_same_bounded_projection() {
    for chip in [
        ChipId::Gp102,
        ChipId::Gp104,
        ChipId::Gp106,
        ChipId::Gp107,
        ChipId::Gp108,
    ] {
        for raw in [
            0x048, 0x088, 0x0c8, 0x108, 0x148, 0x188, 0x208, 0x2c8, 0x308, 0x209, 0x309, 0x20a,
        ] {
            let c = Gp10xCapacity::from_register(chip, raw).unwrap();
            let top = c.addressable_bytes();
            let reserved = [Range {
                start: top - MIB,
                end: top,
            }];
            let p =
                Projection::new(geometry(chip, raw, &reserved, 64 * MIB, USER_GRANULE)).unwrap();
            assert_eq!(p.capacity(), c);
            assert_eq!(p.internal().end, top - MIB);
            assert_eq!(p.outside_heaps_bytes(), MIB);
            assert_layout(p, &p.preflight(0x18_0000).unwrap());
        }
    }
}

#[test]
fn ecc_and_independent_geometry_are_not_reconstructed_from_heap() {
    let ecc = Projection::new(geometry(
        ChipId::Gp104,
        0x4000_0208,
        &[],
        64 * MIB,
        USER_GRANULE,
    ))
    .unwrap();
    let normal = projected(64 * MIB);
    assert_eq!(ecc.capacity().reported_bytes(), 8 * GIB);
    assert_eq!(ecc.capacity().addressable_bytes(), 7680 * MIB);
    assert_eq!(ecc.internal().end, 7680 * MIB);
    assert_eq!(normal.internal().end, 8 * GIB);
    let a = ecc.preflight(4097).unwrap();
    let b = normal.preflight(4097).unwrap();
    assert_eq!(a.consumed_bytes(), FIXED + 2 * PAGE);
    assert_eq!(a.consumed_bytes(), b.consumed_bytes());
    assert_ne!(a, b);
    assert_layout(ecc, &a);
    assert_layout(normal, &b);
}

#[test]
fn matches_reviewed_legacy_activation_source_inventory() {
    // A source drift guard, not a proof of runtime execution or closure.
    let source = include_str!("../kernel/rmapi_engine.rs");
    assert!(source.contains("const MAX_RUNLISTS: usize = 16;"));
    assert!(source.contains("const RUNLIST_BYTES: u64 = 0x2_0000;"));
    let start = source.find("    pub fn activate_legacy(").unwrap();
    let tail = &source[start..];
    let end = tail
        .find("    /// Configures MIG hardware capability")
        .unwrap();
    let body = &tail[..end];
    assert!(body.contains("self.alloc_vram(0x1000, 0x1000)"));
    assert!(body.contains("for rl in 0..MAX_RUNLISTS"));
    assert!(body.contains("for b in 0..2"));
    assert!(body.contains("self.alloc_vram(RUNLIST_BYTES, 0x1000)"));
    assert!(body.contains("self.alloc_vram(main_sz, 0x1000)"));
    assert_eq!(body.matches("self.alloc_vram(").count(), 3);
}

#[test]
fn legacy_rm_consumers_cannot_widen_gp104_residency() {
    use nv_rs_core::{
        gpu::gp10x_secure_transport::residency::Residency, mmu::vram::LegacyVramLayout,
    };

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
    let p = Projection::new(geometry(ChipId::Gp104, 0x208, &reserved, 64 * MIB, 2 * MIB)).unwrap();

    let mut residency = Residency::new();
    let claim = residency.reserve(p).unwrap();
    let persistent = residency.occupied().unwrap();
    let narrower = claim.graphics();
    let layout = claim.legacy_layout().unwrap();
    let user = narrower.user_region();

    assert_eq!(layout.bytes(), 8 * GIB);
    assert_eq!(layout.user_base(), 4 * GIB);
    assert_eq!(layout.user_last(), user.last);
    assert_eq!(layout.internal_floor(), user.last + 1);
    assert_eq!(layout.internal_cursor(), persistent.start);
    assert_eq!(persistent.start, claim.placement().shadow);
    assert_eq!(persistent.end, p.internal().end);
    assert!(layout.internal_cursor() < p.internal().end);
    assert!(layout.admits_chip(ChipId::Gp104));
    assert!(!layout.admits_chip(ChipId::Gp107));

    let preflight = narrower.preflight(0x18_0000).unwrap();
    assert_layout(narrower, &preflight);
    assert!(preflight.dummy().end <= persistent.start);

    let classic = LegacyVramLayout::from_detected(8 * GIB, 0).unwrap();
    assert_eq!(classic.user_base(), 0);
    assert!(classic.admits_chip(ChipId::Gp107));
    assert!(!classic.admits_chip(ChipId::Gp104));
}

#[test]
fn gp104_layout_rejects_missing_low_vram_guard_and_other_chips() {
    use nv_rs_core::gpu::gp10x_secure_transport::residency::{Error as ClaimError, Residency};

    let unguarded = projected(64 * MIB);
    let mut slot = Residency::new();
    let claim = slot.reserve(unguarded).unwrap();
    assert_eq!(claim.legacy_layout(), None);
    let reserved = [Range {
        start: 0,
        end: 2 * MIB,
    }];
    let foreign =
        Projection::new(geometry(ChipId::Gp106, 0x208, &reserved, 64 * MIB, 2 * MIB)).unwrap();
    assert!(matches!(
        Residency::new().reserve(foreign),
        Err(ClaimError::Geometry)
    ));
}

#[test]
fn gp104_rm_publication_cannot_use_unverified_geometry_or_legacy_pma() {
    // Source inventory: covers the kernel entry points which the pure
    // geometry tests cannot execute. This is not hardware ownership proof.
    let node = include_str!("../kernel/rmapi_node.rs");
    let start = node.find("fn publish_gp104_control(").unwrap();
    let end = node.find("/// Deactivates the live").unwrap();
    let activation = &node[start..end];
    let (native, legacy) = activation
        .split_once("unsafe fn activate_legacy_runtime(")
        .unwrap();
    let (publisher, worker) = native
        .split_once("unsafe fn activate_gp104_runtime(")
        .unwrap();
    assert!(legacy.contains("profile.id == ChipId::Gp104 || !layout.admits_chip(profile.id)"));
    let (checks, writes) = publisher.split_once("match activate()").unwrap();
    assert!(checks.contains("facts.video.is_some()"));
    assert!(checks.contains("memory.video_extent(gpu_id, 0).is_some()"));
    assert!(checks.contains("memory.hold_video(gpu_id)"));
    assert!(writes.contains("base: layout.user_base()"));
    assert!(writes.contains("last: layout.user_last()"));
    let (verified, bind) = worker
        .split_once("engines.activate_gp104_control(")
        .unwrap();
    assert!(verified.contains("runtime.verified_runtime_layout(&mut guard)?"));
    assert!(bind.contains("guard.pci_token()"));
    assert!(bind.contains("runtime.bind_engine(&mut guard, engine)"));
    let pool = include_str!("../kernel/rmapi_engine.rs");
    let control = pool.split_once("fn activate_gp104_control(").unwrap().1;
    let (before, _) = control.split_once("self.activate_legacy(").unwrap();
    assert!(before.contains("self.retains_gpu(gpu_id)"));
    for register in ["register_live_legacy_gpu(", "register_live_gpu("] {
        assert!(legacy.contains(register));
        assert!(!native.contains(register));
    }
    assert_eq!(node.matches(").activate_legacy(").count(), 1);
    let adapter = include_str!("../kernel/adapter_start.rs");
    assert!(adapter.contains("crate::rmapi_node::activate_gp104_runtime(lease, owner)?"));
    assert!(adapter.contains("compute::runtime::first_open(lease)"));
}
