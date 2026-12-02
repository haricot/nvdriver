use nv_rs_core::{
    gpu::legacy_hal::chip::ChipId,
    mmu::{
        gp10x_reservations::{CandidateError, Gp104ProtectionCandidates, ProtectionCandidate},
        gp10x_vram::Gp10xCapacity,
        vram::Range,
    },
};

use ProtectionCandidate::*;

const WPR: [u32; 8] = [
    0x0010_0002,
    0x0010_0103,
    0xa50,
    0x5a1,
    0x0020_0004,
    0x0020_0105,
    0xc30,
    0x7d1,
];

const VPR: [u32; 3] = [0x0030_000c, 0x0030_100d, 0x1e];

fn capacity() -> Gp10xCapacity {
    Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap()
}

#[test]
fn three_regions_project_without_losing_raw_evidence() {
    let c = Gp104ProtectionCandidates::from_raw(capacity(), WPR, VPR).unwrap();

    assert_eq!(c.wpr_words, WPR);
    assert_eq!(c.vpr.raw, VPR);
    assert!(c.vpr.flag);

    assert_eq!(
        c.wpr_bounds,
        [
            Bounds(Range {
                start: 0x1000_0000,
                end: 0x1003_0000,
            }),
            Bounds(Range {
                start: 0x2000_0000,
                end: 0x2003_0000,
            }),
        ]
    );

    assert_eq!(
        c.vpr_bounds,
        Bounds(Range {
            start: 0x3000_0000,
            end: 0x3020_0000,
        })
    );
}

#[test]
fn repeated_wpr_attributes_remain_independent() {
    let c = Gp104ProtectionCandidates::from_raw(capacity(), WPR, VPR).unwrap();

    assert_ne!(c.wpr_words[2], c.wpr_words[6]);
    assert_ne!(c.wpr_words[3], c.wpr_words[7]);
}

#[test]
fn zero_bounds_and_clear_flag_do_not_prove_absence() {
    let c = Gp104ProtectionCandidates::from_raw(capacity(), [2, 3, 0, 1, 4, 5, 0, 1], [0, 1, 2])
        .unwrap();

    assert_eq!(
        c.wpr_bounds,
        [
            Bounds(Range {
                start: 0,
                end: 0x20000
            }),
            Bounds(Range {
                start: 0,
                end: 0x20000
            }),
        ]
    );

    assert!(!c.vpr.flag);

    assert_eq!(
        c.vpr_bounds,
        Bounds(Range {
            start: 0,
            end: 0x100000,
        })
    );
}

#[test]
fn reversed_raw_bounds_remain_ambiguous() {
    let mut wpr = WPR;
    wpr[0] = 0x0010_1002;

    let c = Gp104ProtectionCandidates::from_raw(capacity(), wpr, [0x0030_001c, 0x0030_000d, 0x1e])
        .unwrap();

    assert_eq!(c.wpr_bounds[0], ReversedRawBounds);
    assert_eq!(c.vpr_bounds, ReversedRawBounds);
    assert_eq!(c.wpr_words, wpr);
}

#[test]
fn outside_capacity_is_not_clipped() {
    let mut wpr = WPR;
    wpr[0] = 0x0200_0002;
    wpr[1] = 0x0200_0003;

    let c = Gp104ProtectionCandidates::from_raw(capacity(), wpr, [0x0200_0000, 0x0200_0001, 2])
        .unwrap();

    assert_eq!(
        c.wpr_bounds[0],
        OutsideCapacity(Range {
            start: 0x2_0000_0000,
            end: 0x2_0002_0000,
        })
    );

    assert_eq!(
        c.vpr_bounds,
        OutsideCapacity(Range {
            start: 0x2_0000_0000,
            end: 0x2_0010_0000,
        })
    );
}

#[test]
fn invalid_words_and_selector_mismatches_refused() {
    for index in 0..8 {
        for raw in [u32::MAX, 0xbad0_0000] {
            let mut words = WPR;
            words[index] = raw;

            assert!(matches!(
                Gp104ProtectionCandidates::from_raw(
                    capacity(), words, VPR,
                ),
                Err(CandidateError::InvalidWord {
                    wpr: true, index: i, ..
                }) if i == index
            ));
        }

        let mut words = WPR;
        words[index] ^= 1;

        assert!(matches!(
            Gp104ProtectionCandidates::from_raw(capacity(), words, VPR,),
            Err(CandidateError::SelectorMismatch { wpr: true, .. })
        ));
    }

    for index in 0..3 {
        for raw in [u32::MAX, 0xbad0_0000] {
            let mut words = VPR;
            words[index] = raw;

            assert!(matches!(
                Gp104ProtectionCandidates::from_raw(
                    capacity(), WPR, words,
                ),
                Err(CandidateError::InvalidWord {
                    wpr: false, index: i, ..
                }) if i == index
            ));
        }

        let mut words = VPR;
        words[index] ^= 1;

        assert!(matches!(
            Gp104ProtectionCandidates::from_raw(capacity(), WPR, words,),
            Err(CandidateError::SelectorMismatch { wpr: false, .. })
        ));
    }
}

#[test]
fn exact_chip_scope_of_observation_model() {
    let other = Gp10xCapacity::from_register(ChipId::Gp106, 0x208).unwrap();

    assert_eq!(
        Gp104ProtectionCandidates::from_raw(other, WPR, VPR,),
        Err(CandidateError::UnsupportedChip)
    );
}

#[test]
fn physical_gp104_pre_acr_observation() {
    // Physical GP104 pre-ACR observation.
    // These are candidates, not an admitted reservation inventory.
    let wpr = [
        0x1fff_fe02,
        0x0000_0003,
        0x0800_0000,
        0x0800_0001,
        0x001d_3004,
        0x01ef_fe05,
        0x0800_0000,
        0x0800_0001,
    ];

    let vpr = [0x001d_3000, 0x01ef_f001, 0x0000_003a];

    let c = Gp104ProtectionCandidates::from_raw(capacity(), wpr, vpr).unwrap();

    let shared = Bounds(Range {
        start: 0x1d30_0000,
        end: 0x1_f000_0000,
    });

    assert_eq!(c.wpr_words, wpr);
    assert_eq!(c.vpr.raw, vpr);
    assert_eq!(c.wpr_bounds[0], ReversedRawBounds);
    assert_eq!(c.wpr_bounds[1], shared);
    assert_eq!(c.vpr_bounds, shared);
    assert!(c.vpr.flag);

    assert_eq!((0x1_f000_0000u64 - 0x1d30_0000) >> 20, 7469);

    println!(
        "NVDRIVER_GP104_PHYSICAL_REGRESSION=PASS \
         vram_mib=8192 \
         shared_candidate_mib=7469 \
         vpr_raw=0x3a \
         absence_inferred=false"
    );
}
