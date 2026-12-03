use nv_rs_core::{
    gpu::{
        chip_arch::ArchFamily,
        legacy_hal::{chip::ChipId, pre_gsp_boot},
    },
    mmu::{
        gp10x_reservations::{decode_wpr1, Wpr1Observation},
        gp10x_vram::Gp10xCapacity,
        vram,
    },
};

#[test]
fn admitted_capacity_agrees_with_upstream() {
    let mut admitted = 0usize;

    for chip in [
        ChipId::Gp102,
        ChipId::Gp104,
        ChipId::Gp106,
        ChipId::Gp107,
        ChipId::Gp108,
    ] {
        for magnitude in 0..64u32 {
            for exponent in 0..16u32 {
                for ecc in [0u32, 1 << 30] {
                    let raw = (magnitude << 4) | exponent | ecc;

                    let Ok(capacity) = Gp10xCapacity::from_register(chip, raw) else {
                        continue;
                    };

                    let mut reads = 0;

                    let upstream = vram::read_vram_bytes_for_family(ArchFamily::Pascal, |offset| {
                        assert_eq!(offset, 0x100ce0);
                        reads += 1;
                        Some(raw)
                    });

                    assert_eq!(reads, 1);
                    assert_eq!(upstream, Some(capacity.addressable_bytes()));

                    admitted += 1;
                }
            }
        }
    }

    assert!(admitted > 0);

    println!("NVDRIVER_NVSYNC1C1_CAPACITY_PARITY=PASS admitted={admitted}");
}

#[test]
fn upstream_vram_clamp_never_expands_capacity() {
    let bytes = 8u64 << 30;

    for limit in 0..=32768u32 {
        let clamped = vram::clamp_vram_bytes(bytes, limit);

        let expected = if limit == 0 {
            bytes
        } else {
            bytes.min(u64::from(limit) << 20)
        };

        assert_eq!(clamped, expected);
        assert!(clamped <= bytes);
    }

    println!("NVDRIVER_NVSYNC1C1_CLAMP=PASS cases=32769");
}

#[test]
fn wpr_conventions_are_not_interchangeable() {
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();

    let mut equal = 0usize;
    let mut different = 0usize;

    for nibble in 0..16u32 {
        let lo = 0x0001_2302 | (nibble << 4);
        let hi = 0x0001_2403 | (nibble << 4);

        let old = decode_wpr1(
            capacity,
            Wpr1Observation::Bounds {
                start_word: lo,
                last_word: hi,
            },
        )
        .unwrap()
        .unwrap();

        let (start, last) = pre_gsp_boot::decode_wpr_bounds(lo, hi).unwrap();

        let end = last.checked_add(1).unwrap();
        let delta = u64::from(nibble) * 4096;

        assert_eq!(start - old.start, delta);
        assert_eq!(end - old.end, delta);

        if delta == 0 {
            equal += 1;
        } else {
            different += 1;
        }
    }

    assert_eq!((equal, different), (1, 15));

    // The upstream helper refuses a zero-based region.
    // This is a policy difference, not evidence of absence.
    assert_eq!(pre_gsp_boot::decode_wpr_bounds(2, 3), None);

    println!(
        "NVDRIVER_NVSYNC1C1_WPR_DIVERGENCE=OBSERVED \
         equal={equal} different={different} \
         absence_inferred=false"
    );
}

#[test]
fn legacy_layout_exact_gp104_8gib() {
    let layout = vram::LegacyVramLayout::from_detected(8 << 30, 0).unwrap();

    assert_eq!(layout.bytes(), 0x2_0000_0000);
    assert_eq!(layout.user_last(), 0x1_dfff_ffff);
    assert_eq!(layout.internal_floor(), 0x1_e000_0000);
    assert_eq!(layout.internal_cursor(), 0x1_fd00_0000);
}

#[test]
fn legacy_layout_preserves_valid_upstream_geometry() {
    let mut cases = 0usize;

    for mib in 512..=32768u64 {
        let bytes = mib << 20;
        let reserved = (bytes / 8).min(512 << 20);

        let layout = vram::LegacyVramLayout::from_detected(bytes, 0).unwrap();

        assert_eq!(layout.bytes(), bytes);
        assert_eq!(layout.user_last(), bytes - reserved - 1);
        assert_eq!(layout.internal_floor(), bytes - reserved);
        assert_eq!(layout.internal_cursor(), bytes - (48 << 20));

        assert!(layout.internal_cursor() > layout.internal_floor());
        assert_eq!(layout.user_last() + 1, layout.internal_floor());

        cases += 1;
    }

    println!("NVDRIVER_NVSYNC1C1C_LAYOUT_PARITY=PASS cases={cases}");
}

#[test]
fn legacy_layout_preserves_opt_in_limit() {
    let detected = 8u64 << 30;

    for limit in 0..=16384u32 {
        let bytes = vram::clamp_vram_bytes(detected, limit);
        let layout = vram::LegacyVramLayout::from_detected(detected, limit);

        let layout = layout.unwrap();
        let (cursor, floor, last) = vram::legacy_vram_window(bytes);
        assert_eq!(layout.bytes(), bytes);
        assert!(layout.bytes() <= detected);
        assert_eq!(layout.user_last(), last);
        assert_eq!(layout.internal_floor(), floor);
        assert_eq!(layout.internal_cursor(), cursor);
        assert!(layout.user_last() < layout.internal_floor());
        assert!(layout.internal_cursor() < bytes);
    }

    println!("NVDRIVER_NVSYNC1C1C_LIMIT_PARITY=PASS cases=16385");
}

#[test]
fn legacy_layout_never_fabricates_capacity() {
    assert!(vram::LegacyVramLayout::from_detected(0, 0).is_none());
    assert!(vram::LegacyVramLayout::from_detected(0, 16384).is_none());

    // Upstream now supports small positive caps; they must remain bounded
    // and must never select the legacy zero-capacity fallback.
    for mib in 1..512u64 {
        let bytes = mib << 20;
        let layout = vram::LegacyVramLayout::from_detected(bytes, 0).unwrap();
        let (cursor, floor, last) = vram::legacy_vram_window(bytes);
        assert_eq!(layout.bytes(), bytes);
        assert_eq!(layout.internal_cursor(), cursor);
        assert_eq!(layout.internal_floor(), floor);
        assert_eq!(layout.user_last(), last);
        assert!(last < floor && floor < cursor && cursor < bytes);
    }
    let limited = vram::LegacyVramLayout::from_detected(8 << 30, 128).unwrap();
    assert_eq!(limited.bytes(), 128 << 20);
}
