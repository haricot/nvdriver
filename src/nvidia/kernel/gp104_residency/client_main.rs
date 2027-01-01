// SPDX-License-Identifier: MIT
//! GP104 native first-use MAIN, limited to a single image per group,
//! ordinary access map, no profiling or preemption buffers, empty register
//! override lists and no virtualization. The caller owns all the mappings
//! and checks Golden provenance, topology and the actual PATCH contents.
//! This describes the final bytes only. It never publishes an instance.

const PAGE: u64 = 4096;
const MAIN_SPAN: u64 = 0xec000;
const ACCESS_SPAN: u64 = 0x80000;
const EVENT_SPAN: u64 = 0x10000;
const LIMIT: u64 = 1 << 40;

pub(super) struct MainImage {
    patch_va: u64,
    access_va: u64,
    event_va: u64,
    patch_pairs: u32,
}

impl MainImage {
    /// Check the full page spans, including the tail of MAIN. This fixed
    /// profile requires a fresh PATCH with the 101 globals and two final
    /// register pairs from _nv033772rm. Other profiles need a new replay.
    pub(super) fn new(
        main_va: u64,
        patch_va: u64,
        patch_pairs: u32,
        access_va: u64,
        event_va: u64,
    ) -> Option<Self> {
        if patch_pairs != 103 {
            return None;
        }
        let spans = [
            (main_va, MAIN_SPAN),
            (patch_va, PAGE),
            (access_va, ACCESS_SPAN),
            (event_va, EVENT_SPAN),
        ];
        for (i, &(base, len)) in spans.iter().enumerate() {
            if base == 0 || !base.is_multiple_of(PAGE) || base > LIMIT - len {
                return None;
            }
            for &(other, size) in &spans[..i] {
                if base < other + size && other < base + len {
                    return None;
                }
            }
        }
        Some(Self {
            patch_va,
            access_va,
            event_va,
            patch_pairs,
        })
    }

    /// Byte offset of one aligned dword in the 0xeb100-byte Golden image.
    /// The caller leaves the 0xf00 bytes of page padding untouched.
    pub(super) fn word(&self, offset: usize, golden: u32) -> u32 {
        if offset >= 0x100 {
            return golden;
        }
        match offset {
            // _nv033190rm, both publications of the local PATCH.
            0x10 => self.patch_pairs,
            0x14 => self.patch_va as u32,
            0x18 => (self.patch_va >> 32) as u32,
            // No optional +0x68 mapping. +0x38 and +0x08 modes are
            // zero, so _nv033828rm does not set bit 3 of MAIN+0x28.
            0x1c | 0x20 | 0x28 | 0x2c => 0,
            // _nv033715rm, default modes only.
            0x80 | 0x84 => 0,
            // _nv031750rm, ordinary access map (UVM index 10).
            0xa0 => 2,
            0xa4 => self.access_va as u32,
            0xa8 => (self.access_va >> 32) as u32,
            // _nv033625rm stores the FECS event address high word first.
            0xac => 0x200,
            0xb0 => (self.event_va >> 32) as u32,
            0xb4 => self.event_va as u32,
            // _nv033192rm and _nv033191rm reset six words after copy.
            0xd0 | 0xd4 | 0xd8 | 0xdc | 0xf4 | 0xf8 => 0,
            _ => golden,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAIN: u64 = 0x2_0520_0000;
    const PATCH: u64 = 0x2_052e_c000;
    const ACCESS: u64 = 0x2_0574_0000;
    const EVENT: u64 = 0x2_0573_0000;

    // FNV-1a over the entire synthetic image returned by Unicorn executing
    // 580.178.04 _nv031604rm, the GP104 +0x1338 call and _nv033673rm.
    // Descriptor lookup, copying, mappings and PATCH count are fixtures.
    fn verify(image: MainImage, seed: u32, expected: u64) {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        let mut changed = 0;
        for offset in (0..0xeb100).step_by(4) {
            let golden = seed + (offset / 4) as u32;
            let value = image.word(offset, golden);
            if value != golden {
                assert!(offset < 0x100);
                changed += 1;
            }
            for byte in value.to_le_bytes() {
                hash = (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
            }
        }
        assert_eq!(changed, 21);
        assert_eq!(hash, expected);
    }

    #[test]
    fn native_main_matches_gp104_first_use_and_preserves_body() {
        let image = MainImage::new(MAIN, PATCH, 103, ACCESS, EVENT).unwrap();
        assert_eq!(image.word(0x24, 0x9123_4567), 0x9123_4567);
        assert_eq!(image.word(0x10, 0), 103);
        assert_eq!(image.word(0xa4, 0), 0x0574_0000);
        assert_eq!(image.word(0xac, 0), 0x200);
        assert_eq!(image.word(0xb0, 0), 2);
        assert_eq!(image.word(0xb4, 0), 0x0573_0000);
        verify(image, 0x37b1_0000, 0xc1e6_2d09_9110_8608);
    }

    #[test]
    fn native_main_relocates_each_pointer_independently() {
        let image =
            MainImage::new(MAIN, 0x47_90a0_0000, 103, 0xfc_6060_0000, 0x3e_ff81_0000).unwrap();
        verify(image, 0xdeaf_0000, 0xe2fa_6c06_a906_ed08);
    }

    #[test]
    fn native_main_requires_supported_nonoverlapping_spans_and_complete_patch() {
        for count in [0, 101, 102, 104, 512, u32::MAX] {
            assert!(MainImage::new(MAIN, PATCH, count, ACCESS, EVENT).is_none());
        }
        for (main, patch, access, event) in [
            (0, PATCH, ACCESS, EVENT),
            (MAIN, 0, ACCESS, EVENT),
            (MAIN, PATCH, 0, EVENT),
            (MAIN, PATCH, ACCESS, 0),
            (MAIN, PATCH + 1, ACCESS, EVENT),
            (MAIN, PATCH, ACCESS, EVENT + 0x100),
            (MAIN, PATCH - PAGE, ACCESS, EVENT),
            (MAIN, PATCH, ACCESS, ACCESS + ACCESS_SPAN - PAGE),
            (MAIN, EVENT + PAGE, ACCESS, EVENT),
            (MAIN, PATCH, LIMIT - PAGE, EVENT),
            (MAIN, PATCH, ACCESS, u64::MAX - PAGE + 1),
        ] {
            assert!(MainImage::new(main, patch, 103, access, event).is_none());
        }
        assert!(MainImage::new(MAIN, PATCH, 103, LIMIT - ACCESS_SPAN, EVENT).is_some());
    }
}
