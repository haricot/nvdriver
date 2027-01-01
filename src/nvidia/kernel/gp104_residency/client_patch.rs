// SPDX-License-Identifier: MIT
//! GP104 native first-use PATCH. Four per-buffer HAL calls followed
//! by _nv033805rm. Only the fixed 4 x 5 TPC profile is admitted.
pub(super) const PAIRS: usize = 4 + 5 + 5 + 3 + 4 * 3 * 7 + 2;
pub(super) const BYTES: usize = PAIRS * 8;
#[cfg(test)]
const PAGE: usize = 4096;
const ALPHA_STRIDE: u32 = 0xc00;
const BETA_STRIDE: u32 = 0xba8;
const GLOBAL_ATTRIB_BYTES: u32 = 32 * (20 * ALPHA_STRIDE + 24 * BETA_STRIDE) + 0x10000;

#[derive(Clone, Copy)]
pub(super) struct Globals {
    // GPU virtual addresses for UVM indices 3, 4 and 5, respectively.
    pub(super) bundle: u64,
    pub(super) pagepool: u64,
    pub(super) attrib: u64,
}

impl Globals {
    fn valid(self) -> bool {
        // Only model the page-aligned external allocations. _nv031652rm
        // includes the KGR +0x1a8 reserve. Pad for VA overlap checks only.
        let spans = [
            (self.bundle, 0x3000),
            (self.pagepool, 0x20000),
            (
                self.attrib,
                u64::from(GLOBAL_ATTRIB_BYTES).div_ceil(4096) * 4096,
            ),
        ];
        for (i, &(base, len)) in spans.iter().enumerate() {
            if base == 0 || base & 4095 != 0 || base > (1u64 << 40) - len {
                return false;
            }
            if spans[..i]
                .iter()
                .any(|&(other, size)| base < other + size && other < base + len)
            {
                return false;
            }
        }
        true
    }
}

// This restricted model validates all inputs before emitting. The actual
// _nv033833rm also handles updates to existing registers and mapping errors.
pub(super) fn emit_patch(
    vas: Globals,
    tpcs: [[u8; 3]; 4],
    mut sink: impl FnMut(usize, u32, u32),
) -> Option<usize> {
    if !vas.valid() {
        return None;
    }
    for counts in &tpcs {
        if counts.iter().any(|&n| !(1..=2).contains(&n)) || counts.iter().sum::<u8>() != 5 {
            return None;
        }
    }

    let mut cursor = 0;
    let mut emit = |reg: u32, data: u32| {
        sink(cursor, reg, data);
        cursor += 8;
    };
    // HAL +0xd30, _nv031696rm. The default 0x200 pages of 256 bytes
    // are encoded as zero by the caller, omitting three override pairs.
    let pool = (vas.pagepool >> 8) as u32;
    emit(0x40800c, pool);
    emit(0x408010, 0x8007_d800);
    emit(0x419004, pool);
    emit(0x419008, 0);

    // HAL +0xd28, _nv031694rm and +0xbe8. Profile words at 34/38/3c
    // are 0x30, 0x180, 0x900. The middle field is capped at 8 * 0x30.
    let bundle = (vas.bundle >> 8) as u32;
    emit(0x408004, bundle);
    emit(0x408008, 0x8000_0030);
    emit(0x418e24, bundle);
    emit(0x418e28, 0x8000_0030);
    emit(0x4064c8, 0x0180_0900);

    // HAL +0xd38, _nv031691rm. Keep the unrounded size for +0x304.
    let attrib = (vas.attrib >> 12) as u32;
    emit(0x418810, 0x8000_0000 | attrib);
    emit(0x419848, 0x1000_0000 | attrib);
    emit(0x419c2c, 0x1000_0000 | attrib);
    emit(0x419b00, attrib);
    emit(0x419b04, 0x8000_0000 | (GLOBAL_ATTRIB_BYTES >> 7));

    // HAL +0xd40, _nv031685rm. GR +15c0/+15c1 set. The beta
    // reservation uses maximum PPC width, alpha uses active TPCs.
    emit(0x405830, 0x320);
    emit(0x40585c, 0x800);
    emit(0x4064c4, 0x0200_ffff);
    let mut alpha = 0;
    let mut beta = 20 * ALPHA_STRIDE;
    for (gpc, counts) in tpcs.iter().enumerate() {
        let gpc = gpc as u32;
        let base = 0x500000 + gpc * 0x8000;
        for (ppc, &count) in counts.iter().enumerate() {
            let ppc = ppc as u32;
            let unit = base + 0x3000 + ppc * 0x200;
            emit(unit + 0xc0, 2 * BETA_STRIDE);
            emit(base + 0xc44 + 4 * ppc, 2 * 0x320);
            emit(unit + 0xf4, beta);
            emit(unit + 0xf0, 2 * 0x320);
            emit(unit + 0xe4, u32::from(count) * 0x800);
            emit(unit + 0xf8, alpha);
            emit(0x418ea0 + 4 * (3 * gpc + ppc), 2 * 0x320);
            beta += 2 * BETA_STRIDE;
            alpha += u32::from(count) * ALPHA_STRIDE;
        }
    }
    emit(0x4181e4, 0x100);
    emit(0x41befc, 0x100);
    Some(cursor / 8)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn global_patch(vas: Globals, tpcs: [[u8; 3]; 4], page: &mut [u8]) -> Option<usize> {
        if page.len() != PAGE || page.iter().any(|&b| b != 0) {
            return None;
        }
        emit_patch(vas, tpcs, |cursor, reg, data| {
            page[cursor..cursor + 4].copy_from_slice(&reg.to_le_bytes());
            page[cursor + 4..cursor + 8].copy_from_slice(&data.to_le_bytes());
        })
    }

    // FNV-1a over the ordered little-endian pairs emitted by the original
    // 580.178.04 instructions in Unicorn. All backing memory was simulated.
    fn digest(seed: u64, bytes: &[u8]) -> u64 {
        bytes
            .iter()
            .fold(seed, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x100000001b3))
    }

    const SEED: u64 = 0xcbf2_9ce4_8422_2325;
    const VAS: Globals = Globals {
        bundle: 0x2_052e_d000,
        pagepool: 0x2_052f_0000,
        attrib: 0x2_0531_0000,
    };

    #[test]
    fn external_patch_matches_hal_for_all_ppc_permutations() {
        let choices = [[1, 2, 2], [2, 1, 2], [2, 2, 1]];
        let mut hash = SEED;
        for i in 0..81 {
            let counts = [27, 9, 3, 1].map(|n| choices[i / n % 3]);
            let mut page = [0; PAGE];
            assert_eq!(global_patch(VAS, counts, &mut page), Some(103));
            assert_eq!(&page[108..112], &0x8000_83f0u32.to_le_bytes());
            assert!(page[BYTES..].iter().all(|&b| b == 0));
            hash = digest(hash, &page[..BYTES]);
        }
        assert_eq!(hash, 0x3e37_1974_b156_84b6);
    }

    #[test]
    fn external_patch_matches_hal_with_relocated_buffers() {
        let vas = Globals {
            bundle: 0xfc_4010_0000,
            pagepool: 0xfe_0000_0000,
            attrib: 0xc1_0100_0000,
        };
        let mut page = [0; PAGE];
        let counts = [[1, 2, 2], [2, 1, 2], [2, 2, 1], [1, 2, 2]];
        assert_eq!(global_patch(vas, counts, &mut page), Some(103));
        assert_eq!(digest(SEED, &page[..BYTES]), 0x4650_7d4b_b19f_d776);
    }

    #[test]
    fn rejects_unsupported_inputs_before_emission() {
        let counts = [[2, 2, 1]; 4];
        let mut page = [0; PAGE];
        for vas in [
            Globals { bundle: 0, ..VAS },
            Globals {
                pagepool: VAS.pagepool + 1,
                ..VAS
            },
            Globals {
                attrib: (1 << 40) - 4096,
                ..VAS
            },
            Globals {
                bundle: VAS.pagepool - 4096,
                ..VAS
            },
            Globals {
                pagepool: VAS.attrib + 0x41f000,
                ..VAS
            },
        ] {
            assert_eq!(global_patch(vas, counts, &mut page), None);
        }
        for bad in [[2, 2, 2], [2, 0, 2], [1, 1, 3], [255; 3]] {
            assert_eq!(global_patch(VAS, [bad; 4], &mut page), None);
        }
        assert_eq!(global_patch(VAS, counts, &mut page[..BYTES]), None);
        assert_eq!(page, [0; PAGE]);
        page[PAGE - 1] = 1;
        let original = page;
        assert_eq!(global_patch(VAS, counts, &mut page), None);
        assert_eq!(page, original);
    }
}
