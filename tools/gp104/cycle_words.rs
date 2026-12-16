//! Only the offline scenario's projections. No register access.
pub const REGS: [usize; 21] = [
    0x62c03c, 0x62c83c, 0x62d03c, 0x62d83c, 0x62c064, 0x62c864, 0x62d064, 0x62d864, 0xe610, 0xe61c,
    0xe1b8, 0x620018, 0x620028, 0x620034, 0x620818, 0x620828, 0x620834, 0x621018, 0x621028,
    0x621034, 0x616300,
];

pub fn project(mut words: [u32; 21], limit: bool) -> [u32; 21] {
    // _nv035333rm observes the first four, _nv025077rm compares
    // low six bits but writes a whole word in the limit=63 fixture.
    if limit {
        for x in &mut words[4..8] {
            if *x & 63 != 63 {
                *x = 63;
            }
        }
    }
    // _nv023770rm sets 0xa first. _nv023465rm then selects 0xf
    // for both entries with +3d00 clear and no mapped heads.
    words[8] |= 15;
    words[9] |= 15;
    words[10] &= !0x0180_0000;
    for triplet in words[11..20].chunks_exact_mut(3) {
        triplet[0] &= !0x8000;
        triplet[1] &= !15;
        triplet[2] &= !15;
    }
    words[20] &= !0x7fff;
    words
}

pub fn delta(words: [u32; 21], limit: bool) -> [u32; 21] {
    let after = project(words, limit);
    std::array::from_fn(|i| words[i] ^ after[i])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn word_or_field() {
        let v = project([0xa555_aaaa; 21], true);
        assert_eq!(&v[..4], &[0xa555_aaaa; 4]);
        assert_eq!(&v[4..8], &[63; 4]);
        assert_eq!(&v[8..11], &[0xa555_aaaf, 0xa555_aaaf, 0xa455_aaaa]);
        assert_eq!(&v[11..14], &[0xa555_2aaa, 0xa555_aaa0, 0xa555_aaa0]);
        assert_eq!(v[20], 0xa555_8000);
        assert_eq!(&delta([0x8000_003f; 21], true)[4..8], &[0; 4]);
        assert_eq!(&delta([0; 21], false)[4..8], &[0; 4]);
    }
}
