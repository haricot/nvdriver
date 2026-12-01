//! Audit-only typed extension; not an original hardware ABI.
#![no_std]
#![forbid(unsafe_code)]

const BYTES: usize = 36;
const BIAS: u64 = 0x200;

#[derive(Clone, Copy, PartialEq, Eq)]
struct ObservedWord(u32);
#[derive(Clone, Copy, PartialEq, Eq)]
struct RelativeComponent(u32);
#[derive(Clone, Copy, PartialEq, Eq)]
struct OpaqueWord(u32);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuditError {
    Length,
    EmptyImage,
    OutsideImage,
    AddressOverflow,
    SubtractionUnderflow,
}

/// Audit representation only. No raw public getter, serialization or
/// conversion to a device address, executable image or admission token.
pub struct RegionEvidence {
    observed: [ObservedWord; 5],
    relative: RelativeComponent,
    opaque: [OpaqueWord; 3],
}

impl RegionEvidence {
    pub fn parse(bytes: &[u8]) -> Result<Self, AuditError> {
        if bytes.len() != BYTES {
            return Err(AuditError::Length);
        }
        let mut words = [0u32; 9];
        for (w, c) in words.iter_mut().zip(bytes.chunks_exact(4)) {
            *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        Ok(Self {
            observed: [ObservedWord(words[0]), ObservedWord(words[1]),
                       ObservedWord(words[3]), ObservedWord(words[5]),
                       ObservedWord(words[6])],
            relative: RelativeComponent(words[2]),
            opaque: [OpaqueWord(words[4]), OpaqueWord(words[7]), OpaqueWord(words[8])],
        })
    }

    fn words(&self) -> [u32; 9] {
        [self.observed[0].0, self.observed[1].0, self.relative.0,
         self.observed[2].0, self.opaque[0].0, self.observed[3].0,
         self.observed[4].0, self.opaque[1].0, self.opaque[2].0]
    }

    /// Check lossless representation against caller-owned input without
    /// returning decoded payload or values.
    pub fn matches_input(&self, bytes: &[u8]) -> bool {
        bytes.len() == BYTES &&
            self.words().iter().zip(bytes.chunks_exact(4))
                .all(|(w,c)| w.to_le_bytes().as_slice() == c)
    }

    // Architectural value semantics of the selected instructions.
    // These are not claims about the flags, reachability or subsequent uses.
    fn original_sub(&self, lhs: u32) -> u32 {
        lhs.wrapping_sub(self.relative.0)
    }

    fn original_lea(&self, base: u64) -> u64 {
        base.wrapping_add(u64::from(self.relative.0)).wrapping_add(BIAS)
    }

    fn wide_pair(&self) -> u64 {
        u64::from(self.observed[3].0) | (u64::from(self.observed[4].0) << 32)
    }

    /// Audit-only relation comparison; caller supplies candidate results.
    pub fn matches_observed_relations(&self, lhs: u32, base: u64,
                                      sub: u32, lea: u64, wide: u64) -> bool {
        self.original_sub(lhs) == sub &&
        self.original_lea(base) == lea &&
        self.wide_pair() == wide
    }

    /// Additional defensive predicate, not an original NVIDIA policy.
    /// No computed address or region is returned.
    pub fn check_defensive(&self, lhs: u32, base: u64,
                           image_bytes: u64) -> Result<(), AuditError> {
        if image_bytes == 0 {
            return Err(AuditError::EmptyImage);
        }
        lhs.checked_sub(self.relative.0).ok_or(AuditError::SubtractionUnderflow)?;
        let offset = u64::from(self.relative.0) + BIAS;
        if offset >= image_bytes {
            return Err(AuditError::OutsideImage);
        }
        base.checked_add(offset).ok_or(AuditError::AddressOverflow)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(words: [u32; 9]) -> [u8; BYTES] {
        let mut out = [0; BYTES];
        for (w,c) in words.iter().zip(out.chunks_exact_mut(4)) {
            c.copy_from_slice(&w.to_le_bytes());
        }
        out
    }
    fn relative(w: u32) -> RegionEvidence {
        let mut words = [0;9];
        words[2] = w;
        RegionEvidence::parse(&fixture(words)).ok().unwrap()
    }
    #[test]
    fn exact_partition_and_roundtrip() {
        let words = [1,2,3,4,5,6,7,8,9];
        let bytes = fixture(words);
        let m = RegionEvidence::parse(&bytes).ok().unwrap();
        assert!(m.matches_input(&bytes));
        assert_eq!(m.words(), words);
        assert!(m.observed.iter().map(|w| w.0).eq([1,2,4,6,7]));
        assert!(m.opaque.iter().map(|w| w.0).eq([5,8,9]));
    }
    #[test]
    fn invalid_length() {
        for n in [0,1,35,37,72] {
            assert!(matches!(RegionEvidence::parse(&[0;72][..n]),Err(AuditError::Length)));
        }
    }
    #[test]
    fn all_byte_mutations_detected() {
        let bytes = fixture([u32::MAX;9]);
        let m = RegionEvidence::parse(&bytes).ok().unwrap();
        for i in 0..BYTES {
            let mut bad = bytes;
            bad[i] ^= 1;
            assert!(!m.matches_input(&bad));
        }
    }
    #[test]
    fn opaque_words_independent() {
        let a = relative(7);
        let b = RegionEvidence::parse(&fixture([0,0,7,0,u32::MAX,0,0,42,99])).ok().unwrap();
        assert_eq!(a.original_sub(12), b.original_sub(12));
        assert_eq!(a.original_lea(100), b.original_lea(100));
        assert_eq!(a.wide_pair(), b.wide_pair());
        assert_eq!(a.check_defensive(12,100,1024),b.check_defensive(12,100,1024));
    }
    #[test]
    fn subtraction_wraps_u32() {
        assert_eq!(relative(1).original_sub(0),u32::MAX);
        assert_eq!(relative(u32::MAX).original_sub(u32::MAX),0);
    }
    #[test]
    fn lea_zero_extends_and_wraps_u64() {
        assert_eq!(relative(u32::MAX).original_lea(0),0x1_0000_01ff);
        assert_eq!(relative(1).original_lea(u64::MAX),0x200);
    }
    #[test]
    fn wide_copy_little_endian() {
        let m=RegionEvidence::parse(&fixture([0,0,0,0,0,0x89abcdef,0x12345678,0,0])).ok().unwrap();
        assert!(m.matches_observed_relations(0,0,0,0x200,0x1234567889abcdef));
        assert!(!m.matches_observed_relations(0,0,0,0x200,0x89abcdef12345678));
    }
    #[test]
    fn defensive_bounds() {
        let m=relative(0x100);
        assert_eq!(m.check_defensive(0x100,0,0x301),Ok(()));
        assert_eq!(m.check_defensive(0x100,0,0x300),Err(AuditError::OutsideImage));
        assert_eq!(m.check_defensive(0x100,0,0),Err(AuditError::EmptyImage));
        assert_eq!(m.check_defensive(0xff,0,0x301),Err(AuditError::SubtractionUnderflow));
        assert_eq!(m.check_defensive(0x100,u64::MAX,0x301),Err(AuditError::AddressOverflow));
    }
}
