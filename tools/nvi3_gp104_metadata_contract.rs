//! Audit-only structural contract. No runtime binding, no firmware admission.
//! Values without established meaning remain private. Synthetic tests only.
#![no_std]

const METADATA_BYTES: usize = 36;
const WORDS: usize = 9;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FieldEvidence {
    ObservedUnclassified,
    ImageRelativeComponent,
    NoSelectedReadEvidence,
}

pub const EVIDENCE: [FieldEvidence; WORDS] = [
    FieldEvidence::ObservedUnclassified,
    FieldEvidence::ObservedUnclassified,
    FieldEvidence::ImageRelativeComponent,
    FieldEvidence::ObservedUnclassified,
    FieldEvidence::NoSelectedReadEvidence,
    FieldEvidence::ObservedUnclassified,
    FieldEvidence::ObservedUnclassified,
    FieldEvidence::NoSelectedReadEvidence,
    FieldEvidence::NoSelectedReadEvidence,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StructuralError {
    Length,
    ImageLength,
    AddressOverflow,
    AddressOutsideImage,
}

/// Private little-endian words; intentionally no Debug, raw getter,
/// serialization, hardware methods or conversion into an admission token.
pub struct Metadata {
    words: [u32; WORDS],
}

impl Metadata {
    pub fn parse(bytes: &[u8]) -> Result<Self, StructuralError> {
        if bytes.len() != METADATA_BYTES {
            return Err(StructuralError::Length);
        }
        let mut words = [0; WORDS];
        for (word, chunk) in words.iter_mut().zip(bytes.chunks_exact(4)) {
            *word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        Ok(Self { words })
    }

    /// Audit-only predicate already observed in A.2B.3b. No actual address
    /// is returned; does not establish a region schema or an executable image.
    pub fn check_structure(&self, image_bytes: u32) -> Result<(), StructuralError> {
        if image_bytes == 0 {
            return Err(StructuralError::ImageLength);
        }
        let relative = self.words[2]
            .checked_add(0x200)
            .ok_or(StructuralError::AddressOverflow)?;
        if relative >= image_bytes {
            return Err(StructuralError::AddressOutsideImage);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic(word: u32) -> [u8; METADATA_BYTES] {
        let mut bytes = [0u8; METADATA_BYTES];
        bytes[8..12].copy_from_slice(&word.to_le_bytes());
        bytes
    }

    #[test]
    fn exact_length_and_little_endian() {
        let m = Metadata::parse(&synthetic(0x1234)).ok().unwrap();
        assert_eq!(m.words[2], 0x1234);
        assert_eq!(m.check_structure(0x2000), Ok(()));
    }

    #[test]
    fn truncated_and_extended_refused() {
        for size in [0, 1, 35, 37, 72] {
            let bytes = [0; 72];
            assert!(matches!(Metadata::parse(&bytes[..size]), Err(StructuralError::Length)));
        }
    }

    #[test]
    fn image_boundaries_and_empty_refused() {
        let m = Metadata::parse(&synthetic(0x100)).ok().unwrap();
        assert_eq!(m.check_structure(0x301), Ok(()));
        assert_eq!(m.check_structure(0x300), Err(StructuralError::AddressOutsideImage));
        assert_eq!(m.check_structure(0x2ff), Err(StructuralError::AddressOutsideImage));
        assert_eq!(m.check_structure(0), Err(StructuralError::ImageLength));
    }

    #[test]
    fn arithmetic_overflow_refused() {
        let m = Metadata::parse(&synthetic(u32::MAX)).ok().unwrap();
        assert_eq!(m.check_structure(u32::MAX), Err(StructuralError::AddressOverflow));
    }

    #[test]
    fn unclassified_words_preserved_not_interpreted() {
        let mut bytes = synthetic(0x100);
        for i in [0usize, 1, 3, 4, 5, 6, 7, 8] {
            bytes[i*4..i*4+4].copy_from_slice(&u32::MAX.to_le_bytes());
        }
        let m = Metadata::parse(&bytes).ok().unwrap();
        for i in [0usize, 1, 3, 4, 5, 6, 7, 8] {
            assert_eq!(m.words[i], u32::MAX);
        }
        assert_eq!(m.check_structure(0x301), Ok(()));
    }

    #[test]
    fn evidence_partition_exact() {
        assert_eq!(EVIDENCE.iter().filter(|&&e| e == FieldEvidence::ObservedUnclassified).count(), 5);
        assert_eq!(EVIDENCE.iter().filter(|&&e| e == FieldEvidence::NoSelectedReadEvidence).count(), 3);
        assert_eq!(EVIDENCE[2], FieldEvidence::ImageRelativeComponent);
    }
}
