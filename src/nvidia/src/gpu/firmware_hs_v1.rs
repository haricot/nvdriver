//! Typed, offline input adapter for the observed GP102/GP104 NVDEC scrubber.
//! NVIDIA HS v1, magic 0x10de, indirect patch words. This intentionally
//! accepts only the observed layout, not arbitrary HS images. Layout is
//! not provenance, engine compatibility, or hardware authentication.
use super::firmware_signature;

pub const FILE_BYTES: usize = 0xf00;
pub const DMEM_BYTES: usize = 0x100;
const BIN: [u32; 6] = [0x10de, 1, 0xf00, 0x100, 0x200, 0xd00];
const HS: [u32; 8] = [0x120, 16, 0x130, 16, 0x140, 0x144, 0x148, 36];
const PATCH: [u32; 2] = [0xc00, 0];
const LOAD: [u32; 7] = [0, 0x100, 0xc00, 0x100, 1, 0x100, 0xb00];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Length,
    BinaryHeader,
    SignatureHeader,
    Patch,
    LoadHeader,
    DmemLength,
    Signature(firmware_signature::Error),
}

/// Explicit selection by the caller. This does not discover the fuse
/// state and never substitutes the other signature on failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureMode {
    Production,
    Debug,
}

/// Relative Falcon destination; no MMIO or physical engine is implied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment<'a> {
    pub destination: u32,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct Gp104Scrubber<'a> {
    file: &'a [u8],
}

fn matches_words(file: &[u8], offset: usize, expected: &[u32]) -> bool {
    let Some(bytes) = file.get(offset..offset + expected.len() * 4) else {
        return false;
    };
    bytes
        .chunks_exact(4)
        .zip(expected)
        .all(|(word, value)| word == value.to_le_bytes())
}

impl<'a> Gp104Scrubber<'a> {
    /// All interpreted layout words must match the measured profile.
    /// The remaining eight load-header bytes are not interpreted.
    /// The caller must independently verify firmware identity.
    pub fn parse(file: &'a [u8]) -> Result<Self, Error> {
        if file.len() != FILE_BYTES {
            return Err(Error::Length);
        }
        if !matches_words(file, 0, &BIN) {
            return Err(Error::BinaryHeader);
        }
        if !matches_words(file, 0x100, &HS) {
            return Err(Error::SignatureHeader);
        }
        if !matches_words(file, 0x140, &PATCH) {
            return Err(Error::Patch);
        }
        if !matches_words(file, 0x148, &LOAD) {
            return Err(Error::LoadHeader);
        }
        Ok(Self { file })
    }

    pub const fn boot_entry(&self) -> u32 {
        0
    }

    pub fn nonsecure_imem(&self) -> Segment<'a> {
        Segment {
            destination: 0,
            bytes: &self.file[0x200..0x300],
        }
    }

    pub fn secure_imem(&self) -> Segment<'a> {
        Segment {
            destination: 0x100,
            bytes: &self.file[0x300..0xe00],
        }
    }

    pub fn original_dmem(&self) -> Segment<'a> {
        Segment {
            destination: 0,
            bytes: &self.file[0xe00..0xf00],
        }
    }

    pub fn signature(&self, mode: SignatureMode) -> &'a [u8] {
        match mode {
            SignatureMode::Production => &self.file[0x130..0x140],
            SignatureMode::Debug => &self.file[0x120..0x130],
        }
    }

    /// Copy the original DMEM into caller-owned scratch, then use the
    /// existing signature-word placement service with the fixed one-
    /// signature profile. No image bytes or device registers are changed.
    /// A wrong scratch length is refused before any write.
    pub fn prepare_dmem(&self, mode: SignatureMode, scratch: &mut [u8]) -> Result<(), Error> {
        if scratch.len() != DMEM_BYTES {
            return Err(Error::DmemLength);
        }
        for (destination, source) in scratch.iter_mut().zip(self.original_dmem().bytes) {
            *destination = core::hint::black_box(*source);
        }
        firmware_signature::apply(
            scratch,
            self.signature(SignatureMode::Production),
            self.signature(SignatureMode::Debug),
            firmware_signature::Policy {
                debug_fuse: mode == SignatureMode::Debug,
                signature_version: 0,
                maximum_version: 0,
                signature_count: 1,
                signature_bytes: 16,
                patch_location: 0,
                patch_index: 0,
            },
        )
        .map_err(Error::Signature)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;

    fn put(file: &mut [u8], offset: usize, words: &[u32]) {
        for (index, word) in words.iter().enumerate() {
            let start = offset + index * 4;
            file[start..start + 4].copy_from_slice(&word.to_le_bytes());
        }
    }

    // Synthetic data only, no NVIDIA firmware or real signatures embedded.
    fn fixture() -> std::vec::Vec<u8> {
        let mut file = vec![0; FILE_BYTES];
        put(&mut file, 0, &BIN);
        put(&mut file, 0x100, &HS);
        put(&mut file, 0x140, &PATCH);
        put(&mut file, 0x148, &LOAD);
        file[0x120..0x130].fill(0x22);
        file[0x130..0x140].fill(0x33);
        file[0x200..0x300].fill(0x44);
        file[0x300..0xe00].fill(0x55);
        file[0xe00..0xf00].fill(0x66);
        file
    }

    fn verify_segments(file: &[u8]) {
        let image = Gp104Scrubber::parse(file).unwrap();
        assert_eq!(image.boot_entry(), 0);
        assert_eq!(
            image.nonsecure_imem(),
            Segment {
                destination: 0,
                bytes: &file[0x200..0x300],
            }
        );
        assert_eq!(
            image.secure_imem(),
            Segment {
                destination: 0x100,
                bytes: &file[0x300..0xe00],
            }
        );
        assert_eq!(
            image.original_dmem(),
            Segment {
                destination: 0,
                bytes: &file[0xe00..0xf00],
            }
        );
        let mut scratch = vec![0; DMEM_BYTES];
        for (mode, signature) in [
            (SignatureMode::Production, &file[0x130..0x140]),
            (SignatureMode::Debug, &file[0x120..0x130]),
        ] {
            assert_eq!(image.signature(mode), signature);
            image.prepare_dmem(mode, &mut scratch).unwrap();
            assert_eq!(&scratch[..16], signature);
            assert_eq!(&scratch[16..], &file[0xe10..0xf00]);
        }
    }

    #[test]
    fn exact_profile_and_both_signature_modes() {
        let file = fixture();
        let original = file.clone();
        verify_segments(&file);
        assert_eq!(file, original);
    }

    #[test]
    fn rejects_every_truncation_and_extension() {
        let mut file = fixture();
        for length in 0..FILE_BYTES {
            assert_eq!(
                Gp104Scrubber::parse(&file[..length]).unwrap_err(),
                Error::Length
            );
        }
        file.push(0);
        assert_eq!(
            Gp104Scrubber::parse(&file).unwrap_err(),
            Error::Length
        );
    }

    #[test]
    fn rejects_each_interpreted_header_word_mutation() {
        let file = fixture();
        for (offset, words, error) in [
            (0, BIN.len(), Error::BinaryHeader),
            (0x100, HS.len(), Error::SignatureHeader),
            (0x140, PATCH.len(), Error::Patch),
            (0x148, LOAD.len(), Error::LoadHeader),
        ] {
            for index in 0..words {
                for bit in 0..32 {
                    let mut bad = file.clone();
                    bad[offset + index * 4 + bit / 8] ^= 1 << (bit % 8);
                    assert_eq!(Gp104Scrubber::parse(&bad).unwrap_err(), error);
                }
            }
        }
        std::println!("NVDRIVER_GP104_HS_HEADER_MUTATIONS=PASS cases=736");
    }

    #[test]
    fn wrong_scratch_length_is_nonmutating() {
        let file = fixture();
        let image = Gp104Scrubber::parse(&file).unwrap();
        for len in [0, 15, 255, 257] {
            let mut scratch = vec![0xa5; len];
            assert_eq!(
                image.prepare_dmem(SignatureMode::Production, &mut scratch),
                Err(Error::DmemLength)
            );
            assert!(scratch.iter().all(|byte| *byte == 0xa5));
        }
    }

    #[test]
    #[ignore = "requires locally supplied and independently hashed GP104 scrubber"]
    fn physical_firmware_layout_parity() {
        let path = std::env::var_os("NV_RS_GP104_SCRUBBER")
            .expect("supply the independently verified scrubber file");
        let file = std::fs::read(path).unwrap();
        verify_segments(&file);
        std::println!(
            "NVDRIVER_NVI3_0B3C4B5_HS_ADAPTER=PASS \
             imem_nonsecure=256 imem_secure=2816 dmem=256 \
             signature_modes=2 physical_gpu_access=false"
        );
    }
}
