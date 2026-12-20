//! Exact GP104 RM NVDEC signature evidence. No register acquisition or loader.
//! A supplied Result must come from an independently qualified transport.
//! Even coherent evidence does not grant ownership or authorize execution.
use super::{firmware_signature, gp104_nvdec_ownership as ownership, nvdec_hs_run};
use crate::mmu::gp10x_reservations::CaptureId;
use nv_rs_abi::NvStatus;

pub const IMAGE_SELECTOR: u32 = 0x21644;
pub const PMU_SELECTOR: u32 = 0x10ac08;
pub const BUNDLE: u32 = 0x1146f18;
pub(super) const IMAGE_TAGS: (u32, u32) = (0x23, 0x18);
pub const IMAGE_BYTES: usize = 3584;
pub const PATCH_LOCATION: u32 = 3328;
pub const SIGNATURE_BYTES: u32 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    ForeignCapture,
    MixedOrigin,
    WrongOffset,
    Transport(NvStatus),
    InvalidWord(u32),
    Layout,
    Signature(firmware_signature::Error),
    Ownership(ownership::Error),
}

/// An offset, result and provenance are kept together. CaptureId is only
/// a correlation label. In particular, raw 0x3d is not intrinsically an
/// error: the supplier must distinguish transport failure from register data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    pub id: CaptureId,
    pub origin: ownership::Origin,
    pub offset: u32,
    pub result: Result<u32, NvStatus>,
}

fn word(sample: Sample, expected: u32) -> Result<u32, Error> {
    if sample.offset != expected {
        return Err(Error::WrongOffset);
    }
    let raw = sample.result.map_err(Error::Transport)?;
    if raw == u32::MAX || raw >> 20 == 0xbad {
        return Err(Error::InvalidWord(raw));
    }
    Ok(raw)
}

impl Sample {
    pub(super) fn image_slot(self) -> Result<bool, Error> {
        Ok(word(self, IMAGE_SELECTOR)? & 1 == 0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signature {
    Production,
    Debug,
}

impl Signature {
    /// _nv016965rm. Callers must validate the transport word first.
    pub(crate) fn from_pmu(word: u32) -> Self {
        if word & (1 << 20) != 0 {
            Self::Debug
        } else {
            Self::Production
        }
    }
}

/// Selection evidence, not an execution token. No implicit default on refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    id: CaptureId,
    origin: ownership::Origin,
    image_slot: bool,
    signature: Signature,
}

impl Selection {
    pub fn from_samples(image: Sample, pmu: Sample) -> Result<Self, Error> {
        if image.id != pmu.id {
            return Err(Error::ForeignCapture);
        }
        if image.origin != pmu.origin {
            return Err(Error::MixedOrigin);
        }
        let image_slot = image.image_slot()?;
        let pmu_word = word(pmu, PMU_SELECTOR)?;
        Ok(Self {
            id: image.id,
            origin: image.origin,
            image_slot,
            signature: Signature::from_pmu(pmu_word),
        })
    }

    pub const fn image_slot(self) -> bool {
        self.image_slot
    }

    pub const fn signature(self) -> Signature {
        self.signature
    }

    /// The original exact bundle has neither preferred alternate tag.
    /// This describes the already-qualified bundle, not arbitrary packs.
    pub const fn exact_image_tags(self) -> (u32, u32) {
        IMAGE_TAGS
    }

    pub const fn origin(self) -> ownership::Origin {
        self.origin
    }

    /// Correlate with the existing ownership contract. Its terminal
    /// NativeProviderAbsent blocker remains in force even on agreement.
    pub fn review(self, inputs: ownership::Inputs) -> Result<ownership::Blocker, Error> {
        if self.id != inputs.id {
            return Err(Error::ForeignCapture);
        }
        let blocker = ownership::review(inputs).map_err(Error::Ownership)?;
        if blocker == ownership::Blocker::NativeProviderAbsent
            && self.origin != ownership::Origin::OwnerAssertion
        {
            return Ok(ownership::Blocker::NonOwnerSource);
        }
        Ok(blocker)
    }

    /// Offline placement only. The caller must independently verify bundle
    /// provenance and exact contents before using this evidence. Metadata
    /// equality is not a cryptographic check. No transfer or start API.
    pub fn patch_offline(
        self,
        prepared: nvdec_hs_run::Prepared<'_>,
    ) -> Result<firmware_signature::Applied, Error> {
        if prepared.image.len() != IMAGE_BYTES
            || prepared.layout != nvdec_hs_run::Layout([0, 256, 3328, 256, 1, 256, 3072, 256, 0])
            || prepared.patch_location != PATCH_LOCATION
            || prepared.patch_index != 0
            || prepared.signature_bytes != SIGNATURE_BYTES
            || prepared.signature_count != 1
            || prepared.versions != [0; 3]
            || prepared.debug_signature.len() < SIGNATURE_BYTES as usize
            || prepared.production_signature.len() < SIGNATURE_BYTES as usize
        {
            return Err(Error::Layout);
        }
        firmware_signature::apply(
            prepared.image,
            &prepared.production_signature[..SIGNATURE_BYTES as usize],
            &prepared.debug_signature[..SIGNATURE_BYTES as usize],
            firmware_signature::Policy {
                debug_fuse: self.signature == Signature::Debug,
                signature_version: 0,
                maximum_version: 0,
                signature_count: 1,
                signature_bytes: SIGNATURE_BYTES,
                patch_location: PATCH_LOCATION,
                patch_index: 0,
            },
        )
        .map_err(Error::Signature)
    }
}

#[cfg(test)]
#[path = "gp104_nvdec_signature_tests.rs"]
mod tests;
