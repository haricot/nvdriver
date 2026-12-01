//! Capacity admission for the GP102/104/106/107/108 framebuffer path.
//! See Nouveau nvkm/subdev/fb/gp102.c and nvkm/engine/device/base.c.
//! Reuse the existing LOCAL_MEMORY_RANGE decoder; no allocation or MMIO here.
//! Admission proves only a bounded decoded report, not memory initialization,
//! exclusive ownership, protection state, or safe placement.
use super::vram;
use crate::gpu::legacy_hal::chip::ChipId;
use nv_rs_abi::NvStatus;

pub const LOCAL_MEMORY_RANGE: u32 = 0x100ce0;
const ECC_MASK: u32 = 1 << 30;
const GIB: u64 = 1 << 30;

/// Initial qualification envelope for the encoded, pre-ECC capacity.
/// These are policy bounds, not asserted silicon limits or a SKU whitelist.
pub const MIN_REPORTED_BYTES: u64 = GIB;
pub const MAX_REPORTED_BYTES: u64 = 32 * GIB;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapacityError {
    UnsupportedChip(ChipId),
    Register(NvStatus),
    FallenOffBus,
    PriRejected(u32),
    EmptyRange,
    OutsideQualificationRange { reported_bytes: u64 },
}

/// A capacity report admitted for a specific caller-supplied chip.
/// The caller must establish the actual chip identity and own/serialize any
/// register access. This value confers no authority to allocate or write VRAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gp10xCapacity {
    chip: ChipId,
    raw: u32,
    reported_bytes: u64,
    addressable_bytes: u64,
}

pub const fn supports_capacity_register(chip: ChipId) -> bool {
    matches!(
        chip,
        ChipId::Gp102 | ChipId::Gp104 | ChipId::Gp106 | ChipId::Gp107 | ChipId::Gp108
    )
}

fn require_supported(chip: ChipId) -> Result<(), CapacityError> {
    if supports_capacity_register(chip) {
        Ok(())
    } else {
        Err(CapacityError::UnsupportedChip(chip))
    }
}

impl Gp10xCapacity {
    /// Admit a supplied register word without touching hardware.
    pub fn from_register(chip: ChipId, raw: u32) -> Result<Self, CapacityError> {
        require_supported(chip)?;
        if raw == u32::MAX {
            return Err(CapacityError::FallenOffBus);
        }
        // Match the PRI rejection family recognized by upstream placement.
        // Check before decoding: even an error word can encode plausible size.
        if raw >> 20 == 0xbad {
            return Err(CapacityError::PriRejected(raw));
        }
        let reported_bytes = vram::usable_bytes(raw & !ECC_MASK);
        if reported_bytes == 0 {
            return Err(CapacityError::EmptyRange);
        }
        if !(MIN_REPORTED_BYTES..=MAX_REPORTED_BYTES).contains(&reported_bytes) {
            return Err(CapacityError::OutsideQualificationRange { reported_bytes });
        }
        let addressable_bytes = vram::usable_bytes(raw);
        Ok(Self {
            chip,
            raw,
            reported_bytes,
            addressable_bytes,
        })
    }

    /// Request exactly one read from a caller-owned provider, preserving
    /// transport errors. No writes, retries, defaults or implicit BAR1 lookup.
    /// Unsupported chips are refused before invoking the provider.
    pub fn read(
        chip: ChipId,
        read32: impl FnOnce(u32) -> Result<u32, NvStatus>,
    ) -> Result<Self, CapacityError> {
        require_supported(chip)?;
        let raw = read32(LOCAL_MEMORY_RANGE).map_err(CapacityError::Register)?;
        Self::from_register(chip, raw)
    }

    pub const fn chip(self) -> ChipId {
        self.chip
    }

    pub const fn raw(self) -> u32 {
        self.raw
    }

    /// Register-encoded capacity before the decoder's ECC adjustment.
    /// Not an independent measurement of physical DRAM.
    pub const fn reported_bytes(self) -> u64 {
        self.reported_bytes
    }

    pub const fn addressable_bytes(self) -> u64 {
        self.addressable_bytes
    }

    pub const fn ecc_bit_set(self) -> bool {
        self.raw & ECC_MASK != 0
    }
}
