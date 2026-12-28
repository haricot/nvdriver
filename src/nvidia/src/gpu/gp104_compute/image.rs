// SPDX-License-Identifier: MIT
//! First failed comparison in the private channel's existing readback.
//! Addresses are diagnostic only. Never follow a value from the image.

/// Stable laboratory identifiers. PTE failures name the *mapped GPU VA*,
/// not a physical page table slot. Offsets are bytes within the binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Area {
    Channel = 1,
    Link = 2,
    Layout = 3,
    Main = 4,
    GroupCopy = 5,
    Nonzero = 6,
    Hash = 7,
    Instance = 8,
    GlobalPte = 9,
    GroupPte = 10,
    RingPte = 11,
    Ramfc = 12,
    Userd = 13,
    Ring = 14,
    Minimum = 15,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Mismatch = 1,
    Unreadable = 2,
    Metadata = 3,
    MissingReference = 4,
}

/// Stock divergence SD-34. Only the private channel's final readback follows a completed submission.
/// A parked channel keeps the creation image even after withdrawal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivateImage {
    Initial,
    Executed,
}

impl PrivateImage {
    /// GP104 can save HOST state into TARGET and set FIRST in PB_HEADER.
    /// Accept only the complete words seen on the Max-Q. Preserve the raw
    /// sample and the creation value for any failure, including a lost read.
    pub fn check_word(
        self,
        area: Area,
        offset: u32,
        address: u64,
        expected: u32,
        observed: Option<u32>,
    ) -> Result<(), Failure> {
        if self == Self::Executed
            && matches!(
                (area, offset, expected, observed),
                (Area::Instance, 0xac, 0, Some(0x0300_0000))
                    | (Area::Ramfc, 0x84, 0x2040_0000, Some(0x6040_0000))
            )
        {
            return Ok(());
        }
        Failure::word(area, offset, address, expected, observed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    pub area: Area,
    pub kind: Kind,
    pub offset: u32,
    pub address: u64,
    pub expected: u64,
    pub observed: u64,
}

impl Failure {
    pub const fn metadata(area: Area) -> Self {
        Self {
            area,
            kind: Kind::Metadata,
            offset: 0,
            address: 0,
            expected: 0,
            observed: 0,
        }
    }

    pub(super) fn missing_main(offset: u32, address: u64) -> Self {
        Self {
            kind: Kind::MissingReference,
            offset,
            address,
            ..Self::metadata(Area::Main)
        }
    }

    /// Keep a failed transport distinct from a successfully read zero.
    pub(super) fn compare(
        area: Area,
        offset: u32,
        address: u64,
        expected: u64,
        observed: Option<u64>,
    ) -> Result<(), Self> {
        if observed == Some(expected) {
            return Ok(());
        }
        Err(Self {
            area,
            kind: if observed.is_some() {
                Kind::Mismatch
            } else {
                Kind::Unreadable
            },
            offset,
            address,
            expected,
            observed: observed.unwrap_or_default(),
        })
    }

    pub fn word(
        area: Area,
        offset: u32,
        address: u64,
        expected: u32,
        observed: Option<u32>,
    ) -> Result<(), Self> {
        Self::compare(
            area,
            offset,
            address,
            expected.into(),
            observed.map(u64::from),
        )
    }
}
