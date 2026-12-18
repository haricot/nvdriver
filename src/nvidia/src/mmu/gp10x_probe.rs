//! GP10x indexed reservation observations. No hardware backend in core.
//! The caller owns power, serialization and recovery on the same GPU.
//! Only index selection/restoration is modeled; no VRAM/protection writes.
use super::{
    gp10x_reservations::Wpr1Observation,
    gp10x_vram::{supports_capacity_register, CapacityError, Gp10xCapacity, LOCAL_MEMORY_RANGE},
};
use crate::gpu::{
    acr_wpr_region::{self, Region},
    legacy_hal::chip::ChipId,
};

pub const WPR_INDEX: u32 = 0x100cd4;
pub const VPR_INDEX: u32 = 0x100cd0;
const SELECTOR_MASK: u32 = 0xf;
/// _nv045156rm checks two echo bits even though _nv044833rm only asks
/// for indices 0, 1 and 2. A saved cursor can also be at index 3.
pub const INDEXED_VPR_SELECTOR_MASK: u32 = 0x3;

pub trait Io {
    type Error;
    fn read32(&mut self, offset: u32) -> Result<u32, Self::Error>;
    fn write32(&mut self, offset: u32, value: u32) -> Result<(), Self::Error>;

    /// Save or verify a cursor without advancing it. A transport with
    /// advancing reads must complete and check the observed cycle here.
    /// The indexed data reads themselves always use read32.
    fn read_cursor(&mut self, offset: u32) -> Result<u32, Self::Error> {
        self.read32(offset)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault<E> {
    Io {
        offset: u32,
        write: bool,
        error: E,
    },
    InvalidWord {
        offset: u32,
        raw: u32,
    },
    SelectorMismatch {
        offset: u32,
        expected: u32,
        raw: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error<E> {
    RecoveryRequired,
    Capacity(CapacityError),
    Access(Fault<E>),
    Restore {
        primary: Option<Fault<E>>,
        failure: Fault<E>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observations {
    pub capacity: Gp10xCapacity,
    pub wpr1: Wpr1Observation,
    pub vpr_status: u32,
}

/// GP104 diagnostic only: inclusive-end original OBJACR outputs, not
/// a normalized reservation inventory. Reversed bounds are preserved in
/// the original output representation; never interpret them as absence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gp104WprObservations {
    pub capacity: Gp10xCapacity,
    pub regions: [Region; 2],
    /// Original read order: 2, 3, 0, 1, 4, 5, 0, 1.
    /// Preserve repeated attribute reads independently.
    /// These words do not establish protection enablement.
    pub raw_reads: [u32; 8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pending {
    offset: u32,
    selector: u32,
    mask: u32,
}

/// Stateful selector transaction. Keep this instance on the same serialized
/// GPU until recovery succeeds. Never discard pending recovery and retry
/// with a fresh instance. No implicit Drop writes.
#[derive(Default)]
#[must_use]
pub struct Probe {
    pending: Option<Pending>,
}

fn read<I: Io>(io: &mut I, offset: u32) -> Result<u32, Fault<I::Error>> {
    io.read32(offset).map_err(|error| Fault::Io {
        offset,
        write: false,
        error,
    })
}

fn checked_cursor<I: Io>(io: &mut I, offset: u32) -> Result<u32, Fault<I::Error>> {
    let raw = io.read_cursor(offset).map_err(|error| Fault::Io {
        offset,
        write: false,
        error,
    })?;
    checked_word(offset, raw)
}

fn checked_word<E>(offset: u32, raw: u32) -> Result<u32, Fault<E>> {
    if raw == u32::MAX || raw >> 20 == 0xbad {
        return Err(Fault::InvalidWord { offset, raw });
    }
    Ok(raw)
}

fn select<I: Io>(io: &mut I, offset: u32, selector: u32) -> Result<(), Fault<I::Error>> {
    io.write32(offset, selector).map_err(|error| Fault::Io {
        offset,
        write: true,
        error,
    })
}

fn selected<I: Io>(io: &mut I, offset: u32, selector: u32) -> Result<u32, Fault<I::Error>> {
    selected_masked(io, offset, selector, SELECTOR_MASK)
}

fn selected_masked<I: Io>(
    io: &mut I,
    offset: u32,
    selector: u32,
    mask: u32,
) -> Result<u32, Fault<I::Error>> {
    let raw = checked_word(offset, read(io, offset)?)?;
    check_echo(offset, raw, selector, mask)
}

fn check_echo<E>(offset: u32, raw: u32, selector: u32, mask: u32) -> Result<u32, Fault<E>> {
    // Refuse rather than retry indefinitely. The mask is a model policy,
    // not proof of hardware readback or restoration semantics.
    if raw & mask != selector {
        return Err(Fault::SelectorMismatch {
            offset,
            expected: selector,
            raw,
        });
    }
    Ok(raw)
}

impl Probe {
    pub const fn new() -> Self {
        Self { pending: None }
    }

    pub const fn recovery_required(&self) -> bool {
        self.pending.is_some()
    }

    /// Keep the pending record until both restore write and readback succeed.
    pub fn recover<I: Io>(&mut self, io: &mut I) -> Result<(), Fault<I::Error>> {
        if let Some(p) = self.pending {
            select(io, p.offset, p.selector)?;
            let raw = checked_cursor(io, p.offset)?;
            check_echo(p.offset, raw, p.selector, p.mask)?;
            self.pending = None;
        }
        Ok(())
    }

    fn query<I: Io, T>(
        &mut self,
        io: &mut I,
        offset: u32,
        body: impl FnOnce(&mut I) -> Result<T, Fault<I::Error>>,
    ) -> Result<T, Error<I::Error>> {
        self.query_masked(io, offset, SELECTOR_MASK, body)
    }

    fn query_masked<I: Io, T>(
        &mut self,
        io: &mut I,
        offset: u32,
        mask: u32,
        body: impl FnOnce(&mut I) -> Result<T, Fault<I::Error>>,
    ) -> Result<T, Error<I::Error>> {
        if self.recovery_required() {
            return Err(Error::RecoveryRequired);
        }
        let saved = checked_cursor(io, offset).map_err(Error::Access)? & mask;
        // A failed write can have reached hardware; record recovery first.
        self.pending = Some(Pending {
            offset,
            selector: saved,
            mask,
        });
        let result = body(io);
        match self.recover(io) {
            Ok(()) => result.map_err(Error::Access),
            Err(failure) => Err(Error::Restore {
                primary: result.err(),
                failure,
            }),
        }
    }

    /// Observe only capacity through the same persistent probe. Exactly one
    /// register read on a supported, non-poisoned owner; no selector writes.
    /// No assertion of initialized memory, protection closure or allocation rights.
    pub fn read_capacity<I: Io>(
        &self,
        chip: ChipId,
        io: &mut I,
    ) -> Result<Gp10xCapacity, Error<I::Error>> {
        if self.recovery_required() {
            return Err(Error::RecoveryRequired);
        }
        if !supports_capacity_register(chip) {
            return Err(Error::Capacity(CapacityError::UnsupportedChip(chip)));
        }
        let raw = read(io, LOCAL_MEMORY_RANGE).map_err(Error::Access)?;
        Gp10xCapacity::from_register(chip, raw).map_err(Error::Capacity)
    }

    /// Diagnostic GP104 WPR1/WPR2 observations using the two confirmed
    /// original OBJACR bindings (HAL 0x1f). Reuse the same decoder as GV100,
    /// but retain the existing GP10x checked selector/restore transaction.
    /// The private GP104 window performs separate ownership and continuity
    /// checks. It does not certify the full RM access precheck _nv031156rm.
    /// No inference of region enable/absence, VPR extent or memory readiness.
    pub fn observe_gp104_wpr<I: Io>(
        &mut self,
        chip: ChipId,
        io: &mut I,
    ) -> Result<Gp104WprObservations, Error<I::Error>> {
        if self.recovery_required() {
            return Err(Error::RecoveryRequired);
        }
        if chip != ChipId::Gp104 {
            return Err(Error::Capacity(CapacityError::UnsupportedChip(chip)));
        }
        let capacity = self.read_capacity(chip, io)?;
        let (regions, raw_reads) = self.query(io, WPR_INDEX, |io| {
            let mut raw_reads = [0u32; 8];
            let mut next = 0usize;

            let mut data = |index| {
                select(io, WPR_INDEX, index)?;
                let raw = selected(io, WPR_INDEX, index)?;
                raw_reads[next] = raw;
                next += 1;
                Ok(raw >> 4)
            };

            let first = acr_wpr_region::read_region_data(1, &mut data)?;
            let second = acr_wpr_region::read_region_data(2, &mut data)?;

            Ok(([first, second], raw_reads))
        })?;

        Ok(Gp104WprObservations {
            capacity,
            regions,
            raw_reads,
        })
    }

    /// GP104 indexed VPR diagnostic MODEL, using the original 0/1/2
    /// acquisition order and two-bit readback check (_nv044833rm).
    /// The transport must handle two-bit cursor save and restoration,
    /// including any side effects of reading the port.
    /// A zero flag or reversed bounds are not evidence of absence.
    /// The original retry loop is replaced by bounded fail-closed refusal.
    pub fn model_gp104_vpr_indexed<I: Io>(
        &mut self,
        chip: ChipId,
        io: &mut I,
    ) -> Result<vpr_decode::Indexed, Error<I::Error>> {
        if self.recovery_required() {
            return Err(Error::RecoveryRequired);
        }
        if chip != ChipId::Gp104 {
            return Err(Error::Capacity(CapacityError::UnsupportedChip(chip)));
        }
        self.query_masked(io, VPR_INDEX, INDEXED_VPR_SELECTOR_MASK, |io| {
            let mut raw = [0; 3];
            for (index, word) in raw.iter_mut().enumerate() {
                let selector = index as u32;
                select(io, VPR_INDEX, selector)?;
                *word = selected_masked(io, VPR_INDEX, selector, INDEXED_VPR_SELECTOR_MASK)?;
            }
            Ok(vpr_decode::indexed(raw))
        })
    }

    /// Group the original GP104 WPR and indexed VPR models.
    /// Both observations use the same persistent probe and IO provider.
    /// No partial result is returned if either transaction fails.
    /// The caller still owes physical continuity and exclusive access.
    /// This does not qualify the modeled VPR restore protocol.
    pub fn model_gp104_protections<I: Io>(
        &mut self,
        chip: ChipId,
        io: &mut I,
    ) -> Result<(Gp104WprObservations, vpr_decode::Indexed), Error<I::Error>> {
        let wpr = self.observe_gp104_wpr(chip, io)?;
        let vpr = self.model_gp104_vpr_indexed(chip, io)?;
        Ok((wpr, vpr))
    }

    /// Read capacity and raw WPR1/VPR observations, restoring each selector
    /// before returning or starting another query. Never claims disabled WPR,
    /// complete reservations, VPR scrub completion or hardware ownership.
    pub fn capture<I: Io>(
        &mut self,
        chip: ChipId,
        io: &mut I,
    ) -> Result<Observations, Error<I::Error>> {
        let capacity = self.read_capacity(chip, io)?;
        let (start_word, last_word) = self.query(io, WPR_INDEX, |io| {
            select(io, WPR_INDEX, 2)?;
            let start = selected(io, WPR_INDEX, 2)?;
            select(io, WPR_INDEX, 3)?;
            let last = selected(io, WPR_INDEX, 3)?;
            Ok((start, last))
        })?;
        let vpr_status = self.query(io, VPR_INDEX, |io| {
            select(io, VPR_INDEX, 2)?;
            selected(io, VPR_INDEX, 2)
        })?;
        Ok(Observations {
            capacity,
            wpr1: Wpr1Observation::Bounds {
                start_word,
                last_word,
            },
            vpr_status,
        })
    }
}

/// Pure VPR arithmetic evidence from the hash-pinned 580.178.04 bodies.
/// No register accesses, selector recovery, capacity/ownership claims or
/// conversion to an allocator reservation. Inputs are supplied observations,
/// not an assertion of physical transport continuity.
pub mod vpr_decode {
    const MIB: u64 = 0x10_0000;

    /// _nv044833rm via _nv045156rm (explicit indices 0, 1, 2).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Indexed {
        pub raw: [u32; 3],
        pub start: u64,
        pub last_inclusive: u64,
        pub flag: bool,
    }

    /// _nv046005rm (four consecutive transport reads).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Sequential {
        pub raw: [u32; 4],
        pub start: u64,
        pub end_exclusive: u64,
        /// Original unsigned machine subtraction, including wraparound.
        /// Not a validated reservation length.
        pub original_size: u64,
        pub flag: bool,
        /// Unclassified 55-bit value; not an address or authorization.
        pub opaque: u64,
    }

    fn address(word: u32) -> u64 {
        u64::from(word >> 4) << 12
    }

    /// Literal arithmetic only. Even zero/invalid words are preserved.
    /// The caller has not established that these reads succeeded.
    pub fn indexed(raw: [u32; 3]) -> Indexed {
        Indexed {
            raw,
            start: address(raw[0]),
            last_inclusive: address(raw[1]) | (MIB - 1),
            flag: raw[2] & 0x10 != 0,
        }
    }

    /// Literal arithmetic only; no assumption about sequential selectors.
    pub fn sequential(raw: [u32; 4]) -> Sequential {
        let start = address(raw[0]);
        let end_exclusive = address(raw[1]) + MIB;
        Sequential {
            raw,
            start,
            end_exclusive,
            original_size: end_exclusive.wrapping_sub(start),
            flag: raw[2] & 0x10 != 0,
            opaque: u64::from(raw[2] >> 5) | (u64::from(raw[3] >> 4) << 27),
        }
    }

    impl Sequential {
        /// Checked arithmetic only, not validation or evidence of absence.
        pub fn checked_size(self) -> Option<u64> {
            self.end_exclusive.checked_sub(self.start)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn aligned_boundaries_agree() {
            let a = indexed([0x0010_0000, 0x0020_0001, 0x12]);
            let b = sequential([0x0010_0000, 0x0020_0001, 0x12, 3]);
            assert_eq!(a.start, 0x1000_0000);
            assert_eq!(a.last_inclusive, 0x200f_ffff);
            assert_eq!(b.end_exclusive, 0x2010_0000);
            assert_eq!(a.last_inclusive + 1, b.end_exclusive);
            assert_eq!(b.checked_size(), Some(0x1010_0000));
            assert!(a.flag && b.flag);
        }

        #[test]
        fn every_low_page_offset_preserves_distinct_conventions() {
            for page in 0..256u32 {
                let last = 0x0020_0001 | (page << 4);
                let a = indexed([0, last, 2]);
                let b = sequential([0, last, 2, 3]);
                assert_eq!(a.last_inclusive, 0x200f_ffff);
                assert_eq!(
                    b.end_exclusive - (a.last_inclusive + 1),
                    u64::from(page) * 4096
                );
            }
        }

        #[test]
        fn opaque_full_width_and_flag_are_separate() {
            let b = sequential([0, 1, 0xffff_fff2, 0xffff_fff3]);
            assert!(b.flag);
            assert_eq!(b.opaque, (1u64 << 55) - 1);
            let c = sequential([0, 1, 0xffff_ffe2, 0xffff_fff3]);
            assert!(!c.flag);
            assert_eq!(b.opaque, c.opaque);
        }

        #[test]
        fn reversed_and_zero_size_are_not_absence() {
            let b = sequential([0x0010_0000, 1, 2, 3]);
            assert_eq!(b.checked_size(), None);
            assert_eq!(b.original_size, 0u64.wrapping_sub(0x0ff0_0000));
            let c = sequential([0x0000_1000, 1, 2, 3]);
            assert_eq!(c.checked_size(), Some(0));
            assert_eq!(c.original_size, 0);
        }

        #[test]
        fn maximum_words_are_preserved_not_certified() {
            let a = indexed([u32::MAX; 3]);
            let b = sequential([u32::MAX; 4]);
            assert_eq!(a.raw, [u32::MAX; 3]);
            assert_eq!(b.raw, [u32::MAX; 4]);
            assert_eq!(a.start, 0xff_ffff_f000);
            assert_eq!(a.last_inclusive, 0xff_ffff_ffff);
            assert_eq!(b.end_exclusive, 0x100_000f_f000);
        }

        #[test]
        fn low_selector_nibble_is_not_address_data() {
            for low in 0..16u32 {
                let a = indexed([0x0010_0000 | low, 0x0020_0000 | low, low]);
                assert_eq!(a.start, 0x1000_0000);
                assert_eq!(a.last_inclusive, 0x200f_ffff);
                assert!(!a.flag);
            }
        }
    }
}
