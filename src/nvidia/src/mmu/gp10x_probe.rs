//! GP10x indexed reservation observations. No hardware backend in core.
//! The caller owns power, serialization and recovery on the same GPU.
//! Only index selection/restoration is modeled; no VRAM/protection writes.
use super::{
    gp10x_reservations::Wpr1Observation,
    gp10x_vram::{supports_capacity_register, CapacityError, Gp10xCapacity, LOCAL_MEMORY_RANGE},
};
use crate::gpu::{acr_wpr_region::{self, Region}, legacy_hal::chip::ChipId};

pub const WPR_INDEX: u32 = 0x100cd4;
pub const VPR_INDEX: u32 = 0x100cd0;
const SELECTOR_MASK: u32 = 0xf;

pub trait Io {
    type Error;
    fn read32(&mut self, offset: u32) -> Result<u32, Self::Error>;
    fn write32(&mut self, offset: u32, value: u32) -> Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault<E> {
    Io { offset: u32, write: bool, error: E },
    InvalidWord { offset: u32, raw: u32 },
    SelectorMismatch { offset: u32, expected: u32, raw: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error<E> {
    RecoveryRequired,
    Capacity(CapacityError),
    Access(Fault<E>),
    Restore { primary: Option<Fault<E>>, failure: Fault<E> },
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pending {
    offset: u32,
    selector: u32,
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
    io.read32(offset).map_err(|error| Fault::Io { offset, write: false, error })
}

fn checked_read<I: Io>(io: &mut I, offset: u32) -> Result<u32, Fault<I::Error>> {
    let raw = read(io, offset)?;
    if raw == u32::MAX || raw >> 20 == 0xbad {
        return Err(Fault::InvalidWord { offset, raw });
    }
    Ok(raw)
}

fn select<I: Io>(io: &mut I, offset: u32, selector: u32) -> Result<(), Fault<I::Error>> {
    io.write32(offset, selector)
        .map_err(|error| Fault::Io { offset, write: true, error })
}

fn selected<I: Io>(io: &mut I, offset: u32, selector: u32) -> Result<u32, Fault<I::Error>> {
    let raw = checked_read(io, offset)?;
    // Conservative qualification check: low-nibble selector readback is
    // assumed per the existing upstream indexed-register model. If the
    // silicon does not echo it, refuse rather than trust the observation.
    if raw & SELECTOR_MASK != selector {
        return Err(Fault::SelectorMismatch { offset, expected: selector, raw });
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
            selected(io, p.offset, p.selector)?;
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
        let saved = checked_read(io, offset).map_err(Error::Access)? & SELECTOR_MASK;
        // A failed write can have reached hardware; record recovery first.
        self.pending = Some(Pending { offset, selector: saved });
        let result = body(io);
        match self.recover(io) {
            Ok(()) => result.map_err(Error::Access),
            Err(failure) => Err(Error::Restore { primary: result.err(), failure }),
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
    /// No runtime caller: original access precheck _nv031156rm and hardware
    /// continuity must be qualified before connecting to real register IO.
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
        let regions = self.query(io, WPR_INDEX, |io| {
            let mut data = |index| {
                select(io, WPR_INDEX, index)?;
                Ok(selected(io, WPR_INDEX, index)? >> 4)
            };
            let first = acr_wpr_region::read_region_data(1, &mut data)?;
            let second = acr_wpr_region::read_region_data(2, &mut data)?;
            Ok([first, second])
        })?;
        Ok(Gp104WprObservations { capacity, regions })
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
            wpr1: Wpr1Observation::Bounds { start_word, last_word },
            vpr_status,
        })
    }
}
