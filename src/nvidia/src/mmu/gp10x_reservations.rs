//! GP10x reservation observation validation, not live discovery or ownership.
//! References: Nouveau nvkm/subdev/acr/gm200.c, fb/gp102.c, fb/ramgp102.c.
//! No MMIO provider, kernel lease, memory write or runtime publication here.
use super::{
    gp10x_geometry::{GeometryError, GeometryRequest, Gp10xGeometry, ReservationInventory},
    gp10x_vram::Gp10xCapacity,
    vram::Range,
};
use core::num::NonZeroU64;

pub const VGA_GUARD_BYTES: u64 = 256 * 1024;
pub const VBIOS_GUARD_BYTES: u64 = 1024 * 1024;
const WPR_GRANULE: u64 = 0x20000;

/// Software correlation label, not a GpuLease or authorization. The future
/// kernel supplier must issue unique generations and prevent stale/reused IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureId {
    pub gpu_id: u32,
    pub generation: NonZeroU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    Unknown,
    Refused,
    Confirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnershipGate {
    ExclusiveDriver,
    MemoryInitialized,
    PriorEnginesQuiesced,
    DisplayDetached,
    SerializedSelectorsRestored,
    CompleteReservationInventory,
}

/// Assertions supplied by the future owner, never synthesized by this module.
/// Confirmed is a modeled input, not a proof of physical hardware state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnershipReport {
    pub id: CaptureId,
    pub exclusive_driver: Evidence,
    pub memory_initialized: Evidence,
    pub prior_engines_quiesced: Evidence,
    pub display_detached: Evidence,
    pub selectors_restored: Evidence,
    pub inventory_complete: Evidence,
}

impl OwnershipReport {
    fn check(self) -> Result<(), ReservationError> {
        use OwnershipGate::*;
        for (gate, evidence) in [
            (ExclusiveDriver, self.exclusive_driver),
            (MemoryInitialized, self.memory_initialized),
            (PriorEnginesQuiesced, self.prior_engines_quiesced),
            (DisplayDetached, self.display_detached),
            (SerializedSelectorsRestored, self.selectors_restored),
            (CompleteReservationInventory, self.inventory_complete),
        ] {
            if evidence != Evidence::Confirmed {
                return Err(ReservationError::Ownership { gate, evidence });
            }
        }
        Ok(())
    }
}

/// Captured WPR1 words from the selected start/end queries at 0x100cd4.
/// The separate DisabledVerified variant requires independent owner evidence;
/// zero words or reversed bounds alone are not interpreted as disabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wpr1Observation {
    Unknown,
    DisabledVerified,
    Bounds { start_word: u32, last_word: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisterWord {
    Wpr1Start,
    Wpr1Last,
    VprStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservationError {
    CaptureMismatch,
    CapacityMismatch,
    Ownership { gate: OwnershipGate, evidence: Evidence },
    UnknownWpr1,
    UnknownVprStatus,
    InvalidRegister { register: RegisterWord, raw: u32 },
    InvalidWpr1Bounds,
    VprScrubRequired,
    Wpr1NotCovered,
    VgaGuardNotCovered,
    VbiosGuardNotCovered,
    Geometry(GeometryError),
}

fn valid_word(register: RegisterWord, raw: u32) -> Result<u32, ReservationError> {
    if raw == u32::MAX || raw >> 20 == 0xbad {
        Err(ReservationError::InvalidRegister { register, raw })
    } else {
        Ok(raw)
    }
}

/// Decode the independently documented GP102 ACR WPR1 check: bits 31:8
/// shifted left by 8, plus 128 KiB to the last block for an exclusive end.
/// Do not substitute the GV100 bits 31:4 encoding. Reject malformed or
/// out-of-capacity bounds; do not infer disabled state from register values.
pub fn decode_wpr1(
    capacity: Gp10xCapacity,
    observation: Wpr1Observation,
) -> Result<Option<Range>, ReservationError> {
    let (start_word, last_word) = match observation {
        Wpr1Observation::Unknown => return Err(ReservationError::UnknownWpr1),
        Wpr1Observation::DisabledVerified => return Ok(None),
        Wpr1Observation::Bounds { start_word, last_word } => (start_word, last_word),
    };
    let start_word = valid_word(RegisterWord::Wpr1Start, start_word)?;
    let last_word = valid_word(RegisterWord::Wpr1Last, last_word)?;
    let start = u64::from(start_word & 0xffff_ff00) << 8;
    let last = u64::from(last_word & 0xffff_ff00) << 8;
    let end = last.checked_add(WPR_GRANULE).ok_or(ReservationError::InvalidWpr1Bounds)?;
    if last < start || end > capacity.addressable_bytes() {
        return Err(ReservationError::InvalidWpr1Bounds);
    }
    Ok(Some(Range { start, end }))
}

/// VPR status observation after the GP102 documented selector-2 query.
/// A clear scrub bit is NOT proof that the VPR reservation list is empty.
pub fn require_vpr_ready(status: Option<u32>) -> Result<(), ReservationError> {
    let raw = status.ok_or(ReservationError::UnknownVprStatus)?;
    let raw = valid_word(RegisterWord::VprStatus, raw)?;
    if raw & 0x10 != 0 {
        return Err(ReservationError::VprScrubRequired);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub struct ReservationSnapshot<'a> {
    pub id: CaptureId,
    pub capacity: Gp10xCapacity,
    pub wpr1: Wpr1Observation,
    pub vpr_status: Option<u32>,
    pub inventory: ReservationInventory<'a>,
}

/// A conservative coverage check: one supplied interval must contain the
/// whole observation. Split coverage may be merged by the evidence supplier.
fn covered(ranges: Option<&[Range]>, required: Range) -> bool {
    ranges.is_some_and(|ranges| {
        ranges.iter().any(|r| r.start <= required.start && r.end >= required.end)
    })
}

/// Validate a modeled reservation snapshot against a caller's current owner
/// report and capacity. The result remains a pure geometry, not an ownership
/// capability. All assertions must later be bound to a real serialized lease;
/// a successful host test cannot authorize allocation on physical hardware.
pub fn plan_from_snapshot(
    owner: OwnershipReport,
    current_capacity: Gp10xCapacity,
    snapshot: ReservationSnapshot<'_>,
    request: GeometryRequest,
) -> Result<Gp10xGeometry, ReservationError> {
    if owner.id != snapshot.id {
        return Err(ReservationError::CaptureMismatch);
    }
    if current_capacity != snapshot.capacity {
        return Err(ReservationError::CapacityMismatch);
    }
    owner.check()?;
    let wpr1 = decode_wpr1(current_capacity, snapshot.wpr1)?;
    require_vpr_ready(snapshot.vpr_status)?;

    // Reuse the validated, bounded interval planner (including all six
    // categories and the count limit) before inspecting supplied coverage.
    let geometry = Gp10xGeometry::plan(current_capacity, snapshot.inventory, request)
        .map_err(ReservationError::Geometry)?;
    if let Some(region) = wpr1 {
        if !covered(snapshot.inventory.wpr, region) {
            return Err(ReservationError::Wpr1NotCovered);
        }
    }
    // Require explicit coverage of the Nouveau GP102 VGA/VBIOS guards.
    // These are minimum conservative guards, not an exhaustive firmware map.
    if !covered(snapshot.inventory.firmware, Range { start: 0, end: VGA_GUARD_BYTES }) {
        return Err(ReservationError::VgaGuardNotCovered);
    }
    let top = current_capacity.addressable_bytes();
    if !covered(snapshot.inventory.firmware, Range {
        start: top - VBIOS_GUARD_BYTES,
        end: top,
    }) {
        return Err(ReservationError::VbiosGuardNotCovered);
    }
    Ok(geometry)
}

/// Independently supplied protection evidence for the same capture. A WPR1
/// read does not prove that no other WPR exists, and a clear scrub bit does
/// not establish VPR extent. None means unknown; Some(&[]) means an explicit
/// assertion of verified absence. These are modeled facts, not hardware proof.
#[derive(Clone, Copy, Debug)]
pub struct ProtectionEvidence<'a> {
    pub id: CaptureId,
    pub capacity: Gp10xCapacity,
    pub additional_wpr: Option<&'a [Range]>,
    pub vpr: Option<&'a [Range]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionKind {
    AdditionalWpr,
    Vpr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionClosureError {
    CaptureMismatch,
    CapacityMismatch,
    Unknown(ProtectionKind),
    TooManyRegions,
    InvalidRange { kind: ProtectionKind, index: usize, range: Range },
    MissingCoverage { kind: ProtectionKind, index: usize, range: Range },
    Reservation(ReservationError),
}

/// Strict modeled closure gate for future runtime wiring. No hardware provider
/// currently supplies the full evidence. Keep plan_from_snapshot as the
/// earlier arithmetic/model API, not an activation authorization.
pub fn plan_from_protection_evidence(
    owner: OwnershipReport,
    current_capacity: Gp10xCapacity,
    snapshot: ReservationSnapshot<'_>,
    evidence: ProtectionEvidence<'_>,
    request: GeometryRequest,
) -> Result<Gp10xGeometry, ProtectionClosureError> {
    use ProtectionClosureError as E;
    if evidence.id != snapshot.id || owner.id != snapshot.id {
        return Err(E::CaptureMismatch);
    }
    if evidence.capacity != current_capacity || snapshot.capacity != current_capacity {
        return Err(E::CapacityMismatch);
    }
    let wpr = evidence.additional_wpr.ok_or(E::Unknown(ProtectionKind::AdditionalWpr))?;
    let vpr = evidence.vpr.ok_or(E::Unknown(ProtectionKind::Vpr))?;
    let max = super::gp10x_geometry::MAX_RESERVATIONS;
    if wpr.len() > max || vpr.len() > max - wpr.len() {
        return Err(E::TooManyRegions);
    }
    // Validate the actual planner inventory before comparing its coverage.
    let geometry = plan_from_snapshot(owner, current_capacity, snapshot, request)
        .map_err(E::Reservation)?;
    for (kind, observed, inventory) in [
        (ProtectionKind::AdditionalWpr, wpr, snapshot.inventory.wpr),
        (ProtectionKind::Vpr, vpr, snapshot.inventory.vpr),
    ] {
        for (index, &range) in observed.iter().enumerate() {
            if range.start >= range.end || range.end > current_capacity.addressable_bytes() {
                return Err(E::InvalidRange { kind, index, range });
            }
            if !covered(inventory, range) {
                return Err(E::MissingCoverage { kind, index, range });
            }
        }
    }
    Ok(geometry)
}
