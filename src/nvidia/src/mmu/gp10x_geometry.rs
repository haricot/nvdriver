//! Host-verifiable contiguous GP10x VRAM geometry.
//! A plan is arithmetic over caller-supplied reservation evidence, NOT an
//! allocation, a hardware ownership token or proof of memory initialization.
//! No register access, heap mutation or runtime publication is performed here.
use super::{gp10x_vram::Gp10xCapacity, vram::Range};

pub const MIN_ALIGNMENT: u64 = 4096;
/// Bounds the cost of the deliberately allocation-free interval scan.
pub const MAX_RESERVATIONS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservationKind {
    Wpr,
    Vpr,
    Firmware,
    Display,
    ExistingAllocations,
    Other,
}

/// None means unknown, Some(&[]) means explicitly reported empty.
/// The future hardware owner must establish completeness and freshness.
/// Overlaps between supplied reservations are permitted and treated as a union.
#[derive(Clone, Copy, Debug)]
pub struct ReservationInventory<'a> {
    pub wpr: Option<&'a [Range]>,
    pub vpr: Option<&'a [Range]>,
    pub firmware: Option<&'a [Range]>,
    pub display: Option<&'a [Range]>,
    pub existing_allocations: Option<&'a [Range]>,
    pub other: Option<&'a [Range]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GeometryRequest {
    pub alignment: u64,
    pub internal_bytes: u64,
    pub min_user_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeometryError {
    UnknownReservations(ReservationKind),
    TooManyReservations,
    InvalidReservation {
        kind: ReservationKind,
        index: usize,
        range: Range,
    },
    InvalidAlignment,
    InvalidRequest,
    RequestOverflow,
    NoSpace,
}

fn known(kind: ReservationKind, ranges: Option<&[Range]>) -> Result<&[Range], GeometryError> {
    ranges.ok_or(GeometryError::UnknownReservations(kind))
}

impl<'a> ReservationInventory<'a> {
    fn validated_groups(
        self,
        limit: u64,
    ) -> Result<[(ReservationKind, &'a [Range]); 6], GeometryError> {
        use ReservationKind::*;
        let groups = [
            (Wpr, known(Wpr, self.wpr)?),
            (Vpr, known(Vpr, self.vpr)?),
            (Firmware, known(Firmware, self.firmware)?),
            (Display, known(Display, self.display)?),
            (
                ExistingAllocations,
                known(ExistingAllocations, self.existing_allocations)?,
            ),
            (Other, known(Other, self.other)?),
        ];
        let mut count = 0;
        for (kind, ranges) in &groups {
            if ranges.len() > MAX_RESERVATIONS - count {
                return Err(GeometryError::TooManyReservations);
            }
            count += ranges.len();
            for (index, &range) in ranges.iter().enumerate() {
                if range.start >= range.end || range.end > limit {
                    return Err(GeometryError::InvalidReservation {
                        kind: *kind,
                        index,
                        range,
                    });
                }
            }
        }
        Ok(groups)
    }

    /// Check an independent allocator's nonempty half-open claims against
    /// all six categories, including bytes outside the selected heap.
    /// Coverage may span adjacent entries and overlapping categories.
    pub fn covers_claims(
        self,
        capacity: Gp10xCapacity,
        claims: impl IntoIterator<Item = Range>,
    ) -> Result<bool, GeometryError> {
        let limit = capacity.addressable_bytes();
        let groups = self.validated_groups(limit)?;
        for claim in claims {
            if claim.start >= claim.end || claim.end > limit {
                return Ok(false);
            }
            let mut cursor = claim.start;
            while cursor < claim.end {
                let (covered_until, _) = union_at(&groups, cursor, limit);
                if covered_until == cursor {
                    return Ok(false);
                }
                cursor = covered_until;
            }
        }
        Ok(true)
    }
}

// Each successful step advances to a reservation boundary. When the
// cursor is free, the next start (or limit) ends the current gap.
fn union_at(groups: &[(ReservationKind, &[Range])], cursor: u64, limit: u64) -> (u64, u64) {
    let mut covered_until = cursor;
    let mut next_reserved = limit;
    for (_, ranges) in groups {
        for range in *ranges {
            if range.end <= cursor {
                continue;
            }
            if range.start <= cursor {
                covered_until = covered_until.max(range.end);
            } else {
                next_reserved = next_reserved.min(range.start);
            }
        }
    }
    (covered_until, next_reserved)
}

/// Both ranges are half-open, aligned and nonempty. They are contiguous
/// within a single free interval; all other free intervals are left unused.
/// The user range need not begin at zero. Do not reconstruct capacity from it.
#[derive(Clone, Copy, Debug, Eq)]
pub struct Gp10xGeometry {
    capacity: Gp10xCapacity,
    user: Range,
    internal: Range,
    alignment: u64,
}

// Keep the full comparison when revalidating a live grant. Combining the
// adjacent ranges and alignment into memcmp emits an unsupported GOT entry.
impl PartialEq for Gp10xGeometry {
    fn eq(&self, other: &Self) -> bool {
        self.capacity == other.capacity
            && self.user == core::hint::black_box(other.user)
            && self.internal == core::hint::black_box(other.internal)
            && self.alignment == other.alignment
    }
}

impl Gp10xGeometry {
    pub const fn capacity(self) -> Gp10xCapacity {
        self.capacity
    }

    pub const fn user(self) -> Range {
        self.user
    }

    pub const fn internal(self) -> Range {
        self.internal
    }

    pub const fn alignment(self) -> u64 {
        self.alignment
    }

    /// Build a deterministic arithmetic plan, without assuming default
    /// reservations or a specific commercial framebuffer size.
    ///
    /// Select the largest aligned free interval (lowest address on a tie),
    /// then place the exact internal request at its top. A contiguous user
    /// range below it must satisfy the requested minimum. Do not bridge holes.
    pub fn plan(
        capacity: Gp10xCapacity,
        reservations: ReservationInventory<'_>,
        request: GeometryRequest,
    ) -> Result<Self, GeometryError> {
        let limit = capacity.addressable_bytes();
        let align = request.alignment;
        if align < MIN_ALIGNMENT || !align.is_power_of_two() {
            return Err(GeometryError::InvalidAlignment);
        }
        let mask = align - 1;
        if request.internal_bytes == 0
            || request.min_user_bytes == 0
            || request.internal_bytes & mask != 0
            || request.min_user_bytes & mask != 0
        {
            return Err(GeometryError::InvalidRequest);
        }
        let required = request
            .internal_bytes
            .checked_add(request.min_user_bytes)
            .ok_or(GeometryError::RequestOverflow)?;

        let groups = reservations.validated_groups(limit)?;
        if required > limit {
            return Err(GeometryError::NoSpace);
        }

        // Scan the union of unsorted reservations without allocating or
        // sorting. Each iteration advances to a reservation boundary or
        // limit; overlapping/nested/adjacent reservations cannot form holes.
        let mut cursor = 0;
        let mut best: Option<Range> = None;
        while cursor < limit {
            let (covered_until, next_reserved) = union_at(&groups, cursor, limit);
            if covered_until > cursor {
                cursor = covered_until;
                continue;
            }

            // Align inward on both sides: no partial page of a reservation
            // can be exposed. The bounded capacity and request ensure no
            // overflow for admissible alignments; keep the arithmetic checked.
            if let Some(rounded) = cursor.checked_add(mask) {
                let start = rounded & !mask;
                let end = next_reserved & !mask;
                if let Some(bytes) = end.checked_sub(start) {
                    if bytes >= required && best.is_none_or(|old| bytes > old.end - old.start) {
                        best = Some(Range { start, end });
                    }
                }
            }
            cursor = next_reserved;
        }

        let gap = best.ok_or(GeometryError::NoSpace)?;
        let split = gap.end - request.internal_bytes;
        Ok(Self {
            capacity,
            user: Range {
                start: gap.start,
                end: split,
            },
            internal: Range {
                start: split,
                end: gap.end,
            },
            alignment: align,
        })
    }
}
