// SPDX-License-Identifier: MIT
//! SD-34. Keep the four observed 580 context pages below the private
//! Max-Q grant. This planner neither opens UVM nor grants PCI access.
use super::{CaptureId, Error, Layout, Range, GP104_STAGE_BASE};
use crate::{
    le::idx,
    mmu::placement::{gp104_initial_region, Region, RegionTable},
    rmapi::{
        gp10x_layout::USER_GRANULE,
        memory::{self, PAGE_2M},
    },
};

/// _nv043988rm describes the whole board, _nv044000rm replaces the
/// containing descriptor. Parking may change only the two reservation
/// fields of the middle descriptor. Never merge adjacent free ranges.
#[inline(never)]
pub(super) fn descriptor<const N: usize>(
    raw: u32,
    grant: Range,
    table: &RegionTable<N>,
    held: bool,
) -> Option<u32> {
    let [below, middle, above] = table.regions() else {
        return None;
    };
    let initial = gp104_initial_region(middle.performance, raw).ok()?;
    let sealed = |base: u64, limit: u64| Region {
        base,
        limit,
        reserved: true,
        reserved_bytes: limit + 1 - base,
        ..initial
    };
    let expected = if held {
        sealed(grant.start, grant.end - 1)
    } else {
        Region {
            base: grant.start,
            limit: grant.end - 1,
            ..initial
        }
    };
    (*below == sealed(0, grant.start - 1)
        && *middle == expected
        && *above == sealed(grant.end, initial.limit))
    .then_some(initial.performance)
}

#[derive(Debug, PartialEq, Eq)]
enum State {
    Planned,
    Held,
    Revoked,
}

/// Private geometry witness, tied to the initial PCI survey. The owner
/// must keep the original descriptors, power, firmware protections,
/// generation, all seven lists and exclusive PCI ticket through drain.
/// A diagnostic result alone cannot provide these guarantees.
#[derive(Debug)]
pub struct ContextPrefix {
    id: CaptureId,
    raw: u32,
    performance: u32,
    state: State,
    client_group: bool,
}

impl ContextPrefix {
    pub const PAGES: usize = 4;
    pub const BYTES: u64 = Self::PAGES as u64 * PAGE_2M;
    /// SD-34 client group only, including the low 64 KiB guard.
    pub const CLIENT_HEAP_BYTES: u64 = 0x68_0000;
    const END: u64 = GP104_STAGE_BASE - Layout::RESIDENT_BYTES;
    const START: u64 = Self::END - Self::BYTES;

    /// Project the same capture twice. The narrow inventory withholds
    /// the prefix. The larger one includes the prefix and the guard, but
    /// its internal heap, BAR1 metadata and protection tail must not move.
    #[inline(never)]
    pub fn plan<const N: usize>(
        extended: &Layout,
        resident: &Layout,
        original: &RegionTable<N>,
    ) -> Result<Self, Error> {
        Self::project(extended, resident, original, false)
    }

    /// The client group needs a third, private interval below the four
    /// user pages. Plan all three against one cold owner and one descriptor.
    #[inline(never)]
    pub fn plan_client<const N: usize>(
        extended: &Layout,
        resident: &Layout,
        original: &RegionTable<N>,
    ) -> Result<Self, Error> {
        Self::project(extended, resident, original, true)
    }

    fn checked_span<const N: usize>(
        extended: &Layout,
        resident: &Layout,
        original: &RegionTable<N>,
        client_group: bool,
    ) -> Result<Range, Error> {
        let kernel_bytes = if client_group {
            Self::CLIENT_HEAP_BYTES
        } else {
            0
        };
        let span = extended
            .context_span(resident, original, kernel_bytes)
            .ok_or(Error::Grants)?;
        if span.start != Self::START
            || span.end != Self::END
            || extended.heap.user_bytes() != kernel_bytes + Self::BYTES + USER_GRANULE
            || extended.heap.internal().start != Self::END + USER_GRANULE
        {
            return Err(Error::AllocationMismatch);
        }
        Ok(span)
    }

    fn project<const N: usize>(
        extended: &Layout,
        resident: &Layout,
        original: &RegionTable<N>,
        client_group: bool,
    ) -> Result<Self, Error> {
        let span = Self::checked_span(extended, resident, original, client_group)?;
        Self::place_pages(span)?;
        Ok(Self {
            id: resident.binding.id,
            raw: resident.heap.capacity().raw(),
            performance: original.regions()[1].performance,
            state: State::Planned,
            client_group,
        })
    }

    /// Replay the four identical NV_MEMORY_ALLOCATION_PARAMS requests from
    /// both 580 libraries. Resolve each placement against all earlier ones
    /// through RM's allocator. Never extend the region into the guard.
    #[inline(never)]
    fn place_pages(span: Range) -> Result<(), Error> {
        let region = memory::VideoRegion {
            base: span.start,
            last: span.end - 1,
        };
        let mut used = [memory::Extent { base: 0, last: 0 }; Self::PAGES];
        for i in 0..Self::PAGES {
            let mut request = [0u8; memory::PARAMS];
            idx::put_u32(&mut request, 0, 0xc1d0_0001);
            idx::put_u32(&mut request, 8, 0x1_c101);
            idx::put_u32(&mut request, 24, 0x1800_0000);
            idx::put_u64(&mut request, 64, PAGE_2M);
            idx::put_u64(&mut request, 72, PAGE_2M);
            let page = memory::video_sorted(&mut request, &region, &used[..i])
                .map_err(|_| Error::AllocationMismatch)?;
            if page.offset != Self::START + i as u64 * PAGE_2M
                || page.size != PAGE_2M
                || page.page != PAGE_2M
                || page.scatter_id != 0
            {
                return Err(Error::AllocationMismatch);
            }
            used[i] = memory::Extent {
                base: page.offset,
                last: page.offset + page.size - 1,
            };
        }
        Ok(())
    }

    /// Half-open prefix, for inventory comparison only.
    pub fn span(&self) -> Range {
        Range {
            start: Self::START,
            end: Self::END,
        }
    }

    /// The PCI owner must exclude the whole grant including its private tail.
    pub fn grant_range(&self) -> Range {
        Range {
            start: if self.client_group {
                Self::START - Self::CLIENT_HEAP_BYTES
            } else {
                Self::START
            },
            end: GP104_STAGE_BASE,
        }
    }

    /// Kernel-only interval, including its low guard. The owner must
    /// withhold the first USER_GRANULE from its descending allocator.
    pub fn client_heap(&self) -> Option<Range> {
        (self.client_group && self.state == State::Held).then_some(Range {
            start: self.grant_range().start,
            end: Self::START,
        })
    }

    fn same_survey<const N: usize>(
        &self,
        resident: &Layout,
        table: &RegionTable<N>,
        held: bool,
    ) -> bool {
        self.state != State::Revoked
            && self.id == resident.binding.id
            && self.raw == resident.heap.capacity().raw()
            && resident.maxq_transfer()
            && descriptor(self.raw, self.grant_range(), table, held) == Some(self.performance)
    }

    /// Compare the original free descriptor, also retained after parking.
    pub fn matches_open<const N: usize>(
        &self,
        resident: &Layout,
        original: &RegionTable<N>,
    ) -> bool {
        self.same_survey(resident, original, false)
    }

    /// Repeat the cold offer check before parking. The original owner
    /// selects the geometry. A fresh projection cannot switch profiles.
    pub fn matches_projection<const N: usize>(
        &self,
        extended: &Layout,
        resident: &Layout,
        original: &RegionTable<N>,
    ) -> bool {
        self.matches_open(resident, original)
            && Self::checked_span(extended, resident, original, self.client_group).is_ok()
    }

    /// Compare all three reserved descriptors without admitting access.
    pub fn matches<const N: usize>(&self, resident: &Layout, held: &RegionTable<N>) -> bool {
        self.same_survey(resident, held, true)
    }

    /// Called by the PCI owner under the same exclusion after installing
    /// the complete reservation. Loss of a held descriptor is sticky.
    pub fn revalidate<const N: usize>(
        &mut self,
        resident: &Layout,
        held: &RegionTable<N>,
    ) -> Result<(), Error> {
        if !self.matches(resident, held) {
            self.revoke();
            return Err(Error::Grants);
        }
        self.state = State::Held;
        Ok(())
    }

    /// Only after revalidation, under uninterrupted ownership.
    pub fn page(&self, index: usize) -> Option<Range> {
        if self.state != State::Held || index >= Self::PAGES {
            return None;
        }
        let start = Self::START + index as u64 * PAGE_2M;
        Some(Range {
            start,
            end: start + PAGE_2M,
        })
    }

    /// Refuse all further use. Never release the physical exclusion here.
    pub fn revoke(&mut self) {
        self.state = State::Revoked;
    }
}
