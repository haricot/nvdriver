// SPDX-License-Identifier: MIT
//! Reconcile a lender's physical framebuffer descriptors and six independent
//! reservation lists with the mutable allocation table. The lender must hold
//! all producers excluded through collection, transfer and revalidation.
//! No lookup of foreign kernel memory, no grants from diagnostic data.
use super::{fifo, inventory, scanout, Inventory, Observation, Region};
use nv_rs_core::{
    gpu::gp104_compute::owner_attested,
    le::idx,
    mmu::{
        gp10x_geometry::{ReservationInventory, ReservationKind, MAX_RESERVATIONS},
        gp10x_reservations::{CaptureId, Evidence},
        placement::MAX_REGIONS,
        vram::Range,
    },
};

/// One list from its owner. Count is the producer's original total, before
/// copying or truncation. An explicit empty list is different from Unknown.
pub(crate) struct List<'a> {
    pub kind: ReservationKind,
    pub count: u32,
    pub ranges: &'a [Range],
}

/// Immutable bytes supplied by the cooperating allocator. Only the active
/// prefix is accepted, starting at the 580.178.04 MemoryManager+0x850 count.
pub(crate) enum Descriptors<'a> {
    Captured(&'a [u8]),
    #[cfg(all(test, feature = "host"))]
    Fixture(Vec<u8>),
}

pub(crate) struct Source<'a> {
    /// LOCAL_MEMORY_RANGE from the lender, checked against the capture.
    pub capacity: Observation<u32>,
    pub descriptors: Observation<Descriptors<'a>>,
    /// WPR, VPR, firmware, display, existing allocations, other exclusions.
    pub lists: [Observation<List<'a>>; 6],
}

const HEADER: usize = 8;
const STRIDE: usize = 0x28;

/// _nv014086rm and _nv044000rm use the +0x858 array and inclusive limits.
/// Compare all fields read by placement, excluding C padding. Requiring the
/// canonical bytes for every flag also rejects malformed boolean values.
#[inline(never)]
fn compare_descriptors(raw: &[u8], regions: &[Region]) -> Result<(), i32> {
    if regions.is_empty()
        || regions.len() > MAX_REGIONS
        || raw.len() != HEADER + STRIDE * regions.len()
        || idx::u32(raw, 0) as usize != regions.len()
    {
        return Err(-22);
    }
    for (r, bytes) in regions.iter().zip(raw[HEADER..].chunks_exact(STRIDE)) {
        if idx::u64(bytes, 0) != r.base
            || idx::u64(bytes, 8) != r.limit
            || idx::u64(bytes, 0x10) != r.reserved_bytes
            || bytes[0x18] != u8::from(r.reserved)
            || idx::u32(bytes, 0x1c) != r.performance
            || bytes[0x20] != u8::from(r.compressed)
            || bytes[0x21] != u8::from(r.iso)
            || bytes[0x22] != u8::from(r.protected)
            || bytes[0x23] != u8::from(r.internal_heap)
            || bytes[0x24] != u8::from(r.lost_on_suspend)
        {
            return Err(-116);
        }
    }
    Ok(())
}

impl<'a> Source<'a> {
    #[inline(never)]
    fn records(
        &self,
        id: CaptureId,
        expected: ReservationKind,
        slot: usize,
        current: Option<&[Range]>,
    ) -> Result<Option<&'a [Range]>, i32> {
        let list = owner_attested(id, &self.lists[slot]).map_err(|_| -116)?;
        if list.kind != expected
            || list.count as usize != list.ranges.len()
            || list.ranges.len() > MAX_RESERVATIONS
        {
            return Err(-22);
        }
        // Never discard a conflicting positive observation to make a plan fit.
        if current.is_some_and(|known| {
            known.len() != list.ranges.len() || known.iter().zip(list.ranges).any(|(a, b)| a != b)
        }) {
            return Err(-116);
        }
        Ok(Some(list.ranges))
    }

    #[inline(never)]
    fn reconcile(&self, input: &Inventory<'_>) -> Result<ReservationInventory<'a>, i32> {
        use ReservationKind::*;
        let id = input.owner.id;
        if id.gpu_id != inventory::target_gpu()
            || *owner_attested(id, &self.capacity).map_err(|_| -116)?
                != input.snapshot.capacity.raw()
        {
            return Err(-116);
        }
        let bytes = match owner_attested(id, &self.descriptors).map_err(|_| -116)? {
            Descriptors::Captured(bytes) => *bytes,
            #[cfg(all(test, feature = "host"))]
            Descriptors::Fixture(bytes) => bytes.as_slice(),
        };
        compare_descriptors(bytes, input.regions.regions())?;
        let i = &input.snapshot.inventory;
        Ok(ReservationInventory {
            wpr: self.records(id, Wpr, 0, i.wpr)?,
            vpr: self.records(id, Vpr, 1, i.vpr)?,
            firmware: self.records(id, Firmware, 2, i.firmware)?,
            display: self.records(id, Display, 3, i.display)?,
            existing_allocations: self.records(
                id,
                ExistingAllocations,
                4,
                i.existing_allocations,
            )?,
            other: self.records(id, Other, 5, i.other)?,
        })
    }

    // Check the lender's recorded exclusions before opening the adapter.
    // The PCI probe still reads and verifies the actual display selectors,
    // capacity, indexed protections and FwSec words under the device lock.
    #[inline(never)]
    fn check_coverage(input: &Inventory<'_>) -> Result<Range, i32> {
        let span = input.check_regions()?.grant_range();
        let snapshot = &input.snapshot;
        scanout::check_surface_inventory(snapshot)?;
        let range = input
            .registers
            .protection_envelope(snapshot.capacity.addressable_bytes())
            .ca8
            .ok_or(-16)?;
        fifo::check_fwsec_range(snapshot, range.start, range.end)?;
        // The serialized descriptors have already been reconciled. Check
        // the whole grant before PCI dispatch, without staging a reservation.
        input.free_region(span)?;
        Ok(span)
    }

    /// Keep a failed collection inadmissible even if the input asserted
    /// completeness. Neither the authoritative table nor its scratch changes.
    #[inline(never)]
    pub(crate) fn collect(&self, input: &mut Inventory<'a>) -> Result<Range, i32> {
        if input.owner.inventory_complete == Evidence::Refused {
            return Err(-16);
        }
        input.owner.inventory_complete = Evidence::Unknown;
        input.snapshot.inventory = self.reconcile(input)?;
        input.owner.inventory_complete = Evidence::Confirmed;
        Self::check_coverage(input).inspect_err(|_| {
            input.owner.inventory_complete = Evidence::Unknown;
        })
    }

    /// After explicit retirement, require the original table and all lists
    /// to be present again. Do not repair or adopt a changed allocation map.
    #[inline(never)]
    pub(crate) fn verify(&self, input: &Inventory<'_>) -> Result<(), i32> {
        self.reconcile(input)?;
        Self::check_coverage(input).map(|_| ())
    }
}

#[cfg(all(test, feature = "host"))]
#[path = "regions_tests.rs"]
mod tests;
