// SPDX-License-Identifier: MIT
//! Registered GPU only. A single compute claim covers the complete layout.
//! The scheduler must already be parked and independently excluded. No
//! inherited scheduler is stopped here and no probe path issues these grants.
use super::*;
use core::mem::ManuallyDrop;
use nv_rs_core::{
    gpu::{
        gp104_compute::{Coverage, Layout, Quiescence, Retained, RetainedProvider},
        gp104_nvdec_ownership::{Observation, TopologyScratch},
        gp10x_vpr_scrub::ProtectionSnapshot,
        timeout::GpuId,
    },
    mmu::{
        engine_cache::Owner,
        engine_discovery::Topology,
        placement::{Region, RegionTable},
    },
};

/// # Safety
/// Own independent PCI, D0, removal, allocator and seven runlist exclusions
/// continuously. Check the exact GPU, generation and cache on every call.
/// Refuse if continuity, recovery state or inventory coverage is uncertain.
/// Drain must be idempotent and leave all exclusions held. The caller keeps
/// the operation mutex throughout. No recursive locking or sleeping here.
/// Dropping the owner releases the exclusions. Forgetting it must retain
/// them, including through loss of the operation guard on abandonment.
pub(crate) unsafe trait Exclusion: 'static {
    fn current(&mut self, lease: &GpuLease) -> Observation<Coverage>;
    fn drain(&mut self, lease: &GpuLease) -> Observation<Quiescence>;
}

pub(crate) struct Inventory<'a> {
    pub owner: OwnershipReport,
    pub snapshot: ReservationSnapshot<'a>,
    pub protections: ProtectionEvidence<'a>,
    pub registers: ProtectionSnapshot,
    pub request: GeometryRequest,
    pub regions: &'a mut RegionTable,
    pub scratch: &'a mut RegionTable,
}

impl Inventory<'_> {
    // The device table, including unrelated allocations, is independent of
    // the protection inventory. Require one containing free region. Convert
    // the whole half-open grant to _nv044000rm inclusive bounds exactly once.
    #[inline(never)]
    fn stage_regions(&mut self) -> Result<Layout, i32> {
        let capacity = self.snapshot.capacity;
        let layout = Layout::from_inventory(
            capacity,
            self.owner,
            self.snapshot,
            self.protections,
            self.registers,
            self.request,
        )
        .map_err(|_| -22)?;
        require_clear_wpr(&self.snapshot, self.protections)?;
        validate_regions(self.regions, &self.snapshot, capacity.addressable_bytes())?;
        let span = layout.grant_range();
        let old = self
            .regions
            .regions()
            .iter()
            .find(|r| {
                !r.reserved && !r.protected && r.base <= span.start && r.limit >= span.end - 1
            })
            .ok_or(-16)?;
        self.scratch.copy_regions_from(self.regions);
        self.scratch
            .insert(Region {
                base: span.start,
                limit: span.end - 1,
                reserved: true,
                reserved_bytes: span.end - span.start,
                ..*old
            })
            .map_err(|_| -28)?;
        Ok(layout)
    }
}

/// Caller keeps the scheduler's preallocated cache and PTOP scratch with
/// the probe. Only explicit retirement can drop both pinned references.
pub(crate) struct Storage<'a, E> {
    lease: &'a GpuLease,
    scheduler: &'a mut fifo::Storage,
    token: Owner,
    held: Option<ManuallyDrop<(GpuLease, E)>>,
}

pub(crate) struct Provider<'a, E> {
    owner: &'a mut E,
    lease: &'a GpuLease,
    io: &'a mut GpuRegisters,
    token: Owner,
    layout: Layout,
    snapshot: &'a ReservationSnapshot<'a>,
    fwsec: [u32; 2],
    topology: &'a Topology,
    scratch: &'a mut TopologyScratch,
}

fn live_exclusion(
    owner: &mut impl Exclusion,
    lease: &GpuLease,
    token: Owner,
    layout: Layout,
) -> Result<Observation<Coverage>, i32> {
    let id = layout.binding().id;
    if lease.device()? != 0x1be0 || lease.pci_identity()?.gpu_id() != id.gpu_id {
        return Err(-19);
    }
    let current = owner.current(lease);
    Coverage::attested_grants(current, token, layout).map_err(|_| -116)?;
    Ok(current)
}

impl<E: Exclusion> Provider<'_, E> {
    fn check(&mut self) -> Result<Observation<Coverage>, i32> {
        live_exclusion(self.owner, self.lease, self.token, self.layout)
    }

    #[inline(never)]
    fn check_scheduler(&mut self) -> Result<Observation<Coverage>, i32> {
        self.check()?;
        fifo::observe_scheduler(
            self.io,
            self.scratch,
            self.snapshot,
            fifo::State::Parked { fwsec: self.fwsec },
        )?;
        // A different but internally consistent PTOP must never validate
        // the immutable records published during acquisition.
        if self
            .scratch
            .masks
            .iter()
            .zip(&self.topology.runlist_masks)
            .any(|(a, b)| a != b)
            || self
                .scratch
                .words
                .iter()
                .zip(&self.topology.device_words)
                .any(|(a, b)| a != b)
        {
            return Err(-116);
        }
        self.check()
    }
}

impl<E: Exclusion> RetainedProvider for Provider<'_, E> {
    fn current_exclusion(&mut self) -> Observation<Coverage> {
        self.check_scheduler().unwrap_or(Observation::Refused)
    }

    fn drain_compute(&mut self) -> Observation<Quiescence> {
        if self.check().is_err() {
            return Observation::Refused;
        }
        self.owner.drain(self.lease)
    }
}

impl<E: Exclusion> pramin::Registers for Provider<'_, E> {
    fn read32(&mut self, reg: u32) -> Result<u32, NvStatus> {
        self.check().map_err(|_| NvStatus::INVALID_LOCK_STATE)?;
        Checked(self.io).read32(reg)
    }
    fn write32(&mut self, reg: u32, value: u32) -> Result<(), NvStatus> {
        self.check().map_err(|_| NvStatus::INVALID_LOCK_STATE)?;
        Checked(self.io).write32(reg, value)
    }
}

impl<'a, E: Exclusion> Storage<'a, E> {
    /// Bind the independently acquired exclusions to this unique token
    /// before entering with_compute. No hardware observation publishes it.
    pub(crate) fn adopt(
        lease: &'a GpuLease,
        scheduler: &'a mut fifo::Storage,
    ) -> Result<Self, i32> {
        let gpu = GpuId(lease.pci_identity()?.gpu_id());
        let token = scheduler.cache.adopt(gpu).map_err(|_| -16)?;
        Ok(Self {
            lease,
            scheduler,
            token,
            held: None,
        })
    }

    pub(crate) fn token(&self) -> Owner {
        self.token
    }

    /// # Safety
    /// The inventory and selectors belong to this uninterrupted capture.
    /// The allocator's authoritative table is borrowed exclusively. Keep
    /// both tables and the scheduler storage pinned on any abandonment.
    /// The operation must explicitly release after quiescence. It may retry
    /// drainage in scope. Returning while occupied permanently quarantines
    /// the device slot, region, GPU reference and independent exclusions.
    #[inline(never)]
    pub(crate) unsafe fn with_compute<T>(
        &mut self,
        guard: &mut LockedGpuRegisters,
        mut inventory: Inventory<'_>,
        mut owner: E,
        operation: impl FnOnce(&mut Retained<'_, Provider<'_, E>>) -> Result<T, i32>,
    ) -> Result<T, i32> {
        if self.held.is_some() {
            return Err(-16);
        }
        if !guard.matches_gpu(self.lease) {
            return Err(-19);
        }
        let layout = inventory.stage_regions()?;
        live_exclusion(&mut owner, self.lease, self.token, layout)?;
        if checked_capacity(self.lease, guard, inventory.owner)? != inventory.snapshot.capacity {
            return Err(-116);
        }
        let (slot, io) = guard.gp104_residency_io();
        scanout::check_ranges(io, &inventory.snapshot)?;
        let fwsec = inventory.registers.fwsec_scratch.ok_or(-22)?;
        let scheduler = &mut *self.scheduler;
        fifo::observe_scheduler(
            io,
            &mut scheduler.scratch,
            &inventory.snapshot,
            fifo::State::Parked { fwsec },
        )?;
        fifo::record_topology(&mut scheduler.topology, &scheduler.scratch);
        let published =
            fifo::publish_scheduler(&mut scheduler.cache, self.token, &scheduler.topology)?;
        let pin = self
            .held
            .insert(ManuallyDrop::new((self.lease.try_clone()?, owner)));
        let (lease, owner) = &mut **pin;
        let mut provider = Provider {
            owner,
            lease,
            io,
            token: self.token,
            layout,
            snapshot: &inventory.snapshot,
            fwsec,
            topology: &scheduler.topology,
            scratch: &mut scheduler.scratch,
        };
        // One slot only. Retained revalidates the parked hardware and the
        // physical owner before reserving it. Publish the entire narrowed
        // table before exposing the first consumer under the same lock.
        let result = match Retained::acquire(slot, &mut provider, published, layout) {
            Ok(mut held) => {
                inventory.regions.exchange_regions(inventory.scratch);
                let result = operation(&mut held);
                if slot.occupied().is_some() {
                    return Err(-16);
                }
                inventory.regions.exchange_regions(inventory.scratch);
                result
            }
            Err(nv_rs_core::gpu::gp104_compute::Error::Residency(e)) => Err(reservation_errno(e)),
            Err(_) => Err(-116),
        };
        if let Some(pin) = self.held.take() {
            drop(ManuallyDrop::into_inner(pin));
        }
        result
    }
}

#[cfg(test)]
#[allow(unexpected_cfgs)] // Only tools/test_kernel_unit.sh links the host PCI mock.
mod tests {
    #[cfg(feature = "host")]
    include!("compute_tests.rs");
}
