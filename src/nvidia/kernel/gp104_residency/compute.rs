// SPDX-License-Identifier: MIT
#![cfg_attr(test, allow(unexpected_cfgs))] // Only test_kernel_unit sets feature="host".
//! Registered GPU only. A single compute claim covers the complete layout.
//! Exclusively owned empty lists can be transferred by the dedicated PCI
//! owner. A parked diagnostic window can never issue these grants.
use super::*;
#[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
#[path = "cession.rs"]
pub(crate) mod cession;
#[path = "echo.rs"]
pub(crate) mod echo;
#[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
#[path = "firmware.rs"]
pub(crate) mod firmware;
#[path = "inventory.rs"]
mod inventory;
#[path = "pascal_copy.rs"]
pub(crate) mod pascal_copy;
#[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
#[path = "pascal_sm61.rs"]
pub(crate) mod pascal_sm61;
#[cfg(not(nv_rs_edu_guest))]
#[path = "physical.rs"]
pub(crate) mod physical;
#[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
#[path = "regions.rs"]
pub(crate) mod regions;
#[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
#[path = "runtime.rs"]
pub(crate) mod runtime;
// gp104_first_open_inputs supplies firmware mocks only, without an RM node.
#[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
#[path = "active_gr.rs"]
pub(crate) mod active_gr;
#[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
#[path = "coherence.rs"]
pub(crate) mod coherence;
#[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
#[path = "probe.rs"]
pub(crate) mod probe;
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
/// Finish releases exclusions only after successful retirement. Abandonment
/// must retain them even after loss of the operation guard. Finish may take
/// a sleepable PCI lock after all client borrows have ended.
pub(crate) unsafe trait Exclusion: 'static {
    fn current(&mut self, lease: &GpuLease) -> Observation<Coverage>;
    fn drain(&mut self, lease: &GpuLease, io: &mut GpuRegisters) -> Observation<Quiescence>;
    fn finish(
        &mut self,
        lease: &GpuLease,
        io: &mut GpuRegisters,
        scratch: &mut TopologyScratch,
        topology: &Topology,
    ) -> Result<(), i32>;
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
    #[inline(never)]
    fn check_regions(&self) -> Result<Layout, i32> {
        let capacity = self.snapshot.capacity;
        let pending = Layout::from_inventory(
            capacity,
            self.owner,
            self.snapshot,
            self.protections,
            self.registers,
            self.request,
        );
        let layout = pending.as_ref().map_err(|_| -22)?;
        require_clear_wpr(&self.snapshot, self.protections)?;
        validate_regions(self.regions, &self.snapshot, capacity.addressable_bytes())?;
        self.verify_allocations()?;
        Ok(layout.control_projection())
    }

    // Keep the projection in the caller's frame throughout the transaction.
    // Only the two bounds are needed by the allocator.
    #[inline(always)]
    fn stage_regions(&mut self) -> Result<Layout, i32> {
        let layout = self.check_regions()?;
        self.stage_span(layout.grant_range())?;
        Ok(layout)
    }

    // _nv044000rm needs a single containing descriptor. Adjacent free
    // regions cannot be combined, even when the exclusion lists are clear.
    fn free_region(&self, span: nv_rs_core::mmu::vram::Range) -> Result<&Region, i32> {
        if span.start >= span.end {
            return Err(-22);
        }
        self.regions
            .regions()
            .iter()
            .find(|r| {
                !r.reserved && !r.protected && r.base <= span.start && r.limit >= span.end - 1
            })
            .ok_or(-16)
    }

    #[inline(never)]
    fn stage_span(&mut self, span: nv_rs_core::mmu::vram::Range) -> Result<(), i32> {
        let old = *self.free_region(span)?;
        self.scratch.copy_regions_from(self.regions);
        self.scratch
            .insert(Region {
                base: span.start,
                limit: span.end - 1,
                reserved: true,
                reserved_bytes: span.end - span.start,
                ..old
            })
            .map_err(|_| -28)?;
        Ok(())
    }
}

/// Caller keeps the scheduler's preallocated cache and PTOP scratch with
/// the probe. Only explicit retirement can drop both pinned references.
pub(crate) struct Storage<'a, E> {
    lease: &'a GpuLease,
    scheduler: &'a mut fifo::Storage,
    token: Owner,
    // Install the pin in its final location from the start. In particular,
    // abandoning a probe cannot move or drop its parked-list receipt.
    held: &'a mut Option<ManuallyDrop<(GpuLease, E)>>,
}

pub(crate) struct Provider<'a, E> {
    owner: &'a mut E,
    lease: &'a GpuLease,
    io: &'a mut GpuRegisters,
    token: Owner,
    layout: &'a Layout,
    snapshot: &'a ReservationSnapshot<'a>,
    fwsec: [u32; 2],
    topology: &'a Topology,
    scratch: &'a mut TopologyScratch,
}

fn live_exclusion(
    owner: &mut impl Exclusion,
    lease: &GpuLease,
    token: Owner,
    layout: &Layout,
) -> Result<(), i32> {
    let id = layout.binding().id;
    if lease.device()? != 0x1be0 || lease.pci_identity()?.gpu_id() != id.gpu_id {
        return Err(-19);
    }
    let current = owner.current(lease);
    Coverage::attested_grants(&current, token, layout).map_err(|_| -116)?;
    Ok(())
}

impl<E: Exclusion> Provider<'_, E> {
    fn check(&mut self) -> Result<(), i32> {
        live_exclusion(self.owner, self.lease, self.token, self.layout)
    }

    #[inline(never)]
    fn check_scheduler(&mut self) -> Result<(), i32> {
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
        Ok(())
    }
}

impl<E: Exclusion> RetainedProvider for Provider<'_, E> {
    fn current_exclusion(&mut self) -> Observation<Coverage> {
        if self.check_scheduler().is_err() {
            return Observation::Refused;
        }
        // Retained validates this second observation against the pinned
        // GPU, generation and cache before handing anything to the client.
        self.owner.current(self.lease)
    }

    fn drain_compute(&mut self) -> Observation<Quiescence> {
        if self.check().is_err() {
            return Observation::Refused;
        }
        self.owner.drain(self.lease, self.io)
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
        held: &'a mut Option<ManuallyDrop<(GpuLease, E)>>,
    ) -> Result<Self, i32> {
        if held.is_some() {
            return Err(-16);
        }
        let gpu = GpuId(lease.pci_identity()?.gpu_id());
        let token = scheduler.cache.adopt(gpu).map_err(|_| -16)?;
        Ok(Self {
            lease,
            scheduler,
            token,
            held,
        })
    }

    pub(crate) fn token(&self) -> Owner {
        self.token
    }

    fn preflight(&self, guard: &LockedGpuRegisters) -> Result<(), i32> {
        if self.held.is_some() {
            return Err(-16);
        }
        if !guard.matches_gpu(self.lease) {
            return Err(-19);
        }
        Ok(())
    }

    /// Test a provider that already owns parked lists. Production uses the
    /// dedicated PCI transfer and never accepts a caller's parked assertion.
    /// # Safety
    /// The inventory and selectors belong to this uninterrupted capture.
    /// The allocator's authoritative table is borrowed exclusively. Keep
    /// both tables and the scheduler storage pinned on any abandonment.
    /// The operation must explicitly release after quiescence. It may retry
    /// drainage in scope. Returning while occupied permanently quarantines
    /// the device slot, region, GPU reference and independent exclusions.
    #[cfg(test)]
    #[inline(never)]
    pub(crate) unsafe fn with_compute<T>(
        &mut self,
        guard: &mut LockedGpuRegisters,
        mut inventory: Inventory<'_>,
        mut owner: E,
        operation: impl FnOnce(&mut Retained<'_, Provider<'_, E>>) -> Result<T, i32>,
    ) -> Result<T, i32> {
        self.preflight(guard)?;
        let layout = inventory.stage_regions()?;
        live_exclusion(&mut owner, self.lease, self.token, &layout)?;
        let fwsec = inventory.registers.fwsec_scratch.ok_or(-22)?;
        self.capture_scheduler(guard, &inventory, fifo::State::Parked { fwsec })?;
        *self.held = Some(ManuallyDrop::new((self.lease.try_clone()?, owner)));
        let result = self.run_parked(guard, &mut inventory, &layout, operation);
        if guard.gp104_residency_io().0.occupied().is_none() {
            self.unpin();
        }
        result?
    }

    #[inline(never)]
    fn capture_scheduler(
        &mut self,
        guard: &mut LockedGpuRegisters,
        inventory: &Inventory<'_>,
        state: fifo::State,
    ) -> Result<nv_rs_core::mmu::gp10x_vram::Gp10xCapacity, i32> {
        let capacity = checked_capacity(self.lease, guard, inventory.owner)?;
        if capacity != inventory.snapshot.capacity {
            return Err(-116);
        }
        let io = guard.gp104_residency_io().1;
        scanout::check_ranges(io, &inventory.snapshot)?;
        let scheduler = &mut *self.scheduler;
        fifo::observe_scheduler(io, &mut scheduler.scratch, &inventory.snapshot, state)?;
        fifo::record_topology(&mut scheduler.topology, &scheduler.scratch);
        fifo::publish_scheduler(&mut scheduler.cache, self.token, &scheduler.topology)?;
        Ok(capacity)
    }

    fn unpin(&mut self) {
        if let Some(pin) = self.held.take() {
            drop(ManuallyDrop::into_inner(pin));
        }
    }

    // Keep an operation error separate from a failed retirement. Only the
    // former can return after releasing all resources.
    #[inline(never)]
    fn run_parked<T>(
        &mut self,
        guard: &mut LockedGpuRegisters,
        inventory: &mut Inventory<'_>,
        layout: &Layout,
        operation: impl FnOnce(&mut Retained<'_, Provider<'_, E>>) -> Result<T, i32>,
    ) -> Result<Result<T, i32>, i32> {
        let fwsec = inventory.registers.fwsec_scratch.ok_or(-22)?;
        let (slot, io) = guard.gp104_residency_io();
        let scheduler = &mut *self.scheduler;
        let published = scheduler.cache.published(self.token).map_err(|_| -116)?;
        let (lease, owner) = &mut **self.held.as_mut().ok_or(-16)?;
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
        let state = scheduler.compute.write(Default::default());
        match Retained::acquire(state, slot, &mut provider, published, layout) {
            Ok(mut held) => {
                inventory.regions.exchange_regions(inventory.scratch);
                let result = operation(&mut held);
                if slot.occupied().is_some() {
                    return Err(-16);
                }
                provider
                    .owner
                    .finish(lease, provider.io, provider.scratch, provider.topology)?;
                inventory.regions.exchange_regions(inventory.scratch);
                Ok(result)
            }
            Err(nv_rs_core::gpu::gp104_compute::Error::Residency(e)) => Err(reservation_errno(e)),
            Err(_) => Err(-116),
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "host")]
    include!("compute_tests.rs");
}

#[cfg(all(test, feature = "host", not(nv_rs_edu_guest)))]
pub(crate) use tests::transfer::{with_test_cession, with_test_probe};
