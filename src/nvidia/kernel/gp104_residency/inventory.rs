// SPDX-License-Identifier: MIT
#![cfg_attr(test, allow(unexpected_cfgs))]
//! Cross-check independent owner records before reserving the compute heap.
//! No allocation, register access or inference of empty reservation classes.
use super::Inventory;
use crate::gp10x_reservation_audit::ReservationAudit;
use nv_rs_core::mmu::vram::Range;

#[cfg(all(test, not(nv_rs_edu_guest), feature = "host"))]
#[path = "inventory_tests.rs"]
mod tests;

pub(super) const TARGET: (u32, u8, u8, u8) = (0, 1, 0, 0);

#[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
pub(super) const fn target_gpu() -> u32 {
    let (domain, bus, slot, function) = TARGET;
    crate::gpu::PciIdentity {
        domain,
        bus,
        slot,
        function,
        is_virtfn: false,
    }
    .gpu_id()
}

/// Called before opening the dedicated Max-Q adapter, while PCI serializes
/// probe and before creating a GPU or taking its operation mutex. A vacancy
/// cannot prove cession by a different driver, nor authorize VRAM reuse.
#[cfg(all(not(nv_rs_edu_guest), any(not(test), feature = "host")))]
pub(super) fn check_local_vacancy() -> Result<(), i32> {
    crate::rmapi_node::check_gpu_vacancy(target_gpu())
}

impl Inventory<'_> {
    /// The forward check in validate_regions excludes every known claim
    /// from free memory. Conversely, every reserved or protected byte of
    /// the device table must be explained, even outside the selected gap.
    /// Neither table can establish that both suppliers saw all clients.
    #[inline(never)]
    pub(super) fn verify_allocations(&self) -> Result<(), i32> {
        let claims = self
            .regions
            .regions()
            .iter()
            .filter(|r| r.reserved || r.protected)
            .map(|r| Range {
                start: r.base,
                // Region limits are inclusive. An unrepresentable bound
                // still exceeds any admitted GP10x capacity.
                end: r.limit.saturating_add(1),
            });
        if !self
            .snapshot
            .inventory
            .covers_claims(self.snapshot.capacity, claims)
            .map_err(|_| -22)?
        {
            return Err(-16);
        }
        Ok(())
    }

    /// Require a fresh audit from this same uninterrupted capture. The
    /// caller owns the lease and the selector lock. Compare raw words too,
    /// as different FwSec words can describe identical byte intervals.
    /// Layout still requires an independent disabled-WPR observation.
    #[inline(never)]
    pub(crate) fn verify_audit(&self, external: &ReservationAudit) -> Result<(), i32> {
        let capacity = self.snapshot.capacity;
        if external.capacity != capacity
            || external.snapshot != self.registers
            || external.vpr_locked
            || external.wpr2_active
            || external.envelope
                != self
                    .registers
                    .protection_envelope(capacity.addressable_bytes())
        {
            return Err(-116);
        }
        Ok(())
    }
}
