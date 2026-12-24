// SPDX-License-Identifier: MIT
//! Cross-check independent owner records before reserving the compute heap.
//! No allocation, register access or inference of empty reservation classes.
use super::Inventory;
use crate::gp10x_reservation_audit::ReservationAudit;
use nv_rs_core::mmu::vram::Range;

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
