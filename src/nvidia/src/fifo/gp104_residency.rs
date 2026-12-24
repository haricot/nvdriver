// SPDX-License-Identifier: MIT
//! The one-shot, config-locked PCI provider lends a parked scheduler and
//! the fresh Golden scratch reservation. Existing FIFO buffers remain
//! foreign. Only the CPU copy may outlive this bracket.

use super::{
    boot_inventory::BootInventory, empty_channels, parked_with_pmc, Owner, ScrubAdapter, ScrubIo,
    Topology, TopologyScratch, PMC_OFF,
};
use crate::gpu::{
    gp104_acr_lifecycle::SEC2_RESET_BIT,
    gp104_fecs_lifecycle::{GoldenBorrowError, GoldenImage, GoldenObservation, GR_RESET_BIT},
    gp10x_vpr_scrub::ProtectionSnapshot,
};
use crate::mmu::{gp10x_reservations::maxq, vram::Range};
use crate::rmapi::status::INVALID_STATE;

const ACTIVE: u32 = PMC_OFF | SEC2_RESET_BIT | GR_RESET_BIT;

pub(super) struct Capture<'a> {
    owner: Owner,
    scratch: &'a mut TopologyScratch,
    topology: &'a Topology,
    dst: &'a mut [u8],
    inventory: &'a mut BootInventory,
    raw: u32,
    before: [u32; 2],
    lost: bool,
}

impl<'a> Capture<'a> {
    pub(super) fn new(
        owner: Owner,
        scratch: &'a mut TopologyScratch,
        topology: &'a Topology,
        dst: &'a mut [u8],
        inventory: &'a mut BootInventory,
        raw: u32,
        before: [u32; 2],
    ) -> Self {
        Self {
            owner,
            scratch,
            topology,
            dst,
            inventory,
            raw,
            before,
            lost: false,
        }
    }

    /// Recheck the PCI lease around the entire CCSR scan. A busy engine,
    /// new channel or changed topology during the borrow rules out resume.
    #[inline(never)]
    pub(super) fn verify_parked_scope(
        &mut self,
        io: &mut impl ScrubIo,
        pmc: u32,
    ) -> Result<(), i32> {
        if self.lost {
            return Err(-116);
        }
        self.lost = true;
        if io.fifo_owner() != Some(self.owner) {
            return Err(-116);
        }
        let surfaces = parked_with_pmc(io, self.scratch, self.topology, pmc)?;
        self.inventory.observe_surfaces(surfaces)?;
        empty_channels(io, 0x7f)?;
        io.owned()?;
        if io.fifo_owner() != Some(self.owner) {
            return Err(-116);
        }
        self.lost = false;
        Ok(())
    }

    pub(super) fn reserve_acr(&mut self, snap: &ProtectionSnapshot, total: u64) -> Result<(), i32> {
        self.inventory
            .reserve_acr(self.owner, self.raw, total, self.before, snap)
    }

    pub(super) fn retire(
        &mut self,
        report: &crate::gpu::gp104_fecs_lifecycle::GoldenTrialReport,
    ) -> bool {
        self.inventory.retire(report)
    }

    /// One scratch allocation for the lifetime of this PCI bracket. The
    /// Golden allocator checks its ceiling against ACR and its floor against
    /// CA8. Check the live scheduler again before authorizing the first PTE.
    #[inline(never)]
    pub(super) fn reserve_golden_scratch(
        &mut self,
        io: &mut impl ScrubIo,
        span: Range,
        snap: ProtectionSnapshot,
        total: u64,
    ) -> Option<&mut Self> {
        self.verify_parked_scope(io, ACTIVE).ok()?;
        let size = span.end.checked_sub(span.start)?;
        if size == 0
            || total != maxq::TOP
            || span.start < maxq::WORK.end
            || span.end > crate::gpu::gp104_vram_check::GP104_STAGE_BASE
            || snap
                .protection_envelope(total)
                .interval_conflicts(span.start, size)
            || !self.inventory.reserve_gr(span)
        {
            return None;
        }
        io.scrub_note(0x74, (span.start >> 12) as u32);
        io.scrub_note(0x75, (span.end >> 12) as u32);
        Some(self)
    }

    /// Sample before scanning all 4096 channels. Deltas include the previous
    /// scan and readback work and are not estimates of FB flush latency.
    #[inline(never)]
    pub(super) fn observe_golden(
        &mut self,
        io: &mut impl ScrubIo,
        observation: GoldenObservation,
    ) -> Result<(), GoldenBorrowError> {
        let now = io.monotonic_ns();
        self.verify_parked_scope(io, ACTIVE)
            .map_err(|_| GoldenBorrowError::Consumer(INVALID_STATE))?;
        let time_key = match observation {
            GoldenObservation::Baseline { nonzero, checksum } => {
                io.scrub_note(0x77, nonzero);
                io.scrub_note(0x78, checksum);
                0x80
            }
            GoldenObservation::Bound { current } => {
                if !self.inventory.bind(current) {
                    self.lost = true;
                    return Err(GoldenBorrowError::Consumer(INVALID_STATE));
                }
                io.scrub_note(0x79, current);
                0x82
            }
            GoldenObservation::Saved { nonzero, checksum } => {
                io.scrub_note(0x7a, nonzero);
                io.scrub_note(0x7b, checksum);
                0x84
            }
            GoldenObservation::Retired { current } => {
                io.scrub_note(0x7c, current);
                0x86
            }
        };
        io.scrub_note(time_key, now as u32);
        io.scrub_note(time_key + 1, (now >> 32) as u32);
        Ok(())
    }

    #[inline(never)]
    pub(super) fn retain_main_image<I: ScrubIo>(
        &mut self,
        image: &mut GoldenImage<'_, ScrubAdapter<'_, I>>,
    ) -> Result<(), GoldenBorrowError> {
        let stale = GoldenBorrowError::Consumer(INVALID_STATE);
        self.verify_parked_scope(image.io().io, ACTIVE)
            .map_err(|_| stale)?;
        if Some(image.generation()) != self.owner.cache_generation()
            || !self.inventory.image(
                image.scratch(),
                image.main(),
                image.globals(),
                image.post_save_current(),
            )
        {
            self.lost = true;
            return Err(stale);
        }
        let bytes = image.ctx_bytes() as usize;
        let dst = self
            .dst
            .get_mut(..bytes)
            .ok_or(GoldenBorrowError::CopyLength)?;
        image.io().io.scrub_note(0x71, 0x7f);
        let copied = image.copy_main(dst);
        self.verify_parked_scope(image.io().io, ACTIVE)
            .map_err(|_| stale)?;
        copied
    }
}
