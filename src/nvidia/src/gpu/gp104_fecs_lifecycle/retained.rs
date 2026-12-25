// SPDX-License-Identifier: MIT
//! Max-Q linux-firmware protocol under a separate, persistent compute Claim.
//! No ownership originates here. The PCI owner supplies the exclusive guard,
//! serialized selectors, continuous power and the actual ACR completion.
//! SD-34 distinguishes the PMU 0x1d protocol from the stock mode-6 response.
use super::*;
use crate::gpu::{
    gp104_acr_lifecycle::{production_mode, publish_and_reset, TOP_SEC2},
    gp104_vram_check::GP104_STAGE_BASE,
    gp10x_activation::Binding,
    gp10x_fecs::Discovery,
    gp10x_secure_transport::{residency::Claim, Sec2Preparation, VerifiedWpr},
    legacy_hal::chip::ChipId,
};

use crate::mmu::gp10x_reservations::CaptureId;

/// One successful PMU shutdown, consumed by the parked scheduler.
/// The boot and post-unload disabled WPR1 encodings can differ on Max-Q.
#[must_use]
pub struct PmuRelease {
    id: CaptureId,
    words: [u32; 2],
}

impl PmuRelease {
    pub(crate) fn expected(self, id: CaptureId, before: [u32; 2]) -> Result<[u32; 2], i32> {
        // SD-34. Only the exact inactive pair returned by the qualified
        // Linux PMU protocol can replace the firmware boot sentinel.
        if self.id != id
            || (before != self.words
                && (before != [0x1fff_fe02, 3] || self.words != [0x00ff_fe02, 3]))
        {
            return Err(-116);
        }
        Ok(self.words)
    }
}

#[derive(PartialEq, Eq)]
enum Phase {
    Fresh,
    Prepared,
    Reset,
    Live,
    Stopped,
    Unloaded,
    Interrupted,
}

/// Retained in the owner's pinned storage. There is deliberately no retry
/// transition or implicit teardown after an uncertain observation or write.
pub struct Firmware {
    phase: Phase,
    boot0: u32,
    fields: ResetFields,
    queues: Option<Queues>,
    report: FecsTrialReport,
    discovery: Option<Discovery>,
}

impl Firmware {
    #[inline(always)]
    pub fn fresh() -> Self {
        Self {
            phase: Phase::Fresh,
            boot0: 0,
            fields: ResetFields::default(),
            queues: None,
            report: FecsTrialReport::empty(),
            discovery: None,
        }
    }

    pub fn preflight(&self, binding: Binding) -> Result<(), i32> {
        let p = binding.projection;
        if self.phase != Phase::Fresh
            || p.capacity().chip() != ChipId::Gp104
            || p.capacity().addressable_bytes() != 8 << 30
            || p.user_region().base < GP104_STAGE_BASE - MaxqAcrReservation::BOOT_BYTES
            || p.internal().end > GP104_STAGE_BASE
        {
            return Err(-116);
        }
        Ok(())
    }

    fn enter(&mut self, from: Phase) -> Result<(), i32> {
        if self.phase != from {
            return Err(-116);
        }
        self.phase = Phase::Interrupted;
        Ok(())
    }

    // Nouveau nvkm/engine/sec2/gp102.c and nvkm/subdev/pmu/gp102.c
    // use distinct debug offsets in nvkm_falcon_oneinit (bit 20).
    // Only the production linux-firmware pair is qualified here.
    fn check_production(&self, io: &mut impl AcrIo) -> Result<(), i32> {
        let word = rd(io, SEC2_BASE + 0x408).map_err(FecsStageError::errno)?;
        if word & (1 << 20) != 0 {
            return Err(-95);
        }
        production_mode(io).map_err(AcrStageError::errno)
    }

    /// The caller has already checked VPR/WPR, posting, power, parked lists
    /// and ownership under this operation guard.
    pub fn production_pair(&mut self, io: &mut impl AcrIo) -> Result<(), i32> {
        self.enter(Phase::Fresh)?;
        self.boot0 = rd(io, 0).map_err(FecsStageError::errno)?;
        if self.boot0 != 0x1340_00a1
            || rd(io, 0x200).map_err(FecsStageError::errno)? != PMC_OFF
            || !matches!(top_engine(io, TOP_SEC2), Ok(Some(e)) if e.base == SEC2_BASE && e.reset == SEC2_RESET_BIT)
            || !matches!(top_engine(io, TOP_GR), Ok(Some(e)) if e.base == GR_BASE && e.reset == GR_RESET_BIT)
        {
            return Err(-116);
        }
        self.check_production(io)?;
        self.phase = Phase::Prepared;
        Ok(())
    }

    pub fn publish(&mut self, io: &mut impl AcrIo, instance: u64) -> Result<Sec2Preparation, i32> {
        self.enter(Phase::Prepared)?;
        // CPU-side firmware assembly released the register mutex.
        self.check_production(io)?;
        let (_, status) = publish_and_reset(io, self.boot0, &mut self.fields, instance)
            .map_err(AcrStageError::errno)?;
        self.phase = Phase::Reset;
        Ok(status)
    }

    #[inline(never)]
    pub fn start(
        &mut self,
        io: &mut impl AcrIo,
        claim: &Claim,
        verified: VerifiedWpr,
        binding: Binding,
        nonctx: &[u8],
    ) -> Result<(), i32> {
        self.enter(Phase::Reset)?;
        let placement = claim.placement();
        let (projection, _, _) = claim.graphics().gp104_bar1().map_err(|_| -22)?;
        if verified.bounds() != (placement.protected, placement.code - 1)
            || projection != binding.projection
        {
            return Err(-116);
        }
        let report = &mut self.report;
        validate_nonctx(nonctx).map_err(FecsStageError::errno)?;
        enable_gr(io, report).map_err(FecsStageError::errno)?;
        init_gr_nonctx(io, nonctx, report).map_err(FecsStageError::errno)?;
        self.queues = Some(sec2_ls_and_bootstrap(io, report).map_err(FecsStageError::errno)?);
        let arena = projection.internal();
        start_fecs_and_discover(io, arena.end - arena.start, report)
            .map_err(FecsStageError::errno)?;
        Discovery::record_maxq(&mut self.discovery, binding, report.fecs_context_bytes)
            .map_err(|_| -22)?;
        self.phase = Phase::Live;
        Ok(())
    }

    pub fn discovery(&self) -> Result<&Discovery, i32> {
        if self.phase != Phase::Live {
            return Err(-116);
        }
        self.discovery.as_ref().ok_or(-116)
    }

    /// Retire the runtime engines before reuse of the shared code VA.
    pub fn stop(&mut self, io: &mut impl AcrIo) -> Result<(), i32> {
        self.enter(Phase::Live)?;
        let (gr, sec2, _) = stop_graphics(
            io,
            self.boot0,
            &mut self.fields,
            self.queues.as_ref(),
            &mut self.report,
        );
        let ls = FLAG_SEC2_LS_UNLOAD_SENT | FLAG_SEC2_LS_HALTED;
        if !gr || !sec2 || self.report.flags & ls != ls {
            return Err(-116);
        }
        self.phase = Phase::Stopped;
        Ok(())
    }

    /// The caller stages the PMU unload image under the SAME claim. The
    /// PCI owner separately checks both protection cycles, drains PCI and
    /// retires the PRAMIN window before the allocator can release the claim.
    pub fn unload(
        &mut self,
        io: &mut impl AcrIo,
        claim: &Claim,
        bootloader: &[u8],
        entry_page: u32,
        descriptor: &[u8; 0x4c],
    ) -> Result<PmuRelease, i32> {
        self.enter(Phase::Stopped)?;
        let id = self.discovery.as_ref().ok_or(-116)?.id();
        unload_staged(
            io,
            self.boot0,
            claim.graphics().capacity(),
            claim.placement(),
            &mut self.fields,
            bootloader,
            entry_page,
            descriptor,
            &mut self.report,
        );
        let acr = &self.report.acr;
        if acr.stage_err != AcrStageError::None
            || !acr.unload_halted
            || acr.unload_mailbox0 != LINUX_FW_UNLOAD_MBOX0_OK
            || !acr.wpr1_released_after_unload
            || !acr.pmu_teardown_ok
            || !acr.sec2_pmc_restored
        {
            return Err(-116);
        }
        self.phase = Phase::Unloaded;
        Ok(PmuRelease {
            id,
            words: acr.wpr1_after_unload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_verified_release_can_change_the_disabled_wpr1_sentinel() {
        let id = CaptureId {
            gpu_id: 0x100,
            generation: core::num::NonZeroU64::MIN,
        };
        let before = [0x1fff_fe02, 3];
        let after = [0x00ff_fe02, 3];
        let receipt = |words| PmuRelease { id, words };
        assert_eq!(receipt(before).expected(id, before), Ok(before));
        assert_eq!(receipt(after).expected(id, before), Ok(after));
        assert!(receipt(after)
            .expected(
                CaptureId {
                    gpu_id: 0x200,
                    ..id
                },
                before
            )
            .is_err());
        assert!(receipt(after)
            .expected(
                CaptureId {
                    generation: 2.try_into().unwrap(),
                    ..id
                },
                before
            )
            .is_err());
        for changed in [[2, 3], [0x00ff_fe02, 0x13], [0x0fff_fe02, 3]] {
            assert!(receipt(changed).expected(id, before).is_err());
            assert!(receipt(after).expected(id, changed).is_err());
        }
    }
}
