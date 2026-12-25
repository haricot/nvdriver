// SPDX-License-Identifier: MIT
//! Scheduler side of an exclusive, client-free handoff. The PCI owner
//! must already exclude the previous producers and own the allocator.
//! A settled hardware state can veto a transfer but cannot grant it.
use super::*;
use crate::{
    gpu::{gp10x_vpr_scrub::ProtectionSnapshot, nvdec_hs_run::gp104::RangeRegisters},
    mmu::engine_cache::Published,
};

/// Sorting the payload by selector loses the starting positions. Keep
/// those separately so a rotated cycle cannot pass as a clean return.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProtectionCycle {
    pub snapshot: ProtectionSnapshot,
    positions: [u8; 2],
    permissions: [u32; 2],
}

impl ProtectionCycle {
    /// Initial firmware display only. WPR1 must independently be off.
    /// WPR2 and the locked VPR must describe the same physical interval.
    pub fn firmware_boot(&self, bytes: u64) -> bool {
        let [a, b] = self.permissions;
        let env = self.snapshot.protection_envelope(bytes);
        env.wpr1.is_none()
            && (a | b) & 0xf0 == 0
            && env.vpr.is_some()
            && env.vpr_wpr2_aligned
            && env
                .vpr
                .zip(env.ca8)
                .is_some_and(|(v, fw)| v.start == fw.start && v.end <= fw.end && fw.end < bytes)
    }

    /// The signed scrubber can change the protection state and FwSec
    /// status bits. It must leave the serialized selector positions intact.
    pub fn released_from(&self, boot: &Self, bytes: u64) -> bool {
        let before = boot.snapshot;
        let after = self.snapshot;
        self.positions == boot.positions
            && self.inactive()
            && boot.firmware_boot(bytes)
            && before.wpr1 == after.wpr1
            && before.vpr_start_word == after.vpr_start_word
            && before.vpr_end_word == after.vpr_end_word
            && before.protection_envelope(bytes).ca8 == after.protection_envelope(bytes).ca8
    }

    /// _nv016745rm reads the two permission nibbles per WPR independently
    /// of its endpoints. Only meaningful under the exclusive selector lock.
    pub fn inactive(&self) -> bool {
        let [a, b] = self.permissions;
        !self.snapshot.vpr_locked()
            && self.snapshot.wpr1_bounds().is_none()
            && self.snapshot.wpr2_bounds().is_none()
            && ((a | b) >> 4) & 0xff == 0
    }

    /// SD-34 only, while all lists are still parked. The signed NVDEC
    /// transaction may have advanced the WPR cursor. No other observer
    /// can use a rotated cycle as evidence of a clean return.
    #[inline(never)]
    pub(super) fn after_scrub(
        &self,
        io: &mut impl Io,
        phase: u32,
    ) -> Result<ProtectionSnapshot, i32> {
        let observed = sample_protection(io, |io| Cursors::after_scrub(io, self.positions, phase))?;
        if !observed.released_from(self, crate::mmu::gp10x_reservations::maxq::TOP) {
            return Err(-116);
        }
        Ok(observed.snapshot)
    }
}

/// Complete passive cycles preserve both cursor positions. A single
/// readable selector or a successful write is insufficient on this board.
pub fn protection_cycle(io: &mut impl Io) -> Result<ProtectionCycle, i32> {
    sample_protection(io, |io| {
        let saved = Cursors::capture(io)?;
        Ok((saved.readback(io, None)?, saved.positions()))
    })
}

fn sample_protection<I: Io>(
    io: &mut I,
    sample: impl FnOnce(&mut I) -> Result<(cursors::Readback, [u8; 2]), i32>,
) -> Result<ProtectionCycle, i32> {
    let before = RangeRegisters::read(|reg| read(io, reg))?;
    let (size, base) = before.raw();
    let (data, positions) = sample(io)?;
    if RangeRegisters::read(|reg| read(io, reg))? != before {
        return Err(-116);
    }
    io.owned()?;
    Ok(ProtectionCycle {
        snapshot: data.snapshot([size, base.ok_or(-116)?]),
        positions,
        permissions: data.wpr_permissions(),
    })
}

/// No automatic recovery on a failed handoff. The caller quarantines all
/// resources from the first uncertain access, including a partial restore.
#[must_use]
pub struct Parked {
    cache: Owner,
    masks: [u32; 7],
    engines: u32,
    baseline: [u32; 12],
    protection: ProtectionCycle,
}

impl Parked {
    /// Consume the same nine-engine publication used by the allocator.
    /// Never issue PREEMPT, RUNLIST_BASE, SUBMIT or any CCSR write.
    #[inline(never)]
    pub fn transfer(
        io: &mut impl Io,
        cache: &Published<'_>,
        scratch: &mut TopologyScratch,
        topo: &Topology,
        protection: ProtectionCycle,
    ) -> Result<Self, i32> {
        identity(io)?;
        let (masks, engines) = scheduling_order(cache.records())?;
        let baseline = enabled_baseline(io, scratch, topo, engines)?;
        if protection_cycle(io)? != protection {
            return Err(-116);
        }
        let mut attempted = 0;
        let mut uncertain = false;
        park_lists(io, &masks, &mut attempted, &mut uncertain, scratch, topo)?;
        Self::verify_baseline(io, engines, &baseline, protection)?;
        Ok(Self {
            cache: cache.owner(),
            masks,
            engines,
            baseline,
            protection,
        })
    }

    /// Update the expected endpoints once, only from the same verified
    /// unload. Every subsequent passive cycle must still match in full,
    /// including permissions, cursors, WPR2, VPR and FwSec.
    pub fn expect_pmu_release(
        &mut self,
        id: crate::mmu::gp10x_reservations::CaptureId,
        release: crate::gpu::gp104_fecs_lifecycle::retained::PmuRelease,
    ) -> Result<(), i32> {
        if !self.protection.inactive() {
            return Err(-116);
        }
        let pair = &mut self.protection.snapshot.wpr1;
        *pair = release.expected(id, *pair)?;
        Ok(())
    }

    /// The caller checks the immutable engine cache against the live PTOP
    /// on both sides of the drain. Require the previous gated engine state,
    /// all 4096 unbound channels, and the same independent WPR/VPR evidence.
    #[inline(never)]
    pub fn verify_quiescent(&self, io: &mut impl Io, cache: Owner) -> Result<(), i32> {
        if cache != self.cache {
            return Err(-116);
        }
        empty(io, 0x7f, 0x1a)?;
        Self::verify_baseline(io, self.engines, &self.baseline, self.protection)
    }

    fn verify_baseline(
        io: &mut impl Io,
        engines: u32,
        baseline: &[u32; 12],
        protection: ProtectionCycle,
    ) -> Result<(), i32> {
        if !matches(&sample(io, 0x40, engines)?, baseline) || protection_cycle(io)? != protection {
            return Err(-116);
        }
        io.owned()
    }

    /// Only after closing the client domain and verifying PCI drainage.
    /// The one-shot receipt cannot be used to resume a different owner.
    #[inline(never)]
    pub fn give_back(
        self,
        io: &mut impl Io,
        cache: Owner,
        scratch: &mut TopologyScratch,
        topo: &Topology,
    ) -> Result<(), i32> {
        self.verify_quiescent(io, cache)?;
        parked(io, scratch, topo)?;
        let mut attempted = self.masks.len() as u32;
        restore(io, &self.masks, &mut attempted, false)?;
        let restored = enabled_baseline(io, scratch, topo, self.engines)?;
        if !matches(&restored, &self.baseline) || protection_cycle(io)? != self.protection {
            return Err(-116);
        }
        io.owned()
    }
}
