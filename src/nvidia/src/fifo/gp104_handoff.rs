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
        self.release_faults(boot, bytes) == 0
    }

    // SD-34 diagnostic bits for 4c470ed0. Multiple independent checks can
    // fail together. Evaluate the same predicates on the saved words only.
    fn release_faults(&self, boot: &Self, bytes: u64) -> u32 {
        let before = boot.snapshot;
        let after = self.snapshot;
        u32::from(self.positions != boot.positions)
            | self.active_fields()
            | (u32::from(!boot.firmware_boot(bytes)) << 5)
            | (u32::from(before.wpr1 != after.wpr1) << 6)
            | (u32::from(before.vpr_start_word != after.vpr_start_word) << 7)
            | (u32::from(before.vpr_end_word != after.vpr_end_word) << 8)
            | (u32::from(
                before.protection_envelope(bytes).ca8 != after.protection_envelope(bytes).ca8,
            ) << 9)
    }

    /// _nv016745rm reads the two permission nibbles per WPR independently
    /// of its endpoints. Only meaningful under the exclusive selector lock.
    pub fn inactive(&self) -> bool {
        self.active_fields() == 0
    }

    fn active_fields(&self) -> u32 {
        let [a, b] = self.permissions;
        (u32::from(self.snapshot.vpr_locked()) << 1)
            | (u32::from(self.snapshot.wpr1_bounds().is_some()) << 2)
            | (u32::from(self.snapshot.wpr2_bounds().is_some()) << 3)
            | (u32::from(((a | b) >> 4) & 0xff != 0) << 4)
    }

    /// SD-34 only, while all lists are still parked. The signed NVDEC
    /// transaction may have advanced the WPR cursor. No other observer
    /// can use a rotated cycle as evidence of a clean return.
    #[inline(never)]
    pub(super) fn after_scrub(
        &self,
        io: &mut impl Io,
        phase: u32,
        check: &mut ScrubCheck,
    ) -> Result<ProtectionSnapshot, i32> {
        check.phase = phase;
        let observed = sample_protection(io, check, |io| {
            Cursors::after_scrub(io, self.positions, phase)
        })?;
        check.step = Step::Release;
        check.faults = observed.release_faults(self, crate::mmu::gp10x_reservations::maxq::TOP);
        if check.faults != 0 {
            return Err(-116);
        }
        Ok(observed.snapshot)
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
enum Step {
    #[default]
    Before = 1,
    Cursors = 2,
    After = 3,
    Changed = 4,
    Owner = 5,
    MissingBase = 6,
    Release = 7,
}

/// Keep the failure evidence until NVDEC retirement. Reporting never
/// touches hardware and never reuses a previous phase's partial sample.
#[derive(Default)]
pub(super) struct ScrubCheck {
    phase: u32,
    step: Step,
    pub(super) error: Option<i32>,
    before: Option<RangeRegisters>,
    after: Option<RangeRegisters>,
    words: Option<cursors::Readback>,
    faults: u32,
}

impl ScrubCheck {
    #[inline(never)]
    pub(super) fn report(&self, io: &mut impl Io) {
        let Some(rc) = self.error else { return };
        io.scrub_note(0xc0, self.phase);
        io.scrub_note(0xc1, self.step as u32);
        io.scrub_note(0xc2, rc as u32);
        for (index, sample) in [(0xc3, self.before), (0xc5, self.after)] {
            if let Some(range) = sample {
                let (size, base) = range.raw();
                io.scrub_note(index, size);
                io.scrub_note(index + 1, base.unwrap_or(u32::MAX));
            }
        }
        if let Some(words) = &self.words {
            words.report_protection(io);
        }
        if self.step == Step::Release {
            io.scrub_note(0xd0, self.faults);
        }
    }
}

/// Complete passive cycles preserve both cursor positions. A single
/// readable selector or a successful write is insufficient on this board.
pub fn protection_cycle(io: &mut impl Io) -> Result<ProtectionCycle, i32> {
    sample_protection(io, &mut ScrubCheck::default(), |io| {
        let saved = Cursors::capture(io)?;
        Ok((saved.readback(io, None)?, saved.positions()))
    })
}

fn sample_protection<I: Io>(
    io: &mut I,
    check: &mut ScrubCheck,
    sample: impl FnOnce(&mut I) -> Result<(cursors::Readback, [u8; 2]), i32>,
) -> Result<ProtectionCycle, i32> {
    check.step = Step::Before;
    check.before = None;
    check.after = None;
    check.words = None;
    let before = RangeRegisters::read(|reg| read(io, reg))?;
    check.before = Some(before);
    let (size, base) = before.raw();
    check.step = Step::Cursors;
    let (data, positions) = sample(io)?;
    let data = check.words.insert(data);
    check.step = Step::After;
    let after = RangeRegisters::read(|reg| read(io, reg))?;
    check.after = Some(after);
    if after != before {
        check.step = Step::Changed;
        return Err(-116);
    }
    check.step = Step::Owner;
    io.owned()?;
    check.step = Step::MissingBase;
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
