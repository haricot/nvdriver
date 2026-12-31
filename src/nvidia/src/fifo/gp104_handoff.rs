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

    fn vpr_words(&self) -> [u32; 3] {
        let s = self.snapshot;
        [s.vpr_start_word, s.vpr_end_word, s.vpr_info]
    }

    /// Once the two parked samples agree, later passive captures must
    /// reproduce the very same VPR descriptor, including the status word.
    pub fn released_from(&self, boot: &Self, bytes: u64, vpr: [u32; 3]) -> bool {
        vpr == self.vpr_words() && self.release_faults(boot, bytes) == 0
    }

    fn vpr_faults(&self, boot: &Self) -> u32 {
        let [lo, hi, _] = self.vpr_words();
        let [old_lo, old_hi, info] = boot.vpr_words();
        // _nv046026rm consumes the lock flag from _nv044833rm. SD-34
        // additionally pins both fields. The signed scrub on GX501 can
        // replace *both* boot bounds with the observed inactive descriptor.
        // A partial edit or another inverted pair is not this transition.
        const CLEARED: [u32; 3] = [0x00ff_0000, 0x0000_0001, 0x2a];
        if info == 0x3a && self.vpr_words() == CLEARED && lo != old_lo && hi != old_hi {
            return 0;
        }
        (u32::from(old_lo != lo) << 7) | (u32::from(old_hi != hi) << 8)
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
            | self.vpr_faults(boot)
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
        let words = observed.vpr_words();
        match (phase, check.halt_vpr) {
            (0, None) => check.halt_vpr = Some(words),
            (1, Some(saved)) if saved == words => {}
            _ => {
                check.step = Step::VprChanged;
                return Err(-116);
            }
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
    VprChanged = 8,
}

/// Keep the failure evidence until NVDEC retirement. Reporting never
/// touches hardware and never reuses a previous phase's partial sample.
#[derive(Default)]
pub(super) struct ScrubCheck {
    pub(super) halt_vpr: Option<[u32; 3]>,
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

/// One pre-drain check, bound to this scheduler. Nothing carried through
/// the drain authorizes a second alignment or changes the saved positions.
#[must_use]
pub struct AfterPmu<'a> {
    parked: &'a Parked,
    echo: u32,
}

impl AfterPmu<'_> {
    pub fn verify(self, io: &mut impl Io, cache: Owner) -> Result<(), i32> {
        self.parked.verify(io, cache, Some(self.echo))
    }
}

impl Parked {
    /// SD-34. Under live ACR and GR, the two LS engines have changed
    /// power state. All CE reset bits must remain clear, the original
    /// PTOP routes must still match and no channel may have appeared.
    /// This is a veto only. It issues no runlist or DMA capability.
    #[inline(never)]
    pub fn verify_live_gr(
        &self,
        io: &mut impl Io,
        cache: &Published<'_>,
        scratch: &mut TopologyScratch,
        topo: &Topology,
    ) -> Result<u32, i32> {
        use crate::gpu::{gp104_acr_lifecycle::SEC2_RESET_BIT, gp104_fecs_lifecycle::GR_RESET_BIT};
        if cache.owner() != self.cache {
            return Err(-116);
        }
        let (masks, engines) = scheduling_order(cache.records())?;
        if !matches(&masks, &self.masks) || engines != self.engines {
            return Err(-116);
        }
        let pmc = PMC_OFF | SEC2_RESET_BIT | GR_RESET_BIT;
        parked_with_pmc(io, scratch, topo, pmc)?;
        empty_channels(io, 0x7f)?;
        parked_with_pmc(io, scratch, topo, pmc)?;
        let observed = expect(io, 0x200, pmc)?;
        io.owned()?;
        Ok(observed)
    }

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

    /// Commit the WPR1 and PMU expectations together from the same verified
    /// unload. Every subsequent passive cycle must still match in full.
    pub fn expect_pmu_release(
        &mut self,
        id: crate::mmu::gp10x_reservations::CaptureId,
        release: crate::gpu::gp104_fecs_lifecycle::retained::PmuRelease,
    ) -> Result<AfterPmu<'_>, i32> {
        if !self.protection.inactive() {
            return Err(-116);
        }
        let controls = release.controls();
        let echo = release.wpr_echo;
        let wpr1 = release.expected(
            id,
            self.protection.snapshot.wpr1,
            [self.baseline[3], self.baseline[4]],
        )?;
        self.protection.snapshot.wpr1 = wpr1;
        [self.baseline[3], self.baseline[4]] = controls;
        Ok(AfterPmu { parked: self, echo })
    }

    /// The caller checks the immutable engine cache against the live PTOP
    /// on both sides of the drain. Require the previous gated engine state,
    /// all 4096 unbound channels, and the same independent WPR/VPR evidence.
    #[inline(never)]
    pub fn verify_quiescent(&self, io: &mut impl Io, cache: Owner) -> Result<(), i32> {
        self.verify(io, cache, None)
    }

    fn verify(&self, io: &mut impl Io, cache: Owner, echo: Option<u32>) -> Result<(), i32> {
        if cache != self.cache {
            return Err(-116);
        }
        empty(io, 0x7f, 0x1a)?;
        let observed = sample(io, 0x40, self.engines)?;
        self.check_return(io, &observed, echo)
    }

    // SD-34. The original short circuit is essential: a failed twelve-word
    // comparison must not start another indexed WPR/VPR walk.
    #[inline(never)]
    fn check_return(
        &self,
        io: &mut impl Io,
        observed: &[u32; 12],
        echo: Option<u32>,
    ) -> Result<(), i32> {
        if !matches(observed, &self.baseline) {
            report_changes(io, 0, &self.baseline, observed);
            return Err(-116);
        }
        if let Some(first) = echo {
            return self.check_pmu_return(io, first);
        }
        self.compare_protection(io)
    }

    #[inline(never)]
    fn check_pmu_return(&self, io: &mut impl Io, first: u32) -> Result<(), i32> {
        let mut captured = None;
        let current = sample_protection(io, &mut ScrubCheck::default(), |io| {
            let saved = captured.insert(Cursors::capture(io)?);
            Ok((saved.readback(io, None)?, saved.positions()))
        })?;
        let saved = captured.as_ref().ok_or(-116)?;
        if first != saved.wpr_entry() {
            report_protection_changes(io, &self.protection, &current);
            io.pmu_wpr_mismatch(first, saved.wpr_entry());
            return Err(-116);
        }
        if current == self.protection {
            return io.owned();
        }
        // tfp4XxN4 measured position 2 at the parked comparison, and
        // The hardware returned [2, 1] after SM61 execution. Require the
        // pre-selection WPR echo independently and reject any other
        // difference before moving either cursor passively.
        let mut shifted = self.protection;
        shifted.positions[0] = 2;
        let mut vpr_shifted_cycle = shifted;
        vpr_shifted_cycle.positions[1] = 1;
        let vpr_shifted = self.protection.positions[1] == 3 && current == vpr_shifted_cycle;
        if self.protection.positions[0] != 0
            || first != 0x00ff_fe02
            || self.protection.snapshot.wpr1 != [first, 3]
            || (current != shifted && !vpr_shifted)
        {
            report_protection_changes(io, &self.protection, &current);
            return Err(-116);
        }
        let head = saved.restore_pmu_wpr(io)?;
        if head != self.protection.permissions[0] {
            return Err(-116);
        }
        let vpr_head = if vpr_shifted {
            Some(saved.restore_pmu_vpr(io)?)
        } else {
            None
        };
        self.compare_protection(io)?;
        io.pmu_wpr_restored(first, (head & 15) as u8);
        if let Some(vh) = vpr_head {
            io.pmu_vpr_restored(1, (vh & 3) as u8);
        }
        Ok(())
    }

    fn compare_protection(&self, io: &mut impl Io) -> Result<(), i32> {
        let current = protection_cycle(io)?;
        if current != self.protection {
            report_protection_changes(io, &self.protection, &current);
            return Err(-116);
        }
        io.owned()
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
        self.check_return(io, &restored, None)
    }
}

#[inline(never)]
fn report_changes<const N: usize>(
    io: &mut impl Io,
    base: u16,
    before: &[u32; N],
    after: &[u32; N],
) {
    for (i, (&expected, &observed)) in before.iter().zip(after).enumerate() {
        if expected != observed {
            io.return_mismatch(base + i as u16, expected, observed);
        }
    }
}

#[inline(never)]
fn report_protection_changes(io: &mut impl Io, before: &ProtectionCycle, after: &ProtectionCycle) {
    let positions = |p: &ProtectionCycle| p.positions.map(u32::from);
    report_changes(io, 12, &positions(before), &positions(after));
    report_changes(io, 14, &before.permissions, &after.permissions);
    report_changes(io, 16, &before.snapshot.wpr1, &after.snapshot.wpr1);
    report_changes(io, 18, &before.snapshot.wpr2, &after.snapshot.wpr2);
    report_changes(io, 20, &before.vpr_words(), &after.vpr_words());
    if let (Some(a), Some(b)) = (before.snapshot.fwsec_scratch, after.snapshot.fwsec_scratch) {
        report_changes(io, 23, &a, &b);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    #[derive(Default)]
    struct Sink(std::vec::Vec<(u16, u32, u32)>);

    impl gp10x_probe::Io for Sink {
        type Error = i32;
        fn read32(&mut self, _: u32) -> Result<u32, i32> {
            panic!("diagnosis must not consume a selector")
        }
        fn write32(&mut self, _: u32, _: u32) -> Result<(), i32> {
            panic!("no writes after a mismatch")
        }
    }

    impl Io for Sink {
        fn owned(&mut self) -> Result<(), i32> {
            panic!("comparison already failed")
        }
        fn note(&mut self, _: u32, _: u32) {
            panic!("no new sample")
        }
        fn return_mismatch(&mut self, field: u16, expected: u32, observed: u32) {
            self.0.push((field, expected, observed));
        }
    }

    fn cycle() -> ProtectionCycle {
        ProtectionCycle {
            positions: [0, 3],
            permissions: [0x0800_0000, 0x0800_0001],
            snapshot: ProtectionSnapshot {
                wpr1: [0x00ff_fe02, 3],
                wpr2: [0x1fff_fe04, 5],
                vpr_start_word: 0x00ff_0000,
                vpr_end_word: 1,
                vpr_info: 0x2a,
                fwsec_scratch: Some([0x1e00, 0x6860_01d3]),
            },
        }
    }

    #[test]
    fn retirement_mismatches_preserve_the_first_refusal_without_extra_io() {
        // gOstfP1b only measured the pre-scrub sample. All differences
        // below are injected, including the PMU status seen on older boots.
        let baseline = [
            0x1000, 0, 0x77, 0x20, 0, 0, 0x400e0100, 0, 1, 0x20420100, 0x10, 1,
        ];
        let parked = Parked {
            cache: EngineCache::<10>::new(GpuId(0x100)).unwrap().owner(),
            masks: [1, 0x21, 0x23, 0x2b, 0x2f, 0x3f, 0x7f],
            engines: 0x006c_d0c0,
            baseline,
            protection: cycle(),
        };
        for i in 0..12 {
            let mut observed = baseline;
            observed[i] ^= 0x30;
            let mut io = Sink::default();
            assert_eq!(parked.check_return(&mut io, &observed, None), Err(-116));
            assert_eq!(io.0, [(i as u16, baseline[i], observed[i])]);
        }
        let mut io = Sink::default();
        let mut observed = baseline;
        observed[3] = 0x10;
        observed[10] = 0x50;
        assert_eq!(parked.check_return(&mut io, &observed, None), Err(-116));
        assert_eq!(io.0, [(3, 0x20, 0x10), (10, 0x10, 0x50)]);
    }

    #[test]
    fn retirement_protection_fields_keep_their_order_and_raw_values() {
        let mut io = Sink::default();
        let before = cycle();
        report_protection_changes(&mut io, &before, &before);
        assert!(io.0.is_empty());
        let after = ProtectionCycle {
            positions: [12, 13],
            permissions: [14, 15],
            snapshot: ProtectionSnapshot {
                wpr1: [16, 17],
                wpr2: [18, 19],
                vpr_start_word: 20,
                vpr_end_word: 21,
                vpr_info: 22,
                fwsec_scratch: Some([23, 24]),
            },
        };
        report_protection_changes(&mut io, &before, &after);
        assert_eq!(io.0.len(), 13);
        for (i, &(field, expected, observed)) in io.0.iter().enumerate() {
            assert_eq!(field as usize, 12 + i);
            assert_eq!(observed, u32::from(field));
            assert_ne!(expected, observed);
        }
    }
}
