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
}

/// Complete passive cycles preserve both cursor positions. A single
/// readable selector or a successful write is insufficient on this board.
pub fn protection_cycle(io: &mut impl Io) -> Result<ProtectionCycle, i32> {
    let before = RangeRegisters::read(|reg| read(io, reg))?;
    let (size, base) = before.raw();
    let saved = Cursors::capture(io)?;
    let data = saved.readback(io, None)?;
    if RangeRegisters::read(|reg| read(io, reg))? != before {
        return Err(-116);
    }
    io.owned()?;
    Ok(ProtectionCycle {
        snapshot: data.snapshot([size, base.ok_or(-116)?]),
        positions: saved.positions(),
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
