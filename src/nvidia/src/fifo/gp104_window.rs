//! One reversible scheduling bracket during the private Max-Q PCI probe.
//! No RUNLIST_BASE, SUBMIT, PREEMPT, instance memory, DMA or Falcon writes.
//! The existing lists remain foreign even when scheduling is disabled.
use super::{fifo, init, request, row, validate_records, ChipId, EngineRecord, TopologyScratch};
use crate::{
    fifo::{load::SCHEDULING_DISABLE, preempt::PREEMPT},
    gpu::timeout::GpuId,
    mmu::{
        engine_cache::{EngineCache, Owner},
        engine_discovery::{translate, Column, Selector, Topology},
        gp10x_probe::{self, Probe},
        gp10x_reservations::Gp104ProtectionCandidates,
    },
};
use core::mem::MaybeUninit;

#[path = "gp104_cursors.rs"]
mod cursors;
use cursors::Cursors;
#[path = "gp104_nvdec_binding.rs"]
mod binding;
#[path = "gp104_lsfm.rs"]
mod lsfm;
#[path = "gp104_nvdec_observe.rs"]
mod nvdec;
#[path = "gp104_nvdec_power.rs"]
mod power;
pub use power::{OFF as PMC_OFF, ON as PMC_ON};

pub trait Io: gp10x_probe::Io<Error = i32> {
    /// Observation alone never permits a PMC write.
    fn nvdec_observe(&self) -> bool {
        false
    }
    fn nvdec_capacity(&self) -> bool {
        false
    }
    /// Private provider with the exact production image pinned on the host.
    /// This mode has no interface for reporting successful HS authentication.
    fn nvdec_qualify(&self) -> bool {
        false
    }
    /// Only the private powered PCI provider may retain the FIFO cache
    /// identity. A fresh cache for the same BDF is a different owner.
    fn bind_fifo(&mut self, _owner: Owner) -> Result<(), i32> {
        Err(-95)
    }
    fn fifo_owner(&self) -> Option<Owner> {
        None
    }
    /// Pinned 580.178.04 GP104 LS records, in GPU registration order.
    fn lsfm_records(&self) -> Option<&[u8]> {
        None
    }
    /// Perform only the checked NVDEC RMW and its two-microsecond delay.
    /// No implicit retry, even if the store failed after taking effect.
    fn switch_nvdec(&mut self, _enable: bool) -> Result<(), i32> {
        Err(-95)
    }
    /// Same private PCI lease, D0, BARs, DMA drain and registered console.
    fn owned(&mut self) -> Result<(), i32>;
    fn note(&mut self, index: u32, value: u32);
}

// Zeroed devres storage is valid: EngineCache's empty representation,
// integer arrays, false for skip_unknown_devices, and uninitialized Probe.
// The probe is initialized in place exactly once. Pending selector state
// stays with this device until teardown. No other user can open it.
pub struct Storage {
    cache: EngineCache<10>,
    topology: Topology,
    scratch: TopologyScratch,
    probe: MaybeUninit<Probe>,
    used: u32,
    attempted: u32,
    power: power::Power,
    provider: lsfm::Slot,
    complete: bool,
}

fn read(io: &mut impl Io, offset: u32) -> Result<u32, i32> {
    let v = io.read32(offset)?;
    if v == u32::MAX || v >> 20 == 0xbad {
        return Err(-5);
    }
    Ok(v)
}

fn compare_word(io: &mut impl Io, offset: u32, actual: u32, wanted: u32) -> Result<u32, i32> {
    if actual != wanted {
        io.note(0x70, offset);
        io.note(0x71, actual);
        io.note(0x72, wanted);
        return Err(-116);
    }
    Ok(actual)
}

fn expect(io: &mut impl Io, offset: u32, wanted: u32) -> Result<u32, i32> {
    let actual = read(io, offset)?;
    compare_word(io, offset, actual, wanted)
}

fn identity(io: &mut impl Io) -> Result<(), i32> {
    io.owned()?;
    for (r, v) in [
        (0, 0x134000a1),
        (0xa00, 0x134a1000),
        (0x200, 0x40002121),
        (0x100ce0, 0x208),
        (0x619f00, 9),
        (0x619f04, 0x20e09),
        (0x6194e8, 0x803),
        (0x610490, 0x48070088),
    ] {
        expect(io, r, v)?;
    }
    Ok(())
}

// _nv040255rm: descriptor -> MC engine -> reset bit. _nv043618rm
// produces one low PMC_ENABLE bit for each of these GP104 host engines.
// Check the complete table, not a hard-coded SEC2 bit alone.
#[inline(never)]
fn disabled_mask(records: &[EngineRecord]) -> Result<u32, i32> {
    // By FIFO tag on this Max-Q: (descriptor, MC engine, reset bit).
    const PROFILE: [(u32, u32, u32); 9] = [
        (0xd334df00, 0x54, 12),
        (0x8f99e100, 0x41, 15),
        (0xe97b6c00, 0x26, 18),
        (0x28c40800, 0x2f, 14),
        (0xe97b6c01, 0x27, 19),
        (0x793ceb02, 0x11, 21),
        (0x793ceb03, 0x12, 22),
        (0x793ceb00, 0xf, 6),
        (0x793ceb01, 0x10, 7),
    ];
    let mut mask = 0u32;
    let reset = Column::new(6).map_err(|_| -71)?;
    for (tag, &(descriptor, mc, bit)) in PROFILE.iter().enumerate() {
        let find = |input, value, output| {
            translate(records, Selector::Column(input, value), output).map_err(|_| -71)
        };
        let id = find(Column::DESCRIPTOR, descriptor, Column::MC_ENGINE)?;
        let enable = find(Column::MC_ENGINE, mc, reset)?;
        let host = find(Column::FIFO_TAG, tag as u32, Column::DESCRIPTOR)?;
        if id.value != mc
            || enable.value != bit
            || host.value != descriptor
            || id.record != enable.record
            || id.record != host.record
        {
            return Err(-71);
        }
        mask |= 1 << enable.value;
    }
    Ok(mask)
}

fn disabled(io: &mut impl Io, mask: u32) -> Result<(), i32> {
    let pmc = read(io, 0x200)?;
    if mask != 0x006c_d0c0 || pmc & mask != 0 || pmc != 0x40002121 {
        io.note(0x63, pmc);
        return Err(-116);
    }
    Ok(())
}

fn sample(io: &mut impl Io, base: u32, mask: u32) -> Result<[u32; 12], i32> {
    disabled(io, mask)?;
    let mut values = [0; 12];
    for (i, reg) in [
        0x2008, 0x10a3c0, 0x10a3c4, 0x10a100, 0x10a10c, 0x10a04c, 0x10a108, 0x10ac08, 0x21644,
        0x87108, 0x87100, 0x8710c,
    ]
    .into_iter()
    .enumerate()
    {
        let v = read(io, reg)?;
        io.note(base + i as u32, v);
        values[i] = v;
        if (i == 1 && v & 1 != 0) || (i == 2 && v & 0x10 == 0) {
            return Err(-16);
        }
    }
    disabled(io, mask)?;
    // _nv028467rm skips the disable sequence when PMC already gates
    // SEC2. _nv055400rm tests DMACTL[2:1] during reset, not here.
    // Require HALTED (_nv028552rm) and a gated PMC for this
    // observation only. No reset, scrub completion or firmware grant.
    if values[4] & 6 != 0 || values[5] & 0xffff != 0 || values[10] & 0x10 == 0 {
        return Err(-16);
    }
    Ok(values)
}

// _nv027729rm, _nv027777rm, _nv028206rm, _nv028191rm.
// Require the full known empty profile, including unbound nonzero pairs.
// Never cancel a channel or poll a pending list inherited from firmware.
fn empty(io: &mut impl Io, mask: u32, code: u32) -> Result<(), i32> {
    identity(io)?;
    expect(io, SCHEDULING_DISABLE, mask)?;
    expect(io, PREEMPT, 0)?;
    expect(io, 0x2008, 4096)?;
    for list in 0..7 {
        expect(io, 0x2284 + list * 8, 0)?;
    }
    for id in 0..4096 {
        expect(io, 0x800000 + id * 8, 0)?;
        expect(io, 0x800004 + id * 8, 0)?;
    }
    expect(io, 0x2008, 4096)?;
    expect(io, PREEMPT, 0)?;
    expect(io, SCHEDULING_DISABLE, mask)?;
    io.note(code, 4096);
    Ok(())
}

#[inline(never)]
fn protections(
    io: &mut impl Io,
    probe: &mut Probe,
    saved: &Cursors,
    base: u32,
) -> Result<[u32; 11], i32> {
    saved.verify(io, None)?;
    let (wpr, vpr) = probe
        .model_gp104_protections(ChipId::Gp104, &mut saved.transport(io))
        .map_err(|e| match e {
            gp10x_probe::Error::Restore { .. } | gp10x_probe::Error::RecoveryRequired => -16,
            gp10x_probe::Error::Access(gp10x_probe::Fault::Io { error: -116, .. }) => -116,
            _ => -5,
        })?;
    if probe.recovery_required() || wpr.capacity.raw() != 0x208 {
        return Err(-116);
    }
    let w = wpr.raw_reads;
    let mut words = [0; 11];
    words[..8].copy_from_slice(&w);
    words[8..].copy_from_slice(&vpr.raw);
    for (i, v) in words.iter().enumerate() {
        io.note(base + i as u32, *v);
    }
    saved.verify(io, Some(base + 11))?;
    if w[2..4] != w[6..8] {
        return Err(-116);
    }
    Gp104ProtectionCandidates::from_raw(wpr.capacity, w, vpr.raw).map_err(|_| -71)?;
    Ok(words)
}

// Keep comparisons in the kernel object, without external memory calls.
#[inline(never)]
fn matches<const N: usize>(a: &[u32; N], b: &[u32; N]) -> bool {
    a.iter().zip(b).fold(0, |diff, (x, y)| diff | (x ^ y)) == 0
}

// Only during the initial channel scan, allow the two SEC2 DMACTL
// scrub flags to finish clearing together or from a partial state.
// _nv028785rm passes the DMACTL & 6 == 0 predicate to _nv059506rm.
// This is a local observation guard, never a successful reset.
fn preflight(mut before: [u32; 12], after: &[u32; 12]) -> bool {
    if after[11] & 6 == 0 {
        before[11] &= !6;
    }
    matches(&before, after)
}

fn unchanged(scratch: &TopologyScratch, topo: &Topology) -> bool {
    matches(&scratch.words, &topo.device_words) && matches(&scratch.masks, &topo.runlist_masks)
}

fn parked(io: &mut impl Io, scratch: &mut TopologyScratch, topo: &Topology) -> Result<(), i32> {
    identity(io)?;
    fifo::check_parked(scratch, |r| read(io, r))?;
    if !unchanged(scratch, topo) {
        return Err(-116);
    }
    Ok(())
}

// The RMW in _nv028277rm with its last argument zero (private, no LPWR
// manager). The caller has already checked the complete GP104 engine cache.
// Never write over an unrelated change or touch a bit we didn't attempt.
fn change(
    io: &mut impl Io,
    current: u32,
    next: u32,
    before_write: impl FnOnce(),
) -> Result<(), i32> {
    identity(io)?;
    expect(io, PREEMPT, 0)?;
    expect(io, SCHEDULING_DISABLE, current)?;
    before_write();
    io.write32(SCHEDULING_DISABLE, next)?;
    expect(io, SCHEDULING_DISABLE, next)?;
    Ok(())
}

fn restore(
    io: &mut impl Io,
    masks: &[u32; 7],
    attempted: &mut u32,
    mut uncertain: bool,
) -> Result<(), i32> {
    if *attempted == 0 {
        return Ok(());
    }
    identity(io)?;
    let mut current = read(io, SCHEDULING_DISABLE)?;
    for (i, &after) in masks.iter().enumerate().rev() {
        if i >= *attempted as usize {
            continue;
        }
        let before = if i == 0 { 0 } else { masks[i - 1] };
        if current == after {
            change(io, current, before, || {})?;
        } else if !uncertain || current != before {
            return Err(-116);
        }
        uncertain = false;
        current = before;
        *attempted = i as u32;
        io.note(0x56 - i as u32, before);
    }
    expect(io, SCHEDULING_DISABLE, 0)?;
    io.note(0x57, 0);
    Ok(())
}

impl Storage {
    #[inline(never)]
    fn prepare(&mut self, io: &mut impl Io) -> Result<([u32; 7], u32), i32> {
        identity(io)?;
        fifo::check_enabled(&mut self.scratch, |r| read(io, r))?;
        self.topology.pbdma_count = 4;
        self.topology.runlist_masks = self.scratch.masks;
        for (dst, &word) in self
            .topology
            .device_words
            .iter_mut()
            .zip(&self.scratch.words)
        {
            if word == u32::MAX || word >> 20 == 0xbad {
                return Err(-5);
            }
            *dst = word;
        }
        // The PCI probe only admits 0000:01:00.0. As in PciIdentity::gpu_id.
        let owner = self.cache.adopt(GpuId(0x100)).map_err(|_| -16)?;
        self.cache
            .construct_gp104(owner, &self.topology)
            .map_err(|_| -71)?;
        let cache = self.cache.published(owner).map_err(|_| -71)?;
        validate_records(cache.records()).map_err(|_| -71)?;
        let mut masks = [0; 7];
        let mut mask = 0u32;
        for i in 0..9 {
            let (list, _, _) = row(cache.records(), i).map_err(|_| -71)?;
            let n = mask.count_ones() as usize;
            if mask & (1 << list) == 0 {
                mask |= 1 << list;
                masks[n] = mask;
            }
        }
        if mask != 127 {
            return Err(-71);
        }
        let engines = disabled_mask(cache.records())?;
        if io.nvdec_capacity() {
            if !io.nvdec_observe() {
                return Err(-22);
            }
            use crate::gpu::gp104_nvdec_ownership::{FifoProjection, Topology as Nvdec};
            let engine =
                Nvdec::decode(0x134000a1, 4, &self.scratch.masks[..4], &self.scratch.words)
                    .map_err(|_| -71)?;
            let fifo = FifoProjection::correlate(engine, cache.records()).map_err(|_| -71)?;
            if fifo.mc_index() != 0x41 || engine.enum_reset_mask() != PMC_ON ^ PMC_OFF {
                return Err(-71);
            }
        }
        disabled(io, engines)?;
        io.note(0x61, engines);
        Ok((masks, engines))
    }

    /// Host state only. The caller must independently own the PCI lease,
    /// power reference, console and both files for the entire borrow.
    pub fn provider_retained(&self) -> bool {
        self.complete
            && self.attempted == 0
            && !self.power.pending
            && !self.power.lost
            && self
                .cache
                .published(self.cache.owner())
                .is_ok_and(|cache| self.provider.matches(&cache))
    }

    /// Requires a fresh, exclusive, unpublished scheduler. Keep active
    /// power, PCI ownership and exclusion across success AND recovery.
    /// No path through this method can publish an allocation or start RM.
    #[inline(never)]
    pub fn run(&mut self, io: &mut impl Io) -> Result<(), i32> {
        if self.used != 0 {
            return Err(-16);
        }
        self.used = 1;
        let qualify = io.nvdec_qualify();
        if qualify && (!io.nvdec_capacity() || !io.nvdec_observe()) {
            return Err(-22);
        }
        let (masks, engines) = self.prepare(io)?;
        let cache = self.cache.published(self.cache.owner()).map_err(|_| -116)?;
        let io = &mut binding::Bound::new(io, &cache, qualify)?;
        let initial = sample(io, 1, engines)?;
        let capacity = init::capacity(initial[0], None).map_err(|_| -22)?;
        for (code, gr) in [(0xd, true), (0xe, false)] {
            let size = request(capacity, gr).map_err(|_| -22)?.size;
            io.note(code, u32::try_from(size).map_err(|_| -22)?);
        }
        empty(io, 0, 0x0f)?;
        fifo::check_enabled(&mut self.scratch, |r| read(io, r))?;
        if !unchanged(&self.scratch, &self.topology) {
            return Err(-116);
        }
        // Recheck the post-scan state before touching the scheduler.
        // From here on all twelve words must match bit for bit.
        let baseline = sample(io, 0x80, engines)?;
        if !preflight(initial, &baseline) || !matches(&sample(io, 0xa0, engines)?, &baseline) {
            return Err(-116);
        }
        if io.nvdec_qualify() {
            use crate::gpu::gp104_nvdec_signature::Signature;
            if Signature::from_pmu(baseline[7]) != Signature::Production {
                return Err(-129);
            }
        }
        let saved = Cursors::capture(io)?;
        if io.nvdec_qualify() && !saved.full_cycles() {
            return Err(-116);
        }
        let probe = self.probe.write(Probe::new());
        let mut nvdec = io.nvdec_observe().then(nvdec::Inputs::default);
        let mut uncertain = false;
        let op = (|| {
            let mut current = 0;
            for (i, &next) in masks.iter().enumerate() {
                change(io, current, next, || {
                    self.attempted = i as u32 + 1;
                    uncertain = true;
                })?;
                uncertain = false;
                current = next;
                io.note(0x10 + i as u32, current);
            }
            parked(io, &mut self.scratch, &self.topology)?;
            io.note(0x17, 127);
            empty(io, 127, 0x1a)?;
            if let Some(inputs) = &mut nvdec {
                io.note(0xf0, 1);
                inputs.before(io, false)?;
            }
            let first = protections(io, probe, &saved, 0x20)?;
            if let Some(inputs) = &mut nvdec {
                inputs.after(io, false, &first)?;
            }
            parked(io, &mut self.scratch, &self.topology)?;
            if let Some(inputs) = &mut nvdec {
                inputs.before(io, true)?;
            }
            if !matches(&protections(io, probe, &saved, 0x30)?, &first) {
                return Err(-116);
            }
            if let Some(inputs) = &mut nvdec {
                inputs.after(io, true, &first)?;
            }
            if !matches(&sample(io, 0x40, engines)?, &baseline) {
                return Err(-116);
            }
            empty(io, 127, 0x4d)?;
            parked(io, &mut self.scratch, &self.topology)?;
            io.note(0x4c, 127);
            if io.nvdec_capacity() {
                // Both observations and the entire suspend window belong
                // to this device. No externally supplied ownership flags.
                // LS fuse, display present, nonzero CA8 size, active VPR.
                // ACR+383/+384 changes and the 4c0 diagnostic are excluded.
                const OBSERVED_FLAGS: u32 = 1 | (1 << 2) | (1 << 4) | (1 << 5);
                if nvdec.as_ref().map(nvdec::Inputs::flags) != Some(OBSERVED_FLAGS)
                    || baseline[11] & 6 != 0
                    || probe.recovery_required()
                {
                    return Err(-16);
                }
                if qualify {
                    self.provider.construct(
                        io,
                        nvdec.as_ref().ok_or(-22)?,
                        &baseline,
                        &first,
                        &cache,
                    )?;
                }
                return self
                    .power
                    .run(io, &baseline, &mut self.scratch, &self.topology, &saved);
            }
            Ok(None)
        })();
        let restored = if self.power.pending || self.power.lost {
            // Preserve all seven suspension bits after uncertain recovery.
            io.note(
                0x76,
                u32::from(self.power.pending) | u32::from(self.power.lost) << 1,
            );
            Err(-116)
        } else {
            restore(io, &masks, &mut self.attempted, uncertain)
        };
        io.note(0x58, op.as_ref().err().copied().unwrap_or(0) as u32);
        io.note(0x59, self.attempted);
        io.note(0x5a, probe.recovery_required() as u32);
        restored?;
        let after_pmc = op?;
        identity(io)?;
        fifo::check_enabled(&mut self.scratch, |r| read(io, r))?;
        if !unchanged(&self.scratch, &self.topology) {
            return Err(-116);
        }
        let after_resume = if qualify {
            Some(saved.readback(io, Some(0x5d))?)
        } else {
            saved.verify(io, Some(0x5d))?;
            None
        };
        empty(io, 0, 0x5c)?;
        if !matches(&sample(io, 0x90, engines)?, &baseline) {
            return Err(-116);
        }
        if let Some(inputs) = nvdec {
            io.owned()?;
            io.note(0xf1, inputs.flags());
        }
        if qualify {
            io.owned()?;
            if !self.provider.matches(&cache) {
                return Err(-116);
            }
            // Report the two already verified samples only after the
            // lists are back. No additional read or selector write.
            let (Some(parked), Some(resumed)) = (after_pmc, after_resume) else {
                return Err(-116);
            };
            io.note(0x8f, 10);
            parked.report(io, 0xc4);
            resumed.report(io, 0xf3);
            io.note(0x8d, 1);
            io.owned()?;
            self.complete = true;
        }
        io.note(0x5b, 1);
        Ok(())
    }
}

#[cfg(test)]
#[path = "gp104_window_tests.rs"]
mod tests;
