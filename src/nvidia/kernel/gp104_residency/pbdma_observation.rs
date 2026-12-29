// SPDX-License-Identifier: MIT
//! Ordered GP104 diagnostic on the exclusive, single-descriptor RM path.
//! Neither matching counters nor a current TSG authorizes retirement.
use super::{legacy_fifo, pascal, visibility, Aperture, LiveEngine, FIFO_VA, PAGE};
use nv_rs_core::{fifo, fifo::load::PBDMA_STATUS, rmapi::channel_image::gp104_ramfc_slots};

const CHANNEL: u32 = 0x120;
pub(super) type Identity = [u32; 5];
pub(super) type Cursors = [u32; 3]; // GP_GET, Get low, Put low

pub(super) use nv_rs_core::fifo::load::gp104::window::matches as same_identity;

// _nv027923rm reads the current object, possibly a TSG. _nv028075rm
// resolves the channel separately. Preserve the raw bits on both lanes
// even on a transition. Never use these values to construct an address.
#[inline(never)]
fn identity(e: &LiveEngine, instance: u64) -> Result<(Identity, bool), i32> {
    let read = |reg| e.read_pri_register(reg).ok_or(-5);
    let inst = read(legacy_fifo::NV_PCCSR_CHANNEL_INST_BASE)?;
    let status = read(legacy_fifo::ccsr_status_reg(0))?;
    if inst != fifo::ccsr_binding(instance, Aperture::Video).map_err(|_| -116)?
        || status & 1 == 0
        || (status >> 16) & 15 != 0
    {
        return Err(-116);
    }
    let ch = legacy_fifo::NV_PPBDMA_BASE + CHANNEL;
    Ok((
        [
            inst,
            read(PBDMA_STATUS)?,
            read(ch)?,
            read(PBDMA_STATUS + 4)?,
            read(ch + legacy_fifo::NV_PPBDMA_STRIDE)?,
        ],
        status == 3,
    ))
}

// Reuse the private allocation checked by Command::prepare. Both USERD and
// RAMFC belong to the same pinned generation. No BAR1 writes or L2 commands.
#[inline(never)]
fn binding(e: &LiveEngine, userd: u64, pages: u64) -> Result<u64, i32> {
    let instance = e.vram_cursor.checked_add(pages * PAGE).ok_or(-116)?;
    if instance != 0x1_fe21_c000 || e.vram_cursor < e.vram_floor || e.pt_quiescence_unconfirmed() {
        return Err(-116);
    }
    visibility::translation(e, userd)?;
    let [lo, hi] = fifo::userd_words(userd, Aperture::Video).map_err(|_| -116)?;
    let ramfc = gp104_ramfc_slots(FIFO_VA, pascal::ENTRIES.trailing_zeros(), 0, false, false);
    for (offset, expected) in [(8, lo), (12, hi)].into_iter().chain(
        ramfc
            .into_iter()
            .filter(|(off, _)| matches!(off, 0x48 | 0x4c | 0xe8)),
    ) {
        if e.pramin_read32_checked(instance + u64::from(offset))
            .ok_or(-5)?
            != expected
        {
            return Err(-116);
        }
    }
    Ok(instance)
}

// _nv027796rm / _nv052769rm, GP104 28-word diagnostic table. GP_FETCH
// (+0x50) is a different counter. The table omits Put high (+0x60).
fn lane(e: &LiveEngine, index: u32) -> Result<Cursors, i32> {
    let base = legacy_fifo::NV_PPBDMA_BASE + index * legacy_fifo::NV_PPBDMA_STRIDE;
    let read = |off| e.read_pri_register(base + off).ok_or(-5);
    Ok([read(0x14)?, read(0x18)?, read(0x5c)?])
}

// _nv027777rm collects the first 64 words of RAMFC. _nv028070rm
// maps these offsets to USERD +88/+44/+40 in a short restore.
fn cursors(e: &LiveEngine, instance: u64) -> Result<Cursors, i32> {
    let read = |off| {
        e.pramin_read32_checked(instance + off)
            .filter(|&word| word != u32::MAX)
            .ok_or(-5)
    };
    Ok([read(0x14)?, read(0x18)?, read(0x5c)?])
}

// The instance remains pinned after preemption, even after INST is
// cleared. Never infer its address from a disabled channel.
#[inline(never)]
pub(super) fn saved(e: &LiveEngine, userd: u64, pages: u64) -> Result<Cursors, i32> {
    let instance = binding(e, userd, pages)?;
    let words = cursors(e, instance)?;
    if binding(e, userd, pages)? != instance {
        return Err(-116);
    }
    Ok(words)
}

pub(super) struct Snapshot {
    enabled: bool,
    before: Identity,
    lanes: [Cursors; 2],
    ramfc: Cursors,
    after: Identity,
}

impl Snapshot {
    #[inline(never)]
    pub(super) fn begin(e: &LiveEngine, userd: u64, pages: u64) -> Result<Self, i32> {
        let instance = binding(e, userd, pages)?;
        let (before, enabled) = identity(e, instance)?;
        let lanes = [lane(e, 0)?, lane(e, 1)?];
        let ramfc = cursors(e, instance)?;
        Ok(Self {
            enabled,
            before,
            lanes,
            ramfc,
            after: [0; 5],
        })
    }

    #[inline(never)]
    pub(super) fn finish(mut self, e: &LiveEngine, userd: u64, pages: u64) -> Result<Self, i32> {
        let instance = binding(e, userd, pages)?;
        let (after, enabled) = identity(e, instance)?;
        self.after = after;
        self.enabled &= enabled;
        Ok(self)
    }

    pub(super) fn resident(&self, end: u32) -> Option<Identity> {
        let [_, first, chid, second, _] = self.before;
        (self.enabled
            && same_identity(&self.before, &self.after)
            && first & 0xffff == 0x3000
            && chid & 0x2fff == 0x2000
            && second & 0xe000 == 0
            && self.lanes[0] == [1, end, end]
            && self.ramfc == [0; 3])
            .then_some(self.before)
    }

    pub(super) fn report(&self, base: u16, poll: u32, note: &mut impl FnMut(u16, u32)) {
        note(base, poll);
        for (i, &v) in self
            .before
            .iter()
            .chain(&self.lanes[0])
            .chain(&self.lanes[1])
            .chain(&self.ramfc)
            .chain(&self.after)
            .enumerate()
        {
            note(base + 1 + i as u16, v);
        }
    }
}
