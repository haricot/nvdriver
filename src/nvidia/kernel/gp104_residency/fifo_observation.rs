// SPDX-License-Identifier: MIT
//! Passive diagnostics for the one-shot private channel. All reads run
//! under the existing exclusive worker. Never print while list 0 can run.
use super::{legacy_fifo, LiveEngine, CURRENT_STATUS, SCHED_DISABLE_REG};
use nv_rs_core::fifo::load;

#[derive(Default)]
pub(super) struct Observation {
    config: Option<[u32; 4]>,
    before: Option<[u32; 5]>,
    active: Option<[u32; 5]>,
    after: Option<[u32; 5]>,
    dma_before: Option<[u32; 6]>,
    dma_after: Option<[u32; 6]>,
    polls: u32,
    elapsed_ns: u32,
}

impl Observation {
    // 580.178.04 _nv017752rm via GPU+210/+218 (_nv031094rm,
    // _nv031092rm) reads BAR1 through the PCI shadow. It *writes*
    // 0x12d0. No read semantics established there on GP104. Compare
    // the shadow with the Max-Q aperture admitted by resources.py.
    // The PCI owner independently validates the real BARs at GP_PUT.
    #[inline(never)]
    pub(super) fn check_config(&mut self, e: &LiveEngine) -> Result<(), i32> {
        let read = |r| e.read_pri_register(r).ok_or(-5);
        let low = read(0x88014)?;
        let high = read(0x88018)?;
        let mask = read(SCHED_DISABLE_REG as u32)?;
        let userd = read(load::BAR1_USERD_BASE)?;
        self.config = Some([low, high, mask, userd]);
        if low & !15 != 0xb000_0000 || high != 0 || mask != 0x7f || userd != 0x1000_0200 {
            return Err(-116);
        }
        Ok(())
    }

    // _nv027717rm, _nv027923rm, _nv027859rm and _nv027787rm.
    // Both lanes route list 0. Keep bits 15:13 intact. State 1 also
    // selects a current object even with bit 15 clear. These ordered
    // samples are not atomic and cannot authorize withdrawal.
    #[inline(never)]
    fn capture(e: &LiveEngine, dest: &mut Option<[u32; 5]>) -> Result<(), i32> {
        let read = |r| e.read_pri_register(r).ok_or(-5);
        let ccsr = read(legacy_fifo::ccsr_status_reg(0))?;
        let first = read(load::PBDMA_STATUS)?;
        let second = read(load::PBDMA_STATUS + 4)?;
        let gr = read(load::ENGINE_STATUS)?;
        let list = read(CURRENT_STATUS)?;
        *dest = Some([ccsr, first, second, gr, list]);
        if list != 2 {
            return Err(-116);
        }
        Ok(())
    }

    // OFIFO+258/+208/+210 on 580.178.04 GP104. _nv027896rm
    // reads GP_BASE. _nv027909rm and _nv027911rm with a null
    // enable output read only the pending words. No acknowledgement.
    #[inline(never)]
    fn lanes(e: &LiveEngine, dest: &mut Option<[u32; 6]>) -> Result<(), i32> {
        let read = |reg| e.read_pri_register(reg).ok_or(-5);
        let base = legacy_fifo::NV_PPBDMA_BASE;
        let next = base + legacy_fifo::NV_PPBDMA_STRIDE;
        *dest = Some([
            read(legacy_fifo::pbdma_gp_base_reg(0))?,
            read(base + 0x108)?,
            read(base + 0x148)?,
            read(legacy_fifo::pbdma_gp_base_reg(1))?,
            read(next + 0x108)?,
            read(next + 0x148)?,
        ]);
        Ok(())
    }

    pub(super) fn before(&mut self, e: &LiveEngine) -> Result<(), i32> {
        if self.config.is_none() {
            return Err(-116);
        }
        Self::lanes(e, &mut self.dma_before)?;
        Self::capture(e, &mut self.before)
    }

    pub(super) fn poll(&mut self, e: &LiveEngine) -> Result<(), i32> {
        self.polls += 1;
        // First triplet, then powers of two. At most 16 groups in
        // 50,000 iterations. Never extend the deadline for diagnostics.
        if self.polls.is_power_of_two() {
            Self::capture(e, &mut self.active)?;
        }
        Ok(())
    }

    // Active samples are refreshed on powers of two only.
    pub(super) fn resident(&self, after: bool, id: &[u32; 5]) -> bool {
        let row = if after { self.after } else { self.active };
        matches!(row, Some([3, first, second, _, 2]) if first == id[1] && second == id[3])
    }

    pub(super) fn clean(&self, after: bool) -> bool {
        let lanes = if after {
            self.dma_after
        } else {
            self.dma_before
        };
        matches!(lanes, Some([_, 0, 0, _, 0, 0]))
    }

    pub(super) fn elapsed(&mut self, ns: u64) {
        self.elapsed_ns = ns.min(u64::from(u32::MAX)) as u32;
    }

    pub(super) fn after(&mut self, e: &LiveEngine) -> Result<(), i32> {
        Self::lanes(e, &mut self.dma_after)?;
        Self::capture(e, &mut self.after)
    }

    // A failed PRI read must not fabricate any of the missing words.
    pub(super) fn report(&self, mut note: impl FnMut(u16, u32)) {
        let Some(config) = &self.config else { return };
        for (i, &v) in config.iter().enumerate() {
            note(0x670 + i as u16, v);
        }
        for (base, group) in [
            (0x674, &self.before),
            (0x679, &self.active),
            (0x67e, &self.after),
        ] {
            let Some(words) = group else { return };
            for (i, &v) in words.iter().enumerate() {
                note(base + i as u16, v);
            }
        }
        note(0x683, self.polls);
        note(0x684, self.elapsed_ns);
        if let (Some(before), Some(after)) = (&self.dma_before, &self.dma_after) {
            for (i, &v) in before.iter().chain(after).enumerate() {
                note(0x685 + i as u16, v);
            }
        }
    }
}
