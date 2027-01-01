// SPDX-License-Identifier: MIT
// One powered worker, under the synchronous RM loan. The PCI owner checks
// the two images at the transaction boundaries. Pin and mask updates in
// transition_client_ce occur only after the final check.
use super::{
    client_stop, gp104_ce as slot, legacy_fifo, CeStep, Engine, LiveEngine, SCHED_DISABLE_REG,
};
use nv_rs_core::fifo::{load, preempt};
use nv_rs_core::mmu::gv100_channel::{engine_references_channel_or_tsg, pbdma_references_tsg, Id};

#[cfg(not(test))]
unsafe extern "C" {
    fn nv_rs_gp104_session_requested() -> bool;
    fn nv_rs_pci_gp104_client_ce_prepare(p: *mut core::ffi::c_void, pairs: *const u64) -> i32;
    fn nv_rs_pci_gp104_client_ce(
        p: *mut core::ffi::c_void,
        list: u32,
        before: u32,
        after: u32,
        base: u64,
        complete: bool,
    ) -> i32;
}

#[cfg(not(test))]
#[inline(never)]
pub(super) fn prepare(e: &mut LiveEngine) -> Result<(), i32> {
    // SAFETY: immutable module configuration, never a user channel attribute.
    if !unsafe { nv_rs_gp104_session_requested() } {
        return Ok(());
    }
    if !e.active
        || e.pci.is_null()
        || e.client_remote()
        || e.gp104_private_execute
        || e.gp104_source
            .as_ref()
            .is_none_or(|s| s.ce_port.is_some() || s.ce_mask != 0)
    {
        return Err(-116);
    }
    for list in 0..7 {
        let (flip, _, bytes) = e.runlist_buffer(list).map_err(|_| -116)?;
        if flip != 0 || bytes < 9 * 8 || e.runlist_pending[list as usize] != [false; 2] {
            return Err(-116);
        }
    }
    // SAFETY: seven contiguous pairs, borrowed exclusively for this call.
    let pairs = e.runlist_bufs[..7].as_ptr().cast::<u64>();
    let rc = unsafe { nv_rs_pci_gp104_client_ce_prepare(e.pci, pairs) };
    if rc != 0 {
        return Err(rc);
    }
    e.gp104_source.as_mut().ok_or(-116)?.ce_port = Some(port);
    e.client_aux_power(true)?;
    e.check_client_aux()
}

#[inline(never)]
pub(super) fn port(
    e: &mut LiveEngine,
    step: CeStep,
    list: u32,
    before: u8,
    after: u8,
    old: &[u32; 16],
    new: &[u32; 16],
) -> bool {
    let Some(change) = Change::new(list, before, after) else {
        return false;
    };
    change.step(e, step, old, new).is_ok()
}

struct Change {
    list: u32,
    before: u8,
    after: u8,
    shift: u32,
    chid: u32,
}

fn read(e: &LiveEngine, reg: u32) -> Result<u32, i32> {
    e.read_pri_register(reg).ok_or(-5)
}
fn expect(e: &LiveEngine, reg: u32, value: u32) -> Result<(), i32> {
    if read(e, reg)? != value {
        return Err(-116);
    }
    Ok(())
}
fn expect_list(e: &LiveEngine, list: u32, base: u64, mask: u8) -> Result<(), i32> {
    let reg = legacy_fifo::NV_PFIFO_ENG_RUNLIST_STATUS_BASE + list * 8;
    expect(e, reg, mask.count_ones() * 2)?;
    expect(e, reg - 4, (base >> 12) as u32)
}
fn compare(e: &LiveEngine, base: u64, mask: u8, words: &[u32; 16]) -> Result<(), i32> {
    for (i, &word) in words
        .iter()
        .take(4 * mask.count_ones() as usize)
        .enumerate()
    {
        if e.pramin_read32_checked(base + 4 * i as u64) != Some(word) {
            return Err(-116);
        }
    }
    Ok(())
}

impl Change {
    fn new(list: u32, before: u8, after: u8) -> Option<Self> {
        if !matches!(list, 5 | 6) || (before | after) > 15 || (before ^ after).count_ones() != 1 {
            return None;
        }
        let shift = 4 * (list - 5);
        let chid = 8 + shift + (before ^ after).trailing_zeros();
        Some(Self {
            list,
            before,
            after,
            shift,
            chid,
        })
    }

    fn scheduler(&self, mask: u8, all: u8) -> u32 {
        let peer = (all >> (4 - self.shift)) & 15;
        let mut parked = 0x7e;
        if peer != 0 {
            parked &= !(1 << (11 - self.list));
        }
        if mask != 0 {
            parked &= !(1 << self.list);
        }
        parked
    }

    fn paired(&self, e: &LiveEngine, base: u64, complete: bool) -> Result<(), i32> {
        #[cfg(not(test))]
        {
            // SAFETY: same ticket, phase and worker, synchronous under the RM lock.
            let rc = unsafe {
                nv_rs_pci_gp104_client_ce(
                    e.pci,
                    self.list,
                    self.before.into(),
                    self.after.into(),
                    base,
                    complete,
                )
            };
            if rc != 0 {
                return Err(rc);
            }
        }
        #[cfg(test)]
        let _ = (e, base, complete);
        Ok(())
    }

    #[inline(never)]
    fn step(
        &self,
        e: &mut LiveEngine,
        step: CeStep,
        old: &[u32; 16],
        new: &[u32; 16],
    ) -> Result<(), i32> {
        let source = e.gp104_source.as_ref().ok_or(-116)?;
        let all = source.ce_mask;
        let pin = source
            .ce
            .0
            .as_slice()
            .get((self.chid - 8) as usize)
            .copied()
            .ok_or(-116)?;
        if !pin.bound
            || pin.token == 0
            || pin.group >= e.num_channels.min(4096)
            || (all >> self.shift) & 15 != self.before
            || e.pt_quiescence_unconfirmed()
            || !e.active
            || e.pci.is_null()
            || e.gp104_private_execute
            || e.client_remote()
            || e.scrub_ce.active
            || e.scrub_ce.retire_pending
            || e.scrub_ce.pending_sched_restore_mask != 0
            || e.uvm_rl_entries.iter().any(|q| !q.is_empty())
            || e.runlist_pending.iter().any(|p| p[0] || p[1])
            || !e.gp104_tsg_idle()
        {
            return Err(-116);
        }
        let list = self.list;
        let (flip, staging, bytes) = e.runlist_buffer(list).map_err(|_| -116)?;
        if bytes < 64 || flip > 1 {
            return Err(-116);
        }
        let published = e.runlist_bufs[list as usize][1 - flip];
        let parked = self.scheduler(0, all);
        let reg = legacy_fifo::ccsr_status_reg(self.chid);
        let selector = list << 16;
        let gpu = e.gpu_id;
        match step {
            CeStep::Verify => {
                e.check_client_aux()?;
                if e.gp104_runlist_base != 0
                    || e.used_runlists != (!self.scheduler(self.before, all) & 0x7f)
                {
                    return Err(-116);
                }
                expect(
                    e,
                    SCHED_DISABLE_REG as u32,
                    self.scheduler(self.before, all),
                )?;
                expect(e, preempt::PREEMPT, 0)?;
                expect(e, 0x2100, 0)?;
                expect(e, 0x2a00, 0)?;
                e.pascal_userd_slot(gpu, self.chid)
                    .map_err(|_| -116)?
                    .ok_or(-116)?;
                if self.before != 0 {
                    expect_list(e, list, published, self.before)?;
                    compare(e, published, self.before, old)?;
                }
                self.check_members(e, self.before)?;
                self.paired(e, staging, false)
            }
            CeStep::Stage => {
                // Inactive Pascal buffer, never a generic UVM/scrub prefix.
                slot::checked(e.runlist_wait(gpu, list))?;
                slot::checked(e.runlist_begin(gpu, list))?;
                if e.runlist_prefix_entries(gpu, list) != 0 {
                    return Err(-16);
                }
                for pair in new
                    .chunks_exact(2)
                    .take(self.after.count_ones() as usize * 2)
                {
                    slot::checked(e.write_runlist_entry(pair))?;
                }
                if e.runlist_entries != 2 * self.after.count_ones()
                    || e.staged_runlist(list).map_err(|_| -116)?.1 != staging
                {
                    return Err(-116);
                }
                e.flush_bus_checked().map_err(|_| -5)?;
                compare(e, staging, self.after, new)?;
                if self.before != 0 {
                    expect(
                        e,
                        SCHED_DISABLE_REG as u32,
                        self.scheduler(self.before, all),
                    )?;
                    e.write_pascal_register(SCHED_DISABLE_REG, parked)?;
                }
                expect(e, SCHED_DISABLE_REG as u32, parked)
            }
            CeStep::Bind => {
                expect(e, reg - 4, 0)?;
                expect(e, reg, 0)?;
                slot::bind_slot(e, self.chid, list as u8, pin.instance, &mut None)?;
                let raw = read(e, reg)?;
                if raw & 1 == 0 {
                    return Err(-116);
                }
                Ok(())
            }
            CeStep::Disable => {
                let raw = read(e, reg)?;
                if raw & 0x000f_0001 != selector | 1 {
                    return Err(-116);
                }
                e.exec_legacy_mmio_checked(legacy_fifo::ccsr_disable_mmio(self.chid, raw))
                    .map(|_| ())
                    .map_err(|_| -5)
            }
            CeStep::Preempt => {
                client_stop::preempt_tsg(e, pin.group)?;
                e.flush_bus_checked().map_err(|_| -5)?;
                self.quiet(e, pin.group, pin.instance)
            }
            CeStep::Publish => {
                expect(e, SCHED_DISABLE_REG as u32, parked)?;
                compare(e, staging, self.after, new)?;
                slot::checked(e.runlist_submit(gpu, list))?;
                expect_list(e, list, staging, self.after)?;
                client_stop::consume_event(e, list)?;
                compare(e, staging, self.after, new)
            }
            CeStep::Drain => {
                expect_list(e, list, published, self.after)?;
                e.flush_bus_checked().map_err(|_| -5)?;
                self.quiet(e, pin.group, pin.instance)
            }
            CeStep::Unbind => {
                self.quiet(e, pin.group, pin.instance)?;
                slot::unbind_slot(e, self.chid, &mut None)?;
                expect(e, reg, 0)?;
                self.no_reference(e, pin.group)
            }
            CeStep::Confirm => {
                expect(e, SCHED_DISABLE_REG as u32, parked)?;
                expect_list(e, list, published, self.after)?;
                compare(e, published, self.after, new)?;
                self.check_members(e, self.after)?;
                if self.after == 0 {
                    slot::check_idle_samples(e, list as u8, (list - 3) as u8)?;
                    e.used_runlists &= !(1 << list);
                } else {
                    e.write_pascal_register(SCHED_DISABLE_REG, self.scheduler(self.after, all))?;
                }
                expect(e, SCHED_DISABLE_REG as u32, self.scheduler(self.after, all))?;
                expect(e, 0x2100, 0)?;
                expect(e, 0x2a00, 0)?;
                self.paired(e, published, true)?;
                e.check_client_aux()
            }
        }
    }

    fn check_members(&self, e: &LiveEngine, mask: u8) -> Result<(), i32> {
        let source = e.gp104_source.as_ref().ok_or(-116)?;
        for i in 0..4 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let chid = 8 + self.shift + i;
            let pin = source
                .ce
                .0
                .as_slice()
                .get((chid - 8) as usize)
                .ok_or(-116)?;
            let raw = slot::verify_slot(
                e,
                chid,
                self.list as u8,
                pin.instance,
                slot::SlotCheck::BeforePreempt,
                &mut None,
            )?;
            if !pin.bound || raw & 1 == 0 {
                return Err(-116);
            }
        }
        Ok(())
    }

    fn quiet(&self, e: &LiveEngine, group: u32, instance: u64) -> Result<(), i32> {
        let raw = slot::verify_slot(
            e,
            self.chid,
            self.list as u8,
            instance,
            slot::SlotCheck::AfterPreempt,
            &mut None,
        )?;
        if !slot::SlotCheck::AfterPreempt.accepts(0, raw & !(15 << 16)) {
            return Err(-16);
        }
        self.no_reference(e, group)
    }

    // _nv028059rm, _nv028037rm. A stable current sibling may remain
    // resident on a nonempty list. Never credit an unrecognized owner,
    // a switch in flight or an old or next reference to the departing TSG.
    fn no_reference(&self, e: &LiveEngine, group: u32) -> Result<(), i32> {
        let tsg = Id::new(group).map_err(|_| -22)?;
        let chid = Id::new(self.chid).map_err(|_| -22)?;
        for _ in 0..2 {
            expect(e, preempt::PREEMPT, 0)?;
            if !e.gp104_tsg_idle() {
                return Err(-16);
            }
            let dma = read(e, load::PBDMA_STATUS + 4 * (self.list - 3))?;
            let engine = read(e, load::ENGINE_STATUS + 8 * self.list)?;
            if pbdma_references_tsg(dma, tsg)
                || engine_references_channel_or_tsg(engine, chid, tsg)
                || engine & 0xc000_0000 != 0
                || !self.sibling_or_idle(e, dma)
                || !self.sibling_or_idle(e, engine)
            {
                return Err(-16);
            }
        }
        Ok(())
    }

    fn sibling_or_idle(&self, e: &LiveEngine, word: u32) -> bool {
        match (word >> 13) & 7 {
            0 => true,
            1 => {
                let Some(source) = e.gp104_source.as_ref() else {
                    return false;
                };
                (0..4).any(|i| {
                    let id = 8 + self.shift + i;
                    self.after & (1 << i) != 0
                        && source
                            .ce
                            .0
                            .as_slice()
                            .get((id - 8) as usize)
                            .is_some_and(|p| {
                                p.bound
                                    && p.token != 0
                                    && word & 0xfff == if word & 0x1000 != 0 { p.group } else { id }
                            })
                })
            }
            _ => false,
        }
    }
}

#[cfg(test)]
impl LiveEngine {
    // The host fixture uses the same port and scheduler as the worker.
    // C owns its own independent MMIO fixture for the two admission calls.
    pub(crate) fn test_ce_source(&mut self, group: &super::ClientGroup) {
        use super::{AutoKernelVec, CePin, ClientCePower, GroupState, Image, Source, PAGE};
        self.client_images
            .push(Image {
                client: group.client,
                space: group.space.unwrap(),
                root: PAGE,
                group: group.id,
                generation: group.unique_id,
                base: PAGE,
                bytes: PAGE,
                retired: false,
                layout: Some([PAGE; 8]),
            })
            .unwrap();
        let mut ce = AutoKernelVec::new();
        for i in 0..8 {
            ce.0.push(CePin {
                token: 20 + i,
                tree: 7,
                instance: (30 + i) * PAGE,
                generation: 2 + i as u32,
                group: 1 + i as u32,
                bound: true,
                header: 0,
            })
            .unwrap();
        }
        self.gp104_source = Some(Source {
            state: GroupState::Running {
                image: 0,
                header: 0,
            },
            ce,
            ce_mask: 0,
            ce_port: Some(port),
            ce_power: ClientCePower::default(),
            power: AutoKernelVec::new(),
            event_dma: PAGE,
            topology: [[1, 2, 2]; 4],
            words: AutoKernelVec::new(),
        });
    }
}
