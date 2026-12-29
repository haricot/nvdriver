// SPDX-License-Identifier: MIT
//! GP104 list zero only. The validated PTOP has GR (FIFO tag 0) and
//! CE0/1 (tags 7/8) on this list. No CE object, work or DMA is published.
//! A failed transition pins the lease. Never force-reset a busy engine.
use super::{gr, slot, LiveEngine, Probe, Step, GR_RESET_BIT, PMC_OFF, SEC2_RESET_BIT};
use nv_rs_core::fifo::load;

pub(super) const BASE: u32 = PMC_OFF | SEC2_RESET_BIT | GR_RESET_BIT;
const CE: [u32; 2] = [1 << 6, 1 << 7];
const CONTROL: [u32; 2] = [0x104414, 0x104494];
const PCE_MAP_REG: u32 = 0x10_4028;
const PCE2LCE_REG: u32 = 0x10_402c;
const GRCE_CONFIG_REG: u32 = 0x10_4034;
const CE_INTR_EN: [u32; 2] = [0x10_440c, 0x10_448c];
const CE_INTR: [u32; 2] = [0x10_4410, 0x10_4490];
const CE_LAUNCHERR: [u32; 2] = [0x10_6000, 0x10_6004];
// RM 580.196.11 _nv019074rm: PCE0->LCE1 (shared by GRCE0/CE0), PCE1->LCE2, PCE2->LCE3.
const GP104_PCE2LCE_DEFAULT: u32 = 0x7777_7321;
const GP104_GRCE_DEFAULT: u32 = 0x0000_0009;
pub(super) const ACTIVE: u32 = BASE | CE[0] | CE[1];

#[derive(Clone, Copy)]
struct CeCopyConfig {
    pce_map: u32,
    orig_pce2lce: u32,
    orig_grce: u32,
    applied: bool,
    ce_intr_en: [u32; 2],
}

#[derive(Default)]
pub(super) struct Window {
    pub(super) active: bool,
    controls: [u32; 2],
    ce_copy: Option<CeCopyConfig>,
    // Contiguous prefix only. Unmeasured registers must never look clean.
    words: [u32; 16],
    count: usize,
}

fn read(e: &LiveEngine, reg: u32) -> Result<u32, i32> {
    e.read_pri_register(reg).ok_or(-5)
}
fn read_valid(e: &LiveEngine, reg: u32) -> Result<u32, i32> {
    let value = read(e, reg)?;
    if value == u32::MAX || value >> 20 == 0xbad {
        return Err(-116);
    }
    Ok(value)
}
fn expect(e: &LiveEngine, reg: u32, expected: u32) -> Result<(), i32> {
    if read(e, reg)? != expected {
        return Err(-116);
    }
    Ok(())
}

#[cfg(not(test))]
fn boundary(e: &LiveEngine, start: bool) -> Result<(), i32> {
    unsafe extern "C" {
        fn nv_rs_pci_gp104_private_engines(pci: *mut core::ffi::c_void, start: bool) -> i32;
    }
    // SAFETY: pinned by the closing worker. C independently checks the
    // publication, task, one-shot ticket, PCI configuration and parked list.
    match unsafe { nv_rs_pci_gp104_private_engines(e.pci, start) } {
        0 => Ok(()),
        rc => Err(rc),
    }
}
#[cfg(test)]
fn boundary(_: &LiveEngine, _: bool) -> Result<(), i32> {
    // The production C boundary is exercised by rebar_fixture.c.
    Ok(())
}

// _nv019115rm -> _nv043634rm -> _nv043618rm, _nv043639rm,
// _nv041568rm. MC ids 0x0f and 0x10. Reject unexpected bits before
// each RMW. GR and SEC2 stay in their previously verified state.
fn power(e: &LiveEngine, before: u32, bit: u32, enable: bool) -> Result<u32, i32> {
    expect(e, super::SCHED_DISABLE_REG as u32, 0x7f)?;
    let value = read(e, gr::PMC_ENABLE)?;
    if value != before {
        return Err(-116);
    }
    let next = if enable { value | bit } else { value & !bit };
    e.write_pascal_register(gr::PMC_ENABLE.into(), next)?;
    unsafe extern "C" {
        fn nv_rs_os_busy_us(us: u32);
    }
    // SAFETY: the stock MC helper waits two microseconds after the write.
    unsafe { nv_rs_os_busy_us(2) };
    expect(e, gr::PMC_ENABLE, next)?;
    Ok(next)
}

fn ce_idle(e: &LiveEngine, mut record: impl FnMut([u32; 2])) -> Result<(), i32> {
    // _nv027859rm uses the engine tag, not the runlist index.
    for _ in 0..2 {
        let pair = [
            read(e, load::ENGINE_STATUS + 7 * 8)?,
            read(e, load::ENGINE_STATUS + 8 * 8)?,
        ];
        record(pair);
        if (pair[0] | pair[1]) & 0x8000_e000 != 0 {
            return Err(-16);
        }
    }
    Ok(())
}

fn lanes(e: &LiveEngine, reg: u32) -> Result<[u32; 2], i32> {
    Ok([
        read(e, reg)?,
        read(e, reg + super::legacy_fifo::NV_PPBDMA_STRIDE)?,
    ])
}

pub(super) fn quiet(e: &LiveEngine) -> Result<(), i32> {
    if lanes(e, 0x40108)? != [0; 2] || lanes(e, 0x40148)? != [0; 2] {
        return Err(-116);
    }
    Ok(())
}

impl Window {
    pub(super) fn report(&self, mut note: impl FnMut(u16, u32)) {
        for (i, &v) in self.words[..self.count].iter().enumerate() {
            note(0x691 + i as u16, v);
        }
    }

    #[inline(never)]
    pub(super) fn start(e: &LiveEngine, p: &mut Probe) -> Result<(), i32> {
        let ce_copy = p.ce_copy_enabled();
        p.step = Step::EngineCheck;
        let w = &mut p.engines;
        if !p.execute || w.active || w.count != 0 {
            return Err(-116);
        }
        let mut pmc = read(e, gr::PMC_ENABLE)?;
        w.words[0] = pmc;
        w.count = 1;
        if pmc != BASE {
            return Err(-116);
        }
        ce_idle(e, |_| {})?;
        quiet(e)?;
        boundary(e, true)?;
        p.step = Step::EngineEnable;
        // _nv030646rm init order. GR is already live. _nv019109rm
        // -> _nv019098rm clears bit 0 for GPU+911 set by _nv000790rm.
        // Save the post-enable controls before the first change.
        for i in [0, 1] {
            pmc = power(e, pmc, CE[i], true)?;
            let reg = CONTROL[i];
            let old = read(e, reg)?;
            w.controls[i] = old;
            e.write_pascal_register(reg.into(), old & !1)?;
            expect(e, reg, old & !1)?;
        }
        if ce_copy {
            expect(e, super::SCHED_DISABLE_REG as u32, 0x7f)?;
            ce_idle(e, |_| {})?;
            let pce_map = read_valid(e, PCE_MAP_REG)?;
            let orig_pce2lce = read_valid(e, PCE2LCE_REG)?;
            let orig_grce = read_valid(e, GRCE_CONFIG_REG)?;
            let ce_intr_en = [read_valid(e, CE_INTR_EN[0])?, read_valid(e, CE_INTR_EN[1])?];
            let ce_intr = [read_valid(e, CE_INTR[0])?, read_valid(e, CE_INTR[1])?];
            let ce_launcherr = [read_valid(e, CE_LAUNCHERR[0])?, read_valid(e, CE_LAUNCHERR[1])?];
            if pce_map & 1 == 0 || ce_intr != [0; 2] || ce_launcherr != [0; 2] {
                return Err(-116);
            }
            let applied = (orig_pce2lce, orig_grce) != (GP104_PCE2LCE_DEFAULT, GP104_GRCE_DEFAULT);
            if applied {
                // Exact _nv019074rm 3-write order under parked runlists.
                e.write_pascal_register(GRCE_CONFIG_REG.into(), 0)?;
                e.write_pascal_register(PCE2LCE_REG.into(), GP104_PCE2LCE_DEFAULT)?;
                e.write_pascal_register(GRCE_CONFIG_REG.into(), GP104_GRCE_DEFAULT)?;
            }
            expect(e, PCE2LCE_REG, GP104_PCE2LCE_DEFAULT)?;
            expect(e, GRCE_CONFIG_REG, GP104_GRCE_DEFAULT)?;
            w.ce_copy = Some(CeCopyConfig {
                pce_map,
                orig_pce2lce,
                orig_grce,
                applied,
                ce_intr_en,
            });
        }
        w.words[1] = read(e, gr::PMC_ENABLE)?;
        w.count = 2;
        if w.words[1] != ACTIVE {
            return Err(-116);
        }
        w.active = true;
        w.live(e)
    }

    pub(super) fn live(&self, e: &LiveEngine) -> Result<(), i32> {
        expect(e, gr::PMC_ENABLE, ACTIVE)?;
        for i in [0, 1] {
            expect(e, CONTROL[i], self.controls[i] & !1)?;
        }
        if let Some(cfg) = &self.ce_copy {
            expect(e, PCE2LCE_REG, GP104_PCE2LCE_DEFAULT)?;
            expect(e, GRCE_CONFIG_REG, GP104_GRCE_DEFAULT)?;
            for i in [0, 1] {
                expect(e, CE_INTR_EN[i], cfg.ce_intr_en[i])?;
                expect(e, CE_INTR[i], 0)?;
                expect(e, CE_LAUNCHERR[i], 0)?;
            }
        }
        ce_idle(e, |_| {})?;
        quiet(e)
    }

    // _nv027909rm supplies the enable word at +10c. No interrupt
    // acknowledgement or mask update, even on a failed submission.
    pub(super) fn before(&mut self, e: &LiveEngine) -> Result<(), i32> {
        if !self.active || self.count != 2 {
            return Err(-116);
        }
        self.words[2..4].copy_from_slice(&lanes(e, 0x4010c)?);
        self.count = 4;
        self.live(e)
    }

    pub(super) fn poll(&mut self, e: &LiveEngine, fault_only: bool) -> Result<bool, i32> {
        let pending = lanes(e, 0x40108)?;
        if fault_only && pending == [0; 2] {
            return Ok(true);
        }
        self.words[4] |= pending[0];
        self.words[5] |= pending[1];
        self.count = 6;
        Ok(pending == [0; 2])
    }

    pub(super) fn after(&mut self, e: &LiveEngine) -> Result<(), i32> {
        if self.count != 6 {
            return Err(-116);
        }
        self.words[6..8].copy_from_slice(&lanes(e, 0x4010c)?);
        self.count = 8;
        if self.words[2..4] != self.words[6..8] || self.words[4..6] != [0; 2] {
            return Err(-116);
        }
        Ok(())
    }

    #[inline(never)]
    pub(super) fn stop(e: &LiveEngine, p: &mut Probe) -> Result<(), i32> {
        p.step = Step::EngineIdle;
        let w = &mut p.engines;
        if !w.active || w.count != 8 {
            return Err(-116);
        }
        // The channel is unbound and the empty list confirmed. Recheck
        // GR and both PBDMAs independently of the CE tags before reset.
        for lane in [0, 1] {
            slot::check_idle_samples(e, 0, lane)?;
        }
        ce_idle(e, |pair| {
            w.words[8..10].copy_from_slice(&pair);
            w.count = 10;
        })?;
        quiet(e)?;
        p.step = Step::EngineStop;
        if let Some(cfg) = w.ce_copy.take() {
            let ce_intr_final = [read_valid(e, CE_INTR[0])?, read_valid(e, CE_INTR[1])?];
            let ce_launcherr_final = [
                read_valid(e, CE_LAUNCHERR[0])?,
                read_valid(e, CE_LAUNCHERR[1])?,
            ];
            for i in [0, 1] {
                expect(e, CE_INTR_EN[i], cfg.ce_intr_en[i])?;
            }
            if ce_intr_final != [0; 2] || ce_launcherr_final != [0; 2] {
                return Err(-116);
            }
            if cfg.applied {
                expect(e, PCE2LCE_REG, GP104_PCE2LCE_DEFAULT)?;
                expect(e, GRCE_CONFIG_REG, GP104_GRCE_DEFAULT)?;
                e.write_pascal_register(GRCE_CONFIG_REG.into(), 0)?;
                e.write_pascal_register(PCE2LCE_REG.into(), cfg.orig_pce2lce)?;
                e.write_pascal_register(GRCE_CONFIG_REG.into(), cfg.orig_grce)?;
                expect(e, PCE2LCE_REG, cfg.orig_pce2lce)?;
                expect(e, GRCE_CONFIG_REG, cfg.orig_grce)?;
            }
            p.ce_copy_stats = Some([
                cfg.pce_map,
                cfg.orig_pce2lce,
                cfg.orig_grce,
                u32::from(cfg.applied),
                0,
                0,
                0,
                0,
                ce_launcherr_final[0],
                ce_launcherr_final[1],
                ce_intr_final[0],
                ce_intr_final[1],
            ]);
        }
        let mut pmc = ACTIVE;
        // _nv030646rm unload order, _nv019108rm -> _nv019098rm.
        // The bounded owner additionally undoes its bit-0 changes while
        // each control is accessible. Never overwrite unexpected drift.
        for i in [1, 0] {
            let reg = CONTROL[i];
            let saved = w.controls[i];
            expect(e, gr::PMC_ENABLE, pmc)?;
            expect(e, reg, saved & !1)?;
            if saved & 1 != 0 {
                e.write_pascal_register(reg.into(), saved)?;
                expect(e, reg, saved)?;
            }
            // The first shutdown or a control restore may itself have
            // changed the remaining engine. Never reset through activity.
            for lane in [0, 1] {
                slot::check_idle_samples(e, 0, lane)?;
            }
            ce_idle(e, |_| {})?;
            quiet(e)?;
            pmc = power(e, pmc, CE[i], false)?;
        }
        p.step = Step::EngineStopped;
        w.words[10] = read(e, gr::PMC_ENABLE)?;
        w.count = 11;
        if w.words[10] != BASE {
            return Err(-116);
        }
        ce_idle(e, |_| {})?;
        for lane in [0, 1] {
            slot::check_idle_samples(e, 0, lane)?;
        }
        w.words[11] = read(e, gr::PMC_ENABLE)?;
        w.count = 12;
        if w.words[11] != BASE {
            return Err(-116);
        }
        w.words[12..14].copy_from_slice(&lanes(e, 0x40108)?);
        w.count = 14;
        w.words[14..16].copy_from_slice(&lanes(e, 0x40148)?);
        w.count = 16;
        if w.words[12..] != [0; 4] || lanes(e, 0x4010c)? != w.words[2..4] {
            return Err(-116);
        }
        boundary(e, false)?;
        w.active = false;
        Ok(())
    }
}
