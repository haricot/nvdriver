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
// RM 580.196.11 _nv019083rm (0x104000 + 0x418 + lce * 0x80, inside _nv018990rm 0x1000 aperture).
const CE_LAUNCHERR: [u32; 2] = [0x10_4418, 0x10_4498];
pub(super) const GR_INTR: u32 = 0x400100;
pub(super) const GR_EXCEPTION: u32 = 0x400108;
pub(super) const GR_INTR_EN: u32 = 0x40013c;
// RM 580.196.11 _nv019074rm write word: PCE0->LCE1 (shared with GRCE0/CE0), PCE1->LCE2, PCE2->LCE3.
// Unimplemented PCE nibbles read back 0 (RAZ/WI); _nv019125rm compares only implemented 3-bit PCE slots.
const GP104_PCE2LCE_WRITE: u32 = 0x7777_7321;
const GP104_GRCE_DEFAULT: u32 = 0x0000_0009;
pub(super) const ACTIVE: u32 = BASE | CE[0] | CE[1];

// Exact _nv019125rm mask: 0x7 << (4 * i) for each present PCE bit in 0x104028 (0..8).
#[inline]
fn pce_mask(pce_map: u32) -> u32 {
    let mut mask = 0u32;
    let mut i = 0u32;
    while i < 8 {
        if (pce_map >> i) & 1 != 0 {
            mask |= 0x7 << (4 * i);
        }
        i += 1;
    }
    mask
}

#[inline]
fn expected_pce2lce(pce_map: u32) -> u32 {
    GP104_PCE2LCE_WRITE & pce_mask(pce_map)
}

#[derive(Clone, Copy)]
struct CeCopyConfig {
    pce_map: u32,
    expected_pce2lce: u32,
    orig_pce2lce: u32,
    orig_grce: u32,
    applied: bool,
    ce_intr_en: [u32; 2],
}

#[derive(Clone, Copy)]
struct Sm61GrConfig {
    orig_gr_intr_en: u32,
}

enum EngineMode {
    Ce(CeCopyConfig),
    Sm61(Sm61GrConfig),
}

#[derive(Default)]
pub(super) struct Window {
    pub(super) active: bool,
    controls: [u32; 2],
    mode: Option<EngineMode>,
    // Contiguous prefix only. Unmeasured registers must never look clean.
    words: [u32; 16],
    count: u8,
    // Early CE routing snapshot preserved on refusal (0x74c..=0x74f).
    ce_init: [u32; 4],
    ce_init_count: u8,
}

fn read(e: &LiveEngine, reg: u32) -> Result<u32, i32> {
    e.read_pri_register(reg).ok_or(-5)
}
fn read_sample(e: &LiveEngine, reg: u32, sample: &mut Option<(u32, u32)>) -> Result<u32, i32> {
    match e.read_pri_raw(reg) {
        Ok(value) => Ok(value),
        Err(raw) => {
            if let Some(word) = raw {
                *sample = Some((reg, word));
            }
            Err(-5)
        }
    }
}
fn expect(e: &LiveEngine, reg: u32, expected: u32) -> Result<(), i32> {
    if read(e, reg)? != expected {
        return Err(-116);
    }
    Ok(())
}
fn expect_sample(
    e: &LiveEngine,
    reg: u32,
    expected: u32,
    sample: &mut Option<(u32, u32)>,
) -> Result<(), i32> {
    let value = read_sample(e, reg, sample)?;
    if value != expected {
        *sample = Some((reg, value));
        return Err(-116);
    }
    Ok(())
}

#[cfg(not(test))]
fn boundary(e: &LiveEngine, start: bool) -> Result<(), i32> {
    unsafe extern "C" {
        fn nv_rs_pci_gp104_client_engines(pci: *mut core::ffi::c_void, start: bool) -> i32;
        fn nv_rs_pci_gp104_private_engines(pci: *mut core::ffi::c_void, start: bool) -> i32;
    }
    // SAFETY: pinned by the closing worker. C independently checks the
    // publication, task, one-shot ticket, PCI configuration and parked list.
    let rc = unsafe {
        if e.gp104_source.is_some() {
            nv_rs_pci_gp104_client_engines(e.pci, start)
        } else {
            nv_rs_pci_gp104_private_engines(e.pci, start)
        }
    };
    match rc {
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
fn power(
    e: &LiveEngine,
    before: u32,
    bit: u32,
    enable: bool,
    sample: &mut Option<(u32, u32)>,
) -> Result<u32, i32> {
    expect_sample(e, super::SCHED_DISABLE_REG as u32, 0x7f, sample)?;
    let value = read_sample(e, gr::PMC_ENABLE, sample)?;
    if value != before {
        *sample = Some((gr::PMC_ENABLE, value));
        return Err(-116);
    }
    let next = if enable { value | bit } else { value & !bit };
    e.write_pascal_register(gr::PMC_ENABLE.into(), next)?;
    unsafe extern "C" {
        fn nv_rs_os_busy_us(us: u32);
    }
    // SAFETY: the stock MC helper waits two microseconds after the write.
    unsafe { nv_rs_os_busy_us(2) };
    expect_sample(e, gr::PMC_ENABLE, next, sample)?;
    Ok(next)
}

fn ce_idle_sample(
    e: &LiveEngine,
    sample: &mut Option<(u32, u32)>,
    mut record: impl FnMut([u32; 2]),
) -> Result<(), i32> {
    // _nv027859rm uses the engine tag, not the runlist index.
    let regs = [load::ENGINE_STATUS + 7 * 8, load::ENGINE_STATUS + 8 * 8];
    for _ in 0..2 {
        let pair = [
            read_sample(e, regs[0], sample)?,
            read_sample(e, regs[1], sample)?,
        ];
        record(pair);
        for (reg, val) in regs.into_iter().zip(pair) {
            if val & 0x8000_e000 != 0 {
                *sample = Some((reg, val));
                return Err(-16);
            }
        }
    }
    Ok(())
}

fn ce_idle(e: &LiveEngine, record: impl FnMut([u32; 2])) -> Result<(), i32> {
    let mut ignored = None;
    ce_idle_sample(e, &mut ignored, record)
}

// RM 580.196.11 _nv028040rm: NV_PFIFO_ENGINE_STATUS(eng) (0x2640 + 8*eng)
// bit 31 = BUSY, bits 15:13 = CTX_STATUS (0=INVALID, 1=VALID),
// bit 12 = ID_TYPE (0=CHID, 1=TSG), bits 11:0 = ID.
// While our private channel (chid=0, tsg=0) is resident in ce_copy mode,
// CE0 may legitimately be idle with CTX_STATUS=VALID bound to TSG 0 or CHID 0.
#[inline]
fn ce0_resident_or_idle(val: u32) -> bool {
    val & 0x8000_e000 == 0 || val & 0x8000_efff == 0x0000_2000
}

fn ce_live_status(e: &LiveEngine) -> Result<(), i32> {
    let regs = [load::ENGINE_STATUS + 7 * 8, load::ENGINE_STATUS + 8 * 8];
    for _ in 0..2 {
        let ce0 = read(e, regs[0])?;
        let ce1 = read(e, regs[1])?;
        if !ce0_resident_or_idle(ce0) || ce1 & 0x8000_e000 != 0 {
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

fn quiet_sample(e: &LiveEngine, sample: &mut Option<(u32, u32)>) -> Result<(), i32> {
    for base in [0x40108, 0x40148] {
        for reg in [base, base + super::legacy_fifo::NV_PPBDMA_STRIDE] {
            expect_sample(e, reg, 0, sample)?;
        }
    }
    Ok(())
}

pub(super) fn quiet(e: &LiveEngine) -> Result<(), i32> {
    if lanes(e, 0x40108)? != [0; 2] || lanes(e, 0x40148)? != [0; 2] {
        return Err(-116);
    }
    Ok(())
}

impl Window {
    pub(super) fn report(&self, mut note: impl FnMut(u16, u32)) {
        for (i, &v) in self.words[..usize::from(self.count)].iter().enumerate() {
            note(0x691 + i as u16, v);
        }
    }

    pub(super) fn report_ce_init(&self, mut note: impl FnMut(u16, u32)) {
        for (i, &v) in self.ce_init[..usize::from(self.ce_init_count)]
            .iter()
            .enumerate()
        {
            note(0x74c + i as u16, v);
        }
    }

    #[inline(never)]
    pub(super) fn start(e: &LiveEngine, p: &mut Probe) -> Result<(), i32> {
        let ce_copy = e.gp104_source.is_some() || p.ce_copy_enabled();
        let sm61 = p.sm61_compute_enabled();
        p.step = Step::EngineCheck;
        let (w, sample) = (&mut p.engines, &mut p.sample);
        if !p.execute || w.active || w.count != 0 || (ce_copy && sm61) {
            return Err(-116);
        }
        let mut pmc = read_sample(e, gr::PMC_ENABLE, sample)?;
        w.words[0] = pmc;
        w.count = 1;
        if pmc != BASE {
            *sample = Some((gr::PMC_ENABLE, pmc));
            return Err(-116);
        }
        ce_idle_sample(e, sample, |_| {})?;
        quiet_sample(e, sample)?;
        boundary(e, true)?;
        p.step = Step::EngineEnable;
        // _nv030646rm init order. GR is already live. _nv019109rm
        // -> _nv019098rm clears bit 0 for GPU+911 set by _nv000790rm.
        // Save the post-enable controls before the first change.
        for i in [0, 1] {
            pmc = power(e, pmc, CE[i], true, sample)?;
            let reg = CONTROL[i];
            let old = read_sample(e, reg, sample)?;
            w.controls[i] = old;
            e.write_pascal_register(reg.into(), old & !1)?;
            expect_sample(e, reg, old & !1, sample)?;
        }
        if ce_copy {
            expect_sample(e, super::SCHED_DISABLE_REG as u32, 0x7f, sample)?;
            ce_idle_sample(e, sample, |_| {})?;
            let pce_map = read_sample(e, PCE_MAP_REG, sample)?;
            w.ce_init[0] = pce_map;
            w.ce_init_count = 1;
            if pce_map & 1 == 0 || pce_map & !0xff != 0 {
                *sample = Some((PCE_MAP_REG, pce_map));
                return Err(-116);
            }
            let orig_pce2lce = read_sample(e, PCE2LCE_REG, sample)?;
            w.ce_init[1] = orig_pce2lce;
            w.ce_init_count = 2;
            let orig_grce = read_sample(e, GRCE_CONFIG_REG, sample)?;
            w.ce_init[2] = orig_grce;
            w.ce_init_count = 3;
            let ce_intr_en = [
                read_sample(e, CE_INTR_EN[0], sample)?,
                read_sample(e, CE_INTR_EN[1], sample)?,
            ];
            let ce_intr = [
                read_sample(e, CE_INTR[0], sample)?,
                read_sample(e, CE_INTR[1], sample)?,
            ];
            let ce_launcherr = [
                read_sample(e, CE_LAUNCHERR[0], sample)?,
                read_sample(e, CE_LAUNCHERR[1], sample)?,
            ];
            for i in [0, 1] {
                if ce_intr[i] != 0 {
                    *sample = Some((CE_INTR[i], ce_intr[i]));
                    return Err(-116);
                }
                if ce_launcherr[i] != 0 {
                    *sample = Some((CE_LAUNCHERR[i], ce_launcherr[i]));
                    return Err(-116);
                }
            }
            let target_pce2lce = expected_pce2lce(pce_map);
            let applied = (orig_pce2lce, orig_grce) != (target_pce2lce, GP104_GRCE_DEFAULT);
            w.ce_init[3] = u32::from(applied);
            w.ce_init_count = 4;
            if applied {
                // Exact _nv019074rm 3-write order under parked runlists.
                e.write_pascal_register(GRCE_CONFIG_REG.into(), 0)?;
                e.write_pascal_register(PCE2LCE_REG.into(), GP104_PCE2LCE_WRITE)?;
                e.write_pascal_register(GRCE_CONFIG_REG.into(), GP104_GRCE_DEFAULT)?;
            }
            expect_sample(e, PCE2LCE_REG, target_pce2lce, sample)?;
            expect_sample(e, GRCE_CONFIG_REG, GP104_GRCE_DEFAULT, sample)?;
            w.mode = Some(EngineMode::Ce(CeCopyConfig {
                pce_map,
                expected_pce2lce: target_pce2lce,
                orig_pce2lce,
                orig_grce,
                applied,
                ce_intr_en,
            }));
        }
        if sm61 {
            expect_sample(e, GR_INTR, 0, sample)?;
            expect_sample(e, GR_EXCEPTION, 0, sample)?;
            expect_sample(e, gr::GR_STATUS, 0, sample)?;
            let pending = read_sample(e, gr::GR_ACTIVITY_PENDING, sample)?;
            if pending & 1 != 0 {
                *sample = Some((gr::GR_ACTIVITY_PENDING, pending));
                return Err(-116);
            }
            let cur = read_sample(e, gr::GR_CUR_CTX, sample)?;
            if !gr::context_retired(cur) {
                *sample = Some((gr::GR_CUR_CTX, cur));
                return Err(-116);
            }
            let orig_gr_intr_en = read_sample(e, GR_INTR_EN, sample)?;
            w.mode = Some(EngineMode::Sm61(Sm61GrConfig { orig_gr_intr_en }));
        }
        w.words[1] = read_sample(e, gr::PMC_ENABLE, sample)?;
        w.count = 2;
        if w.words[1] != ACTIVE {
            *sample = Some((gr::PMC_ENABLE, w.words[1]));
            return Err(-116);
        }
        w.active = true;
        w.live(e, false)
    }

    pub(super) fn live(&self, e: &LiveEngine, ce0_resident: bool) -> Result<(), i32> {
        expect(e, gr::PMC_ENABLE, ACTIVE)?;
        for i in [0, 1] {
            expect(e, CONTROL[i], self.controls[i] & !1)?;
        }
        match &self.mode {
            Some(EngineMode::Ce(cfg)) => {
                expect(e, PCE2LCE_REG, cfg.expected_pce2lce)?;
                expect(e, GRCE_CONFIG_REG, GP104_GRCE_DEFAULT)?;
                for i in [0, 1] {
                    expect(e, CE_INTR_EN[i], cfg.ce_intr_en[i])?;
                    expect(e, CE_INTR[i], 0)?;
                    expect(e, CE_LAUNCHERR[i], 0)?;
                }
            }
            Some(EngineMode::Sm61(cfg)) => {
                expect(e, GR_INTR, 0)?;
                expect(e, GR_EXCEPTION, 0)?;
                expect(e, GR_INTR_EN, cfg.orig_gr_intr_en)?;
            }
            None => {}
        }
        if ce0_resident && matches!(self.mode, Some(EngineMode::Ce(_))) {
            ce_live_status(e)?;
        } else {
            ce_idle(e, |_| {})?;
        }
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
        self.live(e, false)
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
        let (w, sample) = (&mut p.engines, &mut p.sample);
        match w.mode.take() {
            Some(EngineMode::Ce(cfg)) => {
                let ce_intr_final = [
                    read_sample(e, CE_INTR[0], sample)?,
                    read_sample(e, CE_INTR[1], sample)?,
                ];
                let ce_launcherr_final = [
                    read_sample(e, CE_LAUNCHERR[0], sample)?,
                    read_sample(e, CE_LAUNCHERR[1], sample)?,
                ];
                for i in [0, 1] {
                    expect_sample(e, CE_INTR_EN[i], cfg.ce_intr_en[i], sample)?;
                }
                for i in [0, 1] {
                    if ce_intr_final[i] != 0 {
                        *sample = Some((CE_INTR[i], ce_intr_final[i]));
                        return Err(-116);
                    }
                    if ce_launcherr_final[i] != 0 {
                        *sample = Some((CE_LAUNCHERR[i], ce_launcherr_final[i]));
                        return Err(-116);
                    }
                }
                expect_sample(e, PCE2LCE_REG, cfg.expected_pce2lce, sample)?;
                expect_sample(e, GRCE_CONFIG_REG, GP104_GRCE_DEFAULT, sample)?;
                if cfg.applied {
                    e.write_pascal_register(GRCE_CONFIG_REG.into(), 0)?;
                    e.write_pascal_register(PCE2LCE_REG.into(), cfg.orig_pce2lce)?;
                    e.write_pascal_register(GRCE_CONFIG_REG.into(), cfg.orig_grce)?;
                    expect_sample(e, PCE2LCE_REG, cfg.orig_pce2lce, sample)?;
                    expect_sample(e, GRCE_CONFIG_REG, cfg.orig_grce, sample)?;
                }
                p.mode_stats = Some(super::pfifo_probe::ModeStats::Ce([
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
                ]));
            }
            Some(EngineMode::Sm61(cfg)) => {
                let gr_intr_final = read_sample(e, GR_INTR, sample)?;
                let gr_exc_final = read_sample(e, GR_EXCEPTION, sample)?;
                expect_sample(e, GR_INTR_EN, cfg.orig_gr_intr_en, sample)?;
                if gr_intr_final != 0 {
                    *sample = Some((GR_INTR, gr_intr_final));
                    return Err(-116);
                }
                if gr_exc_final != 0 {
                    *sample = Some((GR_EXCEPTION, gr_exc_final));
                    return Err(-116);
                }
                expect_sample(e, gr::GR_STATUS, 0, sample)?;
                let pending = read_sample(e, gr::GR_ACTIVITY_PENDING, sample)?;
                if pending & 1 != 0 {
                    *sample = Some((gr::GR_ACTIVITY_PENDING, pending));
                    return Err(-116);
                }
                let cur = read_sample(e, gr::GR_CUR_CTX, sample)?;
                if !gr::context_retired(cur) {
                    *sample = Some((gr::GR_CUR_CTX, cur));
                    return Err(-116);
                }
                let stats: &mut [u32; 16] = match &mut p.mode_stats {
                    Some(super::pfifo_probe::ModeStats::Sm61(stats)) => stats,
                    Some(super::pfifo_probe::ModeStats::Sm61Dma(stats)) => {
                        (&mut stats[..16]).try_into().map_err(|_| -116)?
                    }
                    _ => return Err(-116),
                };
                stats[11] = gr_intr_final;
                stats[12] = gr_exc_final;
                stats[15] = cur;
            }
            None => {}
        }
        let mut pmc = ACTIVE;
        // _nv030646rm unload order, _nv019108rm -> _nv019098rm.
        // The bounded owner additionally undoes its bit-0 changes while
        // each control is accessible. Never overwrite unexpected drift.
        for i in [1, 0] {
            let reg = CONTROL[i];
            let saved = w.controls[i];
            expect_sample(e, gr::PMC_ENABLE, pmc, sample)?;
            expect_sample(e, reg, saved & !1, sample)?;
            if saved & 1 != 0 {
                e.write_pascal_register(reg.into(), saved)?;
                expect_sample(e, reg, saved, sample)?;
            }
            // The first shutdown or a control restore may itself have
            // changed the remaining engine. Never reset through activity.
            for lane in [0, 1] {
                slot::check_idle_samples(e, 0, lane)?;
            }
            ce_idle_sample(e, sample, |_| {})?;
            quiet_sample(e, sample)?;
            pmc = power(e, pmc, CE[i], false, sample)?;
        }
        p.step = Step::EngineStopped;
        let (w, sample) = (&mut p.engines, &mut p.sample);
        w.words[10] = read_sample(e, gr::PMC_ENABLE, sample)?;
        w.count = 11;
        if w.words[10] != BASE {
            *sample = Some((gr::PMC_ENABLE, w.words[10]));
            return Err(-116);
        }
        ce_idle_sample(e, sample, |_| {})?;
        for lane in [0, 1] {
            slot::check_idle_samples(e, 0, lane)?;
        }
        w.words[11] = read_sample(e, gr::PMC_ENABLE, sample)?;
        w.count = 12;
        if w.words[11] != BASE {
            *sample = Some((gr::PMC_ENABLE, w.words[11]));
            return Err(-116);
        }
        w.words[12..14].copy_from_slice(&[
            read_sample(e, 0x40108, sample)?,
            read_sample(e, 0x40108 + super::legacy_fifo::NV_PPBDMA_STRIDE, sample)?,
        ]);
        w.count = 14;
        w.words[14..16].copy_from_slice(&[
            read_sample(e, 0x40148, sample)?,
            read_sample(e, 0x40148 + super::legacy_fifo::NV_PPBDMA_STRIDE, sample)?,
        ]);
        w.count = 16;
        for (i, reg) in [
            0x40108,
            0x40108 + super::legacy_fifo::NV_PPBDMA_STRIDE,
            0x40148,
            0x40148 + super::legacy_fifo::NV_PPBDMA_STRIDE,
        ]
        .into_iter()
        .enumerate()
        {
            if w.words[12 + i] != 0 {
                *sample = Some((reg, w.words[12 + i]));
                return Err(-116);
            }
        }
        if lanes(e, 0x4010c)? != w.words[2..4] {
            return Err(-116);
        }
        boundary(e, false)?;
        w.active = false;
        Ok(())
    }
}
