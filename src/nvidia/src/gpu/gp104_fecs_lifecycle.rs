// SPDX-License-Identifier: MIT
//! Offline-qualified bounded SEC2 LS -> GR non-context init -> FECS/GPCCS bootstrap
//! -> `FECS_READY` + `FECS_CONTEXT_BYTES` discovery -> clean reverse teardown trial
//! for GP104 Max-Q (`10de:1be0`, 8 GiB).
//!
//! Sequence:
//! 1. Pre-write validation of `sw_nonctx.bin`, exclusive 768 KiB reservation (disjoint
//!    from low 32 MiB, FwSec `+ca8`, display, and top 17 MiB staging guard), `PMC_OFF`
//!    (`0x4000_2121`), and PTOP entries for SEC2 (`0x87000`, bit 14) and GR (`0x400000`, bit 12).
//! 2. `linux-firmware` ACR load on SEC2 (`0x87000`) + indexed WPR1/WPR2 readback check.
//!    SEC2 is NOT disabled yet because ACR loaded the SEC2 LS RTOS into SEC2 IMEM/DMEM.
//! 3. Enable GR (`PMC_ENABLE |= 0x1000`), execute `sw_nonctx.bin` + HUB/GPC MMU sync +
//!    raster/floorsweep + exception initialization.
//! 4. Start SEC2 LS RTOS, parse INIT message via EMEM, send `ACR_BOOTSTRAP_FALCON`
//!    for FECS (`id=2`) and GPCCS (`id=3`).
//! 5. Start GPCCS and FECS, poll `FECS_MAILBOX0 (0x409800) == 1` (`FECS_READY`),
//!    submit method `0x10` (`DISCOVER_IMAGE_SIZE`), validate `FECS_CONTEXT_BYTES` via
//!    `Projection::preflight`.
//! 6. Unconditional reverse teardown: disable GR (`PMC_ENABLE &= !0x1000`), send
//!    `NV_SEC2_UNIT_UNLOAD` and wait for SEC2 LS halt, disable SEC2, run `linux-firmware`
//!    PMU ACR unload (`0x10a000`, `boot_mbox0 == 0x1d`), verify PMU teardown, verify WPR1
//!    released (`BORNES_INVERSEES`, mask 0), confirm `PMC_ENABLE == PMC_OFF`, retire
//!    residency, and restore `BAR0_WINDOW`.
//!
//! Safety boundaries:
//! - Never touches clocks, MCLK, Boost, voltages, fans, memory timings, or display/PDISP.
//! - Never builds a golden context, activates runtime, or claims VRAM/runlist ownership
//!   or cryptographic authentication beyond register readback.
//! - Any unverified GR disable, PMU unload (`mbox0 != 0x1d`), still-active WPR1,
//!   PMU/SEC2 teardown, or `BAR0_WINDOW` restore latches strict quarantine (`-116`).

use core::num::NonZeroU64;

use nv_rs_abi::NvStatus;

use super::gp104_acr::{AcrFirmware, GraphicsFalcon};
use super::gp104_acr_lifecycle::{
    acr_reg_allowed, pmu_disable_and_verify, prepare_acr_images, read_wpr_observations,
    reserve_and_preflight, restore_bar0_window, run_pmu_hs_unload_once, run_sec2_hs_once,
    sec2_disable_and_verify, AcrFirmwareSet, AcrIo, AcrStageError, AcrTrialReport,
    AcrUnloadProtocol, AcrWorkspace, MaxqAcrReservation, PraminBus, LINUX_FW_UNLOAD_MBOX0_OK,
    PMC_OFF, SEC2_RESET_BIT, SEC2_TIMEOUT_NS,
};
use super::gp104_sec2::{self, Queues, SEC2_BASE};
use super::gp106_sec2_control::ResetFields;
use super::gp10x_secure_transport::residency::Residency;
use super::gp10x_secure_transport::{verify_wpr_readback, Image};
use super::gp10x_vpr_scrub::{top_engine, ProtectionSnapshot};
use super::gr_golden::is_pri_error;
use super::registers::RegisterIo;

/// GR PTOP engine kind verified on real GP104 Max-Q (`run-KbKtIptZ` `FIFO_PTOP`).
pub const TOP_GR: u32 = 0x00;
/// GR engine base address on GP104.
pub const GR_BASE: u32 = 0x40_0000;
/// Expected `PMC_ENABLE` reset bit for GR on GP104 Max-Q (`run-KbKtIptZ` `FIFO_PTOP`).
pub const GR_RESET_BIT: u32 = 1 << 12;
/// FECS and GPCCS Falcon bases.
pub const FECS_BASE: u32 = 0x40_9000;
pub const GPCCS_BASE: u32 = 0x41_a000;
/// FECS method / mailbox registers (single source of truth from `gr_golden`).
pub use super::gr_golden::{FECS_MAILBOX0, FECS_METHOD_DATA, FECS_METHOD_PUSH};
pub const FECS_METHOD_DISCOVER_IMAGE_SIZE: u32 = 0x10;

const FIFO_ACCESS: u32 = 0x40_0500;
const FIFO_ACCESS_ENABLE: u32 = 0x0001_0001;
const GR_STATUS: u32 = 0x40_060c;
const GR_ACTIVITY: u32 = 0x40_0700;
const HUB_MMU_CONTROL: u32 = 0x10_0c80;
const GPC_MMU_CONTROL: u32 = 0x41_8880;
const MAX_NONCTX_ROWS: usize = 4096;
const MAX_GPCS: usize = 6;
const MAX_PPCS: usize = 3;
const MAX_TPCS_PER_GPC: u32 = 5;
const MAX_TPCS: usize = MAX_GPCS * MAX_TPCS_PER_GPC as usize;
const GR_GPC_NR: u32 = 6;
const GR_TPC_NR: u32 = 5;
const GR_PPC_NR: usize = 3;
const GR_TIMEOUT_NS: u64 = 2_000 * 1_000_000;

/// Bit flags recorded in `FecsTrialReport::flags`.
pub const FLAG_GR_ENABLED: u32 = 1 << 0;
pub const FLAG_GR_NONCTX_OK: u32 = 1 << 1;
pub const FLAG_SEC2_LS_STARTED: u32 = 1 << 2;
pub const FLAG_SEC2_INITMSG_OK: u32 = 1 << 3;
pub const FLAG_FECS_BOOTSTRAPPED: u32 = 1 << 4;
pub const FLAG_GPCCS_BOOTSTRAPPED: u32 = 1 << 5;
pub const FLAG_FECS_READY_OK: u32 = 1 << 6;
pub const FLAG_FECS_CTX_SIZE_OK: u32 = 1 << 7;
pub const FLAG_GR_DISABLED_OK: u32 = 1 << 8;
pub const FLAG_SEC2_LS_UNLOAD_SENT: u32 = 1 << 9;
pub const FLAG_SEC2_LS_HALTED: u32 = 1 << 10;
pub const FLAGS_ALL_OK: u32 = (1 << 11) - 1;

/// Unified MMIO allowlist for the bounded `gp104-fecs-check` window.
///
/// Reused by both `src/nvidia/kernel/gp104_window.rs` and unit-test simulators
/// so kernel allowlist drift cannot recur (cf. `run-etYXeWRz`).
/// Explicitly excludes clocks, MCLK/FBPA, therm/fan, display/PDISP, voltages/PMGR,
/// FIFO runlist submit, legacy PMU bind regs, and unaligned offsets.
pub const fn fecs_reg_allowed(reg: u32, write: bool) -> bool {
    if (reg & 3) != 0 {
        return false;
    }
    if acr_reg_allowed(reg, write) {
        return true;
    }
    // SEC2 EMEM/CMDQ/MSGQ for LS RTOS transport.
    if matches!(
        reg,
        0x8_7a00 | 0x8_7a04 | 0x8_7a30 | 0x8_7a34 | 0x8_7ac0 | 0x8_7ac4
    ) {
        return true;
    }
    // Read-only HUB/LTC/ROP mirrors required by GR non-context init & topology.
    if !write
        && matches!(
            reg,
            0x10_0800 | 0x10_0804 | 0x10_0cc4 | 0x10_0cc8 | 0x10_0ccc | 0x12_006c
        )
    {
        return true;
    }
    // GR / FECS / GPCCS PRI window and per-GPC unicast window (up to 6 GPCs).
    (reg >= 0x40_0000 && reg < 0x42_0000) || (reg >= 0x50_0000 && reg < 0x53_0000)
}

/// Deterministic error codes emitted in `0x4c470e51`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum FecsStageError {
    None = 0,
    InvalidGrNonctx = 1,
    NoGrEngine = 2,
    AcrLoadFailed = 3,
    GrEnableFailed = 4,
    GrNonctxInitFailed = 5,
    GrIdleTimeout = 6,
    GrTopologyInvalid = 7,
    Sec2LsStartFailed = 8,
    Sec2InitMsgTimeout = 9,
    Sec2InitMsgMalformed = 10,
    Sec2BootstrapFecsFailed = 11,
    Sec2BootstrapGpccsFailed = 12,
    FecsStartFailed = 13,
    FecsReadyTimeout = 14,
    FecsReadyUnexpected = 15,
    FecsDiscoverTimeout = 16,
    FecsDiscoverInvalid = 17,
    GrDisableUnverified = 18,
    Sec2LsUnloadFailed = 19,
    AcrUnloadOrTeardownFailed = 20,
}

impl FecsStageError {
    pub const fn errno(self) -> i32 {
        match self {
            Self::None => 0,
            Self::InvalidGrNonctx | Self::FecsDiscoverInvalid => -22,
            Self::NoGrEngine | Self::GrTopologyInvalid => -19,
            Self::AcrLoadFailed => -5,
            Self::GrEnableFailed | Self::GrDisableUnverified | Self::AcrUnloadOrTeardownFailed => {
                -116
            }
            Self::GrNonctxInitFailed
            | Self::Sec2LsStartFailed
            | Self::Sec2InitMsgMalformed
            | Self::Sec2BootstrapFecsFailed
            | Self::Sec2BootstrapGpccsFailed
            | Self::FecsStartFailed
            | Self::FecsReadyUnexpected => -5,
            Self::GrIdleTimeout
            | Self::Sec2InitMsgTimeout
            | Self::FecsReadyTimeout
            | Self::FecsDiscoverTimeout
            | Self::Sec2LsUnloadFailed => -110,
        }
    }
}

/// Complete operational verdict of the bounded ACR -> SEC2 LS -> FECS/GPCCS trial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FecsTrialReport {
    pub acr: AcrTrialReport,
    pub fecs_err: FecsStageError,
    pub flags: u32,
    pub gr_gpcs: u8,
    pub gr_tpc_total: u8,
    pub gr_rops: u8,
    pub gr_nonctx_rows: u32,
    pub sec2_cmdq_bounds: u32,
    pub sec2_msgq_bounds: u32,
    pub fecs_ready_word: u32,
    pub fecs_context_bytes: u32,
    pub fecs_cpuctl_after_start: u32,
    pub gpccs_cpuctl_after_start: u32,
    pub sec2_cpuctl_after_ls_unload: u32,
    pub pmc_after_gr_disable: u32,
    pub quarantined: bool,
}

impl FecsTrialReport {
    pub const fn empty() -> Self {
        Self {
            acr: AcrTrialReport::empty(),
            fecs_err: FecsStageError::None,
            flags: 0,
            gr_gpcs: 0,
            gr_tpc_total: 0,
            gr_rops: 0,
            gr_nonctx_rows: 0,
            sec2_cmdq_bounds: 0,
            sec2_msgq_bounds: 0,
            fecs_ready_word: 0,
            fecs_context_bytes: 0,
            fecs_cpuctl_after_start: 0,
            gpccs_cpuctl_after_start: 0,
            sec2_cpuctl_after_ls_unload: 0,
            pmc_after_gr_disable: 0,
            quarantined: false,
        }
    }

    pub const fn errno(&self) -> i32 {
        if self.quarantined {
            -116
        } else if matches!(self.fecs_err, FecsStageError::AcrLoadFailed) {
            self.acr.stage_err.errno()
        } else {
            self.fecs_err.errno()
        }
    }

    pub const fn grants_vram_ownership(&self) -> bool {
        false
    }

    pub const fn grants_runlist_ownership(&self) -> bool {
        false
    }

    pub const fn golden_context_built(&self) -> bool {
        false
    }

    pub const fn runtime_activated(&self) -> bool {
        false
    }

    pub const fn hardware_auth_verified(&self) -> bool {
        false
    }

    pub fn reset(&mut self) {
        let a = &mut self.acr;
        a.placement_shadow = 0;
        a.placement_protected = 0;
        a.stage_err = AcrStageError::None;
        a.wpr_readback_err = 0;
        a.load_mailbox0 = 0;
        a.load_mailbox1 = 0;
        a.load_halted = false;
        a.wpr1_verified = false;
        a.wpr1_start = 0;
        a.wpr1_end = 0;
        a.wpr1_fourth = 0;
        a.wpr2_clear = false;
        a.unload_attempted = false;
        a.unload_halted = false;
        a.unload_protocol = AcrUnloadProtocol::None;
        a.pmu_reset_ok = false;
        a.pmu_started = false;
        a.pmu_teardown_ok = false;
        a.pmu_cpuctl_after = 0;
        a.unload_mailbox0 = 0;
        a.unload_mailbox1 = 0;
        a.wpr1_after_unload[0] = 0;
        a.wpr1_after_unload[1] = 0;
        a.wpr1_released_after_unload = false;
        a.sec2_pmc_after = 0;
        a.sec2_pmc_restored = false;
        a.window_restored = false;
        a.quarantined = false;
        self.fecs_err = FecsStageError::None;
        self.flags = 0;
        self.gr_gpcs = 0;
        self.gr_tpc_total = 0;
        self.gr_rops = 0;
        self.gr_nonctx_rows = 0;
        self.sec2_cmdq_bounds = 0;
        self.sec2_msgq_bounds = 0;
        self.fecs_ready_word = 0;
        self.fecs_context_bytes = 0;
        self.fecs_cpuctl_after_start = 0;
        self.gpccs_cpuctl_after_start = 0;
        self.sec2_cpuctl_after_ls_unload = 0;
        self.pmc_after_gr_disable = 0;
        self.quarantined = false;
    }
}

struct PriBus<'a, I>(&'a mut I);

impl<I: AcrIo> RegisterIo for PriBus<'_, I> {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        let val = self.0.read32(offset)?;
        if is_pri_error(val) {
            return Err(crate::rmapi::status::INVALID_STATE);
        }
        Ok(val)
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
        self.0.write32(offset, value)
    }
}

fn pack_emem_bounds(bounds: (u32, u32)) -> u32 {
    let off = bounds.0.wrapping_sub(0x100_0000) & 0xffff;
    let size = bounds.1 & 0xffff;
    off | (size << 16)
}

fn validate_nonctx(bytes: &[u8]) -> Result<usize, FecsStageError> {
    let (rows, rem) = bytes.as_chunks::<8>();
    if rows.is_empty() || rows.len() > MAX_NONCTX_ROWS || !rem.is_empty() {
        return Err(FecsStageError::InvalidGrNonctx);
    }
    for row in rows {
        let addr = u32::from_le_bytes([row[0], row[1], row[2], row[3]]);
        if !(0x40_0000..0x42_0000).contains(&addr) || (addr & 3) != 0 {
            return Err(FecsStageError::InvalidGrNonctx);
        }
    }
    Ok(rows.len())
}

fn gpc_reg(gpc: usize, offset: u32) -> u32 {
    0x50_0000 + gpc as u32 * 0x8000 + offset
}

fn rd(io: &mut impl AcrIo, reg: u32) -> Result<u32, FecsStageError> {
    let val = io
        .read32(reg)
        .map_err(|_| FecsStageError::GrNonctxInitFailed)?;
    if is_pri_error(val) {
        return Err(FecsStageError::GrNonctxInitFailed);
    }
    Ok(val)
}

fn wr(io: &mut impl AcrIo, reg: u32, val: u32) -> Result<(), FecsStageError> {
    io.write32(reg, val)
        .map_err(|_| FecsStageError::GrNonctxInitFailed)
}

fn set_bits(io: &mut impl AcrIo, reg: u32, bits: u32) -> Result<(), FecsStageError> {
    let v = rd(io, reg)?;
    wr(io, reg, v | bits)
}

/// Compact floorsweeping topology (~30 bytes) kept in registers with zero memcpy.
#[derive(Clone, Copy)]
struct Topology {
    gpcs: u8,
    tpcs: [u8; MAX_GPCS],
    ppc_masks: [[u8; MAX_PPCS]; MAX_GPCS],
    rops: u8,
    tpc_total: u8,
    tpc_max: u8,
    row_offset: u8,
}

impl Topology {
    #[inline(never)]
    fn read(io: &mut impl AcrIo) -> Result<Self, FecsStageError> {
        let gpc_cfg = rd(io, 0x40_9604)?;
        let rop_cfg = rd(io, 0x12_006c)?;
        let gpcs = (gpc_cfg & 0x1f) as usize;
        let rops = rop_cfg & 0xff;
        if !(1..=GR_GPC_NR as usize).contains(&gpcs) || !(1..=15).contains(&rops) {
            return Err(FecsStageError::GrTopologyInvalid);
        }
        let mut t = Self {
            gpcs: gpcs as u8,
            tpcs: [0; MAX_GPCS],
            ppc_masks: [[0; MAX_PPCS]; MAX_GPCS],
            rops: rops as u8,
            tpc_total: 0,
            tpc_max: 0,
            row_offset: 1,
        };
        for gpc in 0..gpcs {
            let tpc_cfg = rd(io, gpc_reg(gpc, 0x2608))?;
            let tpcs = tpc_cfg & 0xff;
            if !(1..=GR_TPC_NR.min(MAX_TPCS_PER_GPC)).contains(&tpcs) {
                return Err(FecsStageError::GrTopologyInvalid);
            }
            t.tpcs[gpc] = tpcs as u8;
            t.tpc_total += tpcs as u8;
            t.tpc_max = t.tpc_max.max(tpcs as u8);
            for (ppc, slot) in t.ppc_masks[gpc].iter_mut().enumerate().take(GR_PPC_NR) {
                let mask = rd(io, gpc_reg(gpc, 0x0c30 + ppc as u32 * 4))? & 0xff;
                *slot = mask as u8;
            }
            let combined = t.tpc_mask(gpc);
            if combined.count_ones() != tpcs || combined & !((1u32 << GR_TPC_NR) - 1) != 0 {
                return Err(FecsStageError::GrTopologyInvalid);
            }
        }
        if t.tpc_total as usize > MAX_TPCS || t.tpc_total > 30 {
            return Err(FecsStageError::GrTopologyInvalid);
        }
        t.row_offset = match t.tpc_total {
            15 => 6,
            14 => 5,
            13 => 2,
            11 => 7,
            10 => 6,
            7 | 5 => 1,
            3 => 2,
            2 | 1 => 1,
            n => [3u8, 5, 7, 11, 13, 17, 19, 23, 29]
                .iter()
                .copied()
                .find(|p| !n.is_multiple_of(*p))
                .unwrap_or(3),
        };
        t.tiles()?;
        Ok(t)
    }

    fn tpc_mask(&self, gpc: usize) -> u32 {
        self.ppc_masks[gpc]
            .iter()
            .fold(0u32, |a, &m| a | u32::from(m))
    }

    #[inline(never)]
    fn tiles(&self) -> Result<[u8; 32], FecsStageError> {
        let gpcs = self.gpcs as usize;
        let total = self.tpc_total as usize;
        let mut tile = [0xffu8; 32];
        let mut map = [0usize; MAX_GPCS];
        for (i, m) in map.iter_mut().enumerate().take(gpcs) {
            *m = i;
        }
        let mut sorted = false;
        while !sorted {
            sorted = true;
            for i in 0..gpcs.saturating_sub(1) {
                if self.tpcs[map[i + 1]] > self.tpcs[map[i]] {
                    map.swap(i, i + 1);
                    sorted = false;
                }
            }
        }
        let gpc_nr = gpcs as i32;
        let tpc_max = i32::from(self.tpc_max);
        let mul = if (gpc_nr * tpc_max) & 1 != 0 { 2 } else { 1 };
        let denom = gpc_nr * tpc_max * mul;
        let mut frac = [0i32; MAX_GPCS];
        let mut run = [0i32; MAX_GPCS];
        for i in 0..gpcs {
            frac[i] = i32::from(self.tpcs[map[i]]) * gpc_nr * mul;
            run[i] = frac[i] + i as i32 * tpc_max * mul - denom / 2;
        }
        let mut i = 0usize;
        let mut rounds = 0u32;
        while i < total {
            rounds += 1;
            if rounds > 4096 {
                return Err(FecsStageError::GrTopologyInvalid);
            }
            for j in 0..gpcs {
                if run[j] * 2 >= denom && i < total {
                    tile[i] = map[j] as u8;
                    i += 1;
                    run[j] += frac[j] - denom;
                } else {
                    run[j] += frac[j];
                }
            }
        }
        Ok(tile)
    }

    #[inline(never)]
    fn program_raster(&self, io: &mut impl AcrIo) -> Result<(), FecsStageError> {
        wr(io, gpc_reg(0, 0x3018), 1)?;
        let total = u32::from(self.tpc_total);
        let tile = self.tiles()?;
        let zcull_limit = 0x0080_0000u32.div_ceil(total);
        let mut bank = [0u32; MAX_GPCS];
        for reg in 0..8u32 {
            let mut data = 0u32;
            for j in 0..8u32 {
                let i = (reg * 8 + j) as usize;
                if i >= total as usize {
                    break;
                }
                let gpc = tile[i] as usize;
                data |= bank[gpc] << (j * 4);
                bank[gpc] += 1;
            }
            wr(io, 0x41_8980 + reg * 4, data)?;
        }
        let mut pes = 0u32;
        for gpc in 0..self.gpcs as usize {
            wr(
                io,
                gpc_reg(gpc, 0x914),
                (u32::from(self.row_offset) << 8) | u32::from(self.tpcs[gpc]),
            )?;
            wr(io, gpc_reg(gpc, 0x910), 0x0004_0000 | total)?;
            wr(io, gpc_reg(gpc, 0x918), zcull_limit)?;
            pes |= (rd(io, gpc_reg(gpc, 0xc50))? & 0xf) << (4 * gpc);
        }
        wr(io, 0x41_bfd4, zcull_limit)?;
        for (src, dst) in [(0x10_0800, 0x41_88ac), (0x10_0804, 0x41_833c)] {
            let v = rd(io, src)?;
            wr(io, dst, v)?;
        }
        for reg in [0x40_8850, 0x40_8958] {
            let v = rd(io, reg)?;
            wr(io, reg, (v & !0xf) | u32::from(self.rops & 0xf))?;
        }
        wr(io, 0x41_81d0, pes)?;
        Ok(())
    }

    #[inline(never)]
    fn initialize_exceptions(&self, io: &mut impl AcrIo) -> Result<(), FecsStageError> {
        for (reg, val) in [
            (0x40_0100, u32::MAX),
            (0x40_013c, u32::MAX),
            (0x40_0124, 2),
            (0x40_9c24, 0x000e_0002),
            (0x40_5848, 0xc000_0000),
        ] {
            wr(io, reg, val)?;
        }
        set_bits(io, 0x40_584c, 1)?;
        for reg in [0x40_4000, 0x40_4600, 0x40_8030, 0x40_6018, 0x40_4490] {
            wr(io, reg, 0xc000_0000)?;
        }
        wr(io, 0x40_7020, 0x4000_0000)?;
        wr(io, 0x40_5840, 0xc000_0000)?;
        wr(io, 0x40_5844, 0x00ff_ffff)?;
        set_bits(io, 0x41_9cc0, 8)?;
        for (gpc, &count) in self.tpcs[..self.gpcs as usize].iter().enumerate() {
            for tpc in 0..u32::from(count) {
                wr(io, gpc_reg(gpc, 0x448c + tpc * 0x800), 0xc000_0000)?;
            }
        }
        for (gpc, masks) in self.ppc_masks[..self.gpcs as usize].iter().enumerate() {
            for (ppc, &mask) in masks[..GR_PPC_NR].iter().enumerate() {
                if mask != 0 {
                    wr(io, gpc_reg(gpc, 0x3038 + ppc as u32 * 0x200), 0xc000_0000)?;
                }
            }
        }
        for (gpc, &count) in self.tpcs[..self.gpcs as usize].iter().enumerate() {
            for off in [0x420, 0x900, 0x1028, 0x824] {
                wr(io, gpc_reg(gpc, off), 0xc000_0000)?;
            }
            for tpc in 0..u32::from(count) {
                let base = gpc_reg(gpc, 0x4000 + tpc * 0x800);
                for (off, val) in [
                    (0x508, u32::MAX),
                    (0x50c, u32::MAX),
                    (0x224, 0xc000_0000),
                    (0x084, 0xc000_0000),
                    (0x430, 0xc000_0000),
                    (0x644, 0x00df_fffe),
                    (0x64c, 0x105),
                ] {
                    wr(io, base + off, val)?;
                }
            }
            wr(io, gpc_reg(gpc, 0x2c90), u32::MAX)?;
            wr(io, gpc_reg(gpc, 0x2c94), u32::MAX)?;
        }
        for rop in 0..u32::from(self.rops) {
            let base = 0x41_0000 + rop * 0x400;
            wr(io, base + 0x144, 0x4000_0000)?;
            wr(io, base + 0x070, 0x4000_0000)?;
            wr(io, base + 0x204, u32::MAX)?;
            wr(io, base + 0x208, u32::MAX)?;
        }
        for reg in [
            0x40_0108, 0x40_0138, 0x40_0118, 0x40_0130, 0x40_011c, 0x40_0134,
        ] {
            wr(io, reg, u32::MAX)?;
        }
        Ok(())
    }
}

#[inline(never)]
fn enable_gr(io: &mut impl AcrIo, report: &mut FecsTrialReport) -> Result<(), FecsStageError> {
    let pmc = io
        .read32(0x200)
        .map_err(|_| FecsStageError::GrEnableFailed)?;
    let expected = PMC_OFF | SEC2_RESET_BIT;
    if is_pri_error(pmc) || pmc != expected {
        return Err(FecsStageError::GrEnableFailed);
    }
    io.write32(0x200, expected | GR_RESET_BIT)
        .map_err(|_| FecsStageError::GrEnableFailed)?;
    io.delay_us(20);
    let after = io
        .read32(0x200)
        .map_err(|_| FecsStageError::GrEnableFailed)?;
    if is_pri_error(after) || (after & GR_RESET_BIT) == 0 {
        return Err(FecsStageError::GrEnableFailed);
    }
    report.flags |= FLAG_GR_ENABLED;
    Ok(())
}

#[inline(never)]
fn init_gr_nonctx(
    io: &mut impl AcrIo,
    gr_nonctx: &[u8],
    report: &mut FecsTrialReport,
) -> Result<(), FecsStageError> {
    let saved_fifo = rd(io, FIFO_ACCESS)?;
    wr(io, FIFO_ACCESS, saved_fifo & !FIFO_ACCESS_ENABLE)?;
    let res = (|| {
        let fb_mmu = rd(io, HUB_MMU_CONTROL)?;
        wr(io, GPC_MMU_CONTROL, fb_mmu & 0xf000_1fff)?;
        wr(io, 0x41_8890, 0)?;
        wr(io, 0x41_8894, 0)?;
        for (hub, gpc) in [
            (0x10_0cc8, 0x41_88b4),
            (0x10_0ccc, 0x41_88b8),
            (0x10_0cc4, 0x41_88b0),
        ] {
            let v = rd(io, hub)?;
            wr(io, gpc, v)?;
        }
        let (rows, _) = gr_nonctx.as_chunks::<8>();
        for row in rows {
            let addr = u32::from_le_bytes([row[0], row[1], row[2], row[3]]);
            let val = u32::from_le_bytes([row[4], row[5], row[6], row[7]]);
            wr(io, addr, val)?;
        }
        report.gr_nonctx_rows = rows.len() as u32;
        let deadline = io.monotonic_ns().saturating_add(GR_TIMEOUT_NS);
        loop {
            let _ = rd(io, GR_ACTIVITY)?;
            if rd(io, GR_STATUS)? & 1 == 0 {
                break;
            }
            if io.monotonic_ns() >= deadline {
                return Err(FecsStageError::GrIdleTimeout);
            }
            io.sleep_ms(1);
        }
        let topo = Topology::read(io)?;
        report.gr_gpcs = topo.gpcs;
        report.gr_tpc_total = topo.tpc_total;
        report.gr_rops = topo.rops;
        topo.program_raster(io)?;
        wr(io, FIFO_ACCESS, FIFO_ACCESS_ENABLE)?;
        topo.initialize_exceptions(io)?;
        report.flags |= FLAG_GR_NONCTX_OK;
        Ok(())
    })();
    if res.is_err() {
        let _ = wr(io, FIFO_ACCESS, saved_fifo);
    }
    res
}

#[inline(never)]
fn start_secure_falcon(io: &mut impl AcrIo, base: u32) -> Result<(), NvStatus> {
    let ctrl = io.read32(base + 0x100)?;
    if is_pri_error(ctrl) {
        return Err(crate::rmapi::status::INVALID_STATE);
    }
    let doorbell = if ctrl & 0x40 != 0 { 0x130 } else { 0x100 };
    io.write32(base + doorbell, 2)
}

#[inline(never)]
fn sec2_ls_and_bootstrap(
    io: &mut impl AcrIo,
    report: &mut FecsTrialReport,
) -> Result<Queues, FecsStageError> {
    io.write32(SEC2_BASE + 0x014, u32::MAX)
        .map_err(|_| FecsStageError::Sec2LsStartFailed)?;
    start_secure_falcon(io, SEC2_BASE).map_err(|_| FecsStageError::Sec2LsStartFailed)?;
    report.flags |= FLAG_SEC2_LS_STARTED;

    let queues = {
        let mut bus = PriBus(io);
        Queues::initialize_io(&mut bus, 2000, |b| b.0.sleep_ms(1))
    }
    .map_err(|e| match e {
        gp104_sec2::Error::Timeout => FecsStageError::Sec2InitMsgTimeout,
        _ => FecsStageError::Sec2InitMsgMalformed,
    })?;
    report.sec2_cmdq_bounds = pack_emem_bounds(queues.command_bounds());
    report.sec2_msgq_bounds = pack_emem_bounds(queues.message_bounds());
    report.flags |= FLAG_SEC2_INITMSG_OK;

    {
        let mut bus = PriBus(io);
        queues.bootstrap_falcon_io(&mut bus, GraphicsFalcon::Fecs, 0, 2000, |b| b.0.sleep_ms(1))
    }
    .map_err(|_| FecsStageError::Sec2BootstrapFecsFailed)?;
    report.flags |= FLAG_FECS_BOOTSTRAPPED;

    {
        let mut bus = PriBus(io);
        queues.bootstrap_falcon_io(&mut bus, GraphicsFalcon::Gpccs, 1, 2000, |b| {
            b.0.sleep_ms(1)
        })
    }
    .map_err(|_| FecsStageError::Sec2BootstrapGpccsFailed)?;
    report.flags |= FLAG_GPCCS_BOOTSTRAPPED;

    Ok(queues)
}

#[inline(never)]
fn poll_fecs_mailbox(
    io: &mut impl AcrIo,
    deadline: u64,
    timeout_err: FecsStageError,
) -> Result<u32, FecsStageError> {
    loop {
        if io.monotonic_ns() >= deadline {
            return Err(timeout_err);
        }
        let word = io.read32(FECS_MAILBOX0).map_err(|_| timeout_err)?;
        if io.monotonic_ns() >= deadline {
            return Err(timeout_err);
        }
        if is_pri_error(word) {
            return Err(FecsStageError::FecsStartFailed);
        }
        if word != 0 {
            return Ok(word);
        }
        io.sleep_ms(1);
    }
}

#[inline(never)]
fn start_fecs_and_discover(
    io: &mut impl AcrIo,
    internal_span_bytes: u64,
    report: &mut FecsTrialReport,
) -> Result<(), FecsStageError> {
    io.write32(FECS_MAILBOX0, 0)
        .map_err(|_| FecsStageError::FecsStartFailed)?;
    if io.read32(FECS_MAILBOX0).unwrap_or(u32::MAX) != 0 {
        return Err(FecsStageError::FecsStartFailed);
    }
    io.write32(GPCCS_BASE + 0x10c, 0)
        .map_err(|_| FecsStageError::FecsStartFailed)?;
    io.write32(FECS_BASE + 0x10c, 0)
        .map_err(|_| FecsStageError::FecsStartFailed)?;

    start_secure_falcon(io, GPCCS_BASE).map_err(|_| FecsStageError::FecsStartFailed)?;
    report.gpccs_cpuctl_after_start = io.read32(GPCCS_BASE + 0x100).unwrap_or(u32::MAX);
    start_secure_falcon(io, FECS_BASE).map_err(|_| FecsStageError::FecsStartFailed)?;
    report.fecs_cpuctl_after_start = io.read32(FECS_BASE + 0x100).unwrap_or(u32::MAX);

    let deadline = io.monotonic_ns().saturating_add(GR_TIMEOUT_NS);
    let ready = poll_fecs_mailbox(io, deadline, FecsStageError::FecsReadyTimeout)?;
    report.fecs_ready_word = ready;
    if ready != 1 {
        return Err(FecsStageError::FecsReadyUnexpected);
    }
    report.flags |= FLAG_FECS_READY_OK;

    io.write32(FECS_MAILBOX0, 0)
        .map_err(|_| FecsStageError::FecsDiscoverInvalid)?;
    if io.read32(FECS_MAILBOX0).unwrap_or(u32::MAX) != 0 {
        return Err(FecsStageError::FecsDiscoverInvalid);
    }
    if io.monotonic_ns() >= deadline {
        return Err(FecsStageError::FecsDiscoverTimeout);
    }
    io.write32(FECS_METHOD_DATA, 0)
        .map_err(|_| FecsStageError::FecsDiscoverInvalid)?;
    io.write32(FECS_METHOD_PUSH, FECS_METHOD_DISCOVER_IMAGE_SIZE)
        .map_err(|_| FecsStageError::FecsDiscoverInvalid)?;
    let ctx_bytes = poll_fecs_mailbox(io, deadline, FecsStageError::FecsDiscoverTimeout)?;
    report.fecs_context_bytes = ctx_bytes;
    if is_pri_error(ctx_bytes)
        || ctx_bytes < 0x1000
        || !ctx_bytes.is_multiple_of(0x100)
        || u64::from(ctx_bytes)
            .div_ceil(0x1000)
            .saturating_mul(0x1000)
            > internal_span_bytes
    {
        return Err(FecsStageError::FecsDiscoverInvalid);
    }
    report.flags |= FLAG_FECS_CTX_SIZE_OK;
    Ok(())
}

#[inline(never)]
fn disable_gr_and_verify(io: &mut impl AcrIo, report: &mut FecsTrialReport) -> bool {
    for reg in [
        FIFO_ACCESS,
        0x40_9c24,
        0x40_0124,
        0x40_013c,
        0x40_0138,
        0x40_0118,
        0x40_0130,
        0x40_011c,
        0x40_0134,
    ] {
        let _ = io.write32(reg, 0);
    }
    let pmc = io.read32(0x200).unwrap_or(u32::MAX);
    if !is_pri_error(pmc) {
        let _ = io.write32(0x200, pmc & !GR_RESET_BIT);
        io.delay_us(20);
    }
    let after = io.read32(0x200).unwrap_or(u32::MAX);
    report.pmc_after_gr_disable = after;
    let ok = !is_pri_error(after) && (after & GR_RESET_BIT) == 0;
    if ok {
        report.flags |= FLAG_GR_DISABLED_OK;
    }
    ok
}

#[inline(never)]
fn unload_sec2_ls(io: &mut impl AcrIo, queues: &Queues, report: &mut FecsTrialReport) {
    let sent = {
        let mut bus = PriBus(io);
        queues
            .send_unload_io(&mut bus, 2, 1000, |b| b.0.sleep_ms(1))
            .is_ok()
    };
    if sent {
        report.flags |= FLAG_SEC2_LS_UNLOAD_SENT;
    }
    let deadline = io.monotonic_ns().saturating_add(SEC2_TIMEOUT_NS);
    let last = loop {
        let val = io.read32(SEC2_BASE + 0x100).unwrap_or(u32::MAX);
        if !is_pri_error(val) && (val & 0x10) != 0 {
            report.flags |= FLAG_SEC2_LS_HALTED;
            break val;
        }
        if io.monotonic_ns() >= deadline {
            break val;
        }
        io.sleep_ms(1);
    };
    report.sec2_cpuctl_after_ls_unload = last;
}

/// Executes the bounded ACR load -> GR non-context init -> SEC2 LS -> FECS/GPCCS
/// bootstrap -> `FECS_READY` + `FECS_CONTEXT_BYTES` -> clean reverse teardown -> PMU
/// ACR unload (`0x1d`) trial.
///
/// Guarantees:
/// - Validates `gr_nonctx` and PTOP entries for SEC2 and GR before any MMIO write.
/// - Always executes reverse teardown once ACR load starts; latches strict quarantine
///   (`errno() == -116`) whenever GR disable, PMU unload (`0x1d`), WPR1 release,
///   PMU/SEC2 shutdown, or `BAR0_WINDOW` restoration cannot be verified.
/// - Never claims VRAM ownership, runlist ownership, golden context, runtime activation,
///   or cryptographic hardware authentication.
#[inline(never)]
pub fn run_acr_fecs_bootstrap_trial(
    io: &mut impl AcrIo,
    total_vram_bytes: u64,
    snap_after_scrub: ProtectionSnapshot,
    fw: &AcrFirmwareSet<'_>,
    gr_nonctx: &[u8],
    workspace: &mut AcrWorkspace,
    generation: NonZeroU64,
) -> FecsTrialReport {
    let mut report = FecsTrialReport::empty();
    run_acr_fecs_bootstrap_trial_into(
        io,
        total_vram_bytes,
        snap_after_scrub,
        fw,
        gr_nonctx,
        workspace,
        generation,
        &mut report,
    );
    report
}

#[inline(never)]
fn fecs_load_and_verify_wpr1(
    io: &mut impl AcrIo,
    boot0: u32,
    capacity: crate::mmu::gp10x_vram::Gp10xCapacity,
    placement: super::gp10x_secure_transport::Placement,
    fields: &mut ResetFields,
    acr_load_bl: &[u8],
    load_entry_page: u32,
    load_desc: &[u8; 0x4c],
    report: &mut FecsTrialReport,
) {
    match run_sec2_hs_once(
        io,
        boot0,
        fields,
        placement,
        acr_load_bl,
        load_entry_page,
        load_desc,
        false,
    ) {
        Ok((mb_ok, mb0, mb1)) => {
            report.acr.load_halted = true;
            report.acr.load_mailbox0 = mb0;
            report.acr.load_mailbox1 = mb1;
            if !mb_ok {
                report.acr.stage_err = AcrStageError::Sec2LoadMailbox;
            }
        }
        Err(e) => {
            report.acr.stage_err = e;
        }
    }
    if report.acr.load_halted {
        if let Ok((obs, wpr1_bounds, _)) = read_wpr_observations(io, capacity) {
            if let Some(b) = wpr1_bounds {
                report.acr.wpr1_start = b.start;
                report.acr.wpr1_end = b.end;
            }
            report.acr.wpr1_fourth = obs.regions[0].fourth;
            report.acr.wpr2_clear = obs.regions[1].start == 0
                && obs.regions[1].end == 0
                && obs.regions[1].third == 0
                && obs.regions[1].fourth == 0;
            match verify_wpr_readback(placement, capacity, obs) {
                Ok(_) => report.acr.wpr1_verified = true,
                Err(e) => {
                    report.acr.wpr_readback_err = e as u32;
                    if report.acr.stage_err == AcrStageError::None {
                        report.acr.stage_err = AcrStageError::WprReadbackFailed;
                    }
                }
            }
        } else if report.acr.stage_err == AcrStageError::None {
            report.acr.stage_err = AcrStageError::RegisterFault;
        }
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn fecs_teardown_and_unload(
    io: &mut impl AcrIo,
    boot0: u32,
    saved_win: u32,
    capacity: crate::mmu::gp10x_vram::Gp10xCapacity,
    placement: super::gp10x_secure_transport::Placement,
    residency: &mut Residency,
    claim: &super::gp10x_secure_transport::residency::Claim,
    fields: &mut ResetFields,
    queues: Option<&Queues>,
    acr_unload_fw: &AcrFirmware<'_>,
    unload_entry_page: u32,
    unload_len: usize,
    workspace: &mut AcrWorkspace,
    report: &mut FecsTrialReport,
) {
    let gr_disabled_ok = if (report.flags & FLAG_GR_ENABLED) != 0 {
        disable_gr_and_verify(io, report)
    } else {
        true
    };
    if !gr_disabled_ok && report.fecs_err == FecsStageError::None {
        report.fecs_err = FecsStageError::GrDisableUnverified;
    }
    if let Some(q) = queues {
        unload_sec2_ls(io, q, report);
    }
    let (pre_unload_off, pre_unload_pmc) = sec2_disable_and_verify(io, boot0, fields);
    if !pre_unload_off || !report.acr.load_halted {
        report.acr.sec2_pmc_after = pre_unload_pmc;
        report.acr.sec2_pmc_restored = pre_unload_off;
        report.acr.window_restored = restore_bar0_window(io, saved_win);
        report.acr.quarantined = true;
        report.quarantined = true;
        if report.acr.stage_err == AcrStageError::None {
            report.acr.stage_err = AcrStageError::Sec2ShutdownUnverified;
        }
        if report.fecs_err == FecsStageError::None {
            report.fecs_err = FecsStageError::AcrUnloadOrTeardownFailed;
        }
        return;
    }
    report.acr.unload_protocol = AcrUnloadProtocol::LinuxFirmwarePmu1d;
    report.acr.unload_attempted = true;
    let prep_unload = acr_unload_fw.prepare_unload(false, &mut workspace.code[..unload_len]);
    if prep_unload.is_err()
        || residency
            .stage(
                claim,
                Image::Unload {
                    code: &workspace.code[..unload_len],
                },
                &mut workspace.tables,
                &mut PraminBus(io),
            )
            .is_err()
    {
        if report.acr.stage_err == AcrStageError::None {
            report.acr.stage_err = AcrStageError::StageUnloadFailed;
        }
        let (off_ok, pmc_end) = sec2_disable_and_verify(io, boot0, fields);
        report.acr.sec2_pmc_after = pmc_end;
        report.acr.sec2_pmc_restored = off_ok;
        report.acr.window_restored = restore_bar0_window(io, saved_win);
        report.acr.quarantined = true;
        report.quarantined = true;
        if report.fecs_err == FecsStageError::None {
            report.fecs_err = FecsStageError::AcrUnloadOrTeardownFailed;
        }
        return;
    }
    if let Err(e) = run_pmu_hs_unload_once(
        io,
        boot0,
        placement,
        acr_unload_fw.bootloader,
        unload_entry_page,
        &workspace.unload_desc,
        &mut report.acr,
    ) {
        if report.acr.stage_err == AcrStageError::None {
            report.acr.stage_err = e;
        }
    }
    let (pmu_ok, pmu_cpuctl) = pmu_disable_and_verify(io);
    report.acr.pmu_teardown_ok = pmu_ok;
    report.acr.pmu_cpuctl_after = pmu_cpuctl;
    if !pmu_ok && report.acr.stage_err == AcrStageError::None {
        report.acr.stage_err = AcrStageError::PmuTeardownUnverified;
    }
    if let Ok((obs_end, wpr1_bounds_end, raw_wpr1_end)) = read_wpr_observations(io, capacity) {
        report.acr.wpr1_after_unload = raw_wpr1_end;
        report.acr.wpr1_released_after_unload = wpr1_bounds_end.is_none()
            && obs_end.regions[0].third == 0
            && obs_end.regions[0].fourth == 0;
        if !report.acr.wpr1_released_after_unload && report.acr.stage_err == AcrStageError::None {
            report.acr.stage_err = AcrStageError::Wpr1StillActive;
        }
    } else if report.acr.stage_err == AcrStageError::None {
        report.acr.stage_err = AcrStageError::RegisterFault;
    }
    let (pmc_ok, pmc_after) = sec2_disable_and_verify(io, boot0, fields);
    report.acr.sec2_pmc_after = pmc_after;
    report.acr.sec2_pmc_restored = pmc_ok;
    let win_ok = residency
        .retire_after_quiescence(claim, &mut PraminBus(io))
        .is_ok()
        && restore_bar0_window(io, saved_win);
    report.acr.window_restored = win_ok;
    if !gr_disabled_ok
        || !report.acr.unload_halted
        || report.acr.unload_mailbox0 != LINUX_FW_UNLOAD_MBOX0_OK
        || !report.acr.wpr1_released_after_unload
        || !report.acr.pmu_teardown_ok
        || !report.acr.sec2_pmc_restored
        || !report.acr.window_restored
    {
        report.acr.quarantined = !report.acr.unload_halted
            || report.acr.unload_mailbox0 != LINUX_FW_UNLOAD_MBOX0_OK
            || !report.acr.wpr1_released_after_unload
            || !report.acr.pmu_teardown_ok
            || !report.acr.sec2_pmc_restored
            || !report.acr.window_restored;
        report.quarantined = true;
        if report.acr.quarantined && report.acr.stage_err == AcrStageError::None {
            report.acr.stage_err = if !report.acr.pmu_teardown_ok {
                AcrStageError::PmuTeardownUnverified
            } else if !report.acr.sec2_pmc_restored {
                AcrStageError::Sec2ShutdownUnverified
            } else if !report.acr.window_restored {
                AcrStageError::WindowRestoreFailed
            } else {
                AcrStageError::Wpr1StillActive
            };
        }
        if report.fecs_err == FecsStageError::None {
            report.fecs_err = if !gr_disabled_ok {
                FecsStageError::GrDisableUnverified
            } else {
                FecsStageError::AcrUnloadOrTeardownFailed
            };
        }
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn run_acr_fecs_bootstrap_trial_into(
    io: &mut impl AcrIo,
    total_vram_bytes: u64,
    snap_after_scrub: ProtectionSnapshot,
    fw: &AcrFirmwareSet<'_>,
    gr_nonctx: &[u8],
    workspace: &mut AcrWorkspace,
    generation: NonZeroU64,
    report: &mut FecsTrialReport,
) {
    report.reset();
    if validate_nonctx(gr_nonctx).is_err() {
        report.fecs_err = FecsStageError::InvalidGrNonctx;
        return;
    }

    let mut residency = Residency::new();
    let Some((saved_win, boot0, capacity, placement, claim)) = reserve_and_preflight(
        io,
        total_vram_bytes,
        snap_after_scrub,
        generation,
        &mut residency,
        &mut report.acr,
    ) else {
        report.fecs_err = FecsStageError::AcrLoadFailed;
        return;
    };

    let internal_span_bytes = {
        let env = snap_after_scrub.protection_envelope(total_vram_bytes);
        let Ok((projection, _, _)) = MaxqAcrReservation::check_bounds(total_vram_bytes, &env, &[])
        else {
            report.acr.stage_err = AcrStageError::ReservationRefused;
            report.fecs_err = FecsStageError::AcrLoadFailed;
            return;
        };
        projection
            .internal()
            .end
            .saturating_sub(projection.internal().start)
    };

    let gr_ok = matches!(
        top_engine(io, TOP_GR),
        Ok(Some(e)) if e.base == GR_BASE && e.reset == GR_RESET_BIT
    );
    if !gr_ok {
        report.fecs_err = FecsStageError::NoGrEngine;
        report.acr.sec2_pmc_after = PMC_OFF;
        report.acr.sec2_pmc_restored = true;
        report.acr.window_restored = true;
        return;
    }

    let (load_entry_page, unload_entry_page, load_len, unload_len) =
        match prepare_acr_images(fw, placement, workspace) {
            Ok(v) => v,
            Err(e) => {
                report.acr.stage_err = e;
                report.acr.sec2_pmc_restored = true;
                report.acr.sec2_pmc_after = PMC_OFF;
                report.acr.window_restored = true;
                report.fecs_err = FecsStageError::AcrLoadFailed;
                return;
            }
        };

    if let Err(err) = residency.stage(
        &claim,
        Image::Load {
            shadow: &workspace.shadow,
            code: &workspace.code[..load_len],
        },
        &mut workspace.tables,
        &mut PraminBus(io),
    ) {
        let win_ok = residency
            .retire_after_quiescence(&claim, &mut PraminBus(io))
            .is_ok()
            && restore_bar0_window(io, saved_win);
        report.acr.window_restored = win_ok;
        report.acr.sec2_pmc_after = io.read32(0x200).unwrap_or(u32::MAX);
        report.acr.sec2_pmc_restored = report.acr.sec2_pmc_after == PMC_OFF;
        report.acr.stage_err = match err {
            super::gp10x_secure_transport::residency::Error::Transfer(
                super::gp10x_secure_transport::StageError::Mismatch { .. },
            ) => AcrStageError::StageLoadMismatch,
            _ => AcrStageError::StageLoadWindow,
        };
        report.fecs_err = FecsStageError::AcrLoadFailed;
        report.acr.quarantined = !win_ok;
        report.quarantined = !win_ok;
        return;
    }

    let acr_load_bl = match AcrFirmware::parse(fw.acr_load, fw.acr_bl) {
        Ok(a) => a.bootloader,
        Err(_) => {
            report.acr.stage_err = AcrStageError::FirmwareParse;
            report.fecs_err = FecsStageError::AcrLoadFailed;
            report.acr.window_restored = restore_bar0_window(io, saved_win);
            report.acr.quarantined = !report.acr.window_restored;
            report.quarantined = report.acr.quarantined;
            return;
        }
    };
    let acr_unload_parsed = match AcrFirmware::parse(fw.acr_unload, fw.acr_unload_bl) {
        Ok(a) => a,
        Err(_) => {
            report.acr.stage_err = AcrStageError::FirmwareParse;
            report.fecs_err = FecsStageError::AcrLoadFailed;
            report.acr.window_restored = restore_bar0_window(io, saved_win);
            report.acr.quarantined = !report.acr.window_restored;
            report.quarantined = report.acr.quarantined;
            return;
        }
    };

    let mut fields = ResetFields::default();
    fecs_load_and_verify_wpr1(
        io,
        boot0,
        capacity,
        placement,
        &mut fields,
        acr_load_bl,
        load_entry_page,
        &workspace.load_desc,
        report,
    );

    let mut queues: Option<Queues> = None;
    let acr_load_ok =
        report.acr.load_halted && report.acr.load_mailbox0 == 0 && report.acr.wpr1_verified;
    if acr_load_ok {
        let phase_res = (|| -> Result<(), FecsStageError> {
            enable_gr(io, report)?;
            init_gr_nonctx(io, gr_nonctx, report)?;
            let q = sec2_ls_and_bootstrap(io, report)?;
            queues = Some(q);
            start_fecs_and_discover(io, internal_span_bytes, report)
        })();
        if let Err(e) = phase_res {
            report.fecs_err = e;
        }
    } else {
        report.fecs_err = FecsStageError::AcrLoadFailed;
    }

    fecs_teardown_and_unload(
        io,
        boot0,
        saved_win,
        capacity,
        placement,
        &mut residency,
        &claim,
        &mut fields,
        queues.as_ref(),
        &acr_unload_parsed,
        unload_entry_page,
        unload_len,
        workspace,
        report,
    );
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::super::gp10x_secure_transport::REGION;
    use super::*;
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::process::Command;
    use std::vec::Vec;

    const EMEM_BASE: u32 = 0x100_0000;
    const PMU_BASE: u32 = 0x10_a000;

    struct FecsSim {
        now_ns: u64,
        pmc: u32,
        bar0_window: u32,
        vpr_sel: u32,
        wpr_sel: u32,
        wpr_attr: [u32; 2],
        wpr1: [u32; 2],
        wpr2: [u32; 2],
        sec2_cpuctl: u32,
        sec2_mbox0: u32,
        sec2_mbox1: u32,
        sec2_dmactl: u32,
        sec2_bind_state: u32,
        sec2_runs: u32,
        sec2_emem: [u8; 256],
        sec2_emem_pos: usize,
        sec2_cmd_head: u32,
        sec2_msg_head: u32,
        sec2_msg_tail: u32,
        sec2_ls_started: bool,
        sec2_ls_unload_seen: bool,
        sec2_bootstrapped: u8,
        pmu_cpuctl: u32,
        pmu_mbox0: u32,
        pmu_mbox1: u32,
        pmu_dmactl: u32,
        pmu_bind_state: u32,
        pmu_reset_reg: u32,
        pmu_runs: u32,
        gr_missing: bool,
        gr_status_stuck: bool,
        gr_disable_stuck: bool,
        sec2_initmsg_empty: bool,
        fecs_bootstrap_err: u32,
        fecs_cpuctl: u32,
        gpccs_cpuctl: u32,
        fecs_mbox0: u32,
        fecs_method_data: u32,
        fecs_ready_word: u32,
        fecs_ready_timeout: bool,
        fecs_discover_timeout: bool,
        fecs_ctx_bytes: u32,
        fecs_started: bool,
        fecs_method_writes: Vec<(u32, u32)>,
        unload_mbox0: u32,
        keep_wpr1_after_unload: bool,
        stick_win_restore: bool,
        vram: BTreeMap<u64, u32>,
        writes: u32,
    }

    impl FecsSim {
        fn new() -> Self {
            let mut emem = [0u8; 256];
            let init = &mut emem[0x80..0xa0];
            init[..8].copy_from_slice(&[1, 32, 0, 0, 0, 2, 0, 0]);
            init[8..16].copy_from_slice(&[0, 0, 0, 1, 0x80, 0, 0, 0]);
            init[16..24].copy_from_slice(&[0x80, 0, 0, 1, 0x80, 0, 0, 1]);
            Self {
                now_ns: 0,
                pmc: PMC_OFF,
                bar0_window: 0x42,
                vpr_sel: 3,
                wpr_sel: 0,
                wpr_attr: [0x0800_0000, 0x0800_0001],
                wpr1: [0x1fff_fe02, 0x0000_0003],
                wpr2: [0x1fff_fe04, 0x0000_0005],
                sec2_cpuctl: 0x10,
                sec2_mbox0: 0,
                sec2_mbox1: 0,
                sec2_dmactl: 0,
                sec2_bind_state: 0,
                sec2_runs: 0,
                sec2_emem: emem,
                sec2_emem_pos: 0,
                sec2_cmd_head: EMEM_BASE,
                sec2_msg_head: EMEM_BASE + 0xa0,
                sec2_msg_tail: EMEM_BASE + 0x80,
                sec2_ls_started: false,
                sec2_ls_unload_seen: false,
                sec2_bootstrapped: 0,
                pmu_cpuctl: 0x20,
                pmu_mbox0: 0,
                pmu_mbox1: 0,
                pmu_dmactl: 0,
                pmu_bind_state: 0,
                pmu_reset_reg: 0,
                pmu_runs: 0,
                gr_missing: false,
                gr_status_stuck: false,
                gr_disable_stuck: false,
                sec2_initmsg_empty: false,
                fecs_bootstrap_err: 0,
                fecs_cpuctl: 0x40,
                gpccs_cpuctl: 0x40,
                fecs_mbox0: 0,
                fecs_method_data: 0,
                fecs_ready_word: 1,
                fecs_ready_timeout: false,
                fecs_discover_timeout: false,
                fecs_ctx_bytes: 0x18_0000,
                fecs_started: false,
                fecs_method_writes: Vec::new(),
                unload_mbox0: LINUX_FW_UNLOAD_MBOX0_OK,
                keep_wpr1_after_unload: false,
                stick_win_restore: false,
                vram: BTreeMap::new(),
                writes: 0,
            }
        }

        fn snap_after_scrub() -> ProtectionSnapshot {
            ProtectionSnapshot {
                vpr_start_word: 0x001d_3000,
                vpr_end_word: 0x01ef_f001,
                vpr_info: 0x0000_002a,
                wpr1: [0x1fff_fe02, 0x0000_0003],
                wpr2: [0x1fff_fe04, 0x0000_0005],
                fwsec_scratch: Some([0x0000_1e00, 0x6860_01d3]),
            }
        }
    }

    fn sim_reg_allowed(offset: u32, write: bool) -> bool {
        // Mirror kernel/gp104_window.rs scrub_reg_allowed + fecs_reg_allowed.
        let scrub_base = (!write && (offset == 0 || (0x2_2700..0x2_2800).contains(&offset)))
            || matches!(offset, 0x200 | 0x10_0cd0 | 0x10_0cd4);
        scrub_base || fecs_reg_allowed(offset, write)
    }

    impl RegisterIo for FecsSim {
        fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
            assert!(
                sim_reg_allowed(offset, false),
                "disallowed read at {offset:#x}"
            );
            Ok(match offset {
                0 => 0x1340_00a1,
                0x200 => self.pmc,
                0x1700 => self.bar0_window,
                0x7_0000 => 0,
                0x10_0c80 => 0x0001_8000,
                // PTOP GR (dev 0, base 0x400000, bit 12) + SEC2 (dev 0xd, base 0x87000, bit 14)
                0x2_2700 => {
                    if self.gr_missing {
                        0
                    } else {
                        0x8006_183e
                    }
                }
                0x2_2704 => {
                    if self.gr_missing {
                        0
                    } else {
                        0x8000_0003
                    }
                }
                0x2_2708 => {
                    if self.gr_missing {
                        0
                    } else {
                        0x0040_0005
                    }
                }
                0x2_270c => 0x8c67_9c3e,
                0x2_2710 => 0x8000_0037,
                0x2_2714 => 0x0008_7095,
                0x10_0cd0 => match self.vpr_sel {
                    0 => 0x001d_3000,
                    1 => 0x01ef_f001,
                    _ => 0x0000_002a,
                },
                0x10_0cd4 => match self.wpr_sel {
                    0 => self.wpr_attr[0],
                    1 => self.wpr_attr[1],
                    2 => self.wpr1[0],
                    3 => self.wpr1[1],
                    4 => self.wpr2[0],
                    5 => self.wpr2[1],
                    _ => self.wpr_sel,
                },
                0x70_0000..=0x7f_fffc => {
                    let phys = (u64::from(self.bar0_window & 0x00ff_ffff) << 16)
                        + u64::from(offset - 0x70_0000);
                    *self.vram.get(&phys).unwrap_or(&0)
                }
                // GR topology: 4 GPCs, 5 TPCs/GPC (20 total), 2 PPCs/GPC (masks 0x7, 0x18), 8 ROPs
                0x40_060c => {
                    if self.gr_status_stuck {
                        1
                    } else {
                        0
                    }
                }
                0x40_9604 => 4,
                0x12_006c => 8,
                0x50_2608 | 0x50_a608 | 0x51_2608 | 0x51_a608 => 5,
                0x50_0c30 | 0x50_8c30 | 0x51_0c30 | 0x51_8c30 => 0x7,
                0x50_0c34 | 0x50_8c34 | 0x51_0c34 | 0x51_8c34 => 0x18,
                // FECS & GPCCS
                o if o == FECS_BASE + 0x100 => self.fecs_cpuctl,
                o if o == GPCCS_BASE + 0x100 => self.gpccs_cpuctl,
                0x40_9800 => self.fecs_mbox0,
                // SEC2
                o if o == SEC2_BASE + 0x108 => 0x2042_0100,
                o if o == SEC2_BASE + 0x12c => 0x30,
                o if o == SEC2_BASE + 0x10c => self.sec2_dmactl,
                o if o == SEC2_BASE + 0x008 => 8,
                o if o == SEC2_BASE + 0x0dc => self.sec2_bind_state,
                o if o == SEC2_BASE + 0x100 => self.sec2_cpuctl,
                o if o == SEC2_BASE + 0x040 => self.sec2_mbox0,
                o if o == SEC2_BASE + 0x044 => self.sec2_mbox1,
                o if o == SEC2_BASE + 0xa00 || o == SEC2_BASE + 0xa04 => self.sec2_cmd_head,
                o if o == SEC2_BASE + 0xa30 => {
                    if self.sec2_initmsg_empty {
                        self.sec2_msg_tail
                    } else {
                        self.sec2_msg_head
                    }
                }
                o if o == SEC2_BASE + 0xa34 => self.sec2_msg_tail,
                o if o == SEC2_BASE + 0xac4 => {
                    let v = u32::from_le_bytes(
                        self.sec2_emem[self.sec2_emem_pos..self.sec2_emem_pos + 4]
                            .try_into()
                            .unwrap(),
                    );
                    self.sec2_emem_pos = (self.sec2_emem_pos + 4).min(self.sec2_emem.len() - 4);
                    v
                }
                // PMU
                o if o == PMU_BASE + 0xc08 => 0,
                o if o == PMU_BASE + 0x108 => 0x400e_0100,
                o if o == PMU_BASE + 0x10c => self.pmu_dmactl,
                o if o == PMU_BASE + 0x100 => self.pmu_cpuctl,
                o if o == PMU_BASE + 0x040 => self.pmu_mbox0,
                o if o == PMU_BASE + 0x044 => self.pmu_mbox1,
                o if o == PMU_BASE + 0x3c0 => self.pmu_reset_reg,
                o if o == PMU_BASE + 0x0dc => self.pmu_bind_state,
                _ => 0,
            })
        }

        fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
            assert!(
                sim_reg_allowed(offset, true),
                "disallowed write at {offset:#x}={value:#x}"
            );
            self.writes += 1;
            match offset {
                0x200 => {
                    if self.gr_disable_stuck
                        && (self.pmc & GR_RESET_BIT) != 0
                        && (value & GR_RESET_BIT) == 0
                    {
                        self.pmc = value | GR_RESET_BIT;
                    } else {
                        self.pmc = value;
                    }
                }
                0x1700 => {
                    if !(self.stick_win_restore && value == 0x42) {
                        self.bar0_window = value;
                    }
                }
                0x10_0cd0 => self.vpr_sel = value & 3,
                0x10_0cd4 => self.wpr_sel = value & 0xf,
                0x70_0000..=0x7f_fffc => {
                    let phys = (u64::from(self.bar0_window & 0x00ff_ffff) << 16)
                        + u64::from(offset - 0x70_0000);
                    self.vram.insert(phys, value);
                }
                o if o == SEC2_BASE + 0x0a4 && value & 8 != 0 => self.sec2_bind_state = 5 << 12,
                o if o == SEC2_BASE + 0x058 && value & 2 != 0 => self.sec2_bind_state = 0,
                o if o == SEC2_BASE + 0x100 && value == 2 => {
                    self.sec2_runs += 1;
                    if self.sec2_runs == 1 {
                        // HS ACR load
                        self.sec2_cpuctl = 0x50; // halted + secure mode ready for LS start
                        self.sec2_mbox0 = 0;
                        let lo = (0x1_fee8_0000u64 >> 12) as u32;
                        let hi = ((0x1_fee8_0000u64 + REGION - 1 - 0x1_ffff) >> 12) as u32;
                        self.wpr_attr = [0x0000_0000, 0x0000_00c1];
                        self.wpr1 = [(lo << 4) | 2, (hi << 4) | 3];
                        self.wpr2 = [0x1fff_fe04, 0x0000_0005];
                    } else {
                        self.sec2_ls_started = true;
                        self.sec2_cpuctl = 0x40;
                    }
                }
                o if o == SEC2_BASE + 0x130 && value == 2 => {
                    self.sec2_ls_started = true;
                    self.sec2_cpuctl = 0x40;
                }
                o if o == SEC2_BASE + 0xa34 => self.sec2_msg_tail = value,
                o if o == SEC2_BASE + 0xac0 => {
                    self.sec2_emem_pos = (value & 0xffff) as usize;
                }
                o if o == SEC2_BASE + 0xac4 => {
                    self.sec2_emem[self.sec2_emem_pos..self.sec2_emem_pos + 4]
                        .copy_from_slice(&value.to_le_bytes());
                    self.sec2_emem_pos = (self.sec2_emem_pos + 4).min(self.sec2_emem.len() - 4);
                }
                o if o == SEC2_BASE + 0xa00 => {
                    let start = (self.sec2_cmd_head - EMEM_BASE) as usize;
                    if value == self.sec2_cmd_head + 16 {
                        let id = 2 + self.sec2_bootstrapped;
                        let err = if self.sec2_bootstrapped == 0 {
                            self.fecs_bootstrap_err
                        } else {
                            0
                        };
                        let msg = (self.sec2_msg_head - EMEM_BASE) as usize;
                        self.sec2_emem[msg..msg + 16].copy_from_slice(&[
                            8,
                            16,
                            0,
                            self.sec2_bootstrapped,
                            0,
                            0,
                            0,
                            0,
                            err as u8,
                            (err >> 8) as u8,
                            (err >> 16) as u8,
                            (err >> 24) as u8,
                            id,
                            0,
                            0,
                            0,
                        ]);
                        self.sec2_bootstrapped += 1;
                        self.sec2_msg_head += 16;
                    } else if value == self.sec2_cmd_head + 4
                        && self.sec2_emem[start..start + 4] == [6, 4, 3, 2]
                    {
                        self.sec2_ls_unload_seen = true;
                        self.sec2_cpuctl = 0x50; // halted
                    }
                    self.sec2_cmd_head = value;
                }
                0x40_9800 => self.fecs_mbox0 = value,
                0x40_9500 => {
                    self.fecs_method_data = value;
                    self.fecs_method_writes.push((0x40_9500, value));
                }
                0x40_9504 => {
                    self.fecs_method_writes.push((0x40_9504, value));
                    if value == FECS_METHOD_DISCOVER_IMAGE_SIZE
                        && self.fecs_started
                        && self.fecs_method_data == 0
                        && !self.fecs_discover_timeout
                    {
                        self.fecs_mbox0 = self.fecs_ctx_bytes;
                    }
                }
                o if o == GPCCS_BASE + 0x130 && value == 2 => {
                    self.gpccs_cpuctl = 0x00;
                }
                o if o == FECS_BASE + 0x130 && value == 2 => {
                    self.fecs_started = true;
                    self.fecs_cpuctl = 0x00;
                    if !self.fecs_ready_timeout {
                        self.fecs_mbox0 = self.fecs_ready_word;
                    }
                }
                o if o == PMU_BASE + 0x3c0 => {
                    self.pmu_reset_reg = value;
                    if value & 1 == 0 {
                        self.pmu_dmactl = 0;
                        self.pmu_cpuctl = 0x00;
                    }
                }
                o if o == PMU_BASE + 0x040 => self.pmu_mbox0 = value,
                o if o == PMU_BASE + 0x480 && value & (1 << 30) != 0 => {
                    self.pmu_bind_state = 5 << 12;
                }
                o if o == PMU_BASE + 0x058 && value & 2 != 0 => self.pmu_bind_state = 0,
                o if o == PMU_BASE + 0x100 && value == 2 => {
                    self.pmu_runs += 1;
                    self.pmu_cpuctl = 0x10;
                    self.pmu_mbox0 = self.unload_mbox0;
                    self.pmu_mbox1 = 0;
                    if self.unload_mbox0 == LINUX_FW_UNLOAD_MBOX0_OK && !self.keep_wpr1_after_unload
                    {
                        self.wpr_attr = [0x0800_0000, 0x0800_0001];
                        self.wpr1 = [0x00ff_fe02, 0x0000_0003];
                    }
                }
                _ => {}
            }
            Ok(())
        }
    }

    impl AcrIo for FecsSim {
        fn delay_us(&mut self, microseconds: u32) {
            self.now_ns += u64::from(microseconds) * 1000;
        }
        fn sleep_ms(&mut self, milliseconds: u32) {
            self.now_ns += u64::from(milliseconds) * 1_000_000;
        }
        fn monotonic_ns(&mut self) -> u64 {
            self.now_ns
        }
    }

    fn load_host_fw(rel: &str) -> Option<Vec<u8>> {
        let p = Path::new("/usr/lib/firmware").join(rel);
        if !p.is_file() {
            return None;
        }
        let real = std::fs::canonicalize(p).ok()?;
        let out = Command::new("zstd")
            .args(["-qdc", "--"])
            .arg(real)
            .output()
            .ok()?;
        out.status.success().then_some(out.stdout)
    }

    struct HostPack {
        fecs_bl: Vec<u8>,
        fecs_inst: Vec<u8>,
        fecs_data: Vec<u8>,
        fecs_sig: Vec<u8>,
        gpccs_bl: Vec<u8>,
        gpccs_inst: Vec<u8>,
        gpccs_data: Vec<u8>,
        gpccs_sig: Vec<u8>,
        sec2_desc: Vec<u8>,
        sec2_image: Vec<u8>,
        sec2_sig: Vec<u8>,
        acr_bl: Vec<u8>,
        acr_load: Vec<u8>,
        acr_unload: Vec<u8>,
        acr_unload_bl: Vec<u8>,
        gr_nonctx: Vec<u8>,
    }

    impl HostPack {
        fn load() -> Option<Self> {
            Some(Self {
                fecs_bl: load_host_fw("nvidia/gp104/gr/fecs_bl.bin.zst")?,
                fecs_inst: load_host_fw("nvidia/gp104/gr/fecs_inst.bin.zst")?,
                fecs_data: load_host_fw("nvidia/gp104/gr/fecs_data.bin.zst")?,
                fecs_sig: load_host_fw("nvidia/gp104/gr/fecs_sig.bin.zst")?,
                gpccs_bl: load_host_fw("nvidia/gp104/gr/gpccs_bl.bin.zst")?,
                gpccs_inst: load_host_fw("nvidia/gp104/gr/gpccs_inst.bin.zst")?,
                gpccs_data: load_host_fw("nvidia/gp104/gr/gpccs_data.bin.zst")?,
                gpccs_sig: load_host_fw("nvidia/gp104/gr/gpccs_sig.bin.zst")?,
                sec2_desc: load_host_fw("nvidia/gp104/sec2/desc-1.bin.zst")?,
                sec2_image: load_host_fw("nvidia/gp104/sec2/image-1.bin.zst")?,
                sec2_sig: load_host_fw("nvidia/gp104/sec2/sig-1.bin.zst")?,
                acr_bl: load_host_fw("nvidia/gp104/acr/bl.bin.zst")?,
                acr_load: load_host_fw("nvidia/gp104/acr/ucode_load.bin.zst")?,
                acr_unload: load_host_fw("nvidia/gp104/acr/ucode_unload.bin.zst")?,
                acr_unload_bl: load_host_fw("nvidia/gp104/acr/unload_bl.bin.zst")?,
                gr_nonctx: load_host_fw("nvidia/gp104/gr/sw_nonctx.bin.zst")?,
            })
        }

        fn as_set(&self) -> AcrFirmwareSet<'_> {
            AcrFirmwareSet {
                fecs_bl: &self.fecs_bl,
                fecs_inst: &self.fecs_inst,
                fecs_data: &self.fecs_data,
                fecs_sig: &self.fecs_sig,
                gpccs_bl: &self.gpccs_bl,
                gpccs_inst: &self.gpccs_inst,
                gpccs_data: &self.gpccs_data,
                gpccs_sig: &self.gpccs_sig,
                sec2_desc: &self.sec2_desc,
                sec2_image: &self.sec2_image,
                sec2_sig: &self.sec2_sig,
                acr_bl: &self.acr_bl,
                acr_load: &self.acr_load,
                acr_unload: &self.acr_unload,
                acr_unload_bl: &self.acr_unload_bl,
            }
        }
    }

    #[test]
    fn fecs_allowlist_security_policy() {
        // Allowed: SEC2 EMEM/CMDQ/MSGQ, GR/FECS/GPCCS, per-GPC, read-only HUB/LTC mirrors.
        for reg in [0x8_7a00, 0x8_7a04, 0x8_7a30, 0x8_7a34, 0x8_7ac0, 0x8_7ac4] {
            assert!(fecs_reg_allowed(reg, false));
            assert!(fecs_reg_allowed(reg, true));
        }
        assert_eq!(FECS_METHOD_DATA, 0x40_9500);
        assert_eq!(FECS_METHOD_PUSH, 0x40_9504);
        assert_eq!(FECS_MAILBOX0, 0x40_9800);
        assert_eq!(FECS_METHOD_DATA, crate::gpu::gr_golden::FECS_METHOD_DATA);
        assert_eq!(FECS_METHOD_PUSH, crate::gpu::gr_golden::FECS_METHOD_PUSH);
        assert_eq!(FECS_MAILBOX0, crate::gpu::gr_golden::FECS_MAILBOX0);
        for reg in [
            0x40_0500, 0x40_9500, 0x40_9504, 0x40_9800, 0x41_a100, 0x50_2608, 0x52_fffc,
        ] {
            assert!(fecs_reg_allowed(reg, false));
            assert!(fecs_reg_allowed(reg, true));
        }
        for reg in [
            0x10_0800, 0x10_0804, 0x10_0cc4, 0x10_0cc8, 0x10_0ccc, 0x12_006c,
        ] {
            assert!(fecs_reg_allowed(reg, false));
            assert!(!fecs_reg_allowed(reg, true));
        }
        // Forbidden: clocks, MCLK/FBPA, therm/fan, display/PDISP, voltages/PMGR,
        // FIFO runlist submit, legacy PMU bind, unaligned offsets.
        for reg in [
            0x13_7000, 0x10_f000, 0x2_0000, 0x61_0000, 0x69_0000, 0x00_e000, 0x00_2630, 0x10_a200,
            0x10_a20c, 0x40_9801, 0x53_0000,
        ] {
            assert!(!fecs_reg_allowed(reg, false), "read allowed {reg:#x}");
            assert!(!fecs_reg_allowed(reg, true), "write allowed {reg:#x}");
        }
    }

    #[test]
    fn fecs_bootstrap_pass_and_failure_teardown_matrices() {
        let Some(pack) = HostPack::load() else {
            return;
        };
        let fw = pack.as_set();
        let mut ws = std::boxed::Box::new(AcrWorkspace::zeroed());
        let generation = NonZeroU64::new(1).unwrap();

        // 1. Full PASS with real 16 linux-firmware files.
        let mut sim = FecsSim::new();
        let r = run_acr_fecs_bootstrap_trial(
            &mut sim,
            8 << 30,
            FecsSim::snap_after_scrub(),
            &fw,
            &pack.gr_nonctx,
            &mut ws,
            generation,
        );
        assert_eq!(r.fecs_err, FecsStageError::None);
        assert_eq!(r.errno(), 0);
        assert!(!r.quarantined);
        assert_eq!(r.flags, FLAGS_ALL_OK);
        assert_eq!(r.gr_gpcs, 4);
        assert_eq!(r.gr_tpc_total, 20);
        assert_eq!(r.gr_rops, 8);
        assert_eq!(r.gr_nonctx_rows, 312);
        assert_eq!(r.fecs_ready_word, 1);
        assert_eq!(r.fecs_context_bytes, 0x18_0000);
        assert_eq!(
            sim.fecs_method_writes.as_slice(),
            &[(0x40_9500, 0), (0x40_9504, FECS_METHOD_DISCOVER_IMAGE_SIZE)]
        );
        assert_eq!(r.pmc_after_gr_disable, PMC_OFF | SEC2_RESET_BIT);
        assert!(sim.sec2_ls_started && sim.sec2_ls_unload_seen);
        assert_eq!(sim.pmc, PMC_OFF);
        assert_eq!(sim.bar0_window, 0x42);
        assert!(r.acr.unload_halted);
        assert_eq!(r.acr.unload_mailbox0, LINUX_FW_UNLOAD_MBOX0_OK);
        assert!(r.acr.wpr1_released_after_unload);
        assert!(r.acr.pmu_teardown_ok);
        assert!(r.acr.sec2_pmc_restored);
        assert!(r.acr.window_restored);
        assert!(!r.grants_vram_ownership());
        assert!(!r.grants_runlist_ownership());
        assert!(!r.golden_context_built());
        assert!(!r.runtime_activated());
        assert!(!r.hardware_auth_verified());

        // 2. Pre-write validation rejections.
        let mut bad_nonctx = [0u8; 8];
        bad_nonctx[..4].copy_from_slice(&0x13_7000u32.to_le_bytes());
        let mut sim = FecsSim::new();
        let r = run_acr_fecs_bootstrap_trial(
            &mut sim,
            8 << 30,
            FecsSim::snap_after_scrub(),
            &fw,
            &bad_nonctx,
            &mut ws,
            generation,
        );
        assert_eq!(r.fecs_err, FecsStageError::InvalidGrNonctx);
        assert_eq!(sim.writes, 0);

        let mut sim = FecsSim::new();
        sim.gr_missing = true;
        let r = run_acr_fecs_bootstrap_trial(
            &mut sim,
            8 << 30,
            FecsSim::snap_after_scrub(),
            &fw,
            &pack.gr_nonctx,
            &mut ws,
            generation,
        );
        assert_eq!(r.fecs_err, FecsStageError::NoGrEngine);
        assert_eq!(sim.writes, 0);

        // Real Max-Q silicon context size `0xeb100` (256B-aligned, rounded to `0xec000`) passes.
        let mut sim = FecsSim::new();
        sim.fecs_ctx_bytes = 0xeb100;
        let r = run_acr_fecs_bootstrap_trial(
            &mut sim,
            8 << 30,
            FecsSim::snap_after_scrub(),
            &fw,
            &pack.gr_nonctx,
            &mut ws,
            generation,
        );
        assert_eq!(r.fecs_err, FecsStageError::None);
        assert_eq!(r.errno(), 0);
        assert_eq!(r.fecs_context_bytes, 0xeb100);
        assert_eq!(r.flags, FLAGS_ALL_OK);
        assert!(!r.quarantined);
        assert_eq!(sim.pmc, PMC_OFF);

        // 3. Failure matrix with clean reverse teardown (NO quarantine).
        let cases: [(&str, fn(&mut FecsSim), FecsStageError); 7] = [
            (
                "gr_idle_timeout",
                |s| s.gr_status_stuck = true,
                FecsStageError::GrIdleTimeout,
            ),
            (
                "initmsg_timeout",
                |s| s.sec2_initmsg_empty = true,
                FecsStageError::Sec2InitMsgTimeout,
            ),
            (
                "fecs_bootstrap_rejected",
                |s| s.fecs_bootstrap_err = 5,
                FecsStageError::Sec2BootstrapFecsFailed,
            ),
            (
                "fecs_ready_timeout",
                |s| s.fecs_ready_timeout = true,
                FecsStageError::FecsReadyTimeout,
            ),
            (
                "fecs_ready_unexpected",
                |s| s.fecs_ready_word = 2,
                FecsStageError::FecsReadyUnexpected,
            ),
            (
                "fecs_ctx_invalid",
                |s| s.fecs_ctx_bytes = 0x100,
                FecsStageError::FecsDiscoverInvalid,
            ),
            (
                "fecs_ctx_unaligned_256b",
                |s| s.fecs_ctx_bytes = 0xeb104,
                FecsStageError::FecsDiscoverInvalid,
            ),
        ];
        for (name, mutate, expected_err) in cases {
            let mut sim = FecsSim::new();
            mutate(&mut sim);
            let r = run_acr_fecs_bootstrap_trial(
                &mut sim,
                8 << 30,
                FecsSim::snap_after_scrub(),
                &fw,
                &pack.gr_nonctx,
                &mut ws,
                generation,
            );
            assert_eq!(r.fecs_err, expected_err, "case {name}");
            assert!(
                !r.quarantined,
                "case {name} must not quarantine on clean teardown"
            );
            assert_eq!(sim.pmc, PMC_OFF, "case {name} PMC");
            assert!(r.acr.wpr1_released_after_unload, "case {name} WPR1");
            assert!(r.acr.window_restored, "case {name} window");
        }

        // Exact run-9oeg2DEV replay: FECS_READY=1, discover timeout (-110, stage 16),
        // flags=0x77f, clean reverse teardown and PMU ACR unload (0x1d), zero quarantine.
        let mut sim = FecsSim::new();
        sim.fecs_discover_timeout = true;
        let r = run_acr_fecs_bootstrap_trial(
            &mut sim,
            8 << 30,
            FecsSim::snap_after_scrub(),
            &fw,
            &pack.gr_nonctx,
            &mut ws,
            generation,
        );
        assert_eq!(r.fecs_err, FecsStageError::FecsDiscoverTimeout);
        assert_eq!(r.errno(), -110);
        assert_eq!(r.flags, FLAGS_ALL_OK & !FLAG_FECS_CTX_SIZE_OK);
        assert_eq!(r.flags, 0x77f);
        assert_eq!(r.fecs_ready_word, 1);
        assert_eq!(r.fecs_context_bytes, 0);
        assert!(!r.quarantined);
        assert_eq!(r.pmc_after_gr_disable, PMC_OFF | SEC2_RESET_BIT);
        assert_eq!(r.acr.unload_mailbox0, LINUX_FW_UNLOAD_MBOX0_OK);
        assert!(r.acr.wpr1_released_after_unload);
        assert_eq!(sim.pmc, PMC_OFF);
        assert_eq!(
            sim.fecs_method_writes.as_slice(),
            &[(0x40_9500, 0), (0x40_9504, FECS_METHOD_DISCOVER_IMAGE_SIZE)]
        );

        // 4. Strict quarantine matrix (MUST latch quarantined == true and errno == -116).
        let q_cases: [(&str, fn(&mut FecsSim)); 4] = [
            ("gr_disable_stuck", |s| s.gr_disable_stuck = true),
            ("pmu_unload_bad_mbox", |s| s.unload_mbox0 = 0xfe),
            ("wpr1_still_active", |s| s.keep_wpr1_after_unload = true),
            ("window_restore_stuck", |s| s.stick_win_restore = true),
        ];
        for (name, mutate) in q_cases {
            let mut sim = FecsSim::new();
            mutate(&mut sim);
            let r = run_acr_fecs_bootstrap_trial(
                &mut sim,
                8 << 30,
                FecsSim::snap_after_scrub(),
                &fw,
                &pack.gr_nonctx,
                &mut ws,
                generation,
            );
            assert!(r.quarantined, "case {name} must quarantine");
            assert_eq!(r.errno(), -116, "case {name} errno");
        }
    }
}
