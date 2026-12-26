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
//!    submit method `0x10` (`DISCOVER_IMAGE_SIZE`) and bound the aligned image
//!    size by the boot reservation budget. No RM user heap is created here.
//! 6. Unconditional reverse teardown: disable GR (`PMC_ENABLE &= !0x1000`), send
//!    `NV_SEC2_UNIT_UNLOAD` and wait for SEC2 LS halt, disable SEC2, run `linux-firmware`
//!    PMU ACR unload (`0x10a000`, `boot_mbox0 == 0x1d`), verify PMU teardown, verify WPR1
//!    released (`BORNES_INVERSEES`, mask 0), confirm `PMC_ENABLE == PMC_OFF`, retire
//!    residency, and restore `BAR0_WINDOW`.
//!
//! Safety boundaries:
//! - Never touches clocks, MCLK, Boost, voltages, fans, memory timings, or display/PDISP.
//! - Only the Golden variants build a scratch context. None activates runtime,
//!   grants VRAM/runlist ownership or proves cryptographic authentication.
//! - Any unverified GR disable, PMU unload (`mbox0 != 0x1d`), still-active WPR1,
//!   PMU/SEC2 teardown, or `BAR0_WINDOW` restore latches strict quarantine (`-116`).

use core::num::NonZeroU64;

use nv_rs_abi::NvStatus;

use super::gp104_acr::{AcrFirmware, GraphicsFalcon};
use super::gp104_acr_lifecycle::{
    acr_reg_allowed, flush_fb_and_invalidate_tlb_root, flush_fb_only, pmu_disable_and_verify,
    prepare_acr_images, read_wpr_observations, reserve_and_preflight, restore_bar0_window,
    run_pmu_hs_unload_once, run_sec2_hs_once, sec2_disable_and_verify, AcrFirmwareSet, AcrIo,
    AcrStageError, AcrTrialReport, AcrUnloadProtocol, AcrWorkspace, MaxqAcrReservation, PraminBus,
    LINUX_FW_UNLOAD_MBOX0_OK, PMC_OFF, SEC2_RESET_BIT, SEC2_TIMEOUT_NS,
};
use super::gp104_sec2::{self, Queues, SEC2_BASE};
use super::gp106_sec2_control::ResetFields;
use super::gp10x_secure_transport::residency::Residency;
use super::gp10x_secure_transport::{verify_wpr_readback, Image};
use super::gp10x_vpr_scrub::{top_engine, ProtectionSnapshot};
use super::gr_golden::{self, is_pri_error, GlobalCtxBuffers, GoldenRegions, PascalTopology};
use super::registers::RegisterIo;

pub mod retained;

#[path = "gp104_golden_image.rs"]
mod golden_image;
pub use golden_image::{
    run_acr_golden_context_with_image, run_acr_golden_context_with_residency, GoldenBorrowError,
    GoldenImage, GoldenObservation,
};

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
const BAR0_WINDOW_REG: u32 = 0x1700;
const PRAMIN_BASE: u32 = 0x70_0000;
pub(super) const GOLDEN_BUNDLE_BYTES: u32 = 0x3000;
pub(super) const GOLDEN_PAGEPOOL_BYTES: u32 = 0x2_0000;
pub(super) const GOLDEN_CTX_VA: u64 = 0x1_0000_0000;
pub(super) const GOLDEN_BUNDLE_VA: u64 = 0x1_0020_0000;
pub(super) const GOLDEN_PAGEPOOL_VA: u64 = 0x1_0021_0000;
pub(super) const GOLDEN_ATTRIB_VA: u64 = 0x1_0040_0000;
pub const GOLDEN_MAX_CTX_ALLOC: u64 = 0x20_0000;
pub(super) const GOLDEN_MAX_ATTRIB_ALLOC: u64 = 0x80_0000;
pub const GOLDEN_MIN_NONZERO_DWORDS: u32 = 64;
pub(super) const CONTEXT_ALIGNMENT: u32 = 0x100;
const GOLDEN_LOW_VRAM_GUARD: u64 = 32 << 20;

/// Bit flags recorded in `GoldenTrialReport::flags`.
pub const GOLDEN_FLAG_FW_VALIDATED: u32 = 1 << 0;
pub const GOLDEN_FLAG_SCRATCH_PLACED: u32 = 1 << 1;
pub const GOLDEN_FLAG_V2_MAPPED_TLB: u32 = 1 << 2;
pub const GOLDEN_FLAG_CREATE_OK: u32 = 1 << 3;
pub const GOLDEN_FLAG_READBACK_OK: u32 = 1 << 4;
pub const GOLDEN_FLAG_SCRUBBED: u32 = 1 << 5;
pub const GOLDEN_FLAG_UNLOAD_FAILED: u32 = 1 << 6;
pub const GOLDEN_FLAGS_ALL_OK: u32 = (1 << 6) - 1;

/// Firmware slices required for bounded Pascal GR golden context creation.
#[derive(Clone, Copy)]
pub struct GoldenFirmwareSet<'a> {
    pub sw_ctx: &'a [u8],
    pub sw_bundle_init: &'a [u8],
    pub sw_method_init: &'a [u8],
}

/// Deterministic error codes emitted in `0x4c470e61`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum GoldenStageError {
    None = 0,
    InvalidGoldenFw = 1,
    ScratchPlacementFailed = 2,
    PraminSetupFailed = 3,
    TlbInvalidateFailed = 4,
    CreateGoldenFailed = 5,
    ReadbackTooSparse = 6,
    ScrubFailed = 7,
}

impl GoldenStageError {
    pub const fn errno(self) -> i32 {
        match self {
            Self::None => 0,
            Self::InvalidGoldenFw => -22,
            Self::ScratchPlacementFailed => -12,
            Self::PraminSetupFailed | Self::CreateGoldenFailed | Self::ReadbackTooSparse => -5,
            Self::TlbInvalidateFailed => -110,
            Self::ScrubFailed => -116,
        }
    }
}

/// Compact operational verdict of the bounded Phase 5 GR golden context trial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GoldenTrialReport {
    pub fecs: FecsTrialReport,
    pub golden_err: GoldenStageError,
    pub outcome_step: u32,
    pub outcome_status: u32,
    pub outcome_mb0: u32,
    pub outcome_gr_status: u32,
    /// Validated CUR_CTX after the first FECS save, before the next bind.
    /// A valid instance is not guaranteed to survive this save.
    pub post_save_current: Option<u32>,
    pub ctx_phys: u64,
    pub attrib_bytes: u32,
    pub nonzero_dwords: u32,
    pub checksum: u32,
    pub flags: u32,
}

impl GoldenTrialReport {
    pub const fn empty() -> Self {
        Self {
            fecs: FecsTrialReport::empty(),
            golden_err: GoldenStageError::None,
            outcome_step: 0,
            outcome_status: 0,
            outcome_mb0: 0,
            outcome_gr_status: 0,
            post_save_current: None,
            ctx_phys: 0,
            attrib_bytes: 0,
            nonzero_dwords: 0,
            checksum: 0,
            flags: 0,
        }
    }

    pub fn reset(&mut self) {
        self.fecs.reset();
        self.golden_err = GoldenStageError::None;
        self.outcome_step = 0;
        self.outcome_status = 0;
        self.outcome_mb0 = 0;
        self.outcome_gr_status = 0;
        self.post_save_current = None;
        self.ctx_phys = 0;
        self.attrib_bytes = 0;
        self.nonzero_dwords = 0;
        self.checksum = 0;
        self.flags = 0;
    }

    pub const fn golden_errno(&self) -> i32 {
        if self.fecs.quarantined {
            -116
        } else if self.golden_err as u32 != 0 {
            self.golden_err.errno()
        } else {
            self.fecs.errno()
        }
    }

    pub const fn errno(&self) -> i32 {
        self.golden_errno()
    }

    pub const fn golden_context_built(&self) -> bool {
        !self.fecs.quarantined
            && matches!(self.fecs.fecs_err, FecsStageError::None)
            && matches!(self.golden_err, GoldenStageError::None)
            && self.outcome_step == 7
            && self.outcome_status == 0
            && (self.flags & GOLDEN_FLAGS_ALL_OK) == GOLDEN_FLAGS_ALL_OK
            && (self.flags & GOLDEN_FLAG_UNLOAD_FAILED) == 0
            && self.nonzero_dwords >= GOLDEN_MIN_NONZERO_DWORDS
    }

    pub const fn grants_vram_ownership(&self) -> bool {
        false
    }

    pub const fn grants_runlist_ownership(&self) -> bool {
        false
    }

    pub const fn runtime_activated(&self) -> bool {
        false
    }

    pub const fn hardware_auth_verified(&self) -> bool {
        false
    }
}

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
) -> Result<Topology, FecsStageError> {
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
        Ok(topo)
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
        || !ctx_bytes.is_multiple_of(CONTEXT_ALIGNMENT)
        || u64::from(ctx_bytes).div_ceil(0x1000).saturating_mul(0x1000) > internal_span_bytes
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
fn stop_graphics(
    io: &mut impl AcrIo,
    boot0: u32,
    fields: &mut ResetFields,
    queues: Option<&Queues>,
    report: &mut FecsTrialReport,
) -> (bool, bool, u32) {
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
    (gr_disabled_ok, pre_unload_off, pre_unload_pmc)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn unload_staged(
    io: &mut impl AcrIo,
    boot0: u32,
    capacity: crate::mmu::gp10x_vram::Gp10xCapacity,
    placement: super::gp10x_secure_transport::Placement,
    fields: &mut ResetFields,
    bootloader: &[u8],
    unload_entry_page: u32,
    descriptor: &[u8; 0x4c],
    report: &mut FecsTrialReport,
) -> ([u32; 2], Option<u32>) {
    if let Err(e) = run_pmu_hs_unload_once(
        io,
        boot0,
        placement,
        bootloader,
        unload_entry_page,
        descriptor,
        &mut report.acr,
    ) {
        if report.acr.stage_err == AcrStageError::None {
            report.acr.stage_err = e;
        }
    }
    // Only the final disable follows the unload mailbox. Earlier resets
    // during launch cannot supply the scheduler's return evidence.
    let (pmu_ok, controls) = pmu_disable_and_verify(io);
    report.acr.pmu_teardown_ok = pmu_ok;
    report.acr.pmu_cpuctl_after = controls[0];
    if !pmu_ok && report.acr.stage_err == AcrStageError::None {
        report.acr.stage_err = AcrStageError::PmuTeardownUnverified;
    }
    let mut wpr_echo = None;
    if let Ok((obs_end, wpr1_bounds_end, first)) = read_wpr_observations(io, capacity) {
        wpr_echo = Some(first);
        report.acr.wpr1_after_unload = [obs_end.raw_reads[0], obs_end.raw_reads[1]];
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
    (controls, wpr_echo)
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
    claim: &super::gp10x_secure_transport::residency::BootClaim,
    fields: &mut ResetFields,
    queues: Option<&Queues>,
    acr_unload_fw: &AcrFirmware<'_>,
    unload_entry_page: u32,
    unload_len: usize,
    workspace: &mut AcrWorkspace,
    report: &mut FecsTrialReport,
) {
    let (gr_disabled_ok, pre_unload_off, pre_unload_pmc) =
        stop_graphics(io, boot0, fields, queues, report);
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
    let _ = unload_staged(
        io,
        boot0,
        capacity,
        placement,
        fields,
        acr_unload_fw.bootloader,
        unload_entry_page,
        &workspace.unload_desc,
        report,
    );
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

    let internal_span_bytes = MaxqAcrReservation::BOOT_BYTES;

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
    let mut last_topo: Option<Topology> = None;
    let acr_load_ok =
        report.acr.load_halted && report.acr.load_mailbox0 == 0 && report.acr.wpr1_verified;
    if acr_load_ok {
        let phase_res = (|| -> Result<(), FecsStageError> {
            enable_gr(io, report)?;
            let topo = init_gr_nonctx(io, gr_nonctx, report)?;
            last_topo = Some(topo);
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
    let _ = last_topo;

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

fn validate_golden_fw(golden: &GoldenFirmwareSet<'_>) -> Result<(), GoldenStageError> {
    let (ctx_rows, ctx_rem) = golden.sw_ctx.as_chunks::<12>();
    if ctx_rows.is_empty() || ctx_rows.len() > 4096 || !ctx_rem.is_empty() {
        return Err(GoldenStageError::InvalidGoldenFw);
    }
    for row in ctx_rows {
        let addr = u32::from_le_bytes([row[0], row[1], row[2], row[3]]);
        let idx = u32::from_le_bytes([row[4], row[5], row[6], row[7]]);
        if !(0x40_0000..0x42_0000).contains(&addr) || (addr & 3) != 0 || idx != 0 {
            return Err(GoldenStageError::InvalidGoldenFw);
        }
    }
    let (bnd_rows, bnd_rem) = golden.sw_bundle_init.as_chunks::<8>();
    if bnd_rows.is_empty() || bnd_rows.len() > 4096 || !bnd_rem.is_empty() {
        return Err(GoldenStageError::InvalidGoldenFw);
    }
    for row in bnd_rows {
        let addr = u32::from_le_bytes([row[0], row[1], row[2], row[3]]);
        if addr >= 0x2_0000 {
            return Err(GoldenStageError::InvalidGoldenFw);
        }
    }
    let (mth_rows, mth_rem) = golden.sw_method_init.as_chunks::<8>();
    if mth_rows.is_empty() || mth_rows.len() > 4096 || !mth_rem.is_empty() {
        return Err(GoldenStageError::InvalidGoldenFw);
    }
    for row in mth_rows {
        let addr = u32::from_le_bytes([row[0], row[1], row[2], row[3]]);
        if (addr & 0xf000_0000) != 0 || !matches!(addr as u16, 0x902d | 0xc197 | 0xc1c0) {
            return Err(GoldenStageError::InvalidGoldenFw);
        }
    }
    Ok(())
}

impl Topology {
    #[inline(never)]
    fn pascal_topology(&self) -> Result<(PascalTopology, [u8; 32], u32), GoldenStageError> {
        let mut p = PascalTopology {
            ppc_tpc_counts: [[0; 3]; 6],
            ppc_tpc_masks: [[0; 3]; 6],
            ppc_masks: [0; 6],
            max_tpc_per_ppc: 0,
            min_tpc_per_ppc: 0,
            gpc_max: GR_GPC_NR as u8,
            tpc_max: GR_TPC_NR as u8,
        };
        let mut gpc_tpc_counts = [0u8; 32];
        for (gpc, &count) in self.tpcs[..self.gpcs as usize].iter().enumerate() {
            gpc_tpc_counts[gpc] = count;
            for ppc in 0..GR_PPC_NR {
                let mask = self.ppc_masks[gpc][ppc];
                if mask == 0 {
                    continue;
                }
                let n = mask.count_ones() as u8;
                p.ppc_masks[gpc] |= 1u8 << ppc;
                p.ppc_tpc_masks[gpc][ppc] = mask;
                p.ppc_tpc_counts[gpc][ppc] = n;
                if p.min_tpc_per_ppc == 0 || n < p.min_tpc_per_ppc {
                    p.min_tpc_per_ppc = n;
                }
                if n > p.max_tpc_per_ppc {
                    p.max_tpc_per_ppc = n;
                }
            }
        }
        if p.min_tpc_per_ppc == 0 || p.max_tpc_per_ppc == 0 {
            return Err(GoldenStageError::ScratchPlacementFailed);
        }
        let size = 0xc00u32
            .checked_mul(u32::from(self.tpc_total))
            .and_then(|a| {
                u32::from(self.gpcs)
                    .checked_mul(0xba8 * 3 * u32::from(p.max_tpc_per_ppc))
                    .and_then(|b| a.checked_add(b))
            })
            .and_then(|s| s.checked_mul(32))
            .map(|b| b.next_multiple_of(128))
            .ok_or(GoldenStageError::ScratchPlacementFailed)?;
        Ok((p, gpc_tpc_counts, size))
    }
}

#[derive(Clone, Copy)]
struct GoldenScratchLayout {
    ctx_phys: u64,
    ctx_alloc: u64,
    bundle_phys: u64,
    pagepool_phys: u64,
    attrib_phys: u64,
    attrib_alloc: u64,
    attrib_bytes_raw: u32,
    inst_phys: u64,
    pde3: u64,
    pde2: u64,
    pde1: u64,
    pde0: u64,
    pte_ctx: u64,
    pte_cb: u64,
    pte_attrib: [u64; 4],
    pte_attrib_count: usize,
}

fn golden_regions<'a>(
    golden: GoldenFirmwareSet<'a>,
    topo: &Topology,
    gpc_tpc_counts: [u8; 32],
) -> GoldenRegions<'a> {
    GoldenRegions {
        sw_bundle_init: golden.sw_bundle_init,
        sw_ctx_load: golden.sw_ctx,
        sw_method_init: golden.sw_method_init,
        sw_veid_bundle_init: &[],
        gpc_tpc_counts,
        gpc_count: topo.gpcs,
        tpc_count: topo.tpc_total,
    }
}

impl GoldenScratchLayout {
    fn global_cbs(&self) -> GlobalCtxBuffers {
        GlobalCtxBuffers {
            bundle_cb_va: GOLDEN_BUNDLE_VA,
            bundle_cb_size: GOLDEN_BUNDLE_BYTES,
            pagepool_va: GOLDEN_PAGEPOOL_VA,
            attrib_cb_va: GOLDEN_ATTRIB_VA,
            attrib_cb_size: self.attrib_bytes_raw,
        }
    }

    fn place(
        total_vram_bytes: u64,
        snap_after_scrub: ProtectionSnapshot,
        acr_shadow: u64,
        ctx_bytes: u32,
        attrib_bytes_raw: u32,
    ) -> Result<Self, GoldenStageError> {
        let env = snap_after_scrub.protection_envelope(total_vram_bytes);
        let mut floor = GOLDEN_LOW_VRAM_GUARD;
        if let Some(c) = env.ca8 {
            floor = floor.max(c.end.saturating_add(1));
        }
        if let Some((_, prot_end)) = env.conservative_protected_range {
            floor = floor.max(prot_end);
        }
        Self::place_below(
            floor,
            acr_shadow & !0xfff,
            ctx_bytes,
            attrib_bytes_raw,
            None,
        )
    }

    // Only the transient trial packs MAIN and the global buffers below
    // the tables. RM has already allocated MAIN and has a descending heap.
    fn place_below(
        floor: u64,
        ceiling: u64,
        ctx_bytes: u32,
        attrib_bytes_raw: u32,
        resident: Option<(crate::mmu::vram::Range, &super::gp104_compute::Buffers)>,
    ) -> Result<Self, GoldenStageError> {
        if ceiling <= floor {
            return Err(GoldenStageError::ScratchPlacementFailed);
        }
        let ctx_alloc = u64::from(ctx_bytes).div_ceil(0x1000) * 0x1000;
        let attrib_alloc = u64::from(attrib_bytes_raw).div_ceil(0x1000) * 0x1000;
        if ctx_alloc == 0
            || ctx_alloc > GOLDEN_MAX_CTX_ALLOC
            || attrib_alloc == 0
            || attrib_alloc > GOLDEN_MAX_ATTRIB_ALLOC
        {
            return Err(GoldenStageError::ScratchPlacementFailed);
        }
        let pte_attrib_count = (attrib_alloc.div_ceil(0x20_0000)) as usize;
        if pte_attrib_count == 0 || pte_attrib_count > 4 {
            return Err(GoldenStageError::ScratchPlacementFailed);
        }
        let mut cursor = ceiling;
        let mut take = |bytes: u64| -> Result<u64, GoldenStageError> {
            let next = cursor
                .checked_sub(bytes)
                .ok_or(GoldenStageError::ScratchPlacementFailed)?;
            if next < floor {
                return Err(GoldenStageError::ScratchPlacementFailed);
            }
            cursor = next;
            Ok(next)
        };
        let mut pte_attrib = [0u64; 4];
        for slot in pte_attrib.iter_mut().take(pte_attrib_count) {
            *slot = take(0x1000)?;
        }
        let pte_cb = take(0x1000)?;
        let pte_ctx = take(0x1000)?;
        let pde0 = take(0x2000)?;
        let pde1 = take(0x1000)?;
        let pde2 = take(0x1000)?;
        let pde3 = take(0x1000)?;
        let inst_phys = take(0x1000)?;
        let (attrib_phys, pagepool_phys, bundle_phys, ctx_phys) =
            if let Some((main, buffers)) = resident {
                let [(_, bundle), (_, pool), (_, attrib)] = buffers.globals;
                if main.end.checked_sub(main.start) != Some(ctx_alloc)
                    || bundle.end != main.start
                    || pool.end != bundle.start
                    || attrib.end != pool.start
                    || attrib.end.checked_sub(attrib.start) != Some(attrib_alloc)
                    || pool.end.checked_sub(pool.start) != Some(u64::from(GOLDEN_PAGEPOOL_BYTES))
                    || bundle.end.checked_sub(bundle.start) != Some(u64::from(GOLDEN_BUNDLE_BYTES))
                    || buffers.methods.end != attrib.start
                    || buffers.group.1.end != buffers.methods.start
                    || ceiling != buffers.group.1.start
                {
                    return Err(GoldenStageError::ScratchPlacementFailed);
                }
                (attrib.start, pool.start, bundle.start, main.start)
            } else {
                (
                    take(attrib_alloc)?,
                    take(u64::from(GOLDEN_PAGEPOOL_BYTES))?,
                    take(u64::from(GOLDEN_BUNDLE_BYTES))?,
                    take(ctx_alloc)?,
                )
            };
        Ok(Self {
            ctx_phys,
            ctx_alloc,
            bundle_phys,
            pagepool_phys,
            attrib_phys,
            attrib_alloc,
            attrib_bytes_raw,
            inst_phys,
            pde3,
            pde2,
            pde1,
            pde0,
            pte_ctx,
            pte_cb,
            pte_attrib,
            pte_attrib_count,
        })
    }
}

struct PraminCursor<'a, I> {
    io: &'a mut I,
    win: u32,
}

impl<'a, I: AcrIo> PraminCursor<'a, I> {
    fn new(io: &'a mut I) -> Self {
        Self { io, win: u32::MAX }
    }

    fn select(&mut self, phys: u64) -> Result<u32, GoldenStageError> {
        let win = (phys >> 16) as u32;
        if win != self.win {
            self.io
                .write32(BAR0_WINDOW_REG, win)
                .map_err(|_| GoldenStageError::PraminSetupFailed)?;
            self.win = win;
        }
        Ok(PRAMIN_BASE + (phys & 0xffff) as u32)
    }

    fn write32(&mut self, phys: u64, value: u32) -> Result<(), GoldenStageError> {
        let reg = self.select(phys)?;
        self.io
            .write32(reg, value)
            .map_err(|_| GoldenStageError::PraminSetupFailed)
    }

    fn write64(&mut self, phys: u64, value: u64) -> Result<(), GoldenStageError> {
        self.write32(phys, value as u32)?;
        self.write32(phys + 4, (value >> 32) as u32)
    }

    fn read32(&mut self, phys: u64) -> Result<u32, GoldenStageError> {
        let reg = self.select(phys)?;
        self.io
            .read32(reg)
            .map_err(|_| GoldenStageError::PraminSetupFailed)
    }

    fn zero_range(&mut self, phys: u64, bytes: u64) -> Result<(), GoldenStageError> {
        let mut off = 0u64;
        while off < bytes {
            self.write32(phys + off, 0)?;
            off += 4;
        }
        Ok(())
    }
}

#[inline(never)]
fn golden_setup_v2_and_instance(
    io: &mut impl AcrIo,
    layout: &GoldenScratchLayout,
) -> Result<(), GoldenStageError> {
    let mut pr = PraminCursor::new(io);
    pr.zero_range(layout.ctx_phys, layout.ctx_alloc)?;
    pr.write32(layout.ctx_phys + 0x1c, 1)?;
    pr.zero_range(layout.bundle_phys, u64::from(GOLDEN_BUNDLE_BYTES))?;
    pr.zero_range(layout.pagepool_phys, u64::from(GOLDEN_PAGEPOOL_BYTES))?;
    pr.zero_range(layout.inst_phys, 0x1000)?;
    pr.zero_range(layout.pde3, 0x1000)?;
    pr.zero_range(layout.pde2, 0x1000)?;
    pr.zero_range(layout.pde1, 0x1000)?;
    pr.zero_range(layout.pde0, 0x2000)?;
    pr.zero_range(layout.pte_ctx, 0x1000)?;
    pr.zero_range(layout.pte_cb, 0x1000)?;
    for &pte in &layout.pte_attrib[..layout.pte_attrib_count] {
        pr.zero_range(pte, 0x1000)?;
    }

    golden_v2_entries(layout, |addr, value| pr.write64(addr, value))?;
    pr.write32(layout.inst_phys + 0xac, 0x3_0000)?;
    Ok(())
}

// Keep the readback verifier and the scratch table writer on the same
// physical pages, including every 2 MiB transition in the attribute CB.
fn golden_v2_entries<E>(
    layout: &GoldenScratchLayout,
    mut entry: impl FnMut(u64, u64) -> Result<(), E>,
) -> Result<(), E> {
    let pde3_idx = (GOLDEN_CTX_VA >> 47) & 0x3;
    let pde2_idx = (GOLDEN_CTX_VA >> 38) & 0x1ff;
    let pde1_idx = (GOLDEN_CTX_VA >> 29) & 0x1ff;
    entry(layout.pde3 + pde3_idx * 8, ((layout.pde2 >> 12) << 8) | 2)?;
    entry(layout.pde2 + pde2_idx * 8, ((layout.pde1 >> 12) << 8) | 2)?;
    entry(layout.pde1 + pde1_idx * 8, ((layout.pde0 >> 12) << 8) | 2)?;

    // PDE0 slot 0: ctx_vram at GOLDEN_CTX_VA.
    entry(layout.pde0 + 8, ((layout.pte_ctx >> 12) << 8) | 2)?;
    let ctx_pages = layout.ctx_alloc / 0x1000;
    for i in 0..ctx_pages {
        let p = layout.ctx_phys + i * 0x1000;
        entry(layout.pte_ctx + i * 8, ((p >> 12) << 8) | 1)?;
    }

    // PDE0 slot 1: bundle (pte 0..3) and pagepool (pte 16..48) at 0x1_0020_0000 / 0x1_0021_0000.
    entry(layout.pde0 + 16 + 8, ((layout.pte_cb >> 12) << 8) | 2)?;
    for i in 0..(u64::from(GOLDEN_BUNDLE_BYTES) / 0x1000) {
        let p = layout.bundle_phys + i * 0x1000;
        entry(layout.pte_cb + i * 8, ((p >> 12) << 8) | 1)?;
    }
    let pp_start = (GOLDEN_PAGEPOOL_VA >> 12) & 0x1ff;
    for i in 0..(u64::from(GOLDEN_PAGEPOOL_BYTES) / 0x1000) {
        let p = layout.pagepool_phys + i * 0x1000;
        entry(layout.pte_cb + (pp_start + i) * 8, ((p >> 12) << 8) | 1)?;
    }

    // PDE0 slots 2..2+pte_attrib_count: attrib_cb at 0x1_0040_0000.
    let attrib_pages = layout.attrib_alloc / 0x1000;
    let mut mapped = 0u64;
    for (slot_idx, &pte) in layout.pte_attrib[..layout.pte_attrib_count]
        .iter()
        .enumerate()
    {
        let pde0_slot = 2 + slot_idx as u64;
        entry(layout.pde0 + pde0_slot * 16 + 8, ((pte >> 12) << 8) | 2)?;
        let chunk = (512u64).min(attrib_pages - mapped);
        for i in 0..chunk {
            let p = layout.attrib_phys + (mapped + i) * 0x1000;
            entry(pte + i * 8, ((p >> 12) << 8) | 1)?;
        }
        mapped += chunk;
    }

    // Pascal instance block, low word first. Keep Volta's +0x298/+0x2a0 zero.
    entry(layout.inst_phys + 0x200, layout.pde3 | 0xc00)?;
    entry(layout.inst_phys + 0x208, 0x0001_ffff_ffff_ffff)?;
    entry(layout.inst_phys + 0x210, GOLDEN_CTX_VA | 4)
}

struct GrGoldenIo<'a, I> {
    io: &'a mut I,
    guarded_inst: Option<u64>,
    failed: bool,
}

impl<I: AcrIo> gr_golden::Io for GrGoldenIo<'_, I> {
    fn read32(&mut self, offset: u32) -> u32 {
        let word = self.io.read32(offset).unwrap_or(u32::MAX);
        if let Some(inst) = self.guarded_inst {
            // In particular, never mask away the valid bit on a foreign
            // context in the ordinary FECS unload sequence.
            if is_pri_error(word)
                || (offset == gr_golden::GR_CUR_CTX
                    && !gr_golden::context_retired(word)
                    && !gr_golden::bound_video_instance(word, inst))
            {
                self.failed = true;
                return u32::MAX;
            }
        }
        word
    }

    fn write32(&mut self, offset: u32, value: u32) {
        if self.guarded_inst.is_none() || !self.failed {
            self.failed |= self.io.write32(offset, value).is_err();
        }
    }

    fn delay_us(&mut self, microseconds: u32) {
        self.io.delay_us(microseconds);
    }
}

pub(super) const MAIN_HASH_INIT: u32 = 0x811c_9dc5;

pub(super) fn main_hash_word(hash: u32, word: u32) -> u32 {
    (hash ^ word).wrapping_mul(0x0100_0193)
}

#[inline(never)]
fn golden_readback_ctx(
    io: &mut impl AcrIo,
    ctx_phys: u64,
    ctx_bytes: u32,
    mut visit: impl FnMut(usize, u32),
) -> Result<(u32, u32), GoldenStageError> {
    flush_fb_only(io).map_err(|_| GoldenStageError::PraminSetupFailed)?;
    let mut pr = PraminCursor::new(io);
    let mut nonzero = 0u32;
    let mut hash = MAIN_HASH_INIT;
    let words = ctx_bytes / 4;
    for i in 0..words {
        let w = pr.read32(ctx_phys + u64::from(i) * 4)?;
        visit(i as usize, w);
        if w != 0 {
            nonzero += 1;
        }
        hash = main_hash_word(hash, w);
    }
    Ok((nonzero, hash))
}

#[inline(never)]
fn golden_scrub_scratch(
    io: &mut impl AcrIo,
    layout: &GoldenScratchLayout,
) -> Result<(), GoldenStageError> {
    let mut pr = PraminCursor::new(io);
    pr.zero_range(layout.inst_phys, 0x1000)?;
    pr.zero_range(layout.pde3, 0x1000)?;
    pr.zero_range(layout.ctx_phys, 0x1000)?;
    flush_fb_only(io).map_err(|_| GoldenStageError::ScrubFailed)
}

fn quarantine_golden(report: &mut GoldenTrialReport) {
    // Neither idle nor a masked write proves the instance is retired.
    // Leave the scratch intact while the outer owner shuts GR down.
    report.flags |= GOLDEN_FLAG_UNLOAD_FAILED;
    report.fecs.quarantined = true;
    report.golden_err = GoldenStageError::CreateGoldenFailed;
}

fn gr_is_retired(io: &mut impl AcrIo) -> bool {
    gr_golden::context_retired(io.read32(gr_golden::GR_CUR_CTX).unwrap_or(u32::MAX))
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn golden_execute_phase<I: AcrIo, T>(
    io: &mut I,
    total_vram_bytes: u64,
    snap_after_scrub: ProtectionSnapshot,
    acr_shadow: u64,
    topo: &Topology,
    golden: &GoldenFirmwareSet<'_>,
    report: &mut GoldenTrialReport,
    reserve: impl FnOnce(&mut I, crate::mmu::vram::Range) -> Option<T>,
    mut observe: Option<
        impl FnMut(&mut T, &mut I, GoldenObservation) -> Result<(), GoldenBorrowError>,
    >,
    consume: impl FnOnce(&mut I, &GoldenScratchLayout, &GoldenTrialReport, T) -> bool,
) {
    let (pascal_topo, gpc_tpc_counts, attrib_bytes_raw) = match topo.pascal_topology() {
        Ok(v) => v,
        Err(e) => {
            report.golden_err = e;
            return;
        }
    };
    report.attrib_bytes = attrib_bytes_raw;
    let layout = match GoldenScratchLayout::place(
        total_vram_bytes,
        snap_after_scrub,
        acr_shadow,
        report.fecs.fecs_context_bytes,
        attrib_bytes_raw,
    ) {
        Ok(l) => l,
        Err(e) => {
            report.golden_err = e;
            return;
        }
    };
    let Some(mut ticket) = reserve(
        io,
        crate::mmu::vram::Range {
            start: layout.ctx_phys,
            end: acr_shadow,
        },
    ) else {
        // No scratch write has happened, so even a cleanup zero would be
        // outside the owner's grant. The caller still owes ACR teardown.
        report.golden_err = GoldenStageError::ScratchPlacementFailed;
        return;
    };
    report.ctx_phys = layout.ctx_phys;
    report.flags |= GOLDEN_FLAG_SCRATCH_PLACED;
    if observe.is_some() && !gr_is_retired(io) {
        quarantine_golden(report);
        return;
    }

    if let Err(e) = golden_setup_v2_and_instance(io, &layout) {
        report.golden_err = e;
        let _ = golden_scrub_scratch(io, &layout);
        return;
    }
    if flush_fb_and_invalidate_tlb_root(io, layout.pde3).is_err() {
        report.golden_err = GoldenStageError::TlbInvalidateFailed;
        let _ = golden_scrub_scratch(io, &layout);
        return;
    }
    report.flags |= GOLDEN_FLAG_V2_MAPPED_TLB;

    let bytes = report.fecs.fecs_context_bytes;
    if let Some(check) = &mut observe {
        let baseline = layout.sample_main(io, bytes, true);
        if baseline
            .and_then(|sample| check(&mut ticket, io, sample))
            .is_err()
            || layout.check_mappings(io).is_err()
            || !gr_is_retired(io)
        {
            quarantine_golden(report);
            return;
        }
    }

    let regions = golden_regions(*golden, topo, gpc_tpc_counts);
    let global_cbs = layout.global_cbs();
    let (out, failed) = {
        let mut gr_io = GrGoldenIo {
            io,
            guarded_inst: observe.is_some().then_some(layout.inst_phys),
            failed: false,
        };
        let out = gr_golden::create_golden_diag_gp10x_observed(
            &mut gr_io,
            layout.inst_phys,
            &regions,
            &pascal_topo,
            &global_cbs,
            |gr, point| match &mut observe {
                Some(check) => layout.observe_save(
                    gr,
                    bytes,
                    point,
                    &mut ticket,
                    check,
                    &mut report.post_save_current,
                ),
                None => NvStatus::OK,
            },
        );
        (out, gr_io.failed)
    };
    report.outcome_step = out.step;
    report.outcome_status = out.status.0;
    report.outcome_mb0 = out.fecs_mailbox0;
    report.outcome_gr_status = out.gr_status;
    if out.unload_failed {
        report.flags |= GOLDEN_FLAG_UNLOAD_FAILED;
    }
    if let Some(check) = &mut observe {
        let current = io.read32(gr_golden::GR_CUR_CTX).unwrap_or(u32::MAX);
        if out.unload_failed || failed || !gr_golden::context_retired(current) {
            quarantine_golden(report);
            return;
        }
        if out.status == NvStatus::OK
            && out.step == 7
            && (check(&mut ticket, io, GoldenObservation::Retired { current }).is_err()
                || !gr_is_retired(io))
        {
            quarantine_golden(report);
            return;
        }
    }
    if out.status == NvStatus::OK && out.step == 7 && !out.unload_failed {
        report.flags |= GOLDEN_FLAG_CREATE_OK;
        match golden_readback_ctx(
            io,
            layout.ctx_phys,
            report.fecs.fecs_context_bytes,
            |_, _| {},
        ) {
            Ok((nonzero, checksum)) => {
                report.nonzero_dwords = nonzero;
                report.checksum = checksum;
                if nonzero >= GOLDEN_MIN_NONZERO_DWORDS {
                    report.flags |= GOLDEN_FLAG_READBACK_OK;
                    let can_scrub = consume(io, &layout, report, ticket);
                    if observe.is_some() && (!can_scrub || !gr_is_retired(io)) {
                        quarantine_golden(report);
                        return;
                    }
                } else {
                    report.golden_err = GoldenStageError::ReadbackTooSparse;
                }
            }
            Err(e) => {
                report.golden_err = e;
            }
        }
    } else {
        report.golden_err = GoldenStageError::CreateGoldenFailed;
    }

    if golden_scrub_scratch(io, &layout).is_ok() {
        report.flags |= GOLDEN_FLAG_SCRUBBED;
    } else if report.golden_err == GoldenStageError::None {
        report.golden_err = GoldenStageError::ScrubFailed;
    }
}

/// Executes the bounded Phase 5 trial:
/// ACR load (SEC2 HS) -> GR non-context init -> SEC2 LS -> FECS/GPCCS bootstrap
/// -> `FECS_READY` + `FECS_CONTEXT_BYTES` (256B-aligned) -> V2 page tables + TLB
/// invalidate -> `gr_golden::create_golden_diag_gp10x` -> PRAMIN readback proof
/// -> scratch scrub -> unconditional reverse teardown + PMU ACR unload (`0x1d`).
///
/// Guarantees:
/// - Validates `gr_nonctx` and all 3 golden firmware images before any MMIO write.
/// - Places scratch strictly inside `[max(32 MiB, +ca8_end), placement.shadow)`.
/// - Never claims VRAM ownership, VRAM reuse, runlist ownership, runtime activation,
///   or cryptographic hardware authentication.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn run_acr_golden_context_trial_into(
    io: &mut impl AcrIo,
    total_vram_bytes: u64,
    snap_after_scrub: ProtectionSnapshot,
    fw: &AcrFirmwareSet<'_>,
    gr_nonctx: &[u8],
    golden: &GoldenFirmwareSet<'_>,
    workspace: &mut AcrWorkspace,
    generation: NonZeroU64,
    report: &mut GoldenTrialReport,
) {
    run_golden(
        io,
        total_vram_bytes,
        snap_after_scrub,
        fw,
        gr_nonctx,
        golden,
        workspace,
        generation,
        report,
        |_, _| Some(()),
        None::<golden_image::Observer<_, ()>>,
        |_, _, _, _| true,
    );
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_golden<I: AcrIo, T>(
    io: &mut I,
    total_vram_bytes: u64,
    snap_after_scrub: ProtectionSnapshot,
    fw: &AcrFirmwareSet<'_>,
    gr_nonctx: &[u8],
    golden: &GoldenFirmwareSet<'_>,
    workspace: &mut AcrWorkspace,
    generation: NonZeroU64,
    report: &mut GoldenTrialReport,
    reserve: impl FnOnce(&mut I, crate::mmu::vram::Range) -> Option<T>,
    observe: Option<impl FnMut(&mut T, &mut I, GoldenObservation) -> Result<(), GoldenBorrowError>>,
    consume: impl FnOnce(&mut I, &GoldenScratchLayout, &GoldenTrialReport, T) -> bool,
) {
    report.reset();
    if validate_nonctx(gr_nonctx).is_err() {
        report.fecs.fecs_err = FecsStageError::InvalidGrNonctx;
        return;
    }
    if let Err(e) = validate_golden_fw(golden) {
        report.golden_err = e;
        return;
    }
    report.flags |= GOLDEN_FLAG_FW_VALIDATED;

    let mut residency = Residency::new();
    let Some((saved_win, boot0, capacity, placement, claim)) = reserve_and_preflight(
        io,
        total_vram_bytes,
        snap_after_scrub,
        generation,
        &mut residency,
        &mut report.fecs.acr,
    ) else {
        report.fecs.fecs_err = FecsStageError::AcrLoadFailed;
        return;
    };

    let internal_span_bytes = MaxqAcrReservation::BOOT_BYTES;

    let gr_ok = matches!(
        top_engine(io, TOP_GR),
        Ok(Some(e)) if e.base == GR_BASE && e.reset == GR_RESET_BIT
    );
    if !gr_ok {
        report.fecs.fecs_err = FecsStageError::NoGrEngine;
        report.fecs.acr.sec2_pmc_after = PMC_OFF;
        report.fecs.acr.sec2_pmc_restored = true;
        report.fecs.acr.window_restored = true;
        return;
    }

    let (load_entry_page, unload_entry_page, load_len, unload_len) =
        match prepare_acr_images(fw, placement, workspace) {
            Ok(v) => v,
            Err(e) => {
                report.fecs.acr.stage_err = e;
                report.fecs.acr.sec2_pmc_restored = true;
                report.fecs.acr.sec2_pmc_after = PMC_OFF;
                report.fecs.acr.window_restored = true;
                report.fecs.fecs_err = FecsStageError::AcrLoadFailed;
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
        report.fecs.acr.window_restored = win_ok;
        report.fecs.acr.sec2_pmc_after = io.read32(0x200).unwrap_or(u32::MAX);
        report.fecs.acr.sec2_pmc_restored = report.fecs.acr.sec2_pmc_after == PMC_OFF;
        report.fecs.acr.stage_err = match err {
            super::gp10x_secure_transport::residency::Error::Transfer(
                super::gp10x_secure_transport::StageError::Mismatch { .. },
            ) => AcrStageError::StageLoadMismatch,
            _ => AcrStageError::StageLoadWindow,
        };
        report.fecs.fecs_err = FecsStageError::AcrLoadFailed;
        report.fecs.acr.quarantined = !win_ok;
        report.fecs.quarantined = !win_ok;
        return;
    }

    let acr_load_bl = match AcrFirmware::parse(fw.acr_load, fw.acr_bl) {
        Ok(a) => a.bootloader,
        Err(_) => {
            report.fecs.acr.stage_err = AcrStageError::FirmwareParse;
            report.fecs.fecs_err = FecsStageError::AcrLoadFailed;
            report.fecs.acr.window_restored = restore_bar0_window(io, saved_win);
            report.fecs.acr.quarantined = !report.fecs.acr.window_restored;
            report.fecs.quarantined = report.fecs.acr.quarantined;
            return;
        }
    };
    let acr_unload_parsed = match AcrFirmware::parse(fw.acr_unload, fw.acr_unload_bl) {
        Ok(a) => a,
        Err(_) => {
            report.fecs.acr.stage_err = AcrStageError::FirmwareParse;
            report.fecs.fecs_err = FecsStageError::AcrLoadFailed;
            report.fecs.acr.window_restored = restore_bar0_window(io, saved_win);
            report.fecs.acr.quarantined = !report.fecs.acr.window_restored;
            report.fecs.quarantined = report.fecs.acr.quarantined;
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
        &mut report.fecs,
    );

    let mut queues: Option<Queues> = None;
    let acr_load_ok = report.fecs.acr.load_halted
        && report.fecs.acr.load_mailbox0 == 0
        && report.fecs.acr.wpr1_verified;
    if acr_load_ok {
        let mut topo_opt: Option<Topology> = None;
        let phase_res = (|| -> Result<(), FecsStageError> {
            enable_gr(io, &mut report.fecs)?;
            let topo = init_gr_nonctx(io, gr_nonctx, &mut report.fecs)?;
            topo_opt = Some(topo);
            let q = sec2_ls_and_bootstrap(io, &mut report.fecs)?;
            queues = Some(q);
            start_fecs_and_discover(io, internal_span_bytes, &mut report.fecs)
        })();
        match phase_res {
            Ok(()) => {
                if let Some(topo) = topo_opt {
                    golden_execute_phase(
                        io,
                        total_vram_bytes,
                        snap_after_scrub,
                        placement.shadow,
                        &topo,
                        golden,
                        report,
                        reserve,
                        observe,
                        consume,
                    );
                }
            }
            Err(e) => {
                report.fecs.fecs_err = e;
            }
        }
    } else {
        report.fecs.fecs_err = FecsStageError::AcrLoadFailed;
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
        &mut report.fecs,
    );
}

#[cfg(test)]
#[path = "gp104_fecs_lifecycle"]
mod tests {
    #[path = "live_tests.rs"]
    mod live_tests;

    use crate::gpu::gp104_fixture::{simulated_fecs_words, snap_after_scrub};
    extern crate std;

    use super::super::gp10x_secure_transport::REGION;
    use super::*;
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::process::Command;
    use std::vec::Vec;

    const EMEM_BASE: u32 = 0x100_0000;
    const PMU_BASE: u32 = 0x10_a000;

    #[derive(Copy, Clone, PartialEq, Eq)]
    enum GoldenBehavior {
        Normal,
        MissingCurrent,
        SaveChangesMain,
        SwitchedAtSave,
        StuckValid,
    }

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
        sec2_debug: u32,
        pmu_debug: u32,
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
        pmu_after_unload: [u32; 2],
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
        gr_cur_ctx: u32,
        fecs_bind_inst: u64,
        golden_bind_fail: bool,
        golden_save_fail: bool,
        golden_sparse_readback: bool,
        golden_tlb_timeout: bool,
        golden_bind_seen: bool,
        golden_save_seen: bool,
        golden_unload_seen: bool,
        golden_last_saved_phys: u64,
        golden_behavior: GoldenBehavior,
        fb_flushes: u32,
        dirty_read: Option<u64>,
        corrupt_on_second_read: Option<u64>,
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
                sec2_debug: 0,
                pmu_debug: 0,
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
                pmu_after_unload: [0; 2],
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
                gr_cur_ctx: 0,
                fecs_bind_inst: 0,
                golden_bind_fail: false,
                golden_save_fail: false,
                golden_sparse_readback: false,
                golden_tlb_timeout: false,
                golden_bind_seen: false,
                golden_save_seen: false,
                golden_unload_seen: false,
                golden_last_saved_phys: 0,
                golden_behavior: GoldenBehavior::Normal,
                fb_flushes: 0,
                dirty_read: None,
                corrupt_on_second_read: None,
                unload_mbox0: LINUX_FW_UNLOAD_MBOX0_OK,
                keep_wpr1_after_unload: false,
                stick_win_restore: false,
                vram: BTreeMap::new(),
                writes: 0,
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
                sim_reg_allowed(offset, false) || offset == SEC2_BASE + 0x408,
                "disallowed read at {offset:#x}"
            );
            Ok(match offset {
                0 => 0x1340_00a1,
                0x200 => self.pmc,
                0x1700 => self.bar0_window,
                0x7_0000 => 0,
                0x10_0c80 => {
                    if self.golden_tlb_timeout
                        && self.fecs_started
                        && (self.pmc & GR_RESET_BIT) != 0
                    {
                        0
                    } else {
                        0x0001_8000
                    }
                }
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
                    let word = *self.vram.get(&phys).unwrap_or(&0);
                    if self.dirty_read == Some(phys) {
                        self.dirty_read = None;
                        return Ok(word ^ 1);
                    }
                    if self.corrupt_on_second_read == Some(phys) {
                        self.vram.insert(phys, word ^ 1);
                        self.corrupt_on_second_read = None;
                    }
                    word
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
                0x40_9b00 => self.gr_cur_ctx,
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
                o if o == SEC2_BASE + 0x408 => self.sec2_debug,
                o if o == PMU_BASE + 0xc08 => self.pmu_debug,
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
                0x7_0000 if value == 1 => self.fb_flushes += 1,
                0x40_9b00 => {
                    if self.golden_behavior != GoldenBehavior::StuckValid {
                        self.gr_cur_ctx = value;
                    }
                }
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
                0x40_9840 => self.fecs_mbox0 &= !value,
                0x40_9500 => {
                    self.fecs_method_data = value;
                    self.fecs_method_writes.push((0x40_9500, value));
                }
                0x40_9504 => {
                    self.fecs_method_writes.push((0x40_9504, value));
                    match value {
                        FECS_METHOD_DISCOVER_IMAGE_SIZE => {
                            if self.fecs_started
                                && self.fecs_method_data == 0
                                && !self.fecs_discover_timeout
                            {
                                self.fecs_mbox0 = self.fecs_ctx_bytes;
                            }
                        }
                        gr_golden::FECS_METHOD_BIND => {
                            self.golden_bind_seen = true;
                            if self.golden_bind_fail {
                                self.fecs_mbox0 = 0x21;
                            } else {
                                self.fecs_bind_inst =
                                    u64::from(self.fecs_method_data & 0x0fff_ffff) << 12;
                                if self.golden_behavior != GoldenBehavior::MissingCurrent {
                                    self.gr_cur_ctx = self.fecs_method_data;
                                }
                                self.fecs_mbox0 = 0x10;
                            }
                        }
                        gr_golden::FECS_METHOD_GOLDEN_SAVE => {
                            self.golden_save_seen = true;
                            if self.golden_save_fail {
                                self.fecs_mbox0 = 0x02;
                            } else {
                                // Walk Pascal V2 PDB -> PDE2 -> PDE1 -> PDE0 -> PTE4K for ctx VA.
                                let rd64 = |vram: &BTreeMap<u64, u32>, addr: u64| {
                                    u64::from(*vram.get(&addr).unwrap_or(&0))
                                        | (u64::from(*vram.get(&(addr + 4)).unwrap_or(&0)) << 32)
                                };
                                let inst = self.fecs_bind_inst;
                                let pde3 = rd64(&self.vram, inst + 0x200) & !0xfff;
                                let wfi_va = rd64(&self.vram, inst + 0x210) & !0xfff;
                                let pde2 =
                                    (rd64(&self.vram, pde3 + ((wfi_va >> 47) & 3) * 8) >> 8) << 12;
                                let pde1 = (rd64(&self.vram, pde2 + ((wfi_va >> 38) & 0x1ff) * 8)
                                    >> 8)
                                    << 12;
                                let pde0 = (rd64(&self.vram, pde1 + ((wfi_va >> 29) & 0x1ff) * 8)
                                    >> 8)
                                    << 12;
                                let pte4k =
                                    (rd64(&self.vram, pde0 + ((wfi_va >> 21) & 0xff) * 16 + 8)
                                        >> 8)
                                        << 12;
                                let ctx_phys = (rd64(&self.vram, pte4k) >> 8) << 12;
                                self.golden_last_saved_phys = ctx_phys;
                                self.vram.extend(simulated_fecs_words(
                                    ctx_phys,
                                    self.golden_sparse_readback,
                                ));
                                self.fecs_mbox0 = 0x01;
                            }
                        }
                        gr_golden::FECS_METHOD_SAVE => {
                            self.golden_unload_seen = true;
                            match self.golden_behavior {
                                GoldenBehavior::SaveChangesMain => {
                                    self.vram
                                        .insert(self.golden_last_saved_phys + 0x1000, 0x1234);
                                }
                                GoldenBehavior::SwitchedAtSave => self.gr_cur_ctx ^= 1,
                                _ => {}
                            }
                            self.fecs_mbox0 = 0x01;
                        }
                        _ => {}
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
                        [self.pmu_cpuctl, self.pmu_dmactl] = if self.pmu_runs == 0 {
                            [0; 2]
                        } else {
                            self.pmu_after_unload
                        };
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
        sw_ctx: Vec<u8>,
        sw_bundle_init: Vec<u8>,
        sw_method_init: Vec<u8>,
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
                sw_ctx: load_host_fw("nvidia/gp104/gr/sw_ctx.bin.zst")?,
                sw_bundle_init: load_host_fw("nvidia/gp104/gr/sw_bundle_init.bin.zst")?,
                sw_method_init: load_host_fw("nvidia/gp104/gr/sw_method_init.bin.zst")?,
            })
        }

        fn golden_set(&self) -> GoldenFirmwareSet<'_> {
            GoldenFirmwareSet {
                sw_ctx: &self.sw_ctx,
                sw_bundle_init: &self.sw_bundle_init,
                sw_method_init: &self.sw_method_init,
            }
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
    fn retained_modes_refuse_debug_pri_fault_and_changed_mode_without_reset() {
        for (sec2, pmu) in [(1 << 20, 0), (0, 1 << 20), (0xbad0_0000, 0), (0, u32::MAX)] {
            let mut sim = FecsSim::new();
            let mut owner = retained::Firmware::fresh();
            sim.sec2_debug = sec2;
            sim.pmu_debug = pmu;
            assert!(owner.production_pair(&mut sim).is_err());
            assert!(owner.discovery().is_err());
            assert_eq!(sim.writes, 0);
        }
        let mut sim = FecsSim::new();
        let mut owner = retained::Firmware::fresh();
        owner.production_pair(&mut sim).unwrap();
        sim.sec2_debug = 1 << 20;
        assert!(owner.publish(&mut sim, 0).is_err());
        assert_eq!(sim.writes, 0);
    }

    #[test]
    fn retained_linux_firmware_keeps_live_queues_until_explicit_stop() {
        use crate::{
            gpu::{
                gp104_vram_check::GP104_STAGE_BASE, gp10x_activation::Binding,
                legacy_hal::chip::ChipId,
            },
            mmu::{
                gp10x_geometry::{GeometryRequest, Gp10xGeometry, ReservationInventory},
                gp10x_reservations::CaptureId,
                gp10x_vram::Gp10xCapacity,
                vram::Range,
            },
            rmapi::gp10x_layout::Projection,
        };
        let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
        let guards = [
            Range {
                start: 0,
                end: GP104_STAGE_BASE - MaxqAcrReservation::BOOT_BYTES,
            },
            Range {
                start: GP104_STAGE_BASE,
                end: capacity.addressable_bytes(),
            },
        ];
        let geometry = Gp10xGeometry::plan(
            capacity,
            ReservationInventory {
                wpr: Some(&[]),
                vpr: Some(&[]),
                firmware: Some(&guards),
                display: Some(&[]),
                existing_allocations: Some(&[]),
                other: Some(&[]),
            },
            GeometryRequest {
                alignment: 0x1_0000,
                internal_bytes: MaxqAcrReservation::BOOT_BYTES - 0x1_0000,
                min_user_bytes: 0x1_0000,
            },
        )
        .unwrap();
        let heap = Projection::new(geometry).unwrap();
        let mut slot = Residency::new();
        let claim = slot.reserve(heap).unwrap();
        let (projection, _, _) = claim.graphics().gp104_bar1().unwrap();
        let binding = Binding {
            id: CaptureId {
                gpu_id: 0x100,
                generation: NonZeroU64::new(1).unwrap(),
            },
            projection,
        };
        let placement = claim.placement();
        assert_eq!(placement.shadow, 0x1_fee4_0000);

        for case in 0..11 {
            let mut sim = FecsSim::new();
            sim.fecs_ctx_bytes = 0xeb100;
            let mut owner = retained::Firmware::fresh();
            owner.preflight(binding).unwrap();
            owner.production_pair(&mut sim).unwrap();
            let status = owner.publish(&mut sim, placement.instance).unwrap();
            status.check(placement).unwrap();
            // The kernel owns ACR load and verification. Model its completed
            // SEC2 transaction and pass the simulated WPR readback through
            // the actual verifier. No hardware authentication is inferred.
            sim.write32(SEC2_BASE + 0x100, 2).unwrap();
            let (obs, _, _) = read_wpr_observations(&mut sim, capacity).unwrap();
            let verified = verify_wpr_readback(placement, capacity, obs).unwrap();
            assert!(owner.discovery().is_err());
            let mut input = binding;
            match case {
                1 => sim.fecs_ready_word = 2,
                2 => sim.fecs_ctx_bytes = 0x18_0000,
                3 => input.projection = claim.graphics(),
                4 => sim.unload_mbox0 = 0,
                5 => sim.keep_wpr1_after_unload = true,
                6 => sim.pmu_after_unload = [0x10, 1],
                7 => sim.pmu_after_unload = [0x12, 1],
                8 => sim.pmu_after_unload = [0x10, 7],
                9 => sim.pmu_after_unload = [0x10, 0xbad0_0001],
                10 => sim.pmu_after_unload = [u32::MAX, 1],
                _ => {}
            }
            let mut rows = [0; 8];
            rows[..4].copy_from_slice(&GPC_MMU_CONTROL.to_le_bytes());
            let result = owner.start(&mut sim, &claim, verified, input, &rows);
            if (1..=3).contains(&case) {
                assert!(result.is_err());
                assert!(owner.discovery().is_err());
                assert!(owner
                    .start(&mut sim, &claim, verified, binding, &rows)
                    .is_err());
                if case == 3 {
                    assert!(!sim.sec2_ls_started);
                }
                continue;
            }
            result.unwrap();
            assert_eq!(owner.live_attrib_bytes(), Some(0x52_7400));
            let d = owner.discovery().unwrap();
            assert_eq!(d.id(), binding.id);
            assert_eq!(d.allocations().projection(), projection);
            assert_eq!(d.allocations().main_context_word(), 0xeb100);
            let free = d.allocations().remaining();
            assert_eq!(free.end - free.start, 0x3d000);
            assert!(sim.sec2_ls_started && !sim.sec2_ls_unload_seen);
            assert_eq!(sim.pmc, PMC_OFF | SEC2_RESET_BIT | GR_RESET_BIT);
            assert_eq!(sim.pmu_runs, 0);
            owner.stop(&mut sim).unwrap();
            assert!(sim.sec2_ls_unload_seen && owner.discovery().is_err());
            assert_eq!(owner.live_attrib_bytes(), None);
            assert_eq!(sim.pmc, PMC_OFF);
            if case == 6 {
                sim.wpr_sel = 2;
            }
            let result = owner.unload(&mut sim, &claim, &[0; 512], 0xfd, &[0; 0x4c]);
            assert_eq!(result.is_ok(), matches!(case, 0 | 6), "case {case}");
            if let Ok(receipt) = result {
                assert_eq!(receipt.controls(), sim.pmu_after_unload);
                assert_eq!(
                    receipt.wpr_echo,
                    if case == 6 {
                        0x00ff_fe02
                    } else {
                        sim.wpr_attr[0]
                    }
                );
                assert_eq!(sim.wpr_sel, receipt.wpr_echo & 15);
                let boot = if case == 6 { [0x20, 0] } else { [0; 2] };
                assert_eq!(
                    receipt.expected(binding.id, [0x1fff_fe02, 3], boot),
                    Ok([0x00ff_fe02, 3])
                );
            }
            assert_eq!(sim.pmu_runs, 1);
            assert!(owner.stop(&mut sim).is_err());
            assert!(slot.occupied().is_some());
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
            snap_after_scrub(),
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
            snap_after_scrub(),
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
            snap_after_scrub(),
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
            snap_after_scrub(),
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
                snap_after_scrub(),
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
            snap_after_scrub(),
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
                snap_after_scrub(),
                &fw,
                &pack.gr_nonctx,
                &mut ws,
                generation,
            );
            assert!(r.quarantined, "case {name} must quarantine");
            assert_eq!(r.errno(), -116, "case {name} errno");
        }
    }

    #[test]
    fn golden_residency_checks_the_parked_scope_across_both_save_methods() {
        use GoldenBehavior::*;
        use GoldenObservation::*;
        let Some(pack) = HostPack::load() else {
            return;
        };
        let mut ws = std::boxed::Box::new(AcrWorkspace::zeroed());
        // Case, behavior, expected observations, expected success.
        for (case, behavior, count, ok) in [
            ("ok", Normal, 4, true),
            ("ordinary save updates MAIN", SaveChangesMain, 4, true),
            ("dirty baseline", Normal, 0, false),
            ("active before bind", Normal, 0, false),
            ("lost at baseline", Normal, 1, false),
            ("no valid instance", MissingCurrent, 1, false),
            ("wrong instance", Normal, 2, false),
            ("remapped globals", Normal, 2, false),
            ("lost while bound", Normal, 2, false),
            ("sparse", Normal, 2, false),
            ("lost after save", Normal, 3, false),
            ("PRI after save", Normal, 3, false),
            ("unretired", StuckValid, 3, false),
            ("switched at save", SwitchedAtSave, 3, false),
            ("lost after unload", Normal, 4, false),
            ("copy skipped", Normal, 4, false),
            ("unstable copy", Normal, 4, false),
            ("unstable and remapped", Normal, 4, false),
        ] {
            let mut sim = FecsSim::new();
            sim.fecs_ctx_bytes = 0x2100;
            sim.golden_behavior = behavior;
            sim.golden_sparse_readback = case == "sparse";
            let mut report = GoldenTrialReport::empty();
            let mut dst = std::vec![0xa5; sim.fecs_ctx_bytes as usize];
            let mut events = Vec::new();
            let mut copied = false;
            let result = run_acr_golden_context_with_residency(
                &mut sim,
                8 << 30,
                snap_after_scrub(),
                &pack.as_set(),
                &pack.gr_nonctx,
                &pack.golden_set(),
                &mut ws,
                NonZeroU64::MIN,
                &mut report,
                |io, span| {
                    if case == "dirty baseline" {
                        io.dirty_read = Some(span.start + 0x1000);
                    }
                    if case == "active before bind" {
                        io.gr_cur_ctx = 0x8000_0001;
                    }
                    Some((span, io.fb_flushes))
                },
                |(span, flushes), io, event| {
                    assert_eq!(io.pmc, PMC_OFF | SEC2_RESET_BIT | GR_RESET_BIT);
                    assert!(!io.sec2_ls_unload_seen);
                    assert!(io.fb_flushes > *flushes, "{case} {event:?}");
                    *flushes = io.fb_flushes;
                    let lost = match event {
                        Baseline { nonzero, .. } => {
                            assert_eq!((events.len(), nonzero), (0, 1));
                            assert!(!io.golden_bind_seen);
                            case == "lost at baseline"
                        }
                        Bound { current } => {
                            assert_eq!(events.len(), 1);
                            assert!(io.golden_bind_seen && !io.golden_save_seen);
                            assert_eq!(
                                current,
                                gr_golden::inst_block_word_vidmem(io.fecs_bind_inst)
                            );
                            if case == "wrong instance" {
                                io.gr_cur_ctx ^= 1;
                            }
                            if case == "remapped globals" {
                                *io.vram.get_mut(&(span.end - 4096)).unwrap() ^= 0x100;
                            }
                            case == "lost while bound"
                        }
                        Saved { nonzero, .. } => {
                            assert_eq!((events.len(), nonzero), (2, 129));
                            assert!(io.golden_save_seen && !io.golden_unload_seen);
                            assert_eq!(span.start, io.golden_last_saved_phys);
                            if case == "PRI after save" {
                                io.gr_cur_ctx = 0xbad0_0001;
                            }
                            case == "lost after save"
                        }
                        Retired { current } => {
                            assert_eq!(events.len(), 3);
                            assert!(io.golden_unload_seen);
                            assert_eq!(current, (io.fecs_bind_inst >> 12) as u32);
                            case == "lost after unload"
                        }
                    };
                    events.push(event);
                    if lost {
                        return Err(GoldenBorrowError::Consumer(gr_golden::GENERIC));
                    }
                    Ok(())
                },
                |(span, flushes), image| {
                    assert_eq!(image.scratch(), span);
                    assert!(image.io().fb_flushes > flushes);
                    if matches!(case, "unstable copy" | "unstable and remapped") {
                        image.io().corrupt_on_second_read = Some(span.start + 0x20);
                        let error = image.copy_main(&mut dst);
                        assert_eq!(error, Err(GoldenBorrowError::Readback));
                        assert!(dst.iter().all(|&b| b == 0));
                        if case == "unstable and remapped" {
                            *image.io().vram.get_mut(&(span.end - 4096)).unwrap() ^= 0x100;
                        }
                        return error;
                    }
                    if case != "copy skipped" {
                        image.copy_main(&mut dst)?;
                        copied = true;
                    }
                    Ok(())
                },
            );
            assert_eq!(events.len(), count, "{case}");
            assert_eq!(copied, ok, "{case}");
            assert_eq!(result.is_ok(), ok, "{case} {result:?}");
            let safe = ok || case == "unstable copy";
            assert_eq!(report.fecs.quarantined, !safe, "{case}");
            assert_eq!(report.flags & GOLDEN_FLAG_SCRUBBED != 0, safe, "{case}");
            if ok {
                let changed = behavior == SaveChangesMain;
                assert_eq!(report.nonzero_dwords, 129 + u32::from(changed));
                assert_eq!(
                    crate::le::idx::u32(&dst, 0x1000),
                    if changed { 0x1234 } else { 0 }
                );
                let Saved { checksum, .. } = events[2] else {
                    unreachable!()
                };
                assert_eq!(checksum != report.checksum, changed);
            } else if safe {
                assert_eq!(result, Err(GoldenBorrowError::Readback));
                assert_eq!(sim.vram[&(report.ctx_phys + 0x1c)], 0);
            } else {
                assert_eq!(report.errno(), -116, "{case}");
                assert_eq!(
                    sim.golden_save_seen,
                    count >= 3 || case == "sparse",
                    "{case}"
                );
                assert_eq!(
                    sim.golden_unload_seen,
                    count == 4 || matches!(behavior, StuckValid | SwitchedAtSave),
                    "{case}"
                );
                if sim.golden_bind_seen {
                    assert_eq!(sim.vram[&(report.ctx_phys + 0x1c)], 1, "{case}");
                }
                if behavior == SwitchedAtSave {
                    assert_eq!(
                        sim.gr_cur_ctx,
                        gr_golden::inst_block_word_vidmem(sim.fecs_bind_inst) ^ 1
                    );
                }
            }
            assert!(sim.sec2_ls_unload_seen && report.fecs.acr.wpr1_released_after_unload);
            assert_eq!((sim.pmc, sim.bar0_window), (PMC_OFF, 0x42), "{case}");
        }
    }

    #[test]
    fn golden_image_is_borrowed_before_scratch_and_wpr_retirement() {
        let Some(pack) = HostPack::load() else {
            return;
        };
        let mut ws = std::boxed::Box::new(AcrWorkspace::zeroed());
        let mut sim = FecsSim::new();
        sim.fecs_ctx_bytes = 0xeb100;
        let mut dst = std::vec![0xa5; 0xec000];
        let generation = NonZeroU64::new(73).unwrap();
        let mut report = GoldenTrialReport::empty();
        let mut checksum = None;
        let result = run_acr_golden_context_with_image(
            &mut sim,
            8 << 30,
            snap_after_scrub(),
            &pack.as_set(),
            &pack.gr_nonctx,
            &pack.golden_set(),
            &mut ws,
            generation,
            &mut report,
            |io, span| {
                assert!(!io.golden_unload_seen);
                assert!(!io.vram.contains_key(&(span.start + 0x1c)));
                Some(span)
            },
            |reserved, image| {
                assert_eq!(reserved, image.scratch());
                assert_eq!(image.generation(), generation);
                assert_eq!(image.ctx_bytes(), 0xeb100);
                assert_eq!(image.attrib_bytes(), 0x52_7400);
                assert_eq!(image.io().pmc, PMC_OFF | SEC2_RESET_BIT | GR_RESET_BIT);
                assert!(image.io().golden_unload_seen);
                assert!(!image.io().sec2_ls_unload_seen);
                let main = image.main();
                let scratch = image.scratch();
                assert_eq!(main.start, image.io().golden_last_saved_phys);
                assert_eq!(main.start, scratch.start);
                assert_eq!(main.end - main.start, 0xec000);
                let mut end = main.end;
                for ((va, span), (expected, bytes)) in image.globals().into_iter().zip([
                    (GOLDEN_BUNDLE_VA, 0x3000),
                    (GOLDEN_PAGEPOOL_VA, 0x2_0000),
                    (GOLDEN_ATTRIB_VA, 0x52_8000),
                ]) {
                    assert_eq!((va, span.start, span.end), (expected, end, end + bytes));
                    end = span.end;
                }
                assert_eq!(end, image.io().fecs_bind_inst);
                assert!(end < scratch.end);
                image.copy_main(&mut dst[..0xeb100])?;
                checksum = Some(image.checksum());
                for offset in (0..0xeb100).step_by(4) {
                    let actual = crate::le::idx::u32(&dst, offset);
                    assert_eq!(actual, image.io().vram[&(main.start + offset as u64)]);
                }
                Ok(())
            },
        );
        assert_eq!(result, Ok(()));
        assert_eq!(checksum, Some(report.checksum));
        assert_eq!(crate::le::idx::u32(&dst, 0x1c), 1);
        assert!(dst[0xeb100..].iter().all(|&b| b == 0xa5));
        assert_eq!(sim.vram[&(report.ctx_phys + 0x1c)], 0);
        assert!(sim.sec2_ls_unload_seen && report.fecs.acr.wpr1_released_after_unload);
        assert_eq!((sim.pmc, sim.bar0_window), (PMC_OFF, 0x42));
        assert!(!report.grants_vram_ownership() && !report.grants_runlist_ownership());
    }

    #[test]
    fn golden_image_failure_keeps_teardown_and_rejects_unverified_copies() {
        use GoldenBorrowError::*;
        let Some(pack) = HostPack::load() else {
            return;
        };
        let mut ws = std::boxed::Box::new(AcrWorkspace::zeroed());
        let mut report = GoldenTrialReport::empty();
        for (case, expected) in [
            ("reserve", Lifecycle),
            ("sparse", Lifecycle),
            ("no copy", Readback),
            ("wrong size", CopyLength),
            ("before copy", Readback),
            ("second read", Readback),
            ("attribute mapping", Readback),
            ("consumer", Consumer(gr_golden::GENERIC)),
            ("unload", Lifecycle),
        ] {
            let mut sim = FecsSim::new();
            sim.fecs_ctx_bytes = 0x2100;
            sim.golden_sparse_readback = case == "sparse";
            sim.keep_wpr1_after_unload = case == "unload";
            let mut called = false;
            let mut dst = std::vec![0xa5; sim.fecs_ctx_bytes as usize];
            let result = run_acr_golden_context_with_image(
                &mut sim,
                8 << 30,
                snap_after_scrub(),
                &pack.as_set(),
                &pack.gr_nonctx,
                &pack.golden_set(),
                &mut ws,
                NonZeroU64::MIN,
                &mut report,
                |_, span| (case != "reserve").then_some(span),
                |reserved, image| {
                    assert_eq!(reserved, image.scratch());
                    called = true;
                    let last = image.main().start + u64::from(image.ctx_bytes()) - 4;
                    match case {
                        "no copy" => return Ok(()),
                        "wrong size" => {
                            assert_eq!(image.copy_main(&mut dst[..4096]), Err(CopyLength));
                            return Ok(()); // A caller ignoring the error cannot publish.
                        }
                        "before copy" => {
                            image.io().vram.insert(last, 1);
                        }
                        "second read" => image.io().corrupt_on_second_read = Some(last),
                        _ => {}
                    }
                    image.copy_main(&mut dst)?;
                    if case == "attribute mapping" {
                        // First attribute PTE is in the top page of scratch.
                        let pte = image.scratch().end - 4096;
                        *image.io().vram.get_mut(&pte).unwrap() ^= 0x100;
                    }
                    if case == "consumer" {
                        return Err(Consumer(gr_golden::GENERIC));
                    }
                    Ok(())
                },
            );
            assert_eq!(called, !matches!(case, "reserve" | "sparse"), "{case}");
            assert_eq!(result, Err(expected), "{case}");
            if matches!(case, "before copy" | "second read") {
                assert!(dst.iter().all(|&b| b == 0), "{case}");
            }
            assert_eq!(report.fecs.quarantined, case == "unload", "{case}");
            if case == "reserve" {
                assert_eq!(
                    report.flags & (GOLDEN_FLAG_SCRATCH_PLACED | GOLDEN_FLAG_SCRUBBED),
                    0
                );
                assert_eq!(report.ctx_phys, 0);
                assert_eq!(sim.golden_last_saved_phys, 0);
            } else {
                assert!(report.flags & GOLDEN_FLAG_SCRUBBED != 0, "{case}");
                assert_eq!(sim.vram[&(report.ctx_phys + 0x1c)], 0, "{case}");
            }
            assert!(sim.sec2_ls_unload_seen, "{case}");
            assert_eq!((sim.pmc, sim.bar0_window), (PMC_OFF, 0x42), "{case}");
        }
    }

    #[test]
    fn golden_context_pass_failure_and_quarantine_matrices() {
        let Some(pack) = HostPack::load() else {
            return;
        };
        let fw = pack.as_set();
        let golden = pack.golden_set();
        let mut ws = std::boxed::Box::new(AcrWorkspace::zeroed());
        let generation = NonZeroU64::new(1).unwrap();

        // 1. Full PASS with real 19 linux-firmware files and Max-Q size 0xeb100.
        let mut sim = FecsSim::new();
        sim.fecs_ctx_bytes = 0xeb100;
        let mut r = GoldenTrialReport::empty();
        run_acr_golden_context_trial_into(
            &mut sim,
            8 << 30,
            snap_after_scrub(),
            &fw,
            &pack.gr_nonctx,
            &golden,
            &mut ws,
            generation,
            &mut r,
        );
        assert_eq!(r.fecs.fecs_err, FecsStageError::None);
        assert_eq!(r.golden_err, GoldenStageError::None);
        assert_eq!(r.errno(), 0);
        assert!(r.golden_context_built());
        assert_eq!(r.outcome_step, 7);
        assert_eq!(r.outcome_status, 0);
        assert_eq!(r.flags, GOLDEN_FLAGS_ALL_OK);
        assert_eq!(r.fecs.fecs_context_bytes, 0xeb100);
        assert_eq!(r.attrib_bytes, 0x52_7400);
        assert!(r.ctx_phys >= 0x1_fd30_0000 && r.ctx_phys < 0x1_fee4_0000);
        assert_eq!(sim.golden_last_saved_phys, r.ctx_phys);
        assert!(sim.golden_bind_seen && sim.golden_save_seen && sim.golden_unload_seen);
        assert_eq!(r.nonzero_dwords, 129); // +0x1c = 1 plus 128 saved dwords
        assert_ne!(r.checksum, 0);
        assert!(!r.fecs.quarantined);
        assert_eq!(sim.pmc, PMC_OFF);
        assert!(r.fecs.acr.wpr1_released_after_unload);
        assert!(r.fecs.acr.window_restored);
        assert_eq!(*sim.vram.get(&r.ctx_phys).unwrap_or(&0), 0);
        assert!(!r.grants_vram_ownership());
        assert!(!r.grants_runlist_ownership());
        assert!(!r.runtime_activated());
        assert!(!r.hardware_auth_verified());

        // 2. Pre-write validation rejections (zero MMIO writes).
        let mut bad_ctx = [0u8; 12];
        bad_ctx[..4].copy_from_slice(&0x13_7000u32.to_le_bytes());
        let mut bad_bnd = [0u8; 8];
        bad_bnd[..4].copy_from_slice(&0x3_0000u32.to_le_bytes());
        let mut bad_mth = [0u8; 8];
        bad_mth[..4].copy_from_slice(&0x1234u32.to_le_bytes());
        for (name, g) in [
            (
                "bad_sw_ctx",
                GoldenFirmwareSet {
                    sw_ctx: &bad_ctx,
                    ..golden
                },
            ),
            (
                "bad_sw_bundle",
                GoldenFirmwareSet {
                    sw_bundle_init: &bad_bnd,
                    ..golden
                },
            ),
            (
                "bad_sw_method",
                GoldenFirmwareSet {
                    sw_method_init: &bad_mth,
                    ..golden
                },
            ),
        ] {
            let mut sim = FecsSim::new();
            let mut r = GoldenTrialReport::empty();
            run_acr_golden_context_trial_into(
                &mut sim,
                8 << 30,
                snap_after_scrub(),
                &fw,
                &pack.gr_nonctx,
                &g,
                &mut ws,
                generation,
                &mut r,
            );
            assert_eq!(r.golden_err, GoldenStageError::InvalidGoldenFw, "{name}");
            assert_eq!(sim.writes, 0, "{name}");
            assert!(!r.golden_context_built(), "{name}");
        }

        // 3. Failure matrix with clean reverse teardown (NO quarantine).
        let cases: [(&str, fn(&mut FecsSim), GoldenStageError); 4] = [
            (
                "tlb_timeout",
                |s| s.golden_tlb_timeout = true,
                GoldenStageError::TlbInvalidateFailed,
            ),
            (
                "fecs_bind_fail",
                |s| s.golden_bind_fail = true,
                GoldenStageError::CreateGoldenFailed,
            ),
            (
                "fecs_save_fail",
                |s| s.golden_save_fail = true,
                GoldenStageError::CreateGoldenFailed,
            ),
            (
                "sparse_readback",
                |s| s.golden_sparse_readback = true,
                GoldenStageError::ReadbackTooSparse,
            ),
        ];
        for (name, mutate, expected_err) in cases {
            let mut sim = FecsSim::new();
            sim.fecs_ctx_bytes = 0xeb100;
            mutate(&mut sim);
            let mut r = GoldenTrialReport::empty();
            run_acr_golden_context_trial_into(
                &mut sim,
                8 << 30,
                snap_after_scrub(),
                &fw,
                &pack.gr_nonctx,
                &golden,
                &mut ws,
                generation,
                &mut r,
            );
            assert_eq!(r.golden_err, expected_err, "case {name}");
            assert!(!r.golden_context_built(), "case {name}");
            assert!(!r.fecs.quarantined, "case {name}");
            assert_eq!(sim.pmc, PMC_OFF, "case {name}");
            assert!(r.fecs.acr.wpr1_released_after_unload, "case {name}");
            assert!(r.fecs.acr.window_restored, "case {name}");
        }

        // 4. Strict quarantine matrix.
        let q_cases: [(&str, fn(&mut FecsSim)); 4] = [
            ("gr_disable_stuck", |s| s.gr_disable_stuck = true),
            ("pmu_unload_bad_mbox", |s| s.unload_mbox0 = 0xfe),
            ("wpr1_still_active", |s| s.keep_wpr1_after_unload = true),
            ("window_restore_stuck", |s| s.stick_win_restore = true),
        ];
        for (name, mutate) in q_cases {
            let mut sim = FecsSim::new();
            sim.fecs_ctx_bytes = 0xeb100;
            mutate(&mut sim);
            let mut r = GoldenTrialReport::empty();
            run_acr_golden_context_trial_into(
                &mut sim,
                8 << 30,
                snap_after_scrub(),
                &fw,
                &pack.gr_nonctx,
                &golden,
                &mut ws,
                generation,
                &mut r,
            );
            assert!(r.fecs.quarantined, "case {name}");
            assert_eq!(r.errno(), -116, "case {name}");
            assert!(!r.golden_context_built(), "case {name}");
        }
    }
}
