// SPDX-License-Identifier: MIT
//! Offline-qualified 3-client `linux-firmware` ACR/WPR lifecycle for GP104 Max-Q
//! (`10de:1be0`, 8 GiB):
//! - ACR `load` runs on SEC2 (`0x87000`, PTOP kind `0x0d`, `PMC_ENABLE` bit 14, `boot_mbox0 = 0`).
//! - ACR `unload` runs on PMU (`0x10a000`, `gp102_acr_unload_fwif` `NVKM_ACR_HSF_PMU`,
//!   `boot_mbox0 = 0x1d`, `intr_clear = 0x10`, engine reset via `0x10a3c0` bit 0).
//!
//! Protocol distinction:
//! - `linux-firmware` / Nouveau Linux v6.18 `gp102_acr_unload_fwif`:
//!   PMU (`0x10a000`) executes `acr/ucode_unload.bin` + `acr/unload_bl.bin`,
//!   checks PMU `MAILBOX0` (`0x10a040`) == **`0x1d`**, clears `IRQSCLR` (`0x10a004`) = `0x10`.
//! - NVIDIA 580 mode 6 (`acr_unload.rs` / Unicorn oracle):
//!   PMU executes stock unload bundle and host checks SEC2 `MAILBOX0` (`0x87040`) == `0`.
//!   This module implements ONLY the `linux-firmware` PMU `0x1d` path.
//!
//! Safety boundaries:
//! - Never touches clocks, MCLK, Boost, voltages, fans, FECS, GPCCS, or GR context.
//! - Reserves the full 600 KiB `Placement` + 168 KiB alignment tail
//!   (`[0x1_fee4_0000, 0x1_fef0_0000)`, 768 KiB total) through a bounded boot claim
//!   and checks disjointness from `[0, 32 MiB)`, `ProtectionEnvelope` (including FwSec `+ca8`),
//!   display/BOOTFB exclusions, and the top 17 MiB firmware/staging guard.
//! - Always attempts PMU ACR `unload`, PMU disable/reset, SEC2 shutdown, and `BAR0_WINDOW`
//!   restoration once SEC2 load was started. Any unverified teardown, `mbox0 != 0x1d`,
//!   or still-active WPR1 latches strict quarantine (`-116`).
//! - Passing this trial never grants VRAM ownership, runlist ownership, FECS readiness,
//!   runtime activation, or cryptographic attestation beyond hardware register readback.

use core::num::NonZeroU64;

use nv_rs_abi::NvStatus;

use super::gp104_acr::AcrFirmware;
use super::gp104_vram_check::{
    ExclusionKind, VramExclusion, GP104_STAGE_BASE, GP104_STAGE_BYTES, LOW_VBIOS_GUARD_BYTES,
};
use super::gp104_wpr::{self, GraphicsFirmware, Sec2Firmware};
use super::gp106_acr_verify::check_mailbox;
use super::gp106_sec2_boot::{self, Loader, BASE as SEC2_BASE};
use super::gp106_sec2_control::{self, ResetFields, ResetInputs, TIMEOUT};
use super::gp10x_secure_transport::residency::{BootClaim, Residency};
use super::gp10x_secure_transport::{
    verify_wpr_readback, Image, Placement, CODE_BYTES, CODE_VA, INSTANCE_BYTES, REGION,
};
use super::gp10x_vpr_scrub::{self, top_engine, ProtectionEnvelope, ProtectionSnapshot, WprBounds};
use super::gr_golden::is_pri_error;
use super::legacy_hal::chip::ChipId;
use super::registers::RegisterIo;
use crate::mmu::gp10x_geometry::{GeometryRequest, Gp10xGeometry, ReservationInventory};
use crate::mmu::gp10x_probe::Gp104WprObservations;
use crate::mmu::gp10x_vram::Gp10xCapacity;
use crate::mmu::pramin;
use crate::mmu::vram::{LegacyVramLayout, Range};
use crate::rmapi::gp10x_layout::Projection;

/// SEC2 PTOP engine kind verified on real GP104 Max-Q (`run-KbKtIptZ` `FIFO_PTOP`).
pub const TOP_SEC2: u32 = 0x0d;
/// Expected `PMC_ENABLE` reset bit for SEC2 on GP104 Max-Q (`run-KbKtIptZ` `FIFO_PTOP`).
pub const SEC2_RESET_BIT: u32 = 1 << 14;
/// Exact `PMC_ENABLE` baseline with NVDEC and SEC2 both disabled.
pub const PMC_OFF: u32 = 0x4000_2121;
/// Exact size of the 3-client `Placement` (`2 * 256 KiB + 64 KiB + 24 KiB = 600 KiB`).
pub const PLACEMENT_SPAN_BYTES: u64 = 2 * REGION + CODE_BYTES + INSTANCE_BYTES as u64;
/// Bounded wait for SEC2 ACR load/unload completion (2000 ms, same as Falcon halt policy).
pub(crate) const SEC2_TIMEOUT_NS: u64 = 2_000 * 1_000_000;
/// Bounded wait for FB flush / MMU TLB invalidate (200 ms).
pub(crate) const TLB_TIMEOUT_NS: u64 = 200 * 1_000_000;
/// Maximum bootloader words accepted by PIO loader (matches 4 KiB IMEM safety bound).
const MAX_BL_WORDS: u32 = 1024;
/// `NV_PBUS_BAR0_WINDOW` register offset.
const BAR0_WINDOW_REG: u32 = 0x1700;
/// `NV_UFLUSH_FB_FLUSH` register offset.
const FB_FLUSH_REG: u32 = 0x70000;
/// `NV_PFB_PRI_MMU_CTRL` / `INVALIDATE_PDB` / `INVALIDATE` / `INVALIDATE_PDB_HI`.
const MMU_CTRL: u32 = 0x10_0c80;
const MMU_INVALIDATE_PDB: u32 = 0x10_0cb8;
const MMU_INVALIDATE: u32 = 0x10_0cbc;
const MMU_INVALIDATE_PDB_HI: u32 = 0x10_0cec;

/// GP104/GP102 PMU Falcon base and offsets verified against Nouveau Linux v6.18
/// (`nvkm/subdev/acr/gp102.c`, `nvkm/subdev/pmu/{gp102,gm200}.c`, `nvkm/falcon/{gm200,gp102,fw}.c`).
pub const PMU_BASE: u32 = 0x10_a000;
const PMU_IRQSCLR: u32 = PMU_BASE + 0x004;
const PMU_IRQMCLR: u32 = PMU_BASE + 0x014;
const PMU_MAILBOX0: u32 = PMU_BASE + 0x040;
const PMU_MAILBOX1: u32 = PMU_BASE + 0x044;
const PMU_ITFEN: u32 = PMU_BASE + 0x048;
const PMU_CONTEXT_CTRL: u32 = PMU_BASE + 0x058;
const PMU_HWCFG_BOOT0: u32 = PMU_BASE + 0x084;
const PMU_FBIF_CTL: u32 = PMU_BASE + 0x090;
const PMU_CPUCTL: u32 = PMU_BASE + 0x100;
const PMU_BOOTVEC: u32 = PMU_BASE + 0x104;
const PMU_HWCFG: u32 = PMU_BASE + 0x108;
const PMU_DMACTL: u32 = PMU_BASE + 0x10c;
const PMU_CPUCTL_ALIAS: u32 = PMU_BASE + 0x130;
const PMU_DMEMC: u32 = PMU_BASE + 0x1c0;
const PMU_DMEMD: u32 = PMU_BASE + 0x1c4;
/// `gp102_pmu_flcn` uses `.bind_stat = gm200_flcn_bind_stat` (`0x10a0dc`, NOT `0x200`/`0x20c`).
const PMU_BIND_STAT: u32 = PMU_BASE + 0x0dc;
const PMU_ENGINE_RESET: u32 = PMU_BASE + 0x3c0;
const PMU_INST_BIND: u32 = PMU_BASE + 0x480;
const PMU_DEBUG_REG: u32 = PMU_BASE + 0xc08;
const PMU_TRANSCFG_BASE: u32 = PMU_BASE + 0xe00;
/// `gp102_acr_unload_fwif`: `NVKM_ACR_HSF_PMU`, `boot_mbox0 = 0x1d`, `intr_clear = 0x10`.
pub const LINUX_FW_UNLOAD_MBOX0_OK: u32 = 0x1d;
/// Pre-boot sentinel written by Nouveau `gm200_flcn_fw_boot`.
pub const LINUX_FW_UNLOAD_SENTINEL: u32 = 0xcafe_beef;
/// Interrupt clear mask written to `IRQSCLR` after unload completion.
pub const LINUX_FW_UNLOAD_IRQSCLR: u32 = 0x10;
/// Bounded wait for PMU scrub / bind handshake (10 ms, matching Nouveau `gm200_flcn_*`).
const PMU_HANDSHAKE_TIMEOUT_NS: u64 = 10 * 1_000_000;

/// Explicit protocol identifier distinguishing `linux-firmware` from stock 580 mode 6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AcrUnloadProtocol {
    None = 0,
    /// Nouveau Linux v6.18 `gp102_acr_unload_fwif`: PMU (`0x10a000`), `MAILBOX0 == 0x1d`.
    LinuxFirmwarePmu1d = 1,
    /// NVIDIA 580 mode 6 (`acr_unload.rs`): PMU launch, SEC2 `MAILBOX0 (0x87040) == 0`.
    Stock580Mode6 = 2,
}

/// Shared MMIO allowlist for the bounded 3-client `linux-firmware` ACR window
/// (PRAMIN/BAR0_WINDOW, FB_FLUSH/MMU TLB, SEC2 `0x87000` load, PMU `0x10a000` unload).
///
/// Reused by both the kernel module (`src/nvidia/kernel/gp104_window.rs`) and unit
/// test simulators (`ScrubSim`) so allowlist drift cannot recur (cf. `run-etYXeWRz`).
/// Explicitly excludes clocks, MCLK, Boost, voltages, fans, FECS, GPCCS, and GR.
pub const fn acr_reg_allowed(reg: u32, write: bool) -> bool {
    if reg == BAR0_WINDOW_REG || (reg >= 0x70_0000 && reg < 0x80_0000 && (reg & 3) == 0) {
        return true;
    }
    if !write
        && matches!(
            reg,
            PMU_DEBUG_REG | PMU_BIND_STAT | PMU_HWCFG | PMU_DMACTL | PMU_MAILBOX1
        )
    {
        return true;
    }
    matches!(
        reg,
        FB_FLUSH_REG
            | MMU_CTRL
            | MMU_INVALIDATE_PDB
            | MMU_INVALIDATE
            | MMU_INVALIDATE_PDB_HI
            // SEC2 (load phase)
            | 0x8_7004
            | 0x8_7008
            | 0x8_7014
            | 0x8_7040
            | 0x8_7044
            | 0x8_7048
            | 0x8_7054
            | 0x8_7058
            | 0x8_7084
            | 0x8_7090
            | 0x8_70a4
            | 0x8_70dc
            | 0x8_7100
            | 0x8_7104
            | 0x8_7108
            | 0x8_710c
            | 0x8_712c
            | 0x8_7130
            | 0x8_7180
            | 0x8_7184
            | 0x8_7188
            | 0x8_71c0
            | 0x8_71c4
            | 0x8_7240
            | 0x8_73c0
            | 0x8_7604
            // PMU (linux-firmware unload phase, gp102_pmu_flcn / gm200_flcn_fw_boot)
            | PMU_IRQSCLR
            | PMU_IRQMCLR
            | PMU_MAILBOX0
            | PMU_ITFEN
            | PMU_CONTEXT_CTRL
            | PMU_HWCFG_BOOT0
            | PMU_FBIF_CTL
            | PMU_CPUCTL
            | PMU_BOOTVEC
            | PMU_CPUCTL_ALIAS
            | 0x10_a180
            | 0x10_a184
            | 0x10_a188
            | PMU_DMEMC
            | PMU_DMEMD
            | PMU_ENGINE_RESET
            | PMU_INST_BIND
            | 0x10_ae00
            | 0x10_ae04
            | 0x10_ae08
            | 0x10_ae0c
            | 0x10_ae10
    )
}

/// Caller-owned heap storage (`~344 KiB`). Never placed on a kernel stack.
#[repr(C)]
pub struct AcrWorkspace {
    pub shadow: [u8; REGION as usize],
    pub code: [u8; CODE_BYTES as usize],
    pub tables: [u8; INSTANCE_BYTES],
    pub load_desc: [u8; 0x4c],
    pub unload_desc: [u8; 0x4c],
}

impl AcrWorkspace {
    pub const fn zeroed() -> Self {
        Self {
            shadow: [0; REGION as usize],
            code: [0; CODE_BYTES as usize],
            tables: [0; INSTANCE_BYTES],
            load_desc: [0; 0x4c],
            unload_desc: [0; 0x4c],
        }
    }
}

/// The 15 signed `linux-firmware` assets required for the 3-client GP104 WPR + ACR path.
/// (The remaining 4 GR tables `sw_{nonctx,ctx,bundle_init,method_init}` belong to later GR init.)
pub struct AcrFirmwareSet<'a> {
    pub fecs_bl: &'a [u8],
    pub fecs_inst: &'a [u8],
    pub fecs_data: &'a [u8],
    pub fecs_sig: &'a [u8],
    pub gpccs_bl: &'a [u8],
    pub gpccs_inst: &'a [u8],
    pub gpccs_data: &'a [u8],
    pub gpccs_sig: &'a [u8],
    pub sec2_desc: &'a [u8],
    pub sec2_image: &'a [u8],
    pub sec2_sig: &'a [u8],
    pub acr_bl: &'a [u8],
    pub acr_load: &'a [u8],
    pub acr_unload: &'a [u8],
    pub acr_unload_bl: &'a [u8],
}

/// Timing + register interface required by the bounded SEC2 ACR trial.
pub trait AcrIo: RegisterIo {
    fn delay_us(&mut self, microseconds: u32);
    fn sleep_ms(&mut self, milliseconds: u32);
    fn monotonic_ns(&mut self) -> u64;
}

/// Deterministic error codes emitted in `0x4c470e36`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AcrStageError {
    None = 0,
    InvalidInput = 1,
    ReservationRefused = 2,
    NoSec2Engine = 3,
    PmcNotBaseline = 4,
    FirmwareParse = 5,
    WprCompose = 6,
    StageLoadMismatch = 7,
    StageLoadWindow = 8,
    FlushOrTlbTimeout = 9,
    Sec2LoadReset = 10,
    Sec2LoadBind = 11,
    Sec2LoadBoot = 12,
    Sec2LoadTimeout = 13,
    Sec2LoadMailbox = 14,
    WprReadbackFailed = 15,
    StageUnloadFailed = 16,
    UnloadTimeout = 17,
    UnloadMailbox = 18,
    Wpr1StillActive = 19,
    Sec2ShutdownUnverified = 20,
    WindowRestoreFailed = 21,
    RegisterFault = 22,
    PmuDebugOrPreflight = 23,
    PmuResetFailed = 24,
    PmuBindFailed = 25,
    PmuBootFailed = 26,
    PmuTeardownUnverified = 27,
}

impl AcrStageError {
    pub const fn errno(self) -> i32 {
        match self {
            Self::None => 0,
            Self::InvalidInput | Self::FirmwareParse | Self::WprCompose => -22,
            Self::ReservationRefused | Self::PmcNotBaseline => -16,
            Self::NoSec2Engine => -19,
            Self::FlushOrTlbTimeout | Self::Sec2LoadTimeout | Self::UnloadTimeout => -110,
            Self::StageLoadMismatch
            | Self::Sec2LoadMailbox
            | Self::WprReadbackFailed
            | Self::UnloadMailbox
            | Self::RegisterFault => -5,
            Self::StageLoadWindow
            | Self::Sec2LoadReset
            | Self::Sec2LoadBind
            | Self::Sec2LoadBoot
            | Self::StageUnloadFailed
            | Self::Wpr1StillActive
            | Self::Sec2ShutdownUnverified
            | Self::WindowRestoreFailed
            | Self::PmuDebugOrPreflight
            | Self::PmuResetFailed
            | Self::PmuBindFailed
            | Self::PmuBootFailed
            | Self::PmuTeardownUnverified => -116,
        }
    }
}

/// Max-Q 8 GiB geometry for the 600 KiB `Placement` and 168 KiB alignment
/// tail. The caller must independently own the interval throughout use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaxqAcrReservation {
    pub placement: Placement,
    pub reserved_span: Range,
    pub graphics_internal_end: u64,
    pub legacy_cursor: u64,
}

impl MaxqAcrReservation {
    /// Original budget for the complete bounded GR and ACR trial.
    pub const BOOT_BYTES: u64 = 8 << 20;

    /// Place only the ACR tail inside the bounded boot interval. Neither
    /// the protected envelope nor the rest of VRAM is treated as free.
    pub(crate) fn boot_span(
        total_vram_bytes: u64,
        envelope: &ProtectionEnvelope,
    ) -> Result<(Placement, Range), AcrStageError> {
        let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208)
            .map_err(|_| AcrStageError::ReservationRefused)?;
        if capacity.addressable_bytes() != total_vram_bytes
            || envelope.total_vram_bytes != total_vram_bytes
            || GP104_STAGE_BASE >= total_vram_bytes
        {
            return Err(AcrStageError::ReservationRefused);
        }
        let floor = GP104_STAGE_BASE - Self::BOOT_BYTES;
        let placement =
            Placement::place(floor, GP104_STAGE_BASE).ok_or(AcrStageError::ReservationRefused)?;
        let span = Range {
            start: placement.shadow,
            end: GP104_STAGE_BASE,
        };
        Self::check_tail(placement, span, envelope, &[])?;
        Ok((placement, span))
    }

    /// Compatibility calculation for offline tests. The synthetic user
    /// heap assumes empty reservation lists. Its projection cannot prove
    /// physical ownership or authorize boot, runtime activation or reuse.
    pub fn check_bounds(
        total_vram_bytes: u64,
        envelope: &ProtectionEnvelope,
        extra_exclusions: &[VramExclusion],
    ) -> Result<(Projection, Placement, Range), AcrStageError> {
        let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208)
            .map_err(|_| AcrStageError::ReservationRefused)?;
        if capacity.addressable_bytes() != total_vram_bytes || total_vram_bytes <= GP104_STAGE_BASE
        {
            return Err(AcrStageError::ReservationRefused);
        }
        let low_display = [Range {
            start: 0,
            end: LOW_VBIOS_GUARD_BYTES,
        }];
        let top_guard = [Range {
            start: GP104_STAGE_BASE,
            end: total_vram_bytes,
        }];
        let geometry = Gp10xGeometry::plan(
            capacity,
            ReservationInventory {
                wpr: Some(&[]),
                vpr: Some(&[]),
                firmware: Some(&top_guard),
                display: Some(&low_display),
                existing_allocations: Some(&[]),
                other: Some(&[]),
            },
            GeometryRequest {
                alignment: 4096,
                internal_bytes: 8 << 20,
                min_user_bytes: 0x20000,
            },
        )
        .map_err(|_| AcrStageError::ReservationRefused)?;
        let projection =
            Projection::new(geometry).map_err(|_| AcrStageError::ReservationRefused)?;
        let (placement, graphics) =
            Placement::split(projection).ok_or(AcrStageError::ReservationRefused)?;
        let reserved_span = Range {
            start: placement.shadow,
            end: projection.internal().end,
        };
        Self::check_tail(placement, reserved_span, envelope, extra_exclusions)?;
        // Downstream legacy allocator must strictly exclude the entire reserved tail.
        let legacy = LegacyVramLayout::from_gp104_projection(graphics)
            .ok_or(AcrStageError::ReservationRefused)?;
        if graphics.internal().end > placement.shadow || legacy.internal_cursor() > placement.shadow
        {
            return Err(AcrStageError::ReservationRefused);
        }
        Ok((projection, placement, reserved_span))
    }

    fn check_tail(
        placement: Placement,
        reserved_span: Range,
        envelope: &ProtectionEnvelope,
        extra_exclusions: &[VramExclusion],
    ) -> Result<(), AcrStageError> {
        let span_bytes = reserved_span
            .end
            .checked_sub(reserved_span.start)
            .ok_or(AcrStageError::ReservationRefused)?;
        if span_bytes < PLACEMENT_SPAN_BYTES
            || placement.protected.checked_add(REGION) != Some(placement.code)
            || placement.shadow & (REGION - 1) != 0
            || placement.end > reserved_span.end
            || reserved_span.end > GP104_STAGE_BASE
        {
            return Err(AcrStageError::ReservationRefused);
        }
        // Reject overlap with low 32 MiB VGA/VBIOS guard, +ca8/WPR/VPR envelope, and extras.
        let low_guard = VramExclusion {
            base: 0,
            size: LOW_VBIOS_GUARD_BYTES,
            kind: ExclusionKind::VgaVbios,
        };
        let stage_guard = VramExclusion {
            base: GP104_STAGE_BASE,
            size: GP104_STAGE_BYTES,
            kind: ExclusionKind::EngineStaging,
        };
        if low_guard.overlaps(reserved_span.start, span_bytes)
            || stage_guard.overlaps(reserved_span.start, span_bytes)
            || envelope.interval_conflicts(reserved_span.start, span_bytes)
            || extra_exclusions
                .iter()
                .any(|ex| ex.overlaps(reserved_span.start, span_bytes))
        {
            return Err(AcrStageError::ReservationRefused);
        }
        Ok(())
    }
}

/// Complete operational verdict of the bounded 3-client SEC2 ACR load/unload trial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcrTrialReport {
    pub placement_shadow: u64,
    pub placement_protected: u64,
    pub stage_err: AcrStageError,
    pub wpr_readback_err: u32,
    pub load_mailbox0: u32,
    pub load_mailbox1: u32,
    pub load_halted: bool,
    pub wpr1_verified: bool,
    pub wpr1_start: u64,
    pub wpr1_end: u64,
    pub wpr1_fourth: u32,
    pub wpr2_clear: bool,
    pub unload_attempted: bool,
    pub unload_halted: bool,
    pub unload_protocol: AcrUnloadProtocol,
    pub pmu_reset_ok: bool,
    pub pmu_started: bool,
    pub pmu_teardown_ok: bool,
    pub pmu_cpuctl_after: u32,
    pub unload_mailbox0: u32,
    pub unload_mailbox1: u32,
    pub wpr1_after_unload: [u32; 2],
    pub wpr1_released_after_unload: bool,
    pub sec2_pmc_after: u32,
    pub sec2_pmc_restored: bool,
    pub window_restored: bool,
    pub quarantined: bool,
}

impl AcrTrialReport {
    pub const fn empty() -> Self {
        Self {
            placement_shadow: 0,
            placement_protected: 0,
            stage_err: AcrStageError::None,
            wpr_readback_err: 0,
            load_mailbox0: 0,
            load_mailbox1: 0,
            load_halted: false,
            wpr1_verified: false,
            wpr1_start: 0,
            wpr1_end: 0,
            wpr1_fourth: 0,
            wpr2_clear: false,
            unload_attempted: false,
            unload_halted: false,
            unload_protocol: AcrUnloadProtocol::None,
            pmu_reset_ok: false,
            pmu_started: false,
            pmu_teardown_ok: false,
            pmu_cpuctl_after: 0,
            unload_mailbox0: 0,
            unload_mailbox1: 0,
            wpr1_after_unload: [0; 2],
            wpr1_released_after_unload: false,
            sec2_pmc_after: 0,
            sec2_pmc_restored: false,
            window_restored: false,
            quarantined: false,
        }
    }

    pub const fn grants_vram_ownership(&self) -> bool {
        false
    }

    pub const fn grants_runlist_ownership(&self) -> bool {
        false
    }

    pub const fn fecs_started(&self) -> bool {
        false
    }

    pub const fn pmu_touched(&self) -> bool {
        self.pmu_started || self.pmu_reset_ok
    }

    pub const fn runtime_activated(&self) -> bool {
        false
    }
}

pub(crate) struct PraminBus<'a, I>(pub(crate) &'a mut I);

impl<I: AcrIo> pramin::Registers for PraminBus<'_, I> {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        self.0.read32(offset)
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
        self.0.write32(offset, value)
    }
}

pub(super) struct ControlBus<'a, I> {
    io: &'a mut I,
    deadline_ns: u64,
}

impl<'a, I: AcrIo> ControlBus<'a, I> {
    fn new(io: &'a mut I, timeout_ns: u64) -> Self {
        let now = io.monotonic_ns();
        Self {
            io,
            deadline_ns: now.saturating_add(timeout_ns),
        }
    }
}

impl<I: AcrIo> RegisterIo for ControlBus<'_, I> {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        let val = self.io.read32(offset)?;
        if is_pri_error(val) {
            return Err(crate::rmapi::status::INVALID_STATE);
        }
        Ok(val)
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
        self.io.write32(offset, value)
    }
}

impl<I: AcrIo> gp106_sec2_control::Io for ControlBus<'_, I> {
    type Timer = u64;

    fn timeout_start(&mut self) -> Result<Self::Timer, NvStatus> {
        Ok(self.io.monotonic_ns().min(self.deadline_ns))
    }

    fn timeout_check(
        &mut self,
        _timer: &mut Self::Timer,
        _line: u32,
    ) -> Result<NvStatus, NvStatus> {
        if self.io.monotonic_ns() >= self.deadline_ns {
            return Ok(TIMEOUT);
        }
        self.io.sleep_ms(1);
        Ok(NvStatus::OK)
    }

    fn delay_us(&mut self, us: u32) -> Result<(), NvStatus> {
        self.io.delay_us(us);
        Ok(())
    }
}

#[inline(never)]
pub(crate) fn flush_fb_only(io: &mut impl AcrIo) -> Result<(), AcrStageError> {
    let deadline = io.monotonic_ns().saturating_add(TLB_TIMEOUT_NS);
    io.write32(FB_FLUSH_REG, 1)
        .map_err(|_| AcrStageError::RegisterFault)?;
    loop {
        let word = io
            .read32(FB_FLUSH_REG)
            .map_err(|_| AcrStageError::RegisterFault)?;
        if is_pri_error(word) {
            return Err(AcrStageError::RegisterFault);
        }
        if word & 3 == 0 {
            return Ok(());
        }
        if io.monotonic_ns() >= deadline {
            return Err(AcrStageError::FlushOrTlbTimeout);
        }
        io.delay_us(10);
    }
}

#[inline(never)]
pub(crate) fn flush_fb_and_invalidate_tlb_root(
    io: &mut impl AcrIo,
    root: u64,
) -> Result<(), AcrStageError> {
    let deadline = io.monotonic_ns().saturating_add(TLB_TIMEOUT_NS);
    flush_fb_only(io)?;

    // Ordinary single-VID-PDB invalidate (matches gp106_sec2_tlb::invalidate).
    loop {
        let word = io
            .read32(MMU_CTRL)
            .map_err(|_| AcrStageError::RegisterFault)?;
        if is_pri_error(word) {
            return Err(AcrStageError::RegisterFault);
        }
        if word & 0x00ff_0000 != 0 {
            break;
        }
        if io.monotonic_ns() >= deadline {
            return Err(AcrStageError::FlushOrTlbTimeout);
        }
        io.delay_us(10);
    }
    io.write32(MMU_INVALIDATE_PDB, ((root >> 12) as u32) << 4)
        .map_err(|_| AcrStageError::RegisterFault)?;
    io.write32(MMU_INVALIDATE_PDB_HI, (root >> 40) as u32)
        .map_err(|_| AcrStageError::RegisterFault)?;
    io.write32(MMU_INVALIDATE, 0x8000_0081)
        .map_err(|_| AcrStageError::RegisterFault)?;
    loop {
        let word = io
            .read32(MMU_CTRL)
            .map_err(|_| AcrStageError::RegisterFault)?;
        if is_pri_error(word) {
            return Err(AcrStageError::RegisterFault);
        }
        if word & 0x8000 != 0 {
            break;
        }
        if io.monotonic_ns() >= deadline {
            return Err(AcrStageError::FlushOrTlbTimeout);
        }
        io.delay_us(10);
    }
    Ok(())
}

#[inline(never)]
fn flush_fb_and_invalidate_tlb(
    io: &mut impl AcrIo,
    instance_addr: u64,
) -> Result<(), AcrStageError> {
    let root = instance_addr
        .checked_add(0x1000)
        .ok_or(AcrStageError::InvalidInput)?;
    flush_fb_and_invalidate_tlb_root(io, root)
}

#[inline(never)]
pub(crate) fn read_wpr_observations(
    io: &mut impl AcrIo,
    capacity: Gp10xCapacity,
) -> Result<(Gp104WprObservations, Option<WprBounds>, u32), AcrStageError> {
    // Keep the entry word independently of the six explicit selections.
    // A PRI error must never supply a selector for the restore write.
    let first = io
        .read32(gp10x_vpr_scrub::WPR_INFO)
        .map_err(|_| AcrStageError::RegisterFault)?;
    let saved_sel = first & 0xf;
    if is_pri_error(first) || saved_sel > 5 {
        return Err(AcrStageError::RegisterFault);
    }
    let mut raw = [0u32; 6];
    let read_res = (|| {
        for (sel, slot) in raw.iter_mut().enumerate() {
            io.write32(gp10x_vpr_scrub::WPR_INFO, sel as u32)
                .map_err(|_| AcrStageError::RegisterFault)?;
            let word = io
                .read32(gp10x_vpr_scrub::WPR_INFO)
                .map_err(|_| AcrStageError::RegisterFault)?;
            if is_pri_error(word) || (word & 0xf) != sel as u32 {
                return Err(AcrStageError::RegisterFault);
            }
            *slot = word;
        }
        Ok(())
    })();
    let restore_ok = io.write32(gp10x_vpr_scrub::WPR_INFO, saved_sel).is_ok();
    read_res?;
    if !restore_ok || raw[saved_sel as usize] != first {
        return Err(AcrStageError::RegisterFault);
    }
    let data = |index: u32| -> Result<u32, AcrStageError> { Ok(raw[index as usize] >> 4) };
    let r1 = super::acr_wpr_region::read_region_data(1, data)?;
    let r2 = super::acr_wpr_region::read_region_data(2, data)?;
    let wpr1_bounds = super::acr_wpr_region::ordered_bounds_from_data(raw[2] >> 4, raw[3] >> 4)
        .map(|(start, end)| WprBounds { start, end });
    let obs = Gp104WprObservations {
        capacity,
        regions: [r1, r2],
        raw_reads: [
            raw[2], raw[3], raw[0], raw[1], raw[4], raw[5], raw[0], raw[1],
        ],
    };
    Ok((obs, wpr1_bounds, first))
}

#[inline(never)]
pub(crate) fn sec2_disable_and_verify(
    io: &mut impl AcrIo,
    boot0: u32,
    fields: &mut ResetFields,
) -> (bool, u32) {
    let inputs = ResetInputs {
        enable_mask: SEC2_RESET_BIT,
        boot0,
        interrupt_managed: false,
    };
    let mut ctrl = ControlBus::new(io, TLB_TIMEOUT_NS);
    let _ = gp106_sec2_control::reset(&mut ctrl, fields, inputs, false);
    let pmc = io.read32(0x200).unwrap_or(u32::MAX);
    let ok = !is_pri_error(pmc) && pmc == PMC_OFF;
    (ok, pmc)
}

#[inline(never)]
pub(crate) fn prepare_acr_images(
    fw: &AcrFirmwareSet<'_>,
    placement: Placement,
    workspace: &mut AcrWorkspace,
) -> Result<(u32, u32, usize, usize), AcrStageError> {
    let region_bytes = gp104_wpr::compose(
        GraphicsFirmware {
            bootloader: fw.fecs_bl,
            instructions: fw.fecs_inst,
            data: fw.fecs_data,
            signature: fw.fecs_sig,
        },
        GraphicsFirmware {
            bootloader: fw.gpccs_bl,
            instructions: fw.gpccs_inst,
            data: fw.gpccs_data,
            signature: fw.gpccs_sig,
        },
        Sec2Firmware {
            descriptor: fw.sec2_desc,
            image: fw.sec2_image,
            signature: fw.sec2_sig,
        },
        placement.protected,
        &mut workspace.shadow,
    )
    .map_err(|_| AcrStageError::WprCompose)?;
    if region_bytes != REGION as u32 {
        return Err(AcrStageError::WprCompose);
    }
    let acr_load =
        AcrFirmware::parse(fw.acr_load, fw.acr_bl).map_err(|_| AcrStageError::FirmwareParse)?;
    let acr_unload = AcrFirmware::parse(fw.acr_unload, fw.acr_unload_bl)
        .map_err(|_| AcrStageError::FirmwareParse)?;
    let load_len = acr_load.image_size();
    let unload_len = acr_unload.image_size();
    if load_len == 0
        || load_len > workspace.code.len()
        || !load_len.is_multiple_of(4)
        || unload_len == 0
        || unload_len > workspace.code.len()
        || !unload_len.is_multiple_of(4)
        || acr_load.boot_descriptor_bytes() != 0x4c
        || acr_unload.boot_descriptor_bytes() != 0x4c
    {
        return Err(AcrStageError::FirmwareParse);
    }
    acr_load
        .prepare_load(
            placement.shadow,
            placement.protected,
            region_bytes,
            false,
            &mut workspace.code[..load_len],
        )
        .map_err(|_| AcrStageError::FirmwareParse)?;
    acr_load
        .boot_descriptor(CODE_VA, &mut workspace.load_desc)
        .map_err(|_| AcrStageError::FirmwareParse)?;
    acr_unload
        .boot_descriptor(CODE_VA, &mut workspace.unload_desc)
        .map_err(|_| AcrStageError::FirmwareParse)?;
    Ok((
        acr_load.boot_address >> 8,
        acr_unload.boot_address >> 8,
        load_len,
        unload_len,
    ))
}

// Keep reset and bind on the same deadline for the bounded path. A
// compute Claim uses the same reset and validates the returned status
// against the staged instance before the existing kernel bind.
pub(super) fn publish_and_reset<'a, I: AcrIo>(
    io: &'a mut I,
    boot0: u32,
    fields: &mut ResetFields,
    instance: u64,
) -> Result<
    (
        ControlBus<'a, I>,
        super::gp10x_secure_transport::Sec2Preparation,
    ),
    AcrStageError,
> {
    let inputs = ResetInputs {
        enable_mask: SEC2_RESET_BIT,
        boot0,
        interrupt_managed: false,
    };
    flush_fb_and_invalidate_tlb(io, instance)?;
    let mut ctrl = ControlBus::new(io, SEC2_TIMEOUT_NS);
    let reset_status = gp106_sec2_control::reset(&mut ctrl, fields, inputs, true)
        .map_err(|_| AcrStageError::Sec2LoadReset)?;
    if reset_status.interface_scrub != Some(NvStatus::OK)
        || reset_status.engine_scrub != Some(NvStatus::OK)
    {
        return Err(AcrStageError::Sec2LoadReset);
    }
    Ok((
        ctrl,
        super::gp10x_secure_transport::Sec2Preparation {
            published_instance: instance,
            reset: reset_status,
        },
    ))
}

#[inline(never)]
pub(crate) fn run_sec2_hs_once(
    io: &mut impl AcrIo,
    boot0: u32,
    fields: &mut ResetFields,
    placement: Placement,
    bl_code: &[u8],
    entry_page: u32,
    desc: &[u8; 0x4c],
    is_unload: bool,
) -> Result<(bool, u32, u32), AcrStageError> {
    {
        let (mut ctrl, _) = publish_and_reset(io, boot0, fields, placement.instance)?;
        let bind_status =
            gp106_sec2_control::bind_vid_instance(&mut ctrl, placement.instance, false)
                .map_err(|_| AcrStageError::Sec2LoadBind)?;
        if bind_status.request != Some(NvStatus::OK) || bind_status.finish != Some(NvStatus::OK) {
            return Err(AcrStageError::Sec2LoadBind);
        }
        let loader = Loader::new(bl_code, entry_page, MAX_BL_WORDS)
            .map_err(|_| AcrStageError::Sec2LoadBoot)?;
        loader
            .load_linux_v1(&mut ctrl, desc)
            .map_err(|_| AcrStageError::Sec2LoadBoot)?;
        gp106_sec2_boot::start(&mut ctrl).map_err(|_| AcrStageError::Sec2LoadBoot)?;
    }
    let halt_status = {
        let mut ctrl = ControlBus::new(io, SEC2_TIMEOUT_NS);
        gp106_sec2_control::wait_halt(&mut ctrl).map_err(|_| AcrStageError::RegisterFault)?
    };
    if halt_status == TIMEOUT {
        return Err(if is_unload {
            AcrStageError::UnloadTimeout
        } else {
            AcrStageError::Sec2LoadTimeout
        });
    }
    let mut ctrl = ControlBus::new(io, TLB_TIMEOUT_NS);
    let (mb_status, mailbox) =
        check_mailbox(&mut ctrl).map_err(|_| AcrStageError::RegisterFault)?;
    Ok((mb_status == NvStatus::OK, mailbox.first, mailbox.second))
}

struct PmuRelIo<'a, I>(&'a mut I);

impl<I: AcrIo> RegisterIo for PmuRelIo<'_, I> {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        let val = self.0.read32(PMU_BASE + offset)?;
        if is_pri_error(val) {
            return Err(crate::rmapi::status::INVALID_STATE);
        }
        Ok(val)
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
        self.0.write32(PMU_BASE + offset, value)
    }
}

#[inline(never)]
fn pmu_wait_scrub(io: &mut impl AcrIo) -> Result<u32, AcrStageError> {
    // Matches Nouveau `gm200_flcn_reset_wait_mem_scrubbing` and `gp106_sec2_control::scrub`:
    // read/write MAILBOX0 before polling DMACTL bits 1|2 clear.
    let mb0 = io
        .read32(PMU_MAILBOX0)
        .map_err(|_| AcrStageError::RegisterFault)?;
    if is_pri_error(mb0) {
        return Err(AcrStageError::RegisterFault);
    }
    io.write32(PMU_MAILBOX0, mb0)
        .map_err(|_| AcrStageError::RegisterFault)?;
    let deadline = io.monotonic_ns().saturating_add(PMU_HANDSHAKE_TIMEOUT_NS);
    loop {
        let word = io
            .read32(PMU_DMACTL)
            .map_err(|_| AcrStageError::RegisterFault)?;
        if is_pri_error(word) {
            return Err(AcrStageError::RegisterFault);
        }
        if word & 0x6 == 0 {
            // Return the complete terminal DMACTL sample, including bit 0.
            return Ok(word);
        }
        if io.monotonic_ns() >= deadline {
            return Err(AcrStageError::PmuResetFailed);
        }
        io.delay_us(10);
    }
}

#[inline(never)]
fn pmu_reset_eng(io: &mut impl AcrIo) -> Result<u32, AcrStageError> {
    // Matches Nouveau `gp102_flcn_reset_eng`: toggle 0x10a3c0 bit 0 (10 us), wait scrub.
    let cur = io
        .read32(PMU_ENGINE_RESET)
        .map_err(|_| AcrStageError::RegisterFault)?;
    if is_pri_error(cur) {
        return Err(AcrStageError::RegisterFault);
    }
    io.write32(PMU_ENGINE_RESET, cur | 1)
        .map_err(|_| AcrStageError::PmuResetFailed)?;
    io.delay_us(10);
    io.write32(PMU_ENGINE_RESET, cur & !1)
        .map_err(|_| AcrStageError::PmuResetFailed)?;
    pmu_wait_scrub(io)
}

#[inline(never)]
pub(crate) fn pmu_disable_and_verify(io: &mut impl AcrIo) -> (bool, [u32; 2]) {
    // Matches Nouveau `gm200_flcn_disable` for `gp102_pmu_flcn` (reset_pmc = false).
    let itfen_ok = io
        .read32(PMU_ITFEN)
        .ok()
        .filter(|v| !is_pri_error(*v))
        .is_some_and(|v| io.write32(PMU_ITFEN, v & !3).is_ok());
    let mask_ok = io.write32(PMU_IRQMCLR, u32::MAX).is_ok();
    let dma = pmu_reset_eng(io);
    let cpuctl = io.read32(PMU_CPUCTL).unwrap_or(u32::MAX);
    let ok = itfen_ok && mask_ok && dma.is_ok() && !is_pri_error(cpuctl) && (cpuctl & 0x2 == 0);
    (ok, [cpuctl, dma.unwrap_or(u32::MAX)])
}

#[inline(never)]
fn pmu_enable(io: &mut impl AcrIo, boot0: u32) -> Result<(), AcrStageError> {
    // Matches Nouveau `gm200_flcn_enable` for `gp102_pmu_flcn`.
    pmu_reset_eng(io)?;
    io.write32(PMU_HWCFG_BOOT0, boot0)
        .map_err(|_| AcrStageError::PmuResetFailed)
}

#[inline(never)]
fn pmu_bind_stat(io: &mut impl AcrIo) -> Result<u32, AcrStageError> {
    // Matches Nouveau `gp102_pmu_flcn.bind_stat = gm200_flcn_bind_stat` (`bind_intr = false`):
    // read (0x10a0dc & 0x7000) >> 12.
    let stat = io
        .read32(PMU_BIND_STAT)
        .map_err(|_| AcrStageError::PmuBindFailed)?;
    if is_pri_error(stat) {
        return Err(AcrStageError::RegisterFault);
    }
    Ok((stat & 0x7000) >> 12)
}

#[inline(never)]
fn pmu_bind_vid_instance(io: &mut impl AcrIo, instance_addr: u64) -> Result<(), AcrStageError> {
    // Matches Nouveau `gm200_flcn_fw_load` + `gm200_pmu_flcn_bind_inst` (target 0 = VRAM).
    let itfen = io
        .read32(PMU_ITFEN)
        .map_err(|_| AcrStageError::PmuBindFailed)?;
    if is_pri_error(itfen) {
        return Err(AcrStageError::RegisterFault);
    }
    io.write32(PMU_ITFEN, itfen | 1)
        .map_err(|_| AcrStageError::PmuBindFailed)?;
    for (idx, val) in [4u32, 0, 4, 5, 6].into_iter().enumerate() {
        io.write32(PMU_TRANSCFG_BASE + idx as u32 * 4, val)
            .map_err(|_| AcrStageError::PmuBindFailed)?;
    }
    let fbif = io
        .read32(PMU_FBIF_CTL)
        .map_err(|_| AcrStageError::PmuBindFailed)?;
    if is_pri_error(fbif) {
        return Err(AcrStageError::RegisterFault);
    }
    io.write32(PMU_FBIF_CTL, fbif | 0x0001_0000)
        .map_err(|_| AcrStageError::PmuBindFailed)?;
    io.write32(PMU_INST_BIND, (1u32 << 30) | ((instance_addr >> 12) as u32))
        .map_err(|_| AcrStageError::PmuBindFailed)?;

    let deadline = io.monotonic_ns().saturating_add(PMU_HANDSHAKE_TIMEOUT_NS);
    while pmu_bind_stat(io)? != 5 {
        if io.monotonic_ns() >= deadline {
            return Err(AcrStageError::PmuBindFailed);
        }
        io.delay_us(10);
    }
    // W1C interrupt clear for bind ack (bit 3 = 0x8).
    io.write32(PMU_IRQSCLR, 8)
        .map_err(|_| AcrStageError::PmuBindFailed)?;
    let ctx = io
        .read32(PMU_CONTEXT_CTRL)
        .map_err(|_| AcrStageError::PmuBindFailed)?;
    if is_pri_error(ctx) {
        return Err(AcrStageError::RegisterFault);
    }
    io.write32(PMU_CONTEXT_CTRL, ctx | 2)
        .map_err(|_| AcrStageError::PmuBindFailed)?;
    while pmu_bind_stat(io)? != 0 {
        if io.monotonic_ns() >= deadline {
            return Err(AcrStageError::PmuBindFailed);
        }
        io.delay_us(10);
    }
    Ok(())
}

pub(super) fn production_mode(io: &mut impl AcrIo) -> Result<(), AcrStageError> {
    // Reject debug-fused PMU because only production-signed linux-firmware images are allowed.
    let debug_word = io
        .read32(PMU_DEBUG_REG)
        .map_err(|_| AcrStageError::PmuDebugOrPreflight)?;
    if is_pri_error(debug_word) || (debug_word & (1 << 20)) != 0 {
        return Err(AcrStageError::PmuDebugOrPreflight);
    }
    Ok(())
}

#[inline(never)]
pub(crate) fn run_pmu_hs_unload_once(
    io: &mut impl AcrIo,
    boot0: u32,
    placement: Placement,
    bl_code: &[u8],
    entry_page: u32,
    desc: &[u8; 0x4c],
    report: &mut AcrTrialReport,
) -> Result<(), AcrStageError> {
    production_mode(io)?;
    flush_fb_and_invalidate_tlb(io, placement.instance)?;
    // Reset & enable PMU per gp102_pmu_flcn (`gm200_flcn_reset`).
    let (dis_ok, _) = pmu_disable_and_verify(io);
    if !dis_ok {
        return Err(AcrStageError::PmuResetFailed);
    }
    pmu_enable(io, boot0)?;
    report.pmu_reset_ok = true;

    pmu_bind_vid_instance(io, placement.instance)?;

    // Upload v1 bootloader to top of PMU IMEM (based on live HWCFG).
    let hwcfg = io
        .read32(PMU_HWCFG)
        .map_err(|_| AcrStageError::PmuBootFailed)?;
    if is_pri_error(hwcfg) {
        return Err(AcrStageError::RegisterFault);
    }
    let bl_bytes = u32::try_from(bl_code.len()).map_err(|_| AcrStageError::PmuBootFailed)?;
    let mut metadata = [0u8; 16];
    metadata[..4].copy_from_slice(&entry_page.to_le_bytes());
    metadata[12..16].copy_from_slice(&bl_bytes.to_le_bytes());
    let (transfer, entry) = super::falcon_imem::bootloader_transfer(&metadata, bl_code, hwcfg)
        .map_err(|_| AcrStageError::PmuBootFailed)?;
    super::falcon_imem::load(&mut PmuRelIo(io), bl_code, transfer, MAX_BL_WORDS)
        .map_err(|_| AcrStageError::PmuBootFailed)?;

    // Upload 0x4c-byte v1 DMEM boot descriptor (gm200_acr_hsfw_load_bld).
    io.write32(PMU_DMEMC, 0x0100_0000)
        .map_err(|_| AcrStageError::PmuBootFailed)?;
    for word in desc.as_chunks::<4>().0 {
        io.write32(PMU_DMEMD, u32::from_le_bytes(*word))
            .map_err(|_| AcrStageError::PmuBootFailed)?;
    }

    // Boot HS unload per Nouveau `gm200_flcn_fw_boot` with sentinel 0xcafebeef.
    io.write32(PMU_MAILBOX0, LINUX_FW_UNLOAD_SENTINEL)
        .map_err(|_| AcrStageError::PmuBootFailed)?;
    io.write32(PMU_BOOTVEC, entry)
        .map_err(|_| AcrStageError::PmuBootFailed)?;
    let cpuctl = io
        .read32(PMU_CPUCTL)
        .map_err(|_| AcrStageError::PmuBootFailed)?;
    if is_pri_error(cpuctl) {
        return Err(AcrStageError::RegisterFault);
    }
    let start_reg = if cpuctl & 0x40 != 0 {
        PMU_CPUCTL_ALIAS
    } else {
        PMU_CPUCTL
    };
    io.write32(start_reg, 2)
        .map_err(|_| AcrStageError::PmuBootFailed)?;
    report.pmu_started = true;

    let deadline = io.monotonic_ns().saturating_add(SEC2_TIMEOUT_NS);
    let halted = loop {
        let state = io
            .read32(PMU_CPUCTL)
            .map_err(|_| AcrStageError::RegisterFault)?;
        if is_pri_error(state) {
            return Err(AcrStageError::RegisterFault);
        }
        if state & 0x10 != 0 {
            break true;
        }
        if io.monotonic_ns() >= deadline {
            break false;
        }
        io.sleep_ms(1);
    };
    let mb0 = io
        .read32(PMU_MAILBOX0)
        .map_err(|_| AcrStageError::RegisterFault)?;
    let mb1 = io
        .read32(PMU_MAILBOX1)
        .map_err(|_| AcrStageError::RegisterFault)?;
    report.unload_mailbox0 = mb0;
    report.unload_mailbox1 = mb1;
    // Clear halt IRQ (W1C, gp102_acr_unload_fwif.intr_clear = 0x10).
    let _ = io.write32(PMU_IRQSCLR, LINUX_FW_UNLOAD_IRQSCLR);
    if !halted {
        return Err(AcrStageError::UnloadTimeout);
    }
    report.unload_halted = true;
    if mb0 != LINUX_FW_UNLOAD_MBOX0_OK {
        return Err(AcrStageError::UnloadMailbox);
    }
    Ok(())
}

#[inline(never)]
pub(crate) fn restore_bar0_window(io: &mut impl AcrIo, saved: u32) -> bool {
    if io.write32(BAR0_WINDOW_REG, saved).is_err() {
        return false;
    }
    matches!(io.read32(BAR0_WINDOW_REG), Ok(v) if v == saved && !is_pri_error(v))
}

#[inline(never)]
pub(crate) fn reserve_and_preflight(
    io: &mut impl AcrIo,
    total_vram_bytes: u64,
    snap_after_scrub: ProtectionSnapshot,
    generation: NonZeroU64,
    residency: &mut Residency,
    report: &mut AcrTrialReport,
) -> Option<(u32, u32, Gp10xCapacity, Placement, BootClaim)> {
    let saved_win = match io.read32(BAR0_WINDOW_REG) {
        Ok(v) if !is_pri_error(v) => v,
        _ => {
            report.stage_err = AcrStageError::RegisterFault;
            return None;
        }
    };
    let capacity = match Gp10xCapacity::from_register(ChipId::Gp104, 0x208) {
        Ok(c) => c,
        Err(_) => {
            report.stage_err = AcrStageError::ReservationRefused;
            return None;
        }
    };
    let env = snap_after_scrub.protection_envelope(total_vram_bytes);
    let (placement, span) = match MaxqAcrReservation::boot_span(total_vram_bytes, &env) {
        Ok(v) => v,
        Err(e) => {
            report.stage_err = e;
            return None;
        }
    };
    report.placement_shadow = placement.shadow;
    report.placement_protected = placement.protected;

    let claim = match residency.reserve_boot(span, generation) {
        Ok(c) => c,
        Err(_) => {
            report.stage_err = AcrStageError::ReservationRefused;
            return None;
        }
    };

    // Confirm baseline hardware state and SEC2 PTOP entry before any write.
    let boot0 = match io.read32(0) {
        Ok(v) if !is_pri_error(v) => v,
        _ => {
            report.stage_err = AcrStageError::RegisterFault;
            return None;
        }
    };
    let pmc_before = match io.read32(0x200) {
        Ok(v) if !is_pri_error(v) => v,
        _ => {
            report.stage_err = AcrStageError::RegisterFault;
            return None;
        }
    };
    if pmc_before != PMC_OFF || pmc_before & SEC2_RESET_BIT != 0 {
        report.stage_err = AcrStageError::PmcNotBaseline;
        report.sec2_pmc_after = pmc_before;
        return None;
    }
    let sec2_eng = match top_engine(io, TOP_SEC2) {
        Ok(Some(e)) if e.base == SEC2_BASE && e.reset == SEC2_RESET_BIT => e,
        _ => {
            report.stage_err = AcrStageError::NoSec2Engine;
            return None;
        }
    };
    let _ = sec2_eng;
    Some((saved_win, boot0, capacity, placement, claim))
}

/// Executes the bounded 3-client `linux-firmware` ACR load -> WPR1 readback -> unload
/// sequence on SEC2 (`0x87000`), keeping the conservative `+ca8` exclusion intact and
/// latching strict quarantine (`Err(-116)`) whenever unload, SEC2 retirement, or
/// `BAR0_WINDOW` restoration cannot be verified.
#[inline(never)]
pub fn run_acr_load_unload_trial(
    io: &mut impl AcrIo,
    total_vram_bytes: u64,
    snap_after_scrub: ProtectionSnapshot,
    fw: &AcrFirmwareSet<'_>,
    workspace: &mut AcrWorkspace,
    generation: NonZeroU64,
) -> AcrTrialReport {
    let mut report = AcrTrialReport::empty();
    let mut residency = Residency::new();
    let Some((saved_win, boot0, capacity, placement, claim)) = reserve_and_preflight(
        io,
        total_vram_bytes,
        snap_after_scrub,
        generation,
        &mut residency,
        &mut report,
    ) else {
        return report;
    };
    let pmc_before = PMC_OFF;

    let (load_entry_page, unload_entry_page, load_len, unload_len) =
        match prepare_acr_images(fw, placement, workspace) {
            Ok(v) => v,
            Err(e) => {
                report.stage_err = e;
                report.sec2_pmc_restored = true;
                report.sec2_pmc_after = pmc_before;
                report.window_restored = true;
                return report;
            }
        };

    // Stage WPR shadow + ACR load code + page tables via double-verified PRAMIN.
    let stage_res = residency.stage(
        &claim,
        Image::Load {
            shadow: &workspace.shadow,
            code: &workspace.code[..load_len],
        },
        &mut workspace.tables,
        &mut PraminBus(io),
    );
    if let Err(err) = stage_res {
        let win_ok = residency
            .retire_after_quiescence(&claim, &mut PraminBus(io))
            .is_ok()
            && restore_bar0_window(io, saved_win);
        report.window_restored = win_ok;
        report.sec2_pmc_after = io.read32(0x200).unwrap_or(u32::MAX);
        report.sec2_pmc_restored = report.sec2_pmc_after == PMC_OFF;
        report.stage_err = match err {
            super::gp10x_secure_transport::residency::Error::Transfer(
                super::gp10x_secure_transport::StageError::Mismatch { .. },
            ) => AcrStageError::StageLoadMismatch,
            _ => AcrStageError::StageLoadWindow,
        };
        if !win_ok {
            report.quarantined = true;
        }
        return report;
    }

    // Parse bootloader slices for PIO transfer.
    let acr_load_bl = match AcrFirmware::parse(fw.acr_load, fw.acr_bl) {
        Ok(a) => a.bootloader,
        Err(_) => {
            report.stage_err = AcrStageError::FirmwareParse;
            report.window_restored = restore_bar0_window(io, saved_win);
            report.quarantined = !report.window_restored;
            return report;
        }
    };
    let acr_unload_parsed = match AcrFirmware::parse(fw.acr_unload, fw.acr_unload_bl) {
        Ok(a) => a,
        Err(_) => {
            report.stage_err = AcrStageError::FirmwareParse;
            report.window_restored = restore_bar0_window(io, saved_win);
            report.quarantined = !report.window_restored;
            return report;
        }
    };

    // Execute ACR load on SEC2. From this point onward, teardown is mandatory.
    let mut fields = ResetFields::default();
    let load_res = run_sec2_hs_once(
        io,
        boot0,
        &mut fields,
        placement,
        acr_load_bl,
        load_entry_page,
        &workspace.load_desc,
        false,
    );
    match load_res {
        Ok((mb_ok, mb0, mb1)) => {
            report.load_halted = true;
            report.load_mailbox0 = mb0;
            report.load_mailbox1 = mb1;
            if !mb_ok {
                report.stage_err = AcrStageError::Sec2LoadMailbox;
            }
        }
        Err(e) => {
            report.stage_err = e;
        }
    }

    // Always inspect WPR1/WPR2 via real indexed selectors 0..=5 if SEC2 load halted.
    if report.load_halted {
        if let Ok((obs, wpr1_bounds, _)) = read_wpr_observations(io, capacity) {
            if let Some(b) = wpr1_bounds {
                report.wpr1_start = b.start;
                report.wpr1_end = b.end;
            }
            report.wpr1_fourth = obs.regions[0].fourth;
            report.wpr2_clear = obs.regions[1].start == 0
                && obs.regions[1].end == 0
                && obs.regions[1].third == 0
                && obs.regions[1].fourth == 0;
            match verify_wpr_readback(placement, capacity, obs) {
                Ok(_) => report.wpr1_verified = true,
                Err(e) => {
                    report.wpr_readback_err = e as u32;
                    if report.stage_err == AcrStageError::None {
                        report.stage_err = AcrStageError::WprReadbackFailed;
                    }
                }
            }
        } else if report.stage_err == AcrStageError::None {
            report.stage_err = AcrStageError::RegisterFault;
        }
    }

    // Disable SEC2 before reusing the shared code VA for ACR unload.
    let (pre_unload_off, pre_unload_pmc) = sec2_disable_and_verify(io, boot0, &mut fields);
    if !pre_unload_off || !report.load_halted {
        report.sec2_pmc_after = pre_unload_pmc;
        report.sec2_pmc_restored = pre_unload_off;
        report.window_restored = restore_bar0_window(io, saved_win);
        report.quarantined = true;
        if report.stage_err == AcrStageError::None {
            report.stage_err = AcrStageError::Sec2ShutdownUnverified;
        }
        return report;
    }

    // Mandatory linux-firmware ACR unload on PMU (0x10a000, gp102_acr_unload_fwif:
    // NVKM_ACR_HSF_PMU, boot_mbox0 = 0x1d). Distinct from stock 580 mode 6.
    report.unload_protocol = AcrUnloadProtocol::LinuxFirmwarePmu1d;
    report.unload_attempted = true;
    let prep_unload = acr_unload_parsed.prepare_unload(false, &mut workspace.code[..unload_len]);
    if prep_unload.is_err()
        || residency
            .stage(
                &claim,
                Image::Unload {
                    code: &workspace.code[..unload_len],
                },
                &mut workspace.tables,
                &mut PraminBus(io),
            )
            .is_err()
    {
        if report.stage_err == AcrStageError::None {
            report.stage_err = AcrStageError::StageUnloadFailed;
        }
        let (off_ok, pmc_end) = sec2_disable_and_verify(io, boot0, &mut fields);
        report.sec2_pmc_after = pmc_end;
        report.sec2_pmc_restored = off_ok;
        report.window_restored = restore_bar0_window(io, saved_win);
        report.quarantined = true;
        return report;
    }

    if let Err(e) = run_pmu_hs_unload_once(
        io,
        boot0,
        placement,
        acr_unload_parsed.bootloader,
        unload_entry_page,
        &workspace.unload_desc,
        &mut report,
    ) {
        if report.stage_err == AcrStageError::None {
            report.stage_err = e;
        }
    }

    // Always disable/reset PMU after any PMU reset/boot attempt.
    let (pmu_ok, [pmu_cpuctl, _]) = pmu_disable_and_verify(io);
    report.pmu_teardown_ok = pmu_ok;
    report.pmu_cpuctl_after = pmu_cpuctl;
    if !pmu_ok && report.stage_err == AcrStageError::None {
        report.stage_err = AcrStageError::PmuTeardownUnverified;
    }

    // Independently verify WPR1 is released after unload (reversed bounds AND cleared mask).
    if let Ok((obs_end, wpr1_bounds_end, _)) = read_wpr_observations(io, capacity) {
        report.wpr1_after_unload = [obs_end.raw_reads[0], obs_end.raw_reads[1]];
        report.wpr1_released_after_unload = wpr1_bounds_end.is_none()
            && obs_end.regions[0].third == 0
            && obs_end.regions[0].fourth == 0;
        if !report.wpr1_released_after_unload && report.stage_err == AcrStageError::None {
            report.stage_err = AcrStageError::Wpr1StillActive;
        }
    } else if report.stage_err == AcrStageError::None {
        report.stage_err = AcrStageError::RegisterFault;
    }

    // Final SEC2 retirement and BAR0_WINDOW restoration.
    let (pmc_ok, pmc_after) = sec2_disable_and_verify(io, boot0, &mut fields);
    report.sec2_pmc_after = pmc_after;
    report.sec2_pmc_restored = pmc_ok;
    let win_ok = residency
        .retire_after_quiescence(&claim, &mut PraminBus(io))
        .is_ok()
        && restore_bar0_window(io, saved_win);
    report.window_restored = win_ok;

    // Strict quarantine: require PMU halt with boot_mbox0 == 0x1d, WPR1 released,
    // PMU teardown verified, SEC2 PMC restored, and BAR0_WINDOW restored.
    if !report.unload_halted
        || report.unload_mailbox0 != LINUX_FW_UNLOAD_MBOX0_OK
        || !report.wpr1_released_after_unload
        || !report.pmu_teardown_ok
        || !report.sec2_pmc_restored
        || !report.window_restored
    {
        report.quarantined = true;
        if report.stage_err == AcrStageError::None {
            report.stage_err = if !report.pmu_teardown_ok {
                AcrStageError::PmuTeardownUnverified
            } else if !report.sec2_pmc_restored {
                AcrStageError::Sec2ShutdownUnverified
            } else if !report.window_restored {
                AcrStageError::WindowRestoreFailed
            } else {
                AcrStageError::Wpr1StillActive
            };
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use crate::gpu::gp104_fixture::snap_after_scrub;
    extern crate std;

    use super::*;
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::process::Command;
    use std::vec::Vec;

    #[test]
    fn pmu_cursor_entry_must_agree_with_the_selected_word() {
        let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
        let mut sim = AcrSim::new();
        for sel in 0..=5 {
            sim.wpr_sel = sel;
            let (obs, _, echo) = read_wpr_observations(&mut sim, capacity).unwrap();
            assert_eq!(echo, obs.raw_reads[[2, 3, 0, 1, 4, 5][sel as usize]]);
            assert_eq!(sim.wpr_sel, sel);
        }
        // The simulator echoes unselected values verbatim. No selector
        // write may follow a failed entry read or an unknown index.
        for first in [u32::MAX, 0xbad0_0002, 0x6f, 6] {
            sim.wpr_sel = first;
            assert!(matches!(
                read_wpr_observations(&mut sim, capacity),
                Err(AcrStageError::RegisterFault)
            ));
            assert_eq!(sim.wpr_sel, first);
        }
        sim.wpr_sel = sim.wpr1[0] ^ 0x100;
        assert!(matches!(
            read_wpr_observations(&mut sim, capacity),
            Err(AcrStageError::RegisterFault)
        ));
        assert_eq!(sim.wpr_sel, 2);
    }

    struct AcrSim {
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
        sec2_dmem_addr: u32,
        sec2_bind_state: u32,
        run_count: u32,
        vram: BTreeMap<u64, u32>,
        corrupt_stage_read: bool,
        stick_win_restore: bool,
        load_timeout: bool,
        load_mbox0: u32,
        bad_wpr1_mask: bool,
        unexpected_wpr2: bool,
        unload_timeout: bool,
        unload_mbox0: u32,
        keep_wpr1_after_unload: bool,
        stick_sec2_pmc_off: bool,
        pmu_touched: bool,
        pmu_debug_word: u32,
        pmu_cpuctl: u32,
        pmu_mbox0: u32,
        pmu_mbox1: u32,
        pmu_bind_state: u32,
        pmu_dmactl: u32,
        pmu_reset_reg: u32,
        pmu_irqsclr: u32,
        pmu_transcfg: [u32; 5],
        pmu_runs: u32,
        pmu_stick_start: bool,
        pmu_bind_timeout: bool,
        pmu_sentinel_seen: Option<u32>,
        pmu_irqsclr_after_boot: u32,
        fecs_touched: bool,
        last_shadow: u64,
        last_protected: u64,
    }

    impl AcrSim {
        fn new() -> Self {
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
                sec2_dmem_addr: 0,
                sec2_bind_state: 0,
                run_count: 0,
                vram: BTreeMap::new(),
                corrupt_stage_read: false,
                stick_win_restore: false,
                load_timeout: false,
                load_mbox0: 0,
                bad_wpr1_mask: false,
                unexpected_wpr2: false,
                unload_timeout: false,
                unload_mbox0: LINUX_FW_UNLOAD_MBOX0_OK,
                keep_wpr1_after_unload: false,
                stick_sec2_pmc_off: false,
                pmu_touched: false,
                pmu_debug_word: 0,
                pmu_cpuctl: 0x20,
                pmu_mbox0: 0,
                pmu_mbox1: 0,
                pmu_bind_state: 0,
                pmu_dmactl: 0,
                pmu_reset_reg: 0,
                pmu_irqsclr: 0,
                pmu_transcfg: [0; 5],
                pmu_runs: 0,
                pmu_stick_start: false,
                pmu_bind_timeout: false,
                pmu_sentinel_seen: None,
                pmu_irqsclr_after_boot: 0,
                fecs_touched: false,
                last_shadow: 0x1_fee4_0000,
                last_protected: 0x1_fee8_0000,
            }
        }
    }

    impl RegisterIo for AcrSim {
        fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
            if (0x10_a000..0x10_b000).contains(&offset) {
                self.pmu_touched = true;
            }
            if (0x40_9000..0x40_a000).contains(&offset) {
                self.fecs_touched = true;
            }
            Ok(match offset {
                0 => 0x1340_00a1,
                0x200 => self.pmc,
                BAR0_WINDOW_REG => self.bar0_window,
                FB_FLUSH_REG => 0,
                MMU_CTRL => 0x0001_8000,
                // Real run-KbKtIptZ FIFO_PTOP SEC2 entry at indices 18..=20.
                0x2_2700 => 0x8c67_9c3e,
                0x2_2704 => 0x8000_0037,
                0x2_2708 => 0x0008_7095,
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
                    if self.corrupt_stage_read && phys == self.last_shadow {
                        word ^ 1
                    } else {
                        word
                    }
                }
                o if o == SEC2_BASE + 0x108 => 0x2042_0100,
                o if o == SEC2_BASE + 0x12c => 0x30,
                o if o == SEC2_BASE + 0x10c => self.sec2_dmactl,
                o if o == SEC2_BASE + 0x008 => 8,
                o if o == SEC2_BASE + 0x0dc => self.sec2_bind_state,
                o if o == SEC2_BASE + 0x100 => self.sec2_cpuctl,
                o if o == SEC2_BASE + 0x040 => self.sec2_mbox0,
                o if o == SEC2_BASE + 0x044 => self.sec2_mbox1,
                PMU_DEBUG_REG => self.pmu_debug_word,
                PMU_HWCFG => 0x400e_0100,
                PMU_DMACTL => self.pmu_dmactl,
                PMU_CPUCTL => self.pmu_cpuctl,
                PMU_MAILBOX0 => self.pmu_mbox0,
                PMU_MAILBOX1 => self.pmu_mbox1,
                PMU_ENGINE_RESET => self.pmu_reset_reg,
                PMU_IRQSCLR => self.pmu_irqsclr,
                PMU_BIND_STAT => self.pmu_bind_state,
                _ => 0,
            })
        }

        fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
            if (0x10_a000..0x10_b000).contains(&offset) {
                self.pmu_touched = true;
            }
            if (0x40_9000..0x40_a000).contains(&offset) {
                self.fecs_touched = true;
            }
            match offset {
                0x200 => {
                    if self.stick_sec2_pmc_off && value & SEC2_RESET_BIT == 0 && self.run_count > 0
                    {
                        self.pmc = PMC_OFF | SEC2_RESET_BIT;
                    } else {
                        self.pmc = value;
                    }
                }
                BAR0_WINDOW_REG => {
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
                o if o == SEC2_BASE + 0x0a4 && value & 8 != 0 => {
                    self.sec2_bind_state = 5 << 12;
                }
                o if o == SEC2_BASE + 0x058 && value & 2 != 0 => {
                    self.sec2_bind_state = 0;
                }
                o if o == SEC2_BASE + 0x1c0 => self.sec2_dmem_addr = value & 0xffff,
                o if o == SEC2_BASE + 0x1c4 => self.sec2_dmem_addr += 4,
                o if o == SEC2_BASE + 0x100 && value == 2 => {
                    self.run_count += 1;
                    // Load phase only on SEC2. Unload must never run on SEC2 under linux-firmware.
                    assert_eq!(
                        self.run_count, 1,
                        "linux-firmware unload must run on PMU, not SEC2"
                    );
                    if self.load_timeout {
                        self.sec2_cpuctl = 0;
                    } else {
                        self.sec2_cpuctl = 0x10;
                        self.sec2_mbox0 = self.load_mbox0;
                        if self.load_mbox0 == 0 {
                            let lo = (self.last_protected >> 12) as u32;
                            let hi = ((self.last_protected + REGION - 1 - 0x1_ffff) >> 12) as u32;
                            let mask = if self.bad_wpr1_mask { 0xf } else { 0xc };
                            let wpr2_attr = if self.unexpected_wpr2 { 0x5 } else { 0x0 };
                            self.wpr_attr = [0x0000_0000, (((wpr2_attr << 4) | mask) << 4) | 1];
                            self.wpr1 = [(lo << 4) | 2, (hi << 4) | 3];
                            self.wpr2 = if self.unexpected_wpr2 {
                                [0x001d_3004, 0x01ef_fe05]
                            } else {
                                [0x1fff_fe04, 0x0000_0005]
                            };
                        }
                    }
                }
                PMU_ENGINE_RESET => {
                    self.pmu_reset_reg = value;
                    if value & 1 == 0 {
                        self.pmu_dmactl = 0;
                        self.pmu_cpuctl = if self.pmu_stick_start && self.pmu_runs > 0 {
                            0x02
                        } else {
                            0x00
                        };
                    }
                }
                PMU_MAILBOX0 => self.pmu_mbox0 = value,
                PMU_TRANSCFG_BASE..=0x10_ae10 if (offset - PMU_TRANSCFG_BASE).is_multiple_of(4) => {
                    self.pmu_transcfg[((offset - PMU_TRANSCFG_BASE) / 4) as usize] = value;
                }
                PMU_INST_BIND if value & (1 << 30) != 0 => {
                    if !self.pmu_bind_timeout {
                        self.pmu_bind_state = 5 << 12;
                    }
                }
                PMU_IRQSCLR => {
                    self.pmu_irqsclr = value;
                    if self.pmu_runs > 0 {
                        self.pmu_irqsclr_after_boot = value;
                    }
                }
                PMU_CONTEXT_CTRL if value & 2 != 0 => {
                    self.pmu_bind_state = 0;
                }
                PMU_CPUCTL if value == 2 => {
                    self.pmu_runs += 1;
                    self.pmu_sentinel_seen = Some(self.pmu_mbox0);
                    if self.unload_timeout {
                        self.pmu_cpuctl = 0;
                    } else {
                        self.pmu_cpuctl = 0x10;
                        self.pmu_mbox0 = self.unload_mbox0;
                        self.pmu_mbox1 = 0x0;
                        if self.unload_mbox0 == LINUX_FW_UNLOAD_MBOX0_OK
                            && !self.keep_wpr1_after_unload
                        {
                            self.wpr_attr = [0x0800_0000, 0x0800_0001];
                            self.wpr1 = [0x1fff_fe02, 0x0000_0003];
                        }
                    }
                }
                _ => {}
            }
            Ok(())
        }
    }

    impl AcrIo for AcrSim {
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
    fn bounded_boot_matches_original_tail_and_checks_alignment_padding() {
        let total = 8 << 30;
        let mut env = snap_after_scrub().protection_envelope(total);
        let (projection, p, span) = MaxqAcrReservation::check_bounds(total, &env, &[]).unwrap();
        let internal = projection.internal();
        assert_eq!(
            internal.end - internal.start,
            MaxqAcrReservation::BOOT_BYTES
        );
        assert_eq!(MaxqAcrReservation::boot_span(total, &env), Ok((p, span)));
        assert_eq!(
            MaxqAcrReservation::boot_span(total - 1, &env),
            Err(AcrStageError::ReservationRefused)
        );
        for (start, end, conflicts) in [
            (span.start - 1, span.start, false),
            (span.start, span.start + 1, true),
            (p.end, p.end + 1, true),
            (span.end - 1, span.end, true),
            (span.end, span.end + 1, false),
        ] {
            env.conservative_protected_range = Some((start, end));
            let old = MaxqAcrReservation::check_bounds(total, &env, &[]).map(|(_, p, s)| (p, s));
            let boot = MaxqAcrReservation::boot_span(total, &env);
            assert_eq!(boot, old);
            assert_eq!(boot.is_err(), conflicts);
        }
    }

    #[test]
    fn bounded_boot_excludes_runtime_and_consumes_the_capture_until_retirement() {
        use super::super::gp10x_secure_transport::residency::Error;
        let total = 8 << 30;
        let snap = snap_after_scrub();
        let env = snap.protection_envelope(total);
        let (projection, placement, span) =
            MaxqAcrReservation::check_bounds(total, &env, &[]).unwrap();
        let mut residency = Residency::new();
        let g1 = NonZeroU64::new(1).unwrap();
        let g2 = NonZeroU64::new(2).unwrap();
        let mut sim = AcrSim::new();
        let mut report = AcrTrialReport::empty();
        let (_, _, _, staged, claim) =
            reserve_and_preflight(&mut sim, total, snap, g1, &mut residency, &mut report).unwrap();
        let boot: BootClaim = claim;
        assert_eq!(staged, placement);
        assert_eq!(boot.placement(), placement);
        assert_eq!(residency.occupied(), Some(span));
        assert_eq!(
            residency.reserve_capture(projection, g2).err(),
            Some(Error::Busy)
        );
        residency
            .retire_after_quiescence(&boot, &mut PraminBus(&mut sim))
            .unwrap();
        assert_eq!(residency.occupied(), None);
        assert_eq!(
            residency.reserve_boot(span, g1).err(),
            Some(Error::StaleCapture)
        );
        let runtime = residency.reserve_capture(projection, g2).unwrap();
        assert_eq!(residency.check_load(&boot), Err(Error::Foreign));
        assert_eq!(runtime.graphics().internal().end, placement.shadow);
        assert!(sim.vram.is_empty());
    }

    #[test]
    fn reservation_covers_600k_plus_alignment_and_rejects_overlap_and_busy() {
        let total = 8192u64 * 1024 * 1024;
        let snap = snap_after_scrub();
        let env = snap.protection_envelope(total);
        let (projection, placement, span) =
            MaxqAcrReservation::check_bounds(total, &env, &[]).unwrap();
        assert_eq!(span.start, 0x1_fee4_0000);
        assert_eq!(span.end, 0x1_fef0_0000);
        assert_eq!(span.end - span.start, 768 * 1024);
        assert_eq!(PLACEMENT_SPAN_BYTES, 600 * 1024);
        assert_eq!(placement.end - placement.shadow, PLACEMENT_SPAN_BYTES);
        assert_eq!(span.end - placement.end, 168 * 1024);

        // Busy/stale generation refusal.
        let mut res = Residency::new();
        let gen1 = NonZeroU64::new(1).unwrap();
        let claim = res.reserve_capture(projection, gen1).unwrap();
        assert_eq!(
            res.reserve_capture(projection, gen1).err(),
            Some(super::super::gp10x_secure_transport::residency::Error::Busy)
        );
        assert_eq!(claim.graphics().internal().end, placement.shadow);
        assert!(claim.legacy_layout().unwrap().internal_cursor() <= placement.shadow);

        // Extra exclusion overlapping the tail must refuse reservation.
        let overlap = [VramExclusion {
            base: 0x1_fee0_0000,
            size: 0x0010_0000,
            kind: ExclusionKind::DisplayBootFb,
        }];
        assert_eq!(
            MaxqAcrReservation::check_bounds(total, &env, &overlap).err(),
            Some(AcrStageError::ReservationRefused)
        );
    }

    #[test]
    fn acr_lifecycle_happy_path_and_all_failure_quarantine_scenarios() {
        let Some(pack) = HostPack::load() else {
            return;
        };
        let fw = pack.as_set();
        let total = 8192u64 * 1024 * 1024;
        let snap = snap_after_scrub();
        let mut ws = std::boxed::Box::new(AcrWorkspace::zeroed());
        let generation = NonZeroU64::new(1).unwrap();

        // 1. Happy path with real host 15-file linux-firmware set:
        //    SEC2 load (mb0=0) -> PMU unload (gp102_acr_unload_fwif, sentinel 0xcafebeef, mb0=0x1d).
        let mut sim = AcrSim::new();
        let ok = run_acr_load_unload_trial(&mut sim, total, snap, &fw, &mut ws, generation);
        assert_eq!(ok.stage_err, AcrStageError::None);
        assert!(ok.load_halted && ok.wpr1_verified && ok.wpr2_clear);
        assert_eq!(ok.unload_protocol, AcrUnloadProtocol::LinuxFirmwarePmu1d);
        assert!(ok.unload_attempted && ok.unload_halted && ok.wpr1_released_after_unload);
        assert!(ok.pmu_reset_ok && ok.pmu_started && ok.pmu_teardown_ok);
        assert_eq!(ok.unload_mailbox0, LINUX_FW_UNLOAD_MBOX0_OK);
        assert_eq!(sim.pmu_sentinel_seen, Some(LINUX_FW_UNLOAD_SENTINEL));
        assert_eq!(sim.pmu_transcfg, [4, 0, 4, 5, 6]);
        assert_ne!(sim.pmu_irqsclr_after_boot & LINUX_FW_UNLOAD_IRQSCLR, 0);
        assert!(ok.sec2_pmc_restored && ok.window_restored && !ok.quarantined);
        assert_eq!(ok.wpr1_fourth, 0xc);
        assert!(!ok.grants_vram_ownership() && !ok.grants_runlist_ownership());
        assert!(!ok.fecs_started() && ok.pmu_touched() && !ok.runtime_activated());
        assert!(sim.pmu_touched && !sim.fecs_touched);
        assert_eq!(sim.run_count, 1);
        assert_eq!(sim.pmu_runs, 1);
        assert_eq!(sim.pmc, PMC_OFF);
        assert_eq!(sim.bar0_window, 0x42);

        // 2. PRAMIN readback mismatch with clean restore: no quarantine, SEC2 never started.
        let mut sim = AcrSim::new();
        sim.corrupt_stage_read = true;
        let mm = run_acr_load_unload_trial(&mut sim, total, snap, &fw, &mut ws, generation);
        assert_eq!(mm.stage_err, AcrStageError::StageLoadMismatch);
        assert!(!mm.quarantined && mm.window_restored && !mm.unload_attempted);
        assert_eq!(sim.run_count, 0);

        // 3. Window restore failure latches quarantine.
        let mut sim = AcrSim::new();
        sim.corrupt_stage_read = true;
        sim.stick_win_restore = true;
        let wq = run_acr_load_unload_trial(&mut sim, total, snap, &fw, &mut ws, generation);
        assert!(wq.quarantined && !wq.window_restored);

        // 4. SEC2 load timeout latches quarantine.
        let mut sim = AcrSim::new();
        sim.load_timeout = true;
        let lt = run_acr_load_unload_trial(&mut sim, total, snap, &fw, &mut ws, generation);
        assert_eq!(lt.stage_err, AcrStageError::Sec2LoadTimeout);
        assert!(lt.quarantined && !lt.load_halted);

        // 5. WPR1 mask mismatch still runs mandatory unload and exits cleanly without quarantine.
        let mut sim = AcrSim::new();
        sim.bad_wpr1_mask = true;
        let wm = run_acr_load_unload_trial(&mut sim, total, snap, &fw, &mut ws, generation);
        assert_eq!(wm.stage_err, AcrStageError::WprReadbackFailed);
        assert!(!wm.wpr1_verified && wm.unload_attempted && wm.wpr1_released_after_unload);
        assert!(!wm.quarantined && wm.sec2_pmc_restored);

        // 6. Unexpected WPR2 also still runs mandatory unload.
        let mut sim = AcrSim::new();
        sim.unexpected_wpr2 = true;
        let w2 = run_acr_load_unload_trial(&mut sim, total, snap, &fw, &mut ws, generation);
        assert_eq!(w2.stage_err, AcrStageError::WprReadbackFailed);
        assert!(!w2.wpr2_clear && w2.unload_attempted && !w2.quarantined);

        // 7. Unload failure scenarios ALL latch strict quarantine.
        //    Under linux-firmware (gp102_acr_unload_fwif), mb0 == 0, 0xfe, or 0xcafebeef
        //    MUST ALL fail and quarantine (only 0x1d is accepted).
        for case in 0..9 {
            let mut sim = AcrSim::new();
            match case {
                0 => sim.unload_timeout = true,
                1 => sim.unload_mbox0 = 0x0,
                2 => sim.unload_mbox0 = 0xfe,
                3 => sim.unload_mbox0 = LINUX_FW_UNLOAD_SENTINEL,
                4 => sim.keep_wpr1_after_unload = true,
                5 => sim.stick_sec2_pmc_off = true,
                6 => sim.pmu_debug_word = 1 << 20,
                7 => sim.pmu_bind_timeout = true,
                _ => sim.pmu_stick_start = true,
            }
            let r = run_acr_load_unload_trial(&mut sim, total, snap, &fw, &mut ws, generation);
            assert!(r.quarantined, "case {case} must quarantine");
            assert_ne!(r.stage_err, AcrStageError::None);
        }

        // 8. Non-baseline PMC refuses immediately without touching SEC2.
        let mut sim = AcrSim::new();
        sim.pmc = PMC_OFF | SEC2_RESET_BIT;
        let nb = run_acr_load_unload_trial(&mut sim, total, snap, &fw, &mut ws, generation);
        assert_eq!(nb.stage_err, AcrStageError::PmcNotBaseline);
        assert_eq!(sim.run_count, 0);
    }

    #[test]
    fn sec2_3client_and_pmu_5client_residency_paths_are_mutually_exclusive() {
        let total = 8192u64 * 1024 * 1024;
        let snap = snap_after_scrub();
        let env = snap.protection_envelope(total);
        let (projection, _placement, _span) =
            MaxqAcrReservation::check_bounds(total, &env, &[]).unwrap();

        let mut residency = Residency::new();
        let g1 = NonZeroU64::new(1).unwrap();
        let g2 = NonZeroU64::new(2).unwrap();

        // Active 5-client PMU claim blocks the 3-client SEC2 reservation in the same slot.
        let mut pmu_claim = residency.reserve_pmu_capture(projection, g1).unwrap();
        assert_eq!(
            residency.reserve_capture(projection, g2).err(),
            Some(super::super::gp10x_secure_transport::residency::Error::Busy)
        );
        // Untouched PMU claim cancels cleanly and advances the high-water generation.
        residency.cancel_pmu(&mut pmu_claim).unwrap();
        assert_eq!(
            residency.reserve_capture(projection, g1).err(),
            Some(super::super::gp10x_secure_transport::residency::Error::StaleCapture)
        );
        // New generation succeeds exclusively for the 3-client SEC2 claim.
        let _sec2_claim = residency.reserve_capture(projection, g2).unwrap();
        let g3 = NonZeroU64::new(3).unwrap();
        assert_eq!(
            residency.reserve_pmu_capture(projection, g3).err(),
            Some(super::super::gp10x_secure_transport::residency::Error::Busy)
        );
    }

    #[test]
    fn acr_reg_allowlist_scopes_pmu_ro_rw_and_blocks_clocks_and_gr() {
        // Read-only PMU registers must accept reads and reject writes.
        for ro in [
            PMU_DEBUG_REG,
            PMU_BIND_STAT,
            PMU_HWCFG,
            PMU_DMACTL,
            PMU_MAILBOX1,
        ] {
            assert!(acr_reg_allowed(ro, false), "expected RO read for {ro:#x}");
            assert!(
                !acr_reg_allowed(ro, true),
                "expected RO deny write for {ro:#x}"
            );
        }
        // Required PMU R/W registers for gp102_pmu_flcn unload.
        for rw in [
            PMU_IRQSCLR,
            PMU_IRQMCLR,
            PMU_MAILBOX0,
            PMU_ITFEN,
            PMU_CONTEXT_CTRL,
            PMU_HWCFG_BOOT0,
            PMU_FBIF_CTL,
            PMU_CPUCTL,
            PMU_BOOTVEC,
            PMU_CPUCTL_ALIAS,
            0x10_a180,
            0x10_a184,
            0x10_a188,
            PMU_DMEMC,
            PMU_DMEMD,
            PMU_ENGINE_RESET,
            PMU_INST_BIND,
            0x10_ae00,
            0x10_ae04,
            0x10_ae08,
            0x10_ae0c,
            0x10_ae10,
        ] {
            assert!(acr_reg_allowed(rw, false), "expected read for {rw:#x}");
            assert!(acr_reg_allowed(rw, true), "expected write for {rw:#x}");
        }
        // Unrelated engines, clocks, MCLK/Boost/voltage, FECS, GPCCS, GR, and PMU cmdq/msgq stay blocked.
        for denied in [
            0x00_2000, // FIFO
            0x10_a200, // Maxwell-only PMU bind_sel (GP104 uses 0x10a0dc)
            0x10_a20c, // Maxwell-only PMU bind_stat
            0x10_a4a0, // PMU CMDQ
            0x10_a4c8, // PMU MSGQ
            0x10_ae14, // beyond TRANSCFG[4]
            0x13_7000, // clocks / MCLK
            0x13_0000, // Boost / PLL
            0x40_9000, // FECS
            0x41_9a00, // GPCCS
            0x40_0000, // GR
            0x61_0000, // display
            0x70_0001, // unaligned PRAMIN
        ] {
            assert!(
                !acr_reg_allowed(denied, false),
                "unexpected read for {denied:#x}"
            );
            assert!(
                !acr_reg_allowed(denied, true),
                "unexpected write for {denied:#x}"
            );
        }
    }
}
