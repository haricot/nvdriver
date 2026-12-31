//! One reversible scheduling bracket during the private Max-Q PCI probe.
//! No RUNLIST_BASE, SUBMIT or PREEMPT writes. The explicit scrub and GR
//! trials additionally use the restricted Falcon and scratch interfaces.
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
pub use cursors::observe_acr_wpr;
use cursors::Cursors;
#[path = "gp104_nvdec_binding.rs"]
mod binding;
#[path = "gp104_boot_inventory.rs"]
mod boot_inventory;
pub use boot_inventory::InitialArena;
#[path = "gp104_handoff.rs"]
pub mod handoff;
#[path = "gp104_lsfm.rs"]
mod lsfm;
#[path = "gp104_nvdec_observe.rs"]
mod nvdec;
#[path = "gp104_nvdec_power.rs"]
mod power;
#[path = "gp104_residency.rs"]
mod residency;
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
    /// SD-34. An already rejected comparison, never a request for fresh I/O.
    fn return_mismatch(&mut self, _field: u16, _expected: u32, _observed: u32) {}
    /// SD-34. Only after a complete passive return to the original position.
    fn pmu_wpr_restored(&mut self, _echo: u32, _position: u8) {}
    /// SD-34. Only after a complete passive return of the VPR cursor.
    fn pmu_vpr_restored(&mut self, _observed: u8, _position: u8) {}
    fn pmu_wpr_mismatch(&mut self, _unload: u32, _parked: u32) {}
    /// Emit a dedicated `0x4c470e00 + index` note for `nvdec-scrub-trial`.
    fn scrub_note(&mut self, _index: u32, _value: u32) {}
}

/// Additional timing and tightly allow-listed Falcon PIO access for the
/// dedicated `nvdec-scrub-trial` mode (`nvdec_mode == 4`).
pub trait ScrubIo: Io {
    fn delay_us(&mut self, microseconds: u32);
    fn sleep_ms(&mut self, milliseconds: u32);
    fn monotonic_ns(&mut self) -> u64;
    /// Read a register permitted for the bounded signed scrubber transaction.
    fn scrub_read32(&mut self, reg: u32) -> Result<u32, i32>;
    /// Write a register permitted for the bounded signed scrubber transaction.
    fn scrub_write32(&mut self, reg: u32, value: u32) -> Result<(), i32>;
}

/// Operational verdict of a bounded signed scrubber trial.
/// Never claims hardware cryptographic authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScrubTrialReport {
    pub halted_cleanly: bool,
    pub mailbox0: u32,
    pub vpr_locked_after: bool,
    pub wpr2_active_after: bool,
    pub pmc_restored: bool,
    pub quarantined: bool,
    pub fwsec_before: [u32; 2],
    pub fwsec_after: [u32; 2],
}

/// SD-34 alone needs the stable VPR descriptor. Keep it out of the
/// shared diagnostic return value, whose copies must stay inline in Kbuild.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitialScrubReport {
    pub scrub: ScrubTrialReport,
    pub vpr: [u32; 3],
    pub reserved: crate::mmu::vram::Range,
}

impl ScrubTrialReport {
    pub const fn hardware_auth_verified(&self) -> bool {
        false
    }
}

/// Operational verdict of a bounded scrub + 3-client SEC2 ACR load/unload trial.
/// Never grants VRAM ownership, runlist ownership, FECS readiness, or runtime activation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcrCheckTrialReport {
    pub scrub: ScrubTrialReport,
    pub acr: crate::gpu::gp104_acr_lifecycle::AcrTrialReport,
}

impl AcrCheckTrialReport {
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
        self.acr.pmu_touched()
    }

    pub const fn runtime_activated(&self) -> bool {
        false
    }
}

/// Operational verdict of a bounded scrub + ACR + SEC2 LS -> FECS/GPCCS bootstrap trial.
/// Never grants VRAM ownership, runlist ownership, golden context, runtime activation,
/// or cryptographic hardware authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FecsCheckTrialReport {
    pub scrub: ScrubTrialReport,
    pub fecs: crate::gpu::gp104_fecs_lifecycle::FecsTrialReport,
}

impl FecsCheckTrialReport {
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
}

#[inline(never)]
fn run_fecs_phase(
    io: &mut impl ScrubIo,
    total_vram_bytes: u64,
    snap_after: Option<crate::gpu::gp10x_vpr_scrub::ProtectionSnapshot>,
    acr_fw: &crate::gpu::gp104_acr_lifecycle::AcrFirmwareSet<'_>,
    gr_nonctx: &[u8],
    workspace: &mut crate::gpu::gp104_acr_lifecycle::AcrWorkspace,
    report: &mut crate::gpu::gp104_fecs_lifecycle::FecsTrialReport,
) -> (i32, bool) {
    use crate::gpu::gp104_acr_lifecycle::AcrStageError;
    use crate::gpu::gp104_fecs_lifecycle::{self, FecsStageError};

    report.reset();
    let Some(snap) = snap_after else {
        report.acr.stage_err = AcrStageError::ReservationRefused;
        report.fecs_err = FecsStageError::AcrLoadFailed;
        emit_acr_notes(io, &report.acr, -16);
        emit_fecs_notes(io, report, -16);
        return (-16, false);
    };
    let Some(generation) = core::num::NonZeroU64::new(1) else {
        report.acr.stage_err = AcrStageError::InvalidInput;
        report.fecs_err = FecsStageError::AcrLoadFailed;
        emit_acr_notes(io, &report.acr, -22);
        emit_fecs_notes(io, report, -22);
        return (-22, false);
    };
    let mut adapter = ScrubAdapter { io };
    gp104_fecs_lifecycle::run_acr_fecs_bootstrap_trial_into(
        &mut adapter,
        total_vram_bytes,
        snap,
        acr_fw,
        gr_nonctx,
        workspace,
        generation,
        report,
    );
    let acr_rc = if report.acr.quarantined {
        -116
    } else {
        report.acr.stage_err.errno()
    };
    let fecs_rc = report.errno();
    emit_acr_notes(io, &report.acr, acr_rc);
    emit_fecs_notes(io, report, fecs_rc);
    (fecs_rc, report.quarantined)
}

#[inline(never)]
fn emit_fecs_notes(
    io: &mut impl ScrubIo,
    r: &crate::gpu::gp104_fecs_lifecycle::FecsTrialReport,
    rc: i32,
) {
    io.scrub_note(0x50, rc as u32);
    io.scrub_note(0x51, r.fecs_err as u32);
    io.scrub_note(0x52, r.flags);
    let topo =
        u32::from(r.gr_gpcs) | (u32::from(r.gr_tpc_total) << 8) | (u32::from(r.gr_rops) << 16);
    io.scrub_note(0x53, topo);
    io.scrub_note(0x54, r.gr_nonctx_rows);
    io.scrub_note(0x55, r.sec2_cmdq_bounds);
    io.scrub_note(0x56, r.sec2_msgq_bounds);
    io.scrub_note(0x57, r.fecs_ready_word);
    io.scrub_note(0x58, r.fecs_context_bytes);
    io.scrub_note(0x59, r.fecs_cpuctl_after_start);
    io.scrub_note(0x5a, r.gpccs_cpuctl_after_start);
    io.scrub_note(0x5b, r.sec2_cpuctl_after_ls_unload);
    io.scrub_note(0x5c, r.pmc_after_gr_disable);
    io.scrub_note(0x5d, u32::from(r.quarantined));
}

#[inline(never)]
fn emit_golden_notes(
    io: &mut impl ScrubIo,
    r: &crate::gpu::gp104_fecs_lifecycle::GoldenTrialReport,
    rc: i32,
) {
    io.scrub_note(0x60, rc as u32);
    io.scrub_note(0x61, r.golden_err as u32);
    io.scrub_note(0x62, r.outcome_step);
    io.scrub_note(0x63, r.outcome_status);
    io.scrub_note(0x64, r.outcome_mb0);
    io.scrub_note(0x65, r.outcome_gr_status);
    io.scrub_note(0x66, r.ctx_phys as u32);
    io.scrub_note(0x67, (r.ctx_phys >> 32) as u32);
    io.scrub_note(0x68, r.attrib_bytes);
    io.scrub_note(0x69, r.nonzero_dwords);
    io.scrub_note(0x6a, r.checksum);
    io.scrub_note(0x6b, r.flags);
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_golden_phase(
    io: &mut impl ScrubIo,
    total_vram_bytes: u64,
    snap_after: Option<crate::gpu::gp10x_vpr_scrub::ProtectionSnapshot>,
    acr_fw: &crate::gpu::gp104_acr_lifecycle::AcrFirmwareSet<'_>,
    gr_nonctx: &[u8],
    golden: &crate::gpu::gp104_fecs_lifecycle::GoldenFirmwareSet<'_>,
    workspace: &mut crate::gpu::gp104_acr_lifecycle::AcrWorkspace,
    report: &mut crate::gpu::gp104_fecs_lifecycle::GoldenTrialReport,
    capture: Option<residency::Capture<'_>>,
) -> (i32, bool) {
    use crate::gpu::gp104_acr_lifecycle::AcrStageError;
    use crate::gpu::gp104_fecs_lifecycle::{self, FecsStageError};

    report.reset();
    let Some(snap) = snap_after else {
        report.fecs.acr.stage_err = AcrStageError::ReservationRefused;
        report.fecs.fecs_err = FecsStageError::AcrLoadFailed;
        emit_acr_notes(io, &report.fecs.acr, -16);
        emit_fecs_notes(io, &report.fecs, -16);
        emit_golden_notes(io, report, -16);
        return (-16, false);
    };
    let Some(generation) = io.fifo_owner().and_then(Owner::cache_generation) else {
        report.fecs.acr.stage_err = AcrStageError::InvalidInput;
        report.fecs.fecs_err = FecsStageError::AcrLoadFailed;
        emit_acr_notes(io, &report.fecs.acr, -22);
        emit_fecs_notes(io, &report.fecs, -22);
        emit_golden_notes(io, report, -22);
        return (-22, false);
    };
    let mut lost = false;
    let mut image_rc = 0;
    if let Some(mut capture) = capture {
        if capture.verify_parked_scope(io, PMC_OFF).is_err() {
            return (-116, true);
        }
        // The firmware console, PCI lock and FIFO cache are still held.
        // Reject inconsistent exclusions before touching the SEC2 tail.
        if let Err(rc) = capture.reserve_acr(&snap, total_vram_bytes) {
            return (rc, false);
        }
        io.scrub_note(0x70, 0x7f);
        let copied = gp104_fecs_lifecycle::run_acr_golden_context_with_residency(
            &mut ScrubAdapter { io },
            total_vram_bytes,
            snap,
            acr_fw,
            gr_nonctx,
            golden,
            workspace,
            generation,
            report,
            |adapter, span| {
                capture.reserve_golden_scratch(adapter.io, span, snap, total_vram_bytes)
            },
            |ticket, adapter, observation| ticket.observe_golden(adapter.io, observation),
            |ticket, image| ticket.retain_main_image(image),
        );
        use gp104_fecs_lifecycle::{
            GOLDEN_FLAG_SCRATCH_PLACED, GOLDEN_FLAG_SCRUBBED, GOLDEN_FLAG_UNLOAD_FAILED,
        };
        // A failed setup may have partially programmed the instance. Never
        // resume foreign lists with unverified invalidation or unload.
        lost = report.fecs.quarantined
            || report.flags & GOLDEN_FLAG_UNLOAD_FAILED != 0
            || (report.flags & GOLDEN_FLAG_SCRATCH_PLACED != 0
                && report.flags & GOLDEN_FLAG_SCRUBBED == 0)
            || capture.verify_parked_scope(io, PMC_OFF).is_err();
        image_rc = if lost {
            -116
        } else if copied.is_err() || !capture.retire(report) {
            -5
        } else {
            0
        };
        io.scrub_note(0x72, image_rc as u32);
    } else {
        let mut adapter = ScrubAdapter { io };
        gp104_fecs_lifecycle::run_acr_golden_context_trial_into(
            &mut adapter,
            total_vram_bytes,
            snap,
            acr_fw,
            gr_nonctx,
            golden,
            workspace,
            generation,
            report,
        );
    }
    let acr_rc = if report.fecs.acr.quarantined {
        -116
    } else {
        report.fecs.acr.stage_err.errno()
    };
    let fecs_rc = report.fecs.errno();
    let golden_rc = report.golden_errno();
    emit_acr_notes(io, &report.fecs.acr, acr_rc);
    emit_fecs_notes(io, &report.fecs, fecs_rc);
    emit_golden_notes(io, report, golden_rc);
    let rc = if golden_rc != 0 { golden_rc } else { image_rc };
    (rc, report.fecs.quarantined || lost)
}

#[inline(never)]
fn run_acr_phase(
    io: &mut impl ScrubIo,
    total_vram_bytes: u64,
    snap_after: Option<crate::gpu::gp10x_vpr_scrub::ProtectionSnapshot>,
    acr_fw: &crate::gpu::gp104_acr_lifecycle::AcrFirmwareSet<'_>,
    workspace: &mut crate::gpu::gp104_acr_lifecycle::AcrWorkspace,
) -> (crate::gpu::gp104_acr_lifecycle::AcrTrialReport, i32, bool) {
    use crate::gpu::gp104_acr_lifecycle::{self, AcrStageError, AcrTrialReport};

    let Some(snap) = snap_after else {
        let mut r = AcrTrialReport::empty();
        r.stage_err = AcrStageError::ReservationRefused;
        emit_acr_notes(io, &r, -16);
        return (r, -16, false);
    };
    let generation = match core::num::NonZeroU64::new(1) {
        Some(g) => g,
        None => {
            let mut r = AcrTrialReport::empty();
            r.stage_err = AcrStageError::InvalidInput;
            emit_acr_notes(io, &r, -22);
            return (r, -22, false);
        }
    };
    let mut adapter = ScrubAdapter { io };
    let r = gp104_acr_lifecycle::run_acr_load_unload_trial(
        &mut adapter,
        total_vram_bytes,
        snap,
        acr_fw,
        workspace,
        generation,
    );
    let rc = if r.quarantined {
        -116
    } else {
        r.stage_err.errno()
    };
    emit_acr_notes(io, &r, rc);
    (r, rc, r.quarantined)
}

#[inline(never)]
fn emit_acr_notes(
    io: &mut impl ScrubIo,
    r: &crate::gpu::gp104_acr_lifecycle::AcrTrialReport,
    rc: i32,
) {
    io.scrub_note(0x30, 1);
    io.scrub_note(0x31, r.placement_shadow as u32);
    io.scrub_note(0x32, (r.placement_shadow >> 32) as u32);
    io.scrub_note(0x33, r.placement_protected as u32);
    io.scrub_note(0x34, (r.placement_protected >> 32) as u32);
    io.scrub_note(0x35, rc as u32);
    io.scrub_note(0x36, r.stage_err as u32);
    io.scrub_note(0x37, r.load_mailbox0);
    io.scrub_note(0x38, r.load_mailbox1);
    io.scrub_note(0x39, r.wpr1_start as u32);
    io.scrub_note(0x3a, r.wpr1_end as u32);
    io.scrub_note(0x3b, r.wpr1_fourth);
    io.scrub_note(0x3c, u32::from(r.wpr2_clear));
    io.scrub_note(0x3d, r.unload_mailbox0);
    io.scrub_note(0x3e, r.wpr1_after_unload[0]);
    io.scrub_note(0x3f, r.wpr1_after_unload[1]);
    io.scrub_note(0x40, r.sec2_pmc_after);
    io.scrub_note(0x41, u32::from(r.window_restored));
    io.scrub_note(0x42, u32::from(r.quarantined));
    io.scrub_note(0x43, r.wpr_readback_err);
    let pmu_flags = u32::from(r.pmu_reset_ok)
        | (u32::from(r.pmu_started) << 1)
        | (u32::from(r.pmu_teardown_ok) << 2)
        | (u32::from(r.wpr1_released_after_unload) << 3);
    io.scrub_note(0x44, r.unload_protocol as u32);
    io.scrub_note(0x45, pmu_flags);
    io.scrub_note(0x46, r.unload_mailbox1);
    io.scrub_note(0x47, r.pmu_cpuctl_after);
}

/// Operational verdict of a bounded scrub + safe-page PRAMIN VRAM roundtrip trial.
/// Never grants VRAM ownership, VRAM reuse, or cryptographic authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VramCheckTrialReport {
    pub scrub: ScrubTrialReport,
    pub phys_addr: u64,
    pub matched_dwords: u32,
    pub restored_dwords: u32,
    pub window_restored: bool,
    pub quarantined: bool,
}

impl VramCheckTrialReport {
    pub const fn grants_vram_ownership(&self) -> bool {
        false
    }

    pub const fn hardware_auth_verified(&self) -> bool {
        false
    }
}

#[inline(never)]
fn run_vram_phase(
    io: &mut impl ScrubIo,
    total_vram_bytes: u64,
    snap_after: Option<crate::gpu::gp10x_vpr_scrub::ProtectionSnapshot>,
) -> (
    Result<crate::gpu::gp104_vram_check::VramRoundtripReport, i32>,
    bool,
) {
    use crate::gpu::gp104_vram_check::{
        self, ExclusionKind, VramCheckError, VramExclusion, GP104_STAGE_BASE, GP104_STAGE_BYTES,
        LOW_VBIOS_GUARD_BYTES,
    };

    let Some(snap) = snap_after else {
        io.scrub_note(0x20, 1);
        io.scrub_note(0x21, 0);
        io.scrub_note(0x22, 0);
        io.scrub_note(0x23, (-116i32) as u32);
        io.scrub_note(0x24, 0);
        io.scrub_note(0x25, 0);
        io.scrub_note(0x26, 0);
        io.scrub_note(0x27, 0);
        return (Err(-116), false);
    };
    let env = snap.protection_envelope(total_vram_bytes);
    let extras = [
        VramExclusion {
            base: 0,
            size: LOW_VBIOS_GUARD_BYTES,
            kind: ExclusionKind::DisplayBootFb,
        },
        VramExclusion {
            base: GP104_STAGE_BASE,
            size: GP104_STAGE_BYTES,
            kind: ExclusionKind::EngineStaging,
        },
    ];
    let phys = match gp104_vram_check::select_probe_page(total_vram_bytes, &env, &extras) {
        Ok(addr) => addr,
        Err(_) => {
            io.scrub_note(0x20, 1);
            io.scrub_note(0x21, 0);
            io.scrub_note(0x22, 0);
            io.scrub_note(0x23, (-28i32) as u32);
            io.scrub_note(0x24, 0);
            io.scrub_note(0x25, 0);
            io.scrub_note(0x26, 0);
            io.scrub_note(0x27, 0);
            return (Err(-28), false);
        }
    };
    io.scrub_note(0x20, 1);
    io.scrub_note(0x21, phys as u32);
    io.scrub_note(0x22, (phys >> 32) as u32);
    let mut adapter = ScrubAdapter { io };
    let res = gp104_vram_check::probe_page_roundtrip(&mut adapter, phys);
    let (rc, matched, restored, win_ok, quarantine) = match res {
        Ok(r) => (
            0i32,
            r.matched_dwords,
            r.restored_dwords,
            r.window_restored,
            false,
        ),
        Err(VramCheckError::NoSafePage) => (-28, 0, 0, false, false),
        Err(VramCheckError::InvalidWindow) => (-22, 0, 0, true, false),
        Err(VramCheckError::PriError) => (-5, 0, 0, true, false),
        Err(VramCheckError::ReadbackMismatch { matched, .. }) => (
            -5,
            matched,
            gp104_vram_check::PROBE_DWORDS as u32,
            true,
            false,
        ),
        Err(VramCheckError::RestoreUnverified {
            restored_dwords,
            window_restored,
        }) => (-116, 0, restored_dwords, window_restored, true),
    };
    io.scrub_note(0x23, rc as u32);
    io.scrub_note(0x24, matched);
    io.scrub_note(0x25, restored);
    io.scrub_note(0x26, u32::from(win_ok));
    io.scrub_note(0x27, u32::from(quarantine));
    let mapped = res.map_err(|_| rc);
    (mapped, quarantine)
}

struct ScrubAdapter<'a, I> {
    io: &'a mut I,
}

enum ScrubMode<'a> {
    Diagnostic,
    Vram,
    Initial(&'a handoff::ProtectionCycle, &'a mut Option<[u32; 3]>),
}

impl ScrubMode<'_> {
    fn snapshot(
        &self,
        adapter: &mut ScrubAdapter<'_, impl ScrubIo>,
        phase: u32,
        check: &mut handoff::ScrubCheck,
    ) -> Result<crate::gpu::gp10x_vpr_scrub::ProtectionSnapshot, nv_rs_abi::NvStatus> {
        match self {
            Self::Initial(boot, _) => boot.after_scrub(adapter.io, phase, check).map_err(|rc| {
                check.error = Some(rc);
                crate::rmapi::status::INVALID_STATE
            }),
            _ => crate::gpu::gp10x_vpr_scrub::ProtectionSnapshot::read_with_fwsec(adapter, true),
        }
    }
}

impl<I: ScrubIo> crate::gpu::registers::RegisterIo for ScrubAdapter<'_, I> {
    fn read32(&mut self, offset: u32) -> Result<u32, nv_rs_abi::NvStatus> {
        self.io
            .scrub_read32(offset)
            .map_err(|_| crate::rmapi::status::INVALID_STATE)
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), nv_rs_abi::NvStatus> {
        self.io
            .scrub_write32(offset, value)
            .map_err(|_| crate::rmapi::status::INVALID_STATE)
    }
}

impl<I: ScrubIo> crate::gpu::gp10x_vpr_scrub::Io for ScrubAdapter<'_, I> {
    fn delay_us(&mut self, microseconds: u32) {
        self.io.delay_us(microseconds);
    }

    fn sleep_ms(&mut self, milliseconds: u32) {
        self.io.sleep_ms(milliseconds);
    }

    fn monotonic_ns(&mut self) -> u64 {
        self.io.monotonic_ns()
    }
}

impl<I: ScrubIo> crate::gpu::gp104_acr_lifecycle::AcrIo for ScrubAdapter<'_, I> {
    fn delay_us(&mut self, microseconds: u32) {
        self.io.delay_us(microseconds);
    }

    fn sleep_ms(&mut self, milliseconds: u32) {
        self.io.sleep_ms(milliseconds);
    }

    fn monotonic_ns(&mut self) -> u64 {
        self.io.monotonic_ns()
    }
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
    image_bytes: u32,
    inventory: boot_inventory::BootInventory,
}

fn read(io: &mut impl Io, offset: u32) -> Result<u32, i32> {
    valid_word(io.read32(offset)?)
}

fn valid_word(v: u32) -> Result<u32, i32> {
    if crate::gpu::bar0_poll::is_pri_fault_word(v) {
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
    identity_with_pmc(io, PMC_OFF).map(|_| ())
}

fn identity_with_pmc(io: &mut impl Io, pmc: u32) -> Result<[u32; 2], i32> {
    io.owned()?;
    for (r, v) in [
        (0, 0x134000a1),
        (0xa00, 0x134a1000),
        (0x200, pmc),
        (0x100ce0, 0x208),
    ] {
        expect(io, r, v)?;
    }
    let screen = expect(io, 0x619f00, 9)?;
    let work = expect(io, 0x619f04, 0x20e09)?;
    expect(io, 0x6194e8, 0x803)?;
    expect(io, 0x610490, 0x48070088)?;
    Ok([screen, work])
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
    empty_channels(io, mask)?;
    io.note(code, 4096);
    Ok(())
}

fn empty_channels(io: &mut impl Io, mask: u32) -> Result<(), i32> {
    scan_empty_channels(mask, |reg, want| expect(io, reg, want))
}

fn empty_lists(check: &mut impl FnMut(u32, u32) -> Result<u32, i32>) -> Result<(), i32> {
    for list in 0..7 {
        check(0x2284 + list * 8, 0)?;
    }
    Ok(())
}

#[inline(never)]
fn scan_empty_channels(
    mask: u32,
    mut check: impl FnMut(u32, u32) -> Result<u32, i32>,
) -> Result<(), i32> {
    check(SCHEDULING_DISABLE, mask)?;
    check(PREEMPT, 0)?;
    check(0x2008, 4096)?;
    empty_lists(&mut check)?;
    for id in 0..4096 {
        check(0x800000 + id * 8, 0)?;
        check(0x800004 + id * 8, 0)?;
    }
    check(0x2008, 4096)?;
    check(PREEMPT, 0)?;
    check(SCHEDULING_DISABLE, mask)?;
    Ok(())
}

/// Read-only veto for the initial Max-Q probe (stock divergence SD-34).
/// Hold D0, exclusive BAR0 and PCI configuration across the scan, after
/// draining PCI DMA. The caller must revalidate that same lease on return.
/// A quiet scheduler grants no ownership of lists, channels or memory.
#[inline(never)]
pub fn inspect_initial(
    scratch: &mut [TopologyScratch; 2],
    mut read: impl FnMut(u32) -> Result<u32, i32>,
) -> Result<(), i32> {
    let [first, last] = scratch;
    let mut sample = |reg| {
        let word = valid_word(read(reg)?)?;
        // Bound mask reads before the generic decoder uses the lane count.
        if (reg == 0x2004 && word != 4) || (reg == 0x200 && word != PMC_OFF) {
            return Err(-116);
        }
        Ok(word)
    };
    fifo::check_enabled(first, &mut sample)?;
    let mut check = |reg, want| {
        let word = sample(reg)?;
        (word == want).then_some(word).ok_or(-116)
    };
    scan_empty_channels(0, &mut check)?;
    empty_lists(&mut check)?;
    fifo::check_enabled(last, &mut sample)?;
    // Both samples already require the four exact PBDMA masks. Compare
    // the entire PTOP too, including fields outside the routing checks.
    if !matches(&first.words, &last.words) {
        return Err(-116);
    }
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

/// Compare complete GP104 register snapshots without external memory
/// calls in the kernel object. Include every raw word, even on idle lanes.
#[inline(never)]
pub fn matches<const N: usize>(a: &[u32; N], b: &[u32; N]) -> bool {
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
    parked_with_pmc(io, scratch, topo, PMC_OFF).map(|_| ())
}

fn parked_with_pmc(
    io: &mut impl Io,
    scratch: &mut TopologyScratch,
    topo: &Topology,
    pmc: u32,
) -> Result<[u32; 2], i32> {
    let surfaces = identity_with_pmc(io, pmc)?;
    fifo::check_parked(scratch, |r| read(io, r))?;
    if !unchanged(scratch, topo) {
        return Err(-116);
    }
    Ok(surfaces)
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

fn scheduling_order(records: &[EngineRecord]) -> Result<([u32; 7], u32), i32> {
    validate_records(records).map_err(|_| -71)?;
    let mut masks = [0; 7];
    let mut mask = 0u32;
    for i in 0..9 {
        let (list, _, _) = row(records, i).map_err(|_| -71)?;
        let n = mask.count_ones() as usize;
        if mask & (1 << list) == 0 {
            mask |= 1 << list;
            masks[n] = mask;
        }
    }
    if mask != 127 {
        return Err(-71);
    }
    let engines = disabled_mask(records)?;
    Ok((masks, engines))
}

#[inline(never)]
fn enabled_baseline(
    io: &mut impl Io,
    scratch: &mut TopologyScratch,
    topo: &Topology,
    engines: u32,
) -> Result<[u32; 12], i32> {
    let initial = sample(io, 1, engines)?;
    let capacity = init::capacity(initial[0], None).map_err(|_| -22)?;
    for (code, gr) in [(0xd, true), (0xe, false)] {
        let size = request(capacity, gr).map_err(|_| -22)?.size;
        io.note(code, u32::try_from(size).map_err(|_| -22)?);
    }
    empty(io, 0, 0x0f)?;
    fifo::check_enabled(scratch, |r| read(io, r))?;
    if !unchanged(scratch, topo) {
        return Err(-116);
    }
    // Recheck the post-scan state before touching the scheduler.
    // From here on all twelve words must match bit for bit.
    let baseline = sample(io, 0x80, engines)?;
    if !preflight(initial, &baseline) || !matches(&sample(io, 0xa0, engines)?, &baseline) {
        return Err(-116);
    }
    Ok(baseline)
}

#[inline(never)]
fn park_lists(
    io: &mut impl Io,
    masks: &[u32; 7],
    attempted: &mut u32,
    uncertain: &mut bool,
    scratch: &mut TopologyScratch,
    topo: &Topology,
) -> Result<(), i32> {
    let mut current = 0;
    for (i, &next) in masks.iter().enumerate() {
        change(io, current, next, || {
            *attempted = i as u32 + 1;
            *uncertain = true;
        })?;
        *uncertain = false;
        current = next;
        io.note(0x10 + i as u32, current);
    }
    parked(io, scratch, topo)?;
    io.note(0x17, 127);
    empty(io, 127, 0x1a)?;
    Ok(())
}

impl Storage {
    fn require_unused(&self) -> Result<(), i32> {
        if self.used != 0 {
            return Err(-16);
        }
        Ok(())
    }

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
        let (masks, engines) = scheduling_order(cache.records())?;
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
            && (self.image_bytes == 0 || self.inventory.retired(self.cache.owner()))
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
        self.require_unused()?;
        self.used = 1;
        let qualify = io.nvdec_qualify();
        if qualify && (!io.nvdec_capacity() || !io.nvdec_observe()) {
            return Err(-22);
        }
        let (masks, engines) = self.prepare(io)?;
        let cache = self.cache.published(self.cache.owner()).map_err(|_| -116)?;
        let io = &mut binding::Bound::new(io, &cache, qualify)?;
        let baseline = enabled_baseline(io, &mut self.scratch, &self.topology, engines)?;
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
            park_lists(
                io,
                &masks,
                &mut self.attempted,
                &mut uncertain,
                &mut self.scratch,
                &self.topology,
            )?;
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

    /// Executes the bounded signed NVDEC scrubber trial (`nvdec_mode == 4`)
    /// under the exact same exclusive 7-runlist parked window as qualification.
    ///
    /// Guarantees:
    /// - Validates `Scrubber::parse(scrubber_blob)` before any hardware write.
    /// - Requires `Signature::Production` (`WPR_DEBUG_MODE == 0`), `IMEM`/`DMEM`
    ///   capacity verification, and confirmed initial NVDEC stop (`CPUCTL`/`DMACTL`).
    /// - Always retires NVDEC via [`crate::gpu::gp10x_vpr_scrub::retire`]; if
    ///   disable or `PMC_ENABLE == PMC_OFF` readback cannot be verified, sets
    ///   strict quarantine (keeps all 7 runlists suspended) and returns `-116`.
    /// - Never claims cryptographic hardware authentication from HALT/mailbox 0.
    #[inline(never)]
    pub fn run_scrub_trial(
        &mut self,
        io: &mut impl ScrubIo,
        scrubber_blob: &[u8],
    ) -> Result<ScrubTrialReport, i32> {
        self.run_scrub_trial_inner(io, scrubber_blob, ScrubMode::Diagnostic, None, None, None)
            .map(|(scrub, _, _)| scrub)
    }

    /// Only the first allocator may call this entry. The same PCI and PM
    /// exclusions remain held when the seven lists are returned. The
    /// diagnostic scrub entry never issues a control reservation.
    #[inline(never)]
    pub fn run_initial_scrub(
        &mut self,
        io: &mut impl ScrubIo,
        blob: &[u8],
    ) -> Result<InitialScrubReport, i32> {
        self.reserve_first_owner(io, blob, InitialArena::Control)
    }

    /// SD-34. Select the extent once, before the signed scrub. The boot
    /// inventory owns it under its own cache token. The PCI caller retains
    /// this storage, power and all exclusions until verified RM retirement.
    #[inline(never)]
    pub fn reserve_first_owner(
        &mut self,
        io: &mut impl ScrubIo,
        blob: &[u8],
        arena: InitialArena,
    ) -> Result<InitialScrubReport, i32> {
        use crate::mmu::gp10x_reservations::maxq::TOP;
        self.require_unused()?;
        let boot = handoff::protection_cycle(io)?;
        if !boot.firmware_boot(TOP) {
            return Err(-16);
        }
        let mut observed = None;
        let (report, _, _) = self.run_scrub_trial_inner(
            io,
            blob,
            ScrubMode::Initial(&boot, &mut observed),
            None,
            None,
            None,
        )?;
        let vpr = observed.ok_or(-116)?;
        let surfaces = identity_with_pmc(io, PMC_OFF)?;
        let cycle = handoff::protection_cycle(io)?;
        if !self.provider_retained()
            || !cycle.released_from(&boot, TOP, vpr)
            || boot.snapshot.fwsec_scratch != Some(report.fwsec_before)
            || cycle.snapshot.fwsec_scratch != Some(report.fwsec_after)
        {
            return Err(-116);
        }
        io.scrub_note(0xb4, 1);
        let owner = self.cache.owner();
        self.inventory.observe_surfaces(surfaces)?;
        self.inventory.reserve_acr(
            owner,
            read(io, 0x100ce0)?,
            TOP,
            report.fwsec_before,
            &cycle.snapshot,
        )?;
        let reserved = self.inventory.reserve_initial(owner, arena)?;
        io.owned()?;
        Ok(InitialScrubReport {
            scrub: report,
            vpr,
            reserved,
        })
    }

    /// Runs the bounded scrub trial and, only when VPR/WPR2 are released and
    /// NVDEC is retired cleanly at `PMC_OFF`, performs a conservative 64-byte
    /// PRAMIN roundtrip with unconditional restore and quarantine on failure.
    #[inline(never)]
    pub fn run_vram_check_trial(
        &mut self,
        io: &mut impl ScrubIo,
        scrubber_blob: &[u8],
    ) -> Result<VramCheckTrialReport, i32> {
        let (scrub, vram, _) =
            self.run_scrub_trial_inner(io, scrubber_blob, ScrubMode::Vram, None, None, None)?;
        let vram = vram.ok_or(-116)?;
        Ok(VramCheckTrialReport {
            scrub,
            phys_addr: vram.phys_addr,
            matched_dwords: vram.matched_dwords,
            restored_dwords: vram.restored_dwords,
            window_restored: vram.window_restored,
            quarantined: false,
        })
    }

    /// Runs the bounded scrub trial and, only after clean NVDEC retirement at
    /// `PMC_OFF`, runs the 3-client `linux-firmware` SEC2 ACR load/unload trial
    /// using the caller-owned heap workspace. Strict quarantine on any
    /// unverified unload, WPR1 release, SEC2 PMC return, or `BAR0_WINDOW` restore.
    #[inline(never)]
    pub fn run_acr_check_trial(
        &mut self,
        io: &mut impl ScrubIo,
        scrubber_blob: &[u8],
        acr_fw: &crate::gpu::gp104_acr_lifecycle::AcrFirmwareSet<'_>,
        workspace: &mut crate::gpu::gp104_acr_lifecycle::AcrWorkspace,
    ) -> Result<AcrCheckTrialReport, i32> {
        let (scrub, _, acr) = self.run_scrub_trial_inner(
            io,
            scrubber_blob,
            ScrubMode::Diagnostic,
            Some((acr_fw, workspace)),
            None,
            None,
        )?;
        let acr = acr.ok_or(-116)?;
        Ok(AcrCheckTrialReport { scrub, acr })
    }

    /// Runs the bounded scrub trial and, only after clean NVDEC retirement at
    /// `PMC_OFF`, runs the bounded ACR load -> GR non-context init -> SEC2 LS ->
    /// FECS/GPCCS bootstrap -> `FECS_READY` + `FECS_CONTEXT_BYTES` -> reverse
    /// teardown -> PMU ACR unload (`0x1d`) trial.
    #[inline(never)]
    pub fn run_fecs_check_trial(
        &mut self,
        io: &mut impl ScrubIo,
        scrubber_blob: &[u8],
        acr_fw: &crate::gpu::gp104_acr_lifecycle::AcrFirmwareSet<'_>,
        gr_nonctx: &[u8],
        workspace: &mut crate::gpu::gp104_acr_lifecycle::AcrWorkspace,
    ) -> Result<FecsCheckTrialReport, i32> {
        let mut fecs = crate::gpu::gp104_fecs_lifecycle::FecsTrialReport::empty();
        let scrub = self.run_fecs_check_trial_into(
            io,
            scrubber_blob,
            acr_fw,
            gr_nonctx,
            workspace,
            &mut fecs,
        )?;
        Ok(FecsCheckTrialReport { scrub, fecs })
    }

    /// Zero-copy variant for kernel targets (no aggregate `FecsTrialReport` return).
    #[inline(never)]
    pub fn run_fecs_check_trial_into(
        &mut self,
        io: &mut impl ScrubIo,
        scrubber_blob: &[u8],
        acr_fw: &crate::gpu::gp104_acr_lifecycle::AcrFirmwareSet<'_>,
        gr_nonctx: &[u8],
        workspace: &mut crate::gpu::gp104_acr_lifecycle::AcrWorkspace,
        out: &mut crate::gpu::gp104_fecs_lifecycle::FecsTrialReport,
    ) -> Result<ScrubTrialReport, i32> {
        let (scrub, _, _) = self.run_scrub_trial_inner(
            io,
            scrubber_blob,
            ScrubMode::Diagnostic,
            None,
            Some((acr_fw, gr_nonctx, workspace, out)),
            None,
        )?;
        Ok(scrub)
    }

    /// Zero-copy Phase 5 Golden Context GR trial variant for kernel targets.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn run_golden_check_trial_into(
        &mut self,
        io: &mut impl ScrubIo,
        scrubber_blob: &[u8],
        acr_fw: &crate::gpu::gp104_acr_lifecycle::AcrFirmwareSet<'_>,
        gr_nonctx: &[u8],
        golden: &crate::gpu::gp104_fecs_lifecycle::GoldenFirmwareSet<'_>,
        workspace: &mut crate::gpu::gp104_acr_lifecycle::AcrWorkspace,
        out: &mut crate::gpu::gp104_fecs_lifecycle::GoldenTrialReport,
    ) -> Result<ScrubTrialReport, i32> {
        self.run_residency_check_trial_into(
            io,
            scrubber_blob,
            acr_fw,
            gr_nonctx,
            golden,
            workspace,
            out,
            None,
        )
    }

    /// The optional private host allocation belongs to this one probe.
    /// On any failure, including a failed FIFO restore, leave no image.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn run_residency_check_trial_into(
        &mut self,
        io: &mut impl ScrubIo,
        scrubber_blob: &[u8],
        acr_fw: &crate::gpu::gp104_acr_lifecycle::AcrFirmwareSet<'_>,
        gr_nonctx: &[u8],
        golden: &crate::gpu::gp104_fecs_lifecycle::GoldenFirmwareSet<'_>,
        workspace: &mut crate::gpu::gp104_acr_lifecycle::AcrWorkspace,
        out: &mut crate::gpu::gp104_fecs_lifecycle::GoldenTrialReport,
        shadow: Option<&mut [u8]>,
    ) -> Result<ScrubTrialReport, i32> {
        let mut shadow = shadow;
        if let Some(dst) = shadow.as_deref_mut() {
            if dst.len() != crate::gpu::gp104_fecs_lifecycle::GOLDEN_MAX_CTX_ALLOC as usize {
                return Err(-22);
            }
            crate::le::idx::zero(dst);
        }
        let result = self.run_scrub_trial_inner(
            io,
            scrubber_blob,
            ScrubMode::Diagnostic,
            None,
            None,
            Some((
                acr_fw,
                gr_nonctx,
                golden,
                workspace,
                out,
                shadow.as_deref_mut(),
            )),
        );
        let (scrub, _, _) = match result {
            Ok(trial) => trial,
            Err(e) => {
                if let Some(dst) = shadow {
                    crate::le::idx::zero(dst);
                }
                return Err(e);
            }
        };
        if shadow.is_some() {
            self.image_bytes = out.fecs.fecs_context_bytes;
            io.scrub_note(0x73, self.image_bytes);
            self.inventory.publish(io);
        }
        Ok(scrub)
    }

    #[inline(never)]
    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    fn run_scrub_trial_inner(
        &mut self,
        io: &mut impl ScrubIo,
        scrubber_blob: &[u8],
        mut mode: ScrubMode<'_>,
        acr_ctx: Option<(
            &crate::gpu::gp104_acr_lifecycle::AcrFirmwareSet<'_>,
            &mut crate::gpu::gp104_acr_lifecycle::AcrWorkspace,
        )>,
        fecs_ctx: Option<(
            &crate::gpu::gp104_acr_lifecycle::AcrFirmwareSet<'_>,
            &[u8],
            &mut crate::gpu::gp104_acr_lifecycle::AcrWorkspace,
            &mut crate::gpu::gp104_fecs_lifecycle::FecsTrialReport,
        )>,
        golden_ctx: Option<(
            &crate::gpu::gp104_acr_lifecycle::AcrFirmwareSet<'_>,
            &[u8],
            &crate::gpu::gp104_fecs_lifecycle::GoldenFirmwareSet<'_>,
            &mut crate::gpu::gp104_acr_lifecycle::AcrWorkspace,
            &mut crate::gpu::gp104_fecs_lifecycle::GoldenTrialReport,
            Option<&mut [u8]>,
        )>,
    ) -> Result<
        (
            ScrubTrialReport,
            Option<crate::gpu::gp104_vram_check::VramRoundtripReport>,
            Option<crate::gpu::gp104_acr_lifecycle::AcrTrialReport>,
        ),
        i32,
    > {
        use crate::gpu::gp10x_vpr_scrub::{self, Error as ScrubError, Scrubber, TOP_NVDEC};
        use crate::gpu::nvdec_hs_run::{CPUCTL, PMC_ENABLE};
        const NVDEC_BASE: u32 = 0x8_4000;

        self.require_unused()?;
        if !io.nvdec_qualify() || !io.nvdec_capacity() || !io.nvdec_observe() {
            return Err(-22);
        }
        if Scrubber::parse(scrubber_blob).is_none() {
            return Err(-22);
        }
        self.used = 1;

        let (masks, engines) = self.prepare(io)?;
        let cache = self.cache.published(self.cache.owner()).map_err(|_| -116)?;
        let io = &mut binding::Bound::new(io, &cache, true)?;
        let baseline = enabled_baseline(io, &mut self.scratch, &self.topology, engines)?;
        {
            use crate::gpu::gp104_nvdec_signature::Signature;
            if Signature::from_pmu(baseline[7]) != Signature::Production {
                return Err(-129);
            }
        }
        let saved = Cursors::capture(io)?;
        if !saved.full_cycles() {
            return Err(-116);
        }
        let probe = self.probe.write(Probe::new());
        let mut nvdec = nvdec::Inputs::default();
        let mut uncertain = false;
        let mut quarantine = false;

        let op: Result<
            (
                ScrubTrialReport,
                Option<crate::gpu::gp104_vram_check::VramRoundtripReport>,
                Option<crate::gpu::gp104_acr_lifecycle::AcrTrialReport>,
            ),
            i32,
        > = (|| {
            park_lists(
                io,
                &masks,
                &mut self.attempted,
                &mut uncertain,
                &mut self.scratch,
                &self.topology,
            )?;
            io.note(0xf0, 1);
            nvdec.before(io, false)?;
            let first = protections(io, probe, &saved, 0x20)?;
            nvdec.after(io, false, &first)?;
            parked(io, &mut self.scratch, &self.topology)?;
            nvdec.before(io, true)?;
            if !matches(&protections(io, probe, &saved, 0x30)?, &first) {
                return Err(-116);
            }
            nvdec.after(io, true, &first)?;
            if !matches(&sample(io, 0x40, engines)?, &baseline) {
                return Err(-116);
            }
            empty(io, 127, 0x4d)?;
            parked(io, &mut self.scratch, &self.topology)?;
            io.note(0x4c, 127);

            const OBSERVED_FLAGS: u32 = 1 | (1 << 2) | (1 << 4) | (1 << 5);
            if nvdec.flags() != OBSERVED_FLAGS || baseline[11] & 6 != 0 || probe.recovery_required()
            {
                return Err(-16);
            }
            self.provider
                .construct(io, &nvdec, &baseline, &first, &cache)?;
            let _parked =
                self.power
                    .run(io, &baseline, &mut self.scratch, &self.topology, &saved)?;

            // Pre-scrub qualification succeeded cleanly with PMC back at OFF.
            // Sample FwSec +ca8 scratch words before running the scrubber.
            let fwsec_before = [
                io.scrub_read32(gp10x_vpr_scrub::FWSEC_SCRATCH_BASE)
                    .unwrap_or(u32::MAX),
                io.scrub_read32(gp10x_vpr_scrub::FWSEC_SCRATCH_END)
                    .unwrap_or(u32::MAX),
            ];
            io.scrub_note(0x00, 1);
            let initial = matches!(mode, ScrubMode::Initial(..));
            let mut check = handoff::ScrubCheck::default();
            let mut adapter = ScrubAdapter { io };
            let scrub_res =
                gp10x_vpr_scrub::scrub_with_snapshot(&mut adapter, scrubber_blob, |a| {
                    mode.snapshot(a, 0, &mut check)
                });
            let (err_kind, err_rc, halted_cleanly, mailbox0, vpr_locked_after, wpr2_active_after) =
                match scrub_res {
                    Ok(outcome) => (
                        0u32,
                        0i32,
                        outcome.halted_cleanly,
                        outcome.mailbox0,
                        outcome.vpr_locked_after,
                        outcome.wpr2_active_after,
                    ),
                    Err(ScrubError::Image) => (1, -22, false, 0, true, true),
                    Err(ScrubError::NoEngine) => (2, -19, false, 0, true, true),
                    Err(ScrubError::Timeout) => (3, -110, false, 0, true, true),
                    Err(ScrubError::Mailbox(mb)) => (4, -5, true, mb, true, true),
                    Err(ScrubError::StillLocked) => (5, -16, true, 0, true, true),
                    Err(ScrubError::ShutdownUnverified(_)) => {
                        quarantine = true;
                        (6, -116, false, 0, true, true)
                    }
                    Err(ScrubError::Register(_)) => (7, -5, false, 0, true, true),
                };

            // On error scrub_with_snapshot may already have disabled NVDEC.
            // SD-34 must not read the retired Falcon for diagnostics.
            let mut diagnostic = |offset| {
                if initial && err_rc != 0 {
                    u32::MAX
                } else {
                    io.scrub_read32(NVDEC_BASE + offset).unwrap_or(u32::MAX)
                }
            };
            let cpuctl = diagnostic(CPUCTL);
            let mbox1 = diagnostic(0x044);
            let irqstat = diagnostic(0x008);
            let sctl = diagnostic(0x240);

            // Always ensure NVDEC is retired and PMC_ENABLE == PMC_OFF.
            let mut adapter = ScrubAdapter { io };
            let retired_ok = gp10x_vpr_scrub::top_engine(&mut adapter, TOP_NVDEC)
                .ok()
                .flatten()
                .is_some_and(|eng| gp10x_vpr_scrub::retire(&mut adapter, eng).is_ok());
            let pmc_after = io.scrub_read32(PMC_ENABLE).unwrap_or(u32::MAX);
            let pmc_restored = retired_ok && pmc_after == PMC_OFF;
            if !pmc_restored {
                quarantine = true;
                self.power.lost = true;
            }

            // SD-34 cannot resume the seven lists if either protected
            // readback is uncertain. Never retry a failed cursor capture.
            let snap_after = if initial && (err_rc != 0 || !pmc_restored) {
                None
            } else {
                mode.snapshot(&mut ScrubAdapter { io }, 1, &mut check).ok()
            };
            if initial && snap_after.is_none() {
                quarantine = true;
                self.power.lost = true;
            }
            let vpr_info_after = snap_after.map_or(u32::MAX, |s| s.vpr_info);
            let wpr2_lo_after = snap_after.map_or(u32::MAX, |s| s.wpr2[0]);
            let wpr2_hi_after = snap_after.map_or(u32::MAX, |s| s.wpr2[1]);
            let fwsec_after = snap_after
                .and_then(|s| s.fwsec_scratch)
                .unwrap_or([u32::MAX, u32::MAX]);

            if let (ScrubMode::Initial(_, out), Some(halt), Some(pmc)) =
                (&mut mode, check.halt_vpr, snap_after)
            {
                // Both observations were made while all seven lists were
                // parked. Report their actual values without further I/O.
                let returned = [pmc.vpr_start_word, pmc.vpr_end_word, pmc.vpr_info];
                for (i, word) in halt.into_iter().chain(returned).enumerate() {
                    io.scrub_note(0xd1 + i as u32, word);
                }
                **out = Some(halt);
            }
            check.report(io);
            io.scrub_note(0x01, err_rc as u32);
            io.scrub_note(0x02, err_kind);
            io.scrub_note(0x03, mailbox0);
            io.scrub_note(0x04, mbox1);
            io.scrub_note(0x05, cpuctl);
            io.scrub_note(0x06, irqstat);
            io.scrub_note(0x07, sctl);
            io.scrub_note(0x08, vpr_info_after);
            io.scrub_note(0x09, wpr2_lo_after);
            io.scrub_note(0x0a, wpr2_hi_after);
            io.scrub_note(0x0b, pmc_after);
            io.scrub_note(0x0c, u32::from(quarantine));
            io.scrub_note(0x0d, fwsec_before[0]);
            io.scrub_note(0x0e, fwsec_before[1]);
            io.scrub_note(0x0f, fwsec_after[0]);
            io.scrub_note(0x10, fwsec_after[1]);

            if quarantine {
                return Err(-116);
            }
            if err_rc != 0 {
                return Err(err_rc);
            }
            let scrub_report = ScrubTrialReport {
                halted_cleanly,
                mailbox0,
                vpr_locked_after,
                wpr2_active_after,
                pmc_restored,
                quarantined: quarantine,
                fwsec_before,
                fwsec_after,
            };
            if let Some((acr_fw, gr_nonctx, golden, workspace, golden_out, shadow)) = golden_ctx {
                if shadow.is_some()
                    && (self.attempted != 7
                        || self.power.pending
                        || self.power.lost
                        || !self.provider.matches(&cache)
                        || probe.recovery_required()
                        || !halted_cleanly
                        || !pmc_restored
                        || vpr_locked_after
                        || wpr2_active_after)
                {
                    quarantine = true;
                    self.power.lost = true;
                    return Err(-116);
                }
                let raw = if shadow.is_some() {
                    expect(io, 0x100ce0, 0x208)?
                } else {
                    0x208
                };
                let total_vram_bytes = crate::mmu::gp10x_vram::Gp10xCapacity::from_register(
                    crate::gpu::legacy_hal::chip::ChipId::Gp104,
                    raw,
                )
                .map_err(|_| -116)?
                .addressable_bytes();
                let (golden_rc, golden_quarantine) = run_golden_phase(
                    io,
                    total_vram_bytes,
                    snap_after,
                    acr_fw,
                    gr_nonctx,
                    golden,
                    workspace,
                    golden_out,
                    shadow.map(|dst| {
                        residency::Capture::new(
                            cache.owner(),
                            &mut self.scratch,
                            &self.topology,
                            dst,
                            &mut self.inventory,
                            raw,
                            fwsec_before,
                        )
                    }),
                );
                if golden_quarantine {
                    quarantine = true;
                    self.power.lost = true;
                    return Err(-116);
                }
                if golden_rc != 0 {
                    return Err(golden_rc);
                }
                return Ok((scrub_report, None, None));
            }
            if let Some((acr_fw, gr_nonctx, workspace, fecs_out)) = fecs_ctx {
                let total_vram_bytes = crate::mmu::gp10x_vram::Gp10xCapacity::from_register(
                    crate::gpu::legacy_hal::chip::ChipId::Gp104,
                    0x208,
                )
                .map_err(|_| -116)?
                .addressable_bytes();
                let (fecs_rc, fecs_quarantine) = run_fecs_phase(
                    io,
                    total_vram_bytes,
                    snap_after,
                    acr_fw,
                    gr_nonctx,
                    workspace,
                    fecs_out,
                );
                if fecs_quarantine {
                    quarantine = true;
                    self.power.lost = true;
                    return Err(-116);
                }
                if fecs_rc != 0 {
                    return Err(fecs_rc);
                }
                return Ok((scrub_report, None, None));
            }
            if let Some((acr_fw, workspace)) = acr_ctx {
                let total_vram_bytes = crate::mmu::gp10x_vram::Gp10xCapacity::from_register(
                    crate::gpu::legacy_hal::chip::ChipId::Gp104,
                    0x208,
                )
                .map_err(|_| -116)?
                .addressable_bytes();
                let (acr_report, acr_rc, acr_quarantine) =
                    run_acr_phase(io, total_vram_bytes, snap_after, acr_fw, workspace);
                if acr_quarantine {
                    quarantine = true;
                    self.power.lost = true;
                    return Err(-116);
                }
                if acr_rc != 0 {
                    return Err(acr_rc);
                }
                return Ok((scrub_report, None, Some(acr_report)));
            }
            if !matches!(mode, ScrubMode::Vram) {
                return Ok((scrub_report, None, None));
            }
            let total_vram_bytes = crate::mmu::gp10x_vram::Gp10xCapacity::from_register(
                crate::gpu::legacy_hal::chip::ChipId::Gp104,
                0x208,
            )
            .map_err(|_| -116)?
            .addressable_bytes();
            let (vram_res, vram_quarantine) = run_vram_phase(io, total_vram_bytes, snap_after);
            if vram_quarantine {
                quarantine = true;
                self.power.lost = true;
                return Err(-116);
            }
            let vram_report = vram_res?;
            Ok((scrub_report, Some(vram_report), None))
        })();

        // Strict quarantine: never resume runlists when engine stop or PMC return is unverified.
        let restored = if quarantine || self.power.pending || self.power.lost {
            io.note(
                0x76,
                u32::from(self.power.pending) | u32::from(self.power.lost || quarantine) << 1,
            );
            Err(-116)
        } else {
            restore(io, &masks, &mut self.attempted, uncertain)
        };
        io.note(0x58, op.as_ref().err().copied().unwrap_or(0) as u32);
        io.note(0x59, self.attempted);
        io.note(0x5a, probe.recovery_required() as u32);
        restored?;
        let report = op?;
        io.owned()?;
        if !self.provider.matches(&cache) {
            return Err(-116);
        }
        io.note(0xf1, nvdec.flags());
        self.complete = true;
        io.note(0x5b, 1);
        Ok(report)
    }
}

#[cfg(test)]
#[path = "gp104_window_tests.rs"]
mod tests;
