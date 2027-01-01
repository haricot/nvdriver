// SPDX-License-Identifier: MIT
//! A scoped view between the successful FECS save/unload and scratch retirement.
//! The caller remains responsible for exclusive ownership and quiescence.

use super::*;
use crate::le::idx;
use crate::mmu::vram::Range;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GoldenBorrowError {
    Lifecycle,
    CopyLength,
    Readback,
    Consumer(NvStatus),
}

/// Measurements from one reserved scratch allocation. Saved is sampled
/// before the ordinary FECS unload. That unload can change MAIN again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GoldenObservation {
    Baseline { nonzero: u32, checksum: u32 },
    Bound { current: u32 },
    Saved { nonzero: u32, checksum: u32 },
    Retired { current: u32 },
}

pub(super) type Observer<I, T> =
    fn(&mut T, &mut I, GoldenObservation) -> Result<(), GoldenBorrowError>;

/// The layout, report and register provider belong to this invocation.
/// A report alone cannot be converted back to a live image.
pub struct GoldenImage<'a, I> {
    io: &'a mut I,
    layout: &'a GoldenScratchLayout,
    report: &'a GoldenTrialReport,
    generation: NonZeroU64,
    copied: Result<(), GoldenBorrowError>,
    copy_mismatch: bool,
}

impl<I: AcrIo> GoldenImage<'_, I> {
    /// Correlation with the caller's reservation. The owner enforces freshness
    /// across trials and must hold the same grant until teardown completes.
    pub fn generation(&self) -> NonZeroU64 {
        self.generation
    }

    pub fn ctx_bytes(&self) -> u32 {
        self.report.fecs.fecs_context_bytes
    }

    pub fn attrib_bytes(&self) -> u32 {
        self.layout.attrib_bytes_raw
    }

    pub fn checksum(&self) -> u32 {
        self.report.checksum
    }

    pub(crate) fn post_save_current(&self) -> Option<u32> {
        self.report.post_save_current
    }

    /// Page-rounded backing of MAIN. Only the first `ctx_bytes()` bytes are data.
    pub fn main(&self) -> Range {
        Range {
            start: self.layout.ctx_phys,
            end: self.layout.bundle_phys,
        }
    }

    /// VA and page-rounded backing for bundle, page pool and attributes.
    pub fn globals(&self) -> [(u64, Range); 3] {
        let l = self.layout;
        [
            (
                GOLDEN_BUNDLE_VA,
                Range {
                    start: l.bundle_phys,
                    end: l.pagepool_phys,
                },
            ),
            (
                GOLDEN_PAGEPOOL_VA,
                Range {
                    start: l.pagepool_phys,
                    end: l.attrib_phys,
                },
            ),
            (
                GOLDEN_ATTRIB_VA,
                Range {
                    start: l.attrib_phys,
                    end: l.inst_phys,
                },
            ),
        ]
    }

    /// Includes the instance block and V2 tables. No consumer allocation
    /// may alias this span while the scratch context is live.
    pub fn scratch(&self) -> Range {
        Range {
            start: self.layout.ctx_phys,
            end: self.report.fecs.acr.placement_shadow,
        }
    }

    pub fn io(&mut self) -> &mut I {
        self.io
    }
}

impl GoldenScratchLayout {
    /// Only the +0x1c header marker precedes FECS ownership. Comparing
    /// every dword rules out admitting a stale, already non-empty MAIN.
    #[inline(never)]
    pub(super) fn sample_main(
        &self,
        io: &mut impl AcrIo,
        size: u32,
        baseline: bool,
    ) -> Result<GoldenObservation, GoldenBorrowError> {
        self.sample_main_with(io, size, baseline, |_, _| {})
    }

    /// Capture the very words being validated. A subsequent ordinary
    /// save can change MAIN, even with no scheduler activity.
    #[inline(never)]
    pub(super) fn sample_main_with(
        &self,
        io: &mut impl AcrIo,
        size: u32,
        baseline: bool,
        mut visit: impl FnMut(usize, u32),
    ) -> Result<GoldenObservation, GoldenBorrowError> {
        self.check_mappings(io)?;
        let mut initial = true;
        let (nonzero, checksum) = golden_readback_ctx(io, self.ctx_phys, size, |i, w| {
            visit(i, w);
            initial &= w == u32::from(i == 0x1c / 4);
        })
        .map_err(|_| GoldenBorrowError::Readback)?;
        if baseline && initial {
            Ok(GoldenObservation::Baseline { nonzero, checksum })
        } else if !baseline && nonzero >= GOLDEN_MIN_NONZERO_DWORDS {
            Ok(GoldenObservation::Saved { nonzero, checksum })
        } else {
            Err(GoldenBorrowError::Readback)
        }
    }

    #[inline(never)]
    pub(super) fn observe_save<I: AcrIo, T>(
        &self,
        gr: &mut GrGoldenIo<'_, I>,
        size: u32,
        point: gr_golden::SavePoint,
        ticket: &mut T,
        check: &mut impl FnMut(&mut T, &mut I, GoldenObservation) -> Result<(), GoldenBorrowError>,
        post_save_current: &mut Option<u32>,
    ) -> NvStatus {
        use gr_golden::{bound_video_instance, context_retired, SavePoint, GENERIC, GR_CUR_CTX};
        if gr.failed {
            return GENERIC;
        }
        let io = &mut *gr.io;
        let sample = match point {
            SavePoint::Before => {
                let current = io.read32(GR_CUR_CTX).unwrap_or(u32::MAX);
                if !bound_video_instance(current, self.inst_phys) {
                    return GENERIC;
                }
                self.check_mappings(io)
                    .map(|()| GoldenObservation::Bound { current })
            }
            SavePoint::After => self.sample_main(io, size, false),
        };
        if sample.and_then(|sample| check(ticket, io, sample)).is_err()
            || self.check_mappings(io).is_err()
        {
            return GENERIC;
        }
        // A post-save valid word must still name this instance. FECS need
        // not preserve validity across its own save operation.
        let current = io.read32(GR_CUR_CTX).unwrap_or(u32::MAX);
        if bound_video_instance(current, self.inst_phys)
            || (matches!(point, SavePoint::After) && context_retired(current))
        {
            if matches!(point, SavePoint::After) {
                *post_save_current = Some(current);
            }
            NvStatus::OK
        } else {
            GENERIC
        }
    }

    /// Check the instance, every populated PDE/PTE, and the unused big-page
    /// half of each active dual PDE. Read only known scratch addresses.
    #[inline(never)]
    pub(super) fn check_mappings(&self, io: &mut impl AcrIo) -> Result<(), GoldenBorrowError> {
        use GoldenBorrowError::Readback;
        flush_fb_only(io).map_err(|_| Readback)?;
        let mut pr = PraminCursor::new(io);
        let mut check = |addr, expected: u64| {
            if pr.read32(addr).map_err(|_| Readback)? != expected as u32
                || pr.read32(addr + 4).map_err(|_| Readback)? != (expected >> 32) as u32
            {
                return Err(Readback);
            }
            Ok(())
        };
        for i in 0..2 + self.pte_attrib_count {
            check(self.pde0 + i as u64 * 16, 0)?;
        }
        golden_v2_entries(self, check)
    }
}

impl<I: AcrIo> GoldenImage<'_, I> {
    /// Copy the exact FECS byte count. In 580, _nv033210rm+0x253 passes
    /// that length twice to _nv052695rm, excluding allocation padding.
    /// Here the trial digest binds the copy to the first readback, then
    /// a separate FB flush and read verify every word.
    pub fn copy_main(&mut self, dst: &mut [u8]) -> Result<(), GoldenBorrowError> {
        self.copy_mismatch = false;
        if dst.len() != self.ctx_bytes() as usize {
            self.copied = Err(GoldenBorrowError::CopyLength);
        } else {
            self.copied = self.copy_verified(dst);
            if self.copied.is_err() {
                idx::zero(dst);
            }
        }
        self.copied
    }

    #[inline(never)]
    fn copy_verified(&mut self, dst: &mut [u8]) -> Result<(), GoldenBorrowError> {
        use GoldenBorrowError::Readback;
        let base = self.layout.ctx_phys;
        let size = self.ctx_bytes();
        let digest = golden_readback_ctx(self.io, base, size, |i, w| idx::put_u32(dst, i * 4, w))
            .map_err(|_| Readback)?;
        if digest != (self.report.nonzero_dwords, self.report.checksum) {
            self.copy_mismatch = true;
            return Err(Readback);
        }
        let mut matches = true;
        golden_readback_ctx(self.io, base, size, |i, w| {
            matches &= idx::u32(dst, i * 4) == w
        })
        .map_err(|_| Readback)?;
        if !matches {
            self.copy_mismatch = true;
            return Err(Readback);
        }
        Ok(())
    }
}

/// Ask for the exact scratch span before any scratch write. The caller
/// keeps its exclusion through return, even if the ticket is never consumed
/// or scratch cleanup fails. The synchronous consumer
/// must copy MAIN, drain its work and relinquish all scratch references before
/// returning, including on error. Keep consumer output private until this
/// function succeeds. Neither success nor the generation grants VRAM rights.
/// The report describes the trial independently of the consumer verdict.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn run_acr_golden_context_with_image<I: AcrIo, T>(
    io: &mut I,
    total_vram_bytes: u64,
    snap_after_scrub: ProtectionSnapshot,
    fw: &AcrFirmwareSet<'_>,
    gr_nonctx: &[u8],
    golden: &GoldenFirmwareSet<'_>,
    workspace: &mut AcrWorkspace,
    generation: NonZeroU64,
    report: &mut GoldenTrialReport,
    reserve: impl FnOnce(&mut I, Range) -> Option<T>,
    consume: impl FnOnce(T, &mut GoldenImage<'_, I>) -> Result<(), GoldenBorrowError>,
) -> Result<(), GoldenBorrowError> {
    borrow_golden_image(
        io,
        total_vram_bytes,
        snap_after_scrub,
        fw,
        gr_nonctx,
        golden,
        workspace,
        generation,
        report,
        reserve,
        None::<Observer<I, T>>,
        consume,
    )
}

/// Keep the same reservation through binding, save, retirement and a final
/// verified CPU copy. The observer must check the live owner and parked FIFO
/// at each sample. It cannot retain references, submit work or alter scratch.
/// A successful save demonstrates FECS writes visible through PRAMIN. It
/// cannot prove restoration of an arbitrary MAIN image or DMA coherence.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn run_acr_golden_context_with_residency<I: AcrIo, T>(
    io: &mut I,
    total_vram_bytes: u64,
    snap_after_scrub: ProtectionSnapshot,
    fw: &AcrFirmwareSet<'_>,
    gr_nonctx: &[u8],
    golden: &GoldenFirmwareSet<'_>,
    workspace: &mut AcrWorkspace,
    generation: NonZeroU64,
    report: &mut GoldenTrialReport,
    reserve: impl FnOnce(&mut I, Range) -> Option<T>,
    observe: impl FnMut(&mut T, &mut I, GoldenObservation) -> Result<(), GoldenBorrowError>,
    consume: impl FnOnce(T, &mut GoldenImage<'_, I>) -> Result<(), GoldenBorrowError>,
) -> Result<(), GoldenBorrowError> {
    borrow_golden_image(
        io,
        total_vram_bytes,
        snap_after_scrub,
        fw,
        gr_nonctx,
        golden,
        workspace,
        generation,
        report,
        reserve,
        Some(observe),
        consume,
    )
}

#[allow(clippy::too_many_arguments)]
fn borrow_golden_image<I: AcrIo, T>(
    io: &mut I,
    total_vram_bytes: u64,
    snap_after_scrub: ProtectionSnapshot,
    fw: &AcrFirmwareSet<'_>,
    gr_nonctx: &[u8],
    golden: &GoldenFirmwareSet<'_>,
    workspace: &mut AcrWorkspace,
    generation: NonZeroU64,
    report: &mut GoldenTrialReport,
    reserve: impl FnOnce(&mut I, Range) -> Option<T>,
    observe: Option<impl FnMut(&mut T, &mut I, GoldenObservation) -> Result<(), GoldenBorrowError>>,
    consume: impl FnOnce(T, &mut GoldenImage<'_, I>) -> Result<(), GoldenBorrowError>,
) -> Result<(), GoldenBorrowError> {
    use GoldenBorrowError::Lifecycle;
    let mut result = Err(Lifecycle);
    let resident = observe.is_some();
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
        reserve,
        observe,
        |io, layout, report, ticket| {
            if report.fecs.acr.stage_err != AcrStageError::None || report.errno() != 0 {
                return false;
            }
            let mut image = GoldenImage {
                io,
                layout,
                report,
                generation,
                copied: Err(GoldenBorrowError::Readback),
                copy_mismatch: false,
            };
            result = layout
                .check_mappings(image.io)
                .and_then(|()| consume(ticket, &mut image))
                .and(image.copied);
            // A completed comparison can reject the private copy after
            // retirement without losing the parked hardware. A missing
            // copy, an I/O fault or a rejected owner check cannot.
            if result.is_err()
                && !(resident && image.copy_mismatch && result == Err(GoldenBorrowError::Readback))
            {
                return false;
            }
            let intact = layout.check_mappings(image.io);
            result = result.and(intact);
            intact.is_ok()
        },
    );
    if !report.golden_context_built()
        || report.fecs.flags != FLAGS_ALL_OK
        || report.fecs.acr.stage_err != AcrStageError::None
    {
        return Err(Lifecycle);
    }
    result
}
