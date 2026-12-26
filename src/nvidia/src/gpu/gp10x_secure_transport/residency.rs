//! Driver-local tracking of the GP104 secure tail for runtime or bounded boot.
pub mod display;
pub mod pmu;

use super::{stage, Image, Placement, StageError};
use crate::{
    mmu::{pramin, vram::Range},
    rmapi::gp10x_layout::Projection,
};
use core::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Busy,
    Geometry,
    Exhausted,
    Foreign,
    StaleCapture,
    Sequence,
    Display(display::Failure),
    Transfer(StageError),
    Restore(pramin::Error),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Reserved,
    PmuShadow,
    LoadStaged,
    UnloadStaged,
    Interrupted,
}

/// A key to a particular reservation. Dropping it does not free VRAM.
#[must_use]
pub struct Claim<G = Projection> {
    id: u64,
    placement: Placement,
    graphics: G,
}

/// A bounded boot trial has no graphics heap or user allocation capability.
pub(crate) type BootClaim = Claim<()>;

impl<G> Claim<G> {
    pub fn placement(&self) -> Placement {
        self.placement
    }
}

impl Claim<Projection> {
    pub fn graphics(&self) -> Projection {
        self.graphics
    }

    /// Legacy allocator bounds tied to the same reserved tail as this claim.
    /// This does not certify the physical grant or signed firmware state.
    pub fn legacy_layout(&self) -> Option<crate::mmu::vram::LegacyVramLayout> {
        crate::mmu::vram::LegacyVramLayout::from_gp104_projection(self.graphics)
    }
}

struct Active {
    id: u64,
    span: Range,
    phase: Phase,
}

/// Keep this slot in the per-device owner, across register-lock acquisitions.
/// The external physical allocator must grant and exclude the original
/// interval for the entire lifetime of the claim, including failed transfers.
#[derive(Default)]
pub struct Residency {
    active: Option<Active>,
    display: Option<display::Pending>,
    video: Option<(u64, Range)>,
    // Retain the high-water mark across retirement. A previous inventory
    // must never grant the same memory again after a later hardware user.
    last_generation: u64,
    window: pramin::Window,
}

impl Residency {
    pub const fn new() -> Self {
        Self {
            active: None,
            display: None,
            video: None,
            last_generation: 0,
            window: pramin::Window::new(),
        }
    }

    pub fn occupied(&self) -> Option<Range> {
        self.active
            .as_ref()
            .map(|a| a.span)
            .or_else(|| self.video.map(|(_, span)| span))
    }

    /// Consume the validated capture once on this retained adapter. The
    /// caller still supplies the physical grant and a monotonically increasing
    /// generation under the GPU lock. Failure leaves the previous grant intact.
    pub fn reserve_capture(
        &mut self,
        heap: Projection,
        generation: core::num::NonZeroU64,
    ) -> Result<Claim, Error> {
        self.check_generation(generation)?;
        let claim = self.reserve(heap)?;
        self.last_generation = generation.get();
        Ok(claim)
    }

    /// Reject a replay before an external scheduler owner begins transfer.
    /// This does not consume the generation. Reservation checks it again.
    pub fn check_generation(&self, generation: core::num::NonZeroU64) -> Result<(), Error> {
        if self.occupied().is_some() || self.display_return_pending() {
            return Err(Error::Busy);
        }
        if generation.get() <= self.last_generation {
            return Err(Error::StaleCapture);
        }
        Ok(())
    }

    fn reserve_span(&mut self, span: Range) -> Result<u64, Error> {
        if self.occupied().is_some() || self.display_return_pending() {
            return Err(Error::Busy);
        }
        let id = NEXT
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::Exhausted)?;
        self.active = Some(Active {
            id,
            span,
            phase: Phase::Reserved,
        });
        Ok(id)
    }

    pub fn reserve(&mut self, heap: Projection) -> Result<Claim, Error> {
        if self.occupied().is_some() || self.display_return_pending() {
            return Err(Error::Busy);
        }
        let (placement, graphics) = Placement::split(heap).ok_or(Error::Geometry)?;
        let id = self.reserve_span(Range {
            start: placement.shadow,
            end: heap.internal().end,
        })?;
        Ok(Claim {
            id,
            placement,
            graphics,
        })
    }

    /// The caller checks exclusions and owns the exact half-open span,
    /// including alignment padding. Never project the rest of VRAM.
    pub(in crate::gpu) fn reserve_boot(
        &mut self,
        span: Range,
        generation: core::num::NonZeroU64,
    ) -> Result<BootClaim, Error> {
        self.check_generation(generation)?;
        let placement = Placement::place(span.start, span.end)
            .filter(|p| p.shadow == span.start)
            .ok_or(Error::Geometry)?;
        let id = self.reserve_span(span)?;
        self.last_generation = generation.get();
        Ok(Claim {
            id,
            placement,
            graphics: (),
        })
    }

    fn active<G>(&mut self, claim: &Claim<G>) -> Result<&mut Active, Error> {
        self.active
            .as_mut()
            .filter(|a| a.id == claim.id)
            .ok_or(Error::Foreign)
    }

    /// SD-34. Only the internal extension of this exact installed claim.
    /// The caller must additionally hold the PCI and parked FIFO guards.
    pub fn extension_range(
        &mut self,
        claim: &Claim,
        layout: &crate::gpu::gp104_compute::Layout,
        after_unload: bool,
    ) -> Result<Range, Error> {
        use crate::gpu::{
            gp104_acr_lifecycle::MaxqAcrReservation, gp104_vram_check::GP104_STAGE_BASE,
        };
        let phase = if after_unload {
            Phase::UnloadStaged
        } else {
            Phase::Reserved
        };
        if self.active(claim)?.phase != phase || self.window.recovery_required() {
            return Err(Error::Sequence);
        }
        if self.last_generation != layout.binding().id.generation.get() {
            return Err(Error::StaleCapture);
        }
        if !layout.maxq_transfer() || !layout.matches_claim(claim) {
            return Err(Error::Geometry);
        }
        Ok(Range {
            start: claim.graphics().internal().start,
            end: GP104_STAGE_BASE - MaxqAcrReservation::BOOT_BYTES,
        })
    }

    /// The caller verifies engine quiescence before reusing the shared code VA.
    pub fn stage<G>(
        &mut self,
        claim: &Claim<G>,
        image: Image<'_>,
        tables: &mut [u8],
        io: &mut impl pramin::Registers,
    ) -> Result<(), Error> {
        let active = self.active(claim)?;
        let next = match (active.phase, &image) {
            (Phase::Reserved, Image::Load { .. }) => Phase::LoadStaged,
            (Phase::LoadStaged, Image::Unload { .. }) => Phase::UnloadStaged,
            _ => return Err(Error::Sequence),
        };
        active.phase = Phase::Interrupted;
        stage(claim.placement, image, tables, &mut self.window, io).map_err(Error::Transfer)?;
        self.active(claim)?.phase = next;
        Ok(())
    }

    /// Confirms image staging only. Authentication must be observed separately.
    pub fn check_load<G>(&mut self, claim: &Claim<G>) -> Result<(), Error> {
        if self.active(claim)?.phase != Phase::LoadStaged {
            return Err(Error::Sequence);
        }
        Ok(())
    }

    /// Caller supplies hardware retirement, WPR teardown and allocator exclusion.
    /// Keep the claim on a failed selector restore so the same owner can retry.
    pub fn retire_after_quiescence<G>(
        &mut self,
        claim: &Claim<G>,
        io: &mut impl pramin::Registers,
    ) -> Result<(), Error> {
        self.active(claim)?;
        self.window.recover(io).map_err(Error::Restore)?;
        self.active = None;
        Ok(())
    }
}
