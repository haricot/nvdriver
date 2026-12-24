// SPDX-License-Identifier: MIT
//! Offline GP104 Max-Q compute ownership and layout. The provider must supply
//! independent, current grants. A diagnostic report cannot issue them. No
//! register writes, scheduling, native publication or implicit release here.
use super::{
    bar0_poll::is_pri_fault_word,
    gp104_fecs_lifecycle as gr,
    gp104_nvdec_ownership::{Observation, Origin},
    gp104_vram_check::GP104_STAGE_BASE,
    gp10x_activation::{Binding, Plan},
    gp10x_secure_transport::{residency, Placement},
    gp10x_vpr_scrub::ProtectionSnapshot,
    legacy_hal::{
        chip::{profile_for_chip, ChipId},
        mmu_v2_pascal::Bar1VramSpan as Bar1,
    },
};
use crate::{
    compute::pascal::LaunchQueue,
    fifo::{init, load::gp104::Stop},
    mmu::{
        engine_cache,
        gp10x_geometry::GeometryRequest,
        gp10x_reservations::{
            self as reservations, maxq, CaptureId, Evidence, OwnershipReport, ProtectionEvidence,
            ReservationSnapshot,
        },
        gp10x_vram::Gp10xCapacity,
        placement::InternalHeap,
        pramin,
        vram::{LegacyVramLayout, Range},
    },
    rmapi::gp10x_layout::{self, reserve, Projection, Resource, RUNLIST_BUFFERS, RUNLIST_COUNT},
};
use core::borrow::BorrowMut;

/// Seven physical lists on this board. The 16 double buffers reserved by
/// the legacy RM allocator describe storage only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grants {
    pub vram: Option<CaptureId>,
    pub fifo: [Option<CaptureId>; 7],
}

impl Grants {
    pub fn covers(self, id: CaptureId) -> bool {
        self.vram == Some(id) && self.fifo.iter().all(|list| *list == Some(id))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Grants,
    Protection,
    Inventory(reservations::ProtectionClosureError),
    Layout(gp10x_layout::Error),
    Residency(residency::Error),
    Context,
    Binding,
    AllocationMismatch,
    Fifo,
    Busy,
}

impl From<gp10x_layout::Error> for Error {
    fn from(error: gp10x_layout::Error) -> Self {
        Self::Layout(error)
    }
}

/// Checked inputs to the FECS gate, including the BAR1 prefix that precedes
/// the dummy page when Pascal USERD initialization succeeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    heap: Projection,
    binding: Binding,
    userd: Range,
    tables: Range,
}

impl Layout {
    pub fn from_inventory(
        capacity: Gp10xCapacity,
        owner: OwnershipReport,
        snapshot: ReservationSnapshot<'_>,
        evidence: ProtectionEvidence<'_>,
        registers: ProtectionSnapshot,
        request: GeometryRequest,
    ) -> Result<Self, Error> {
        let geometry = reservations::plan_from_protection_evidence(
            owner, capacity, snapshot, evidence, request,
        )
        .map_err(Error::Inventory)?;
        let heap = Projection::new(geometry)?;
        let start = heap.user_region().base;
        let end = heap.internal().end;
        reservations::validate_vpr_words(&[
            registers.vpr_start_word,
            registers.vpr_end_word,
            registers.vpr_info,
        ])
        .map_err(|_| Error::Protection)?;
        reservations::validate_candidate_words(
            &[
                registers.wpr1[0],
                registers.wpr1[1],
                registers.wpr2[0],
                registers.wpr2[1],
            ],
            &[2, 3, 4, 5],
            0xf,
            true,
        )
        .map_err(|_| Error::Protection)?;
        let scratch = registers.fwsec_scratch.ok_or(Error::Protection)?;
        let envelope = registers.protection_envelope(capacity.addressable_bytes());
        // Require independent closure even when the indexed bounds are reversed.
        // Cover the whole allocation including the user heap and secure tail.
        if capacity.chip() != ChipId::Gp104
            || capacity.addressable_bytes() != maxq::TOP
            || start < maxq::WORK.end
            || end > GP104_STAGE_BASE
            || scratch.into_iter().any(is_pri_fault_word)
            || Some(registers.vpr_info) != snapshot.vpr_status
            || snapshot.wpr1 != reservations::Wpr1Observation::DisabledVerified
            || registers.wpr1_bounds().is_some()
            || registers.wpr2_active()
            || envelope.ca8.is_none_or(|r| r.end >= maxq::TOP)
            || envelope.interval_conflicts(start, end - start)
        {
            return Err(Error::Protection);
        }
        let (_, graphics) = Placement::split(heap).ok_or(Error::Protection)?;
        let arena = graphics.internal();
        let mut cursor = arena.end;
        let channels = profile_for_chip(ChipId::Gp104).max_channels;
        let bytes = Bar1::userd_pool_bytes(channels);
        let userd = reserve(arena, &mut cursor, bytes, Resource::PascalUserd)?;
        let tables = reserve(
            arena,
            &mut cursor,
            Bar1::TABLE_BYTES + Bar1::PAGE,
            Resource::PascalBar1Tables,
        )?;
        Bar1::new(tables.start, userd.start, bytes).ok_or(Error::Protection)?;
        let projection = graphics.below(cursor).ok_or(Error::Protection)?;
        Ok(Self {
            heap,
            binding: Binding {
                id: owner.id,
                projection,
            },
            userd,
            tables,
        })
    }

    pub const fn binding(self) -> Binding {
        self.binding
    }

    /// Full half-open interval the physical allocator would have to exclude,
    /// including user memory, BAR1 metadata, alignment padding and secure tail.
    pub fn grant_range(self) -> Range {
        Range {
            start: self.heap.user_region().base,
            end: self.heap.internal().end,
        }
    }

    pub const fn userd(self) -> Range {
        self.userd
    }
    pub const fn tables(self) -> Range {
        self.tables
    }

    /// Keep all three global buffers mapped for as long as any copy of MAIN
    /// exists. The attribute size comes from the current topology, never a
    /// guessed per-PPC mask. The first TSG copy follows the method buffers.
    pub fn resident_buffers(self, plan: &Plan, attrib_bytes: u32) -> Result<Buffers, Error> {
        if plan.binding() != self.binding {
            return Err(Error::Binding);
        }
        let initial = plan.allocations();
        let bytes = initial.main_context_word();
        if !bytes.is_multiple_of(gr::CONTEXT_ALIGNMENT)
            || u64::from(bytes) > gr::GOLDEN_MAX_CTX_ALLOC
            || attrib_bytes == 0
            || !attrib_bytes.is_multiple_of(128)
            || u64::from(attrib_bytes) > gr::GOLDEN_MAX_ATTRIB_ALLOC
        {
            return Err(Error::Context);
        }
        let heap = initial.remaining();
        let mut cursor = heap.end;
        let mut take = |bytes, resource| reserve(heap, &mut cursor, u64::from(bytes), resource);
        let globals = [
            (
                gr::GOLDEN_BUNDLE_VA,
                take(gr::GOLDEN_BUNDLE_BYTES, Resource::Bundle)?,
            ),
            (
                gr::GOLDEN_PAGEPOOL_VA,
                take(gr::GOLDEN_PAGEPOOL_BYTES, Resource::PagePool)?,
            ),
            (
                gr::GOLDEN_ATTRIB_VA,
                take(attrib_bytes, Resource::Attributes)?,
            ),
        ];
        // Fresh legacy engine without BAR2 slots. group_alloc requests both
        // method buffers before gr_context_buffer_for_group copies MAIN.
        let methods = take(
            crate::rmapi::channel::RUNQUEUES as u32 * Bar1::PAGE as u32,
            Resource::MethodBuffers,
        )?;
        let group = take(bytes, Resource::GroupContext)?;
        Ok(Buffers {
            globals,
            methods,
            group: (gr::GOLDEN_CTX_VA, group),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Buffers {
    pub globals: [(u64, Range); 3],
    pub methods: Range,
    pub group: (u64, Range),
}

/// LiveEngine's private allocations immediately after activate_legacy, before
/// the first channel. A fallback without BAR1 USERD is not a usable channel.
pub struct EngineMemory<'a> {
    pub userd: Range,
    pub dummy: u64,
    pub runlists: &'a mut [[u64; RUNLIST_BUFFERS]; RUNLIST_COUNT],
    pub main: u64,
    pub main_bytes: u64,
    pub cursor: u64,
}

struct Fifo {
    queue: LaunchQueue,
    owner: engine_cache::Owner,
    spans: [[Range; RUNLIST_BUFFERS]; 7],
}

impl Fifo {
    fn addresses(&self, index: usize) -> [u64; RUNLIST_BUFFERS] {
        self.spans
            .get(index)
            .map_or([0; RUNLIST_BUFFERS], |p| p.map(|r| r.start))
    }
}

/// Retained in the serialized, per-device model across activation and cleanup
/// retries. The claim is never handed out and the high-water mark survives
/// release. Losing any grant closes admission without freeing the buffers.
pub struct Owner<S = residency::Residency> {
    gpu_id: u32,
    residency: S,
    current: Option<(Layout, residency::Claim)>,
    fifo: Option<Fifo>,
}

impl Owner {
    /// Standalone simulation only. This private slot cannot coordinate with a
    /// probe's display or firmware owners. Retained uses the device slot.
    pub const fn new(gpu_id: u32) -> Self {
        Self::with_residency(gpu_id, residency::Residency::new())
    }
}

impl<S: BorrowMut<residency::Residency>> Owner<S> {
    const fn with_residency(gpu_id: u32, residency: S) -> Self {
        Self {
            gpu_id,
            residency,
            current: None,
            fifo: None,
        }
    }

    pub fn acquire(&mut self, layout: Layout, grants: Grants) -> Result<(), Error> {
        let id = layout.binding.id;
        if id.gpu_id != self.gpu_id || !grants.covers(id) {
            return Err(Error::Grants);
        }
        let claim = self
            .residency
            .borrow_mut()
            .reserve_capture(layout.heap, id.generation)
            .map_err(Error::Residency)?;
        self.current = Some((layout, claim));
        Ok(())
    }

    pub fn occupied(&self) -> bool {
        self.current.is_some()
    }

    pub fn bound_layout(&self, layout: Layout, grants: Grants) -> Option<LegacyVramLayout> {
        let (held, claim) = self.current.as_ref()?;
        if *held != layout || !grants.covers(held.binding.id) {
            return None;
        }
        claim.legacy_layout()
    }

    /// Check all the legacy allocations before the first consumer. The
    /// generic allocator has reserved a contiguous arena, but its 4 KiB
    /// alignment is insufficient for the GP104 scheduler. Keep that whole
    /// arena private. Place all 14 buffers inside it in first-engine order
    /// using the same GP104 requests and heap as the empty-list owner.
    /// No registers are written and no inherited scheduler is stopped here.
    pub fn bind_runtime_memory(
        &mut self,
        plan: &Plan,
        grants: Grants,
        actual: EngineMemory<'_>,
        cache: &engine_cache::Published<'_>,
        channels: u32,
    ) -> Result<(), Error> {
        if self.fifo.is_some() {
            return Err(Error::Busy);
        }
        let (held, _) = self.current.as_ref().ok_or(Error::Binding)?;
        if plan.binding() != held.binding || !grants.covers(held.binding.id) {
            return Err(Error::Binding);
        }
        let expected = plan.allocations();
        if held.userd != actual.userd
            || expected.dummy().start != actual.dummy
            || expected.main_context().start != actual.main
            || u64::from(expected.main_context_word()) != actual.main_bytes
            || expected.remaining().end != actual.cursor
            || expected
                .runlists()
                .as_flattened()
                .iter()
                .zip(actual.runlists.as_flattened())
                .any(|(span, &address)| span.start != address)
        {
            return Err(Error::AllocationMismatch);
        }
        if cache.owner().gpu().0 != self.gpu_id || channels != 4096 {
            return Err(Error::Fifo);
        }
        let capacity = init::capacity(channels, None).map_err(|_| Error::Fifo)?;
        let mut heap = InternalHeap::new(expected.main_context().end, expected.dummy().start)
            .map_err(|_| Error::Fifo)?;
        let mut fifo = Fifo {
            queue: LaunchQueue::default(),
            owner: cache.owner(),
            spans: [[Range { start: 0, end: 0 }; RUNLIST_BUFFERS]; 7],
        };
        let _placement =
            Stop::reserve(cache, capacity, &mut heap, &mut fifo.spans).map_err(|_| Error::Fifo)?;
        // No partially placed pair is visible on any failure. The scheduler
        // has exactly seven physical lists. All remaining slots stay unused.
        for (index, pair) in actual.runlists.iter_mut().enumerate() {
            *pair = fifo.addresses(index);
        }
        self.fifo = Some(fifo);
        Ok(())
    }

    /// Revalidate the retained assignments before publication and data I/O.
    pub fn fifo_matches(
        &self,
        grants: Grants,
        cache: &engine_cache::Published<'_>,
        actual: &[[u64; RUNLIST_BUFFERS]; RUNLIST_COUNT],
    ) -> bool {
        let (Some((held, _)), Some(fifo)) = (&self.current, &self.fifo) else {
            return false;
        };
        grants.covers(held.binding.id)
            && cache.owner() == fifo.owner
            && actual
                .iter()
                .enumerate()
                .all(|(i, pair)| *pair == fifo.addresses(i))
    }

    /// Recheck every assignment on both producer and completion paths.
    /// The callback cannot take the queue out of its FIFO residency.
    pub fn with_launch_queue<T>(
        &self,
        grants: Grants,
        cache: &engine_cache::Published<'_>,
        actual: &[[u64; RUNLIST_BUFFERS]; RUNLIST_COUNT],
        f: impl FnOnce(&LaunchQueue) -> T,
    ) -> Option<T> {
        if !self.fifo_matches(grants, cache, actual) {
            return None;
        }
        Some(f(&self.fifo.as_ref()?.queue))
    }

    /// Only after closing clients, quiescing DMA and retiring the secure tail.
    /// No grant, clock or firmware status is inferred from a successful return.
    pub fn release_after_quiescence(
        &mut self,
        layout: Layout,
        grants: Grants,
        retired: bool,
        io: &mut impl pramin::Registers,
    ) -> Result<(), Error> {
        if !retired {
            return Err(Error::Busy);
        }
        self.bound_layout(layout, grants).ok_or(Error::Binding)?;
        let (_, claim) = self.current.as_ref().ok_or(Error::Binding)?;
        self.residency
            .borrow_mut()
            .retire_after_quiescence(claim, io)
            .map_err(Error::Residency)?;
        self.fifo = None;
        self.current = None;
        Ok(())
    }
}

/// One observation from the *same* serialized physical owner. The cache
/// token identifies an allocation even when another adapter has the same ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coverage {
    pub grants: Grants,
    pub vram: Range,
    pub cache: engine_cache::Owner,
    pub exclusive_pci: Evidence,
    pub d0_pinned: Evidence,
    pub serialized: Evidence,
    pub recovery_clear: Evidence,
}

/// A stopped list alone cannot prove that a stale DMA transfer has finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quiescence {
    pub cache: engine_cache::Owner,
    pub clients_drained: Evidence,
    pub lists_parked: Evidence,
    pub engines_idle: Evidence,
    pub dma_drained: Evidence,
    pub wpr_released: Evidence,
}

/// Offline interface to an independently retained lease. There is no native
/// implementation here. The provider must own the PCI and power references,
/// the device operation lock and all exclusions until successful release,
/// including on abandoned work. It must observe current state on every call.
/// A diagnostic report, a BDF, a successful BAR read or a GoldenTrialReport
/// is never a source of owner assertions.
pub trait RetainedProvider: pramin::Registers {
    fn current_exclusion(&self) -> Observation<Coverage>;
    /// Called only after admission closes. Retry must be idempotent.
    fn drain_compute(&mut self) -> Observation<Quiescence>;
}

fn owner_attested<T>(id: CaptureId, observed: Observation<T>) -> Result<T, Error> {
    match observed {
        Observation::Supplied {
            id: actual,
            origin: Origin::OwnerAssertion,
            value,
        } if actual == id => Ok(value),
        _ => Err(Error::Grants),
    }
}

/// Borrow the per-probe residency slot, immutable published engine table and
/// pinned provider together. Only this object can retire its claim. Dropping
/// it early deliberately leaves the shared slot occupied, including on loss
/// of the provider. No Drop I/O and no reconstruction from historical grants.
#[must_use = "retain through explicit quiescence and successful retirement"]
pub struct Retained<'a, P> {
    owner: Owner<&'a mut residency::Residency>,
    provider: &'a mut P,
    cache: engine_cache::Published<'a>,
    layout: Layout,
    closing: bool,
}

impl<'a, P: RetainedProvider> Retained<'a, P> {
    /// Supply the slot and cache of this exact device under the same lock.
    /// The slot's generation watermark survives replacement of the wrapper.
    pub fn acquire(
        slot: &'a mut residency::Residency,
        provider: &'a mut P,
        cache: engine_cache::Published<'a>,
        layout: Layout,
    ) -> Result<Self, Error> {
        let mut held = Self {
            owner: Owner::with_residency(cache.owner().gpu().0, slot),
            provider,
            cache,
            layout,
            closing: false,
        };
        let grants = held.pinned_grants()?;
        held.owner.acquire(layout, grants)?;
        Ok(held)
    }

    fn pinned_grants(&self) -> Result<Grants, Error> {
        let id = self.layout.binding.id;
        let c = owner_attested(id, self.provider.current_exclusion())?;
        if c.cache != self.cache.owner()
            || c.vram != self.layout.grant_range()
            || !c.grants.covers(id)
            || c.exclusive_pci != Evidence::Confirmed
            || c.d0_pinned != Evidence::Confirmed
            || c.serialized != Evidence::Confirmed
            || c.recovery_clear != Evidence::Confirmed
        {
            return Err(Error::Grants);
        }
        Ok(c.grants)
    }

    // Admission loss is sticky. A subsequent matching observation permits
    // cleanup only, even when the original capture label reappears.
    fn admitted(&mut self) -> Result<Grants, Error> {
        if self.closing {
            return Err(Error::Busy);
        }
        let grants = self.pinned_grants();
        self.closing = grants.is_err();
        grants
    }

    pub fn bound_layout(&mut self) -> Option<LegacyVramLayout> {
        let grants = self.admitted().ok()?;
        self.owner.bound_layout(self.layout, grants)
    }

    pub fn bind_runtime_memory(
        &mut self,
        plan: &Plan,
        actual: EngineMemory<'_>,
        channels: u32,
    ) -> Result<(), Error> {
        let grants = self.admitted()?;
        self.owner
            .bind_runtime_memory(plan, grants, actual, &self.cache, channels)
    }

    pub fn fifo_matches(&mut self, actual: &[[u64; RUNLIST_BUFFERS]; RUNLIST_COUNT]) -> bool {
        self.with_launch_queue(actual, |_| ()).is_some()
    }

    pub fn with_launch_queue<T>(
        &mut self,
        actual: &[[u64; RUNLIST_BUFFERS]; RUNLIST_COUNT],
        f: impl FnOnce(&LaunchQueue) -> T,
    ) -> Option<T> {
        let grants = self.admitted().ok()?;
        let result = self.owner.with_launch_queue(grants, &self.cache, actual, f);
        self.closing = result.is_none();
        result
    }

    pub fn release_after_quiescence(&mut self) -> Result<(), Error> {
        self.closing = true;
        if !self.owner.occupied() {
            return Err(Error::Binding);
        }
        self.pinned_grants()?;
        let q = owner_attested(self.layout.binding.id, self.provider.drain_compute())?;
        if q.cache != self.cache.owner()
            || q.clients_drained != Evidence::Confirmed
            || q.lists_parked != Evidence::Confirmed
            || q.engines_idle != Evidence::Confirmed
            || q.dma_drained != Evidence::Confirmed
            || q.wpr_released != Evidence::Confirmed
        {
            return Err(Error::Busy);
        }
        let grants = self.pinned_grants()?;
        self.owner
            .release_after_quiescence(self.layout, grants, true, self.provider)
    }
}

#[cfg(test)]
#[path = "gp104_compute_owner_tests.rs"]
mod tests;
