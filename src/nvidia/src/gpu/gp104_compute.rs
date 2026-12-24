// SPDX-License-Identifier: MIT
//! Offline GP104 Max-Q compute ownership and layout. The provider must supply
//! independent, current grants. A diagnostic report cannot issue them. No
//! register writes, scheduling, native publication or implicit release here.
use super::{
    bar0_poll::is_pri_fault_word,
    gp104_fecs_lifecycle as gr,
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
    fifo::{init, load::gp104::Stop},
    mmu::{
        engine_cache,
        gp10x_geometry::GeometryRequest,
        gp10x_reservations::{
            self as reservations, maxq, CaptureId, OwnershipReport, ProtectionEvidence,
            ReservationSnapshot,
        },
        gp10x_vram::Gp10xCapacity,
        placement::InternalHeap,
        pramin,
        vram::{LegacyVramLayout, Range},
    },
    rmapi::gp10x_layout::{self, reserve, Projection, Resource, RUNLIST_BUFFERS, RUNLIST_COUNT},
};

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
pub struct Owner {
    gpu_id: u32,
    residency: residency::Residency,
    current: Option<(Layout, residency::Claim)>,
    fifo: Option<Fifo>,
}

impl Owner {
    pub const fn new(gpu_id: u32) -> Self {
        Self {
            gpu_id,
            residency: residency::Residency::new(),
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
            .retire_after_quiescence(claim, io)
            .map_err(Error::Residency)?;
        self.fifo = None;
        self.current = None;
        Ok(())
    }
}
