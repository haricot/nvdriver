// SPDX-License-Identifier: MIT
//! GP104 Max-Q compute ownership and layout. The provider must supply
//! independent, current grants. A diagnostic report cannot issue them. No
//! register writes, scheduling, native publication or implicit release here.
use super::{
    bar0_poll::is_pri_fault_word,
    gp104_acr_lifecycle::MaxqAcrReservation,
    gp104_fecs_lifecycle as gr,
    gp104_nvdec_ownership::{Observation, Origin},
    gp104_vram_check::GP104_STAGE_BASE,
    gp10x_activation::{Binding, Plan},
    gp10x_secure_transport::{residency, Placement},
    gp10x_vpr_scrub::ProtectionSnapshot,
    legacy_hal::{chip::ChipId, mmu_v2_pascal::Bar1VramSpan as Bar1},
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
use core::{borrow::BorrowMut, cell::Cell};

pub mod image;
pub mod roundtrip;

use image::{Area, Failure, PrivateImage};

/// Seven physical lists on this board. The 16 double buffers reserved by
/// the legacy RM allocator describe storage only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grants {
    pub vram: Option<CaptureId>,
    pub fifo: [Option<CaptureId>; 7],
}

impl Grants {
    pub fn covers(&self, id: CaptureId) -> bool {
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
        match error {
            gp10x_layout::Error::InvalidGp104Projection => Self::Protection,
            _ => Self::Layout(error),
        }
    }
}

pub(crate) fn valid_main_context_bytes(bytes: u32) -> bool {
    bytes >= gp10x_layout::INTERNAL_GRANULE as u32
        && bytes.is_multiple_of(gr::CONTEXT_ALIGNMENT)
        && u64::from(bytes) <= gr::GOLDEN_MAX_CTX_ALLOC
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
    // Stock divergences SD-33/34. One contiguous reservation, including
    // the boot tail. No use of the lower extension by the control engine.
    pub(crate) const RESIDENT_BYTES: u64 = 13 << 20;
    const BOOT_FLOOR: u64 =
        GP104_STAGE_BASE - MaxqAcrReservation::BOOT_BYTES + gp10x_layout::USER_GRANULE;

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
        let (projection, userd, tables) = graphics.gp104_bar1()?;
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

    /// Record the projection separately from the grant to keep the kernel
    /// object free of out-of-line aggregate copies.
    #[inline(never)]
    pub fn retain_control(&self, destination: &mut Option<Self>) {
        *destination = Some(Self {
            heap: core::hint::black_box(self.heap),
            binding: core::hint::black_box(self.binding),
            userd: self.userd,
            tables: self.tables,
        });
    }

    pub const fn binding(self) -> Binding {
        self.binding
    }

    /// Full half-open interval the physical allocator would have to exclude,
    /// including user memory, BAR1 metadata, alignment padding and secure tail.
    pub fn grant_range(&self) -> Range {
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

    // A transfer covers the entire descending arena, including its
    // secure tail. Keep the original boot floor for ACR, BAR1 and the
    // initial engine allocations. Only later consumers may descend lower.
    pub(super) fn maxq_transfer(&self) -> bool {
        let span = self.grant_range();
        if span.end != GP104_STAGE_BASE
            || span.start != GP104_STAGE_BASE - Self::RESIDENT_BYTES
            || self.heap.user_bytes() != gp10x_layout::USER_GRANULE
            || self.heap.internal().start != span.start + gp10x_layout::USER_GRANULE
        {
            return false;
        }
        let Some((placement, graphics)) = Placement::split(self.heap) else {
            return false;
        };
        Some(placement) == Placement::place(Self::BOOT_FLOOR, GP104_STAGE_BASE)
            && self.tables.start >= Self::BOOT_FLOOR
            && self.matches_bar1(graphics)
    }

    fn matches_bar1(&self, graphics: Projection) -> bool {
        graphics.gp104_bar1() == Ok((self.binding.projection, self.userd, self.tables))
    }

    /// Validate the installed secure reservation before the first firmware
    /// store. A matching GPU and an occupied slot alone are insufficient.
    pub fn matches_claim(&self, claim: &residency::Claim) -> bool {
        Placement::split(self.heap) == Some((claim.placement(), claim.graphics()))
            && self.matches_bar1(claim.graphics())
    }

    /// MAIN is allocated last, after the dummy page and all runlist pairs.
    /// Compare the actual rounded cursor, retaining the control profile's
    /// one-frame guard even when the transferred heap extends below it.
    pub fn fits_maxq_boot(&self, initial: &gp10x_layout::InitialAllocations) -> bool {
        initial.projection() == self.binding.projection
            && initial.remaining().end >= Self::BOOT_FLOOR
            && self.heap.internal().end == GP104_STAGE_BASE
    }

    /// Plan only the user prefix of an enlarged Max-Q grant. The caller
    /// projects the same inventory twice, withholding the entire prefix in
    /// the resident view. This does not install either view or authorize
    /// the control engine, UVM, or any VRAM access. The PCI owner must
    /// still retain and revalidate the *whole* grant through retirement.
    ///
    /// The extra frame reported by the larger projection is the original
    /// private 64 KiB guard. Exclude it from the RM allocator's bounds even
    /// when the allocator has no occupied extents.
    pub fn maxq_context_user_span<const N: usize>(
        &self,
        resident: &Self,
        regions: &crate::mmu::placement::RegionTable<N>,
    ) -> Option<Range> {
        use crate::mmu::placement::{gp104_initial_region, Region};
        use crate::rmapi::memory::PAGE_2M;

        let grant = self.grant_range();
        let private = resident.grant_range();
        let user = Range {
            start: grant.start,
            end: private.start,
        };
        if !resident.maxq_transfer()
            || self.binding.id != resident.binding.id
            || self.heap.capacity() != resident.heap.capacity()
            || self.heap.internal() != resident.heap.internal()
            || self.userd != resident.userd
            || self.tables != resident.tables
            || user.start >= user.end
            || !(user.start | user.end).is_multiple_of(PAGE_2M)
        {
            return None;
        }

        // Initial PCI survey: one inclusive descriptor must contain the
        // entire grant (_nv044000rm). Both external intervals stay sealed.
        let [below, free, above] = regions.regions() else {
            return None;
        };
        let initial = gp104_initial_region(free.performance, self.heap.capacity().raw()).ok()?;
        let sealed = |base: u64, limit: u64| Region {
            base,
            limit,
            reserved: true,
            reserved_bytes: limit + 1 - base,
            ..initial
        };
        let expected = Region {
            base: grant.start,
            limit: grant.end - 1,
            ..initial
        };
        (*below == sealed(0, grant.start - 1)
            && *free == expected
            && *above == sealed(grant.end, initial.limit))
        .then_some(user)
    }

    /// Keep the full claim private. The RM control engine receives the
    /// original 8 MiB bounds even on a separately attested 13 MiB grant.
    pub fn maxq_control_layout(
        &self,
        verified: LegacyVramLayout,
        initial: &gp10x_layout::InitialAllocations,
    ) -> Option<LegacyVramLayout> {
        let (_, graphics) = Placement::split(self.heap)?;
        if !self.fits_maxq_boot(initial)
            || LegacyVramLayout::from_gp104_projection(graphics)? != verified
        {
            return None;
        }
        verified.gp104_boot_tail(Self::BOOT_FLOOR)
    }

    /// Keep all three global buffers mapped for as long as any copy of MAIN
    /// exists. The attribute size comes from the current topology, never a
    /// guessed per-PPC mask. The first TSG copy follows the method buffers.
    pub fn resident_buffers(self, plan: &Plan, attrib_bytes: u32) -> Result<Buffers, Error> {
        if plan.binding() != self.binding {
            return Err(Error::Binding);
        }
        Self::place_buffers(plan.allocations(), attrib_bytes)
    }

    /// SD-34 sizing only. Use this boot's FECS result and the same descending
    /// allocations as the promoted path. Returning one bound confers neither
    /// a reservation nor a Plan, and cannot authorize a channel or DMA.
    #[inline(never)]
    pub fn projected_group_start(
        &self,
        fecs: &super::gp10x_fecs::Discovery,
        attrib_bytes: u32,
    ) -> Option<u64> {
        Some(self.control_buffers(fecs, attrib_bytes)?.group.1.start)
    }

    pub(super) fn control_buffers(
        &self,
        fecs: &super::gp10x_fecs::Discovery,
        attrib_bytes: u32,
    ) -> Option<Buffers> {
        if fecs.id() != self.binding.id
            || !self.maxq_transfer()
            || !self.fits_maxq_boot(fecs.allocations())
        {
            return None;
        }
        Self::place_buffers(fecs.allocations(), attrib_bytes).ok()
    }

    fn place_buffers(
        initial: &gp10x_layout::InitialAllocations,
        attrib_bytes: u32,
    ) -> Result<Buffers, Error> {
        let bytes = initial.main_context_word();
        if !valid_main_context_bytes(bytes)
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

/// Identity of a promoted channel under its device lock. Software IDs and
/// physical addresses are both needed (channel slots can be recycled).
#[derive(Clone, Copy, Eq)]
pub struct GrLink {
    pub gpu: u32,
    pub cid: u32,
    pub tsg: u32,
    pub gpfifo: u64,
    pub entries: u32,
    pub instance: u64,
    pub root: u64,
    pub main: u64,
    pub bytes: u64,
    pub copy: u64,
}

impl GrLink {
    // Keep channel identity and the context allocation separate. A single
    // aggregate comparison emits a GOT reference to memcmp in the module.
    #[inline(never)]
    fn same_channel(&self, other: &Self) -> bool {
        self.gpu == other.gpu
            && self.cid == other.cid
            && self.tsg == other.tsg
            && self.gpfifo == other.gpfifo
            && self.entries == other.entries
    }
}

impl PartialEq for GrLink {
    fn eq(&self, other: &Self) -> bool {
        self.same_channel(other)
            && self.instance == other.instance
            && self.root == other.root
            && self.main == other.main
            && self.bytes == other.bytes
            && self.copy == other.copy
    }
}

/// Read from the live channel table and checked PRAMIN transport. Never
/// translate through a pointer obtained from a diagnostic transcript.
pub trait GrReadback {
    fn gr_link(&self) -> Option<GrLink>;
    fn gr_word(&self, address: u64) -> Option<u32>;
    fn gr_pte(&self, root: u64, tables: Range, va: u64) -> Option<u64>;
}

struct ResidentGr {
    buffers: Buffers,
    link: GrLink,
    tables: Range,
}

impl Buffers {
    /// Reconstruct the global mappings carried by the saved GP104 image.
    /// The caller holds the FECS claim. A MAIN reservation alone says nothing
    /// about which buffers were programmed, or whether the image was saved.
    #[inline(never)]
    pub fn saved_global_mappings(
        &self,
        main: u64,
        main_bytes: u64,
        floor: u64,
    ) -> Option<[(u64, u64, u64); 3]> {
        let [(bundle_va, bundle), (pool_va, pool), (attrib_va, attrib)] = self.globals;
        let page = Bar1::PAGE;
        let attr_size = attrib.end.checked_sub(attrib.start)?;
        let rounded = main_bytes.checked_add(page - 1)? & !(page - 1);
        if floor == 0
            || self.group.0 != gr::GOLDEN_CTX_VA
            || bundle_va != gr::GOLDEN_BUNDLE_VA
            || pool_va != gr::GOLDEN_PAGEPOOL_VA
            || attrib_va != gr::GOLDEN_ATTRIB_VA
            || rounded == 0
            || rounded > bundle_va - self.group.0
            || self.group.1.start < floor
            || self.group.1.end.checked_sub(self.group.1.start)? != rounded
            || self.group.1.end != self.methods.start
            || self.methods.end.checked_sub(self.methods.start)?
                != crate::rmapi::channel::RUNQUEUES as u64 * page
            || self.methods.end != attrib.start
            || attr_size == 0
            || attr_size > gr::GOLDEN_MAX_ATTRIB_ALLOC
            || attrib.end != pool.start
            || pool.end.checked_sub(pool.start)? != u64::from(gr::GOLDEN_PAGEPOOL_BYTES)
            || pool.end != bundle.start
            || bundle.end.checked_sub(bundle.start)? != u64::from(gr::GOLDEN_BUNDLE_BYTES)
            || bundle.end != main
            || (main | attrib.start | floor) & (page - 1) != 0
        {
            return None;
        }
        Some([
            (bundle_va, bundle.start, bundle.end - bundle.start),
            (pool_va, pool.start, pool.end - pool.start),
            (attrib_va, attrib.start, attr_size),
        ])
    }

    /// Private control has no launch queue. Verify the copied image, its
    /// four bindings and an empty two-page Pascal GPFIFO in the internal heap.
    /// The caller checks the exact allocation order under the live lock.
    #[inline(never)]
    pub fn verify_private(&self, io: &impl GrReadback, ring: u64, saved: (u32, u32)) -> bool {
        self.check_private(io, ring, saved).is_ok()
    }

    /// Admission and parked withdrawal both require the initial image.
    #[inline(never)]
    pub fn check_private(
        &self,
        io: &impl GrReadback,
        ring: u64,
        saved: (u32, u32),
    ) -> Result<(), Failure> {
        self.check_private_image(io, ring, saved, PrivateImage::Initial)
    }

    /// Return the first failure without repeating any transport operation.
    #[inline(never)]
    pub fn check_private_image(
        &self,
        io: &impl GrReadback,
        ring: u64,
        saved: (u32, u32),
        image: PrivateImage,
    ) -> Result<(), Failure> {
        self.check_private_image_stats(io, ring, saved, image)
            .map(|_| ())
    }

    /// Return `(group_nonzero, group_diff_words)` after validating MAIN,
    /// the group context buffer, instance bindings, and all PTEs. Only
    /// `PrivateImage::ExecutedSm61` permits FECS-saved differences in the
    /// channel's private group copy while still verifying MAIN bit-for-bit.
    #[inline(never)]
    pub fn check_private_image_stats(
        &self,
        io: &impl GrReadback,
        ring: u64,
        saved: (u32, u32),
        image: PrivateImage,
    ) -> Result<(u32, u32), Failure> {
        let link = io.gr_link().ok_or(Failure::metadata(Area::Link))?;
        let page = Bar1::PAGE;
        if link.copy != self.group.1.start
            || link.main != self.globals[0].1.end
            || link.bytes == 0
            || link.bytes > self.group.1.end.saturating_sub(link.copy)
            || !link.bytes.is_multiple_of(4)
            || link.entries != crate::compute::pascal::ENTRIES
            || ring.checked_add(2 * page) != Some(link.copy)
            || link.root.checked_add(page) != Some(ring)
            || link.instance >= link.root
            || ![ring, link.instance, link.gpfifo]
                .iter()
                .all(|p| p.is_multiple_of(page))
        {
            return Err(Failure::metadata(Area::Layout));
        }
        let gr = ResidentGr {
            buffers: *self,
            link,
            tables: Range {
                start: link.instance + page,
                end: ring,
            },
        };
        let (nonzero, hash, group_nonzero, group_diff) =
            gr.group_copy_signature(io, image == PrivateImage::ExecutedSm61)?;
        Failure::word(Area::Nonzero, 0, 0, saved.0, Some(nonzero))?;
        Failure::word(Area::Hash, 0, 0, saved.1, Some(hash))?;
        gr.check_resident_image(io, image)?;
        gr.check_page(io, Area::RingPte, 0, link.gpfifo, ring)?;
        let second = link
            .gpfifo
            .checked_add(page)
            .ok_or(Failure::metadata(Area::Layout))?;
        gr.check_page(io, Area::RingPte, page as u32, second, ring + page)?;
        Ok((group_nonzero, group_diff))
    }
}

impl ResidentGr {
    /// Validate the promoted copy once before scheduling. A context save
    /// after SM61 execution can legitimately update `buffers.group`, so
    /// `allow_saved_group` keeps MAIN bit-for-bit verified while checking
    /// readability and minimum population of the saved group buffer.
    fn group_copy_signature(
        &self,
        io: &impl GrReadback,
        allow_saved_group: bool,
    ) -> Result<(u32, u32, u32, u32), Failure> {
        let mut nonzero = 0;
        let mut group_nonzero = 0;
        let mut group_diff = 0;
        let mut hash = gr::MAIN_HASH_INIT;
        let mut offset = 0;
        while offset < self.link.bytes {
            let main = self.link.main + offset;
            let word = io
                .gr_word(main)
                .ok_or_else(|| Failure::missing_main(offset as u32, main))?;
            let copy = self.link.copy + offset;
            let observed = io.gr_word(copy);
            if allow_saved_group {
                let got = observed.ok_or(Failure {
                    area: Area::GroupCopy,
                    kind: image::Kind::Unreadable,
                    offset: offset as u32,
                    address: copy,
                    expected: u64::from(word),
                    observed: 0,
                })?;
                group_nonzero += u32::from(got != 0);
                group_diff += u32::from(got != word);
            } else {
                Failure::word(Area::GroupCopy, offset as u32, copy, word, observed)?;
                group_nonzero += u32::from(word != 0);
            }
            nonzero += u32::from(word != 0);
            hash = gr::main_hash_word(hash, word);
            offset += 4;
        }
        if nonzero < gr::GOLDEN_MIN_NONZERO_DWORDS {
            Failure::word(
                Area::Minimum,
                0,
                0,
                gr::GOLDEN_MIN_NONZERO_DWORDS,
                Some(nonzero),
            )?;
        }
        if allow_saved_group && group_nonzero < gr::GOLDEN_MIN_NONZERO_DWORDS {
            Failure::word(
                Area::GroupCopy,
                0,
                self.link.copy,
                gr::GOLDEN_MIN_NONZERO_DWORDS,
                Some(group_nonzero),
            )?;
        }
        Ok((nonzero, hash, group_nonzero, group_diff))
    }

    fn check_page(
        &self,
        io: &(impl GrReadback + ?Sized),
        area: Area,
        offset: u32,
        va: u64,
        phys: u64,
    ) -> Result<(), Failure> {
        let expected = crate::mmu::v2_map::encode_v2_pte(phys, 0, 0, false, false);
        Failure::compare(
            area,
            offset,
            va,
            expected,
            io.gr_pte(self.link.root, self.tables, va),
        )
    }

    fn check_resident_gr(&self, io: &(impl GrReadback + ?Sized)) -> Result<(), Failure> {
        self.check_resident_image(io, PrivateImage::Initial)
    }

    fn check_resident_image(
        &self,
        io: &(impl GrReadback + ?Sized),
        image: PrivateImage,
    ) -> Result<(), Failure> {
        use crate::rmapi::{channel::PageDir, channel_image::PdbWords};
        let link = self.link;
        let base = PdbWords::new(
            &PageDir {
                address: link.root,
                entries: 0,
                sysmem: false,
            },
            false,
        );
        // _nv027693rm encodes the virtual WFI pointer. GP104 selects
        // _nv028289rm and leaves the zeroed TARGET untouched at creation.
        let va = self.buffers.group.0;
        if io.gr_link() != Some(link) {
            return Err(Failure::metadata(Area::Link));
        }
        let instance = |off: u32, expected| {
            let address = link.instance + u64::from(off);
            image.check_word(Area::Instance, off, address, expected, io.gr_word(address))
        };
        instance(0x200, base.lo)?;
        instance(0x204, base.hi)?;
        instance(0x210, va as u32 | 4)?;
        instance(0x214, (va >> 32) as u32)?;
        instance(0xac, 0)?;
        for (index, &(va, span)) in self
            .buffers
            .globals
            .iter()
            .chain(core::iter::once(&self.buffers.group))
            .enumerate()
        {
            let area = if index < self.buffers.globals.len() {
                Area::GlobalPte
            } else {
                Area::GroupPte
            };
            let mut phys = span.start;
            while phys < span.end {
                let offset = phys - span.start;
                self.check_page(io, area, offset as u32, va + offset, phys)?;
                phys += Bar1::PAGE;
            }
        }
        if io.gr_link() != Some(link) {
            return Err(Failure::metadata(Area::Link));
        }
        Ok(())
    }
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
    pending: Cell<Option<roundtrip::Flight>>,
    retiring: bool,
    owner: engine_cache::Owner,
    main_bytes: u32,
    spans: [[Range; RUNLIST_BUFFERS]; 7],
    gr: Option<ResidentGr>,
    lost: Cell<bool>,
}

impl Fifo {
    fn matches(
        &self,
        owner: engine_cache::Owner,
        actual: &[[u64; RUNLIST_BUFFERS]; RUNLIST_COUNT],
    ) -> bool {
        owner == self.owner
            && actual
                .iter()
                .enumerate()
                .all(|(i, pair)| *pair == self.addresses(i))
    }

    fn addresses(&self, index: usize) -> [u64; RUNLIST_BUFFERS] {
        self.spans
            .get(index)
            .map_or([0; RUNLIST_BUFFERS], |p| p.map(|r| r.start))
    }
}

/// The fourteen list spans, launch and context state reside with the
/// adapter. A kernel caller initializes this in preallocated storage.
#[derive(Default)]
pub struct DeviceState {
    current: Option<(Layout, residency::Claim)>,
    fifo: Option<Fifo>,
}

impl DeviceState {
    /// Borrow the cold owner's original allocations. No second reservation,
    /// alternate engine publication, or proof reconstructed from telemetry.
    pub fn private_buffers(
        &self,
        held: &Layout,
        claim: &residency::Claim,
        saved: &gr::retained::SavedGr<'_>,
        fecs: &super::gp10x_fecs::Discovery,
        attrib: u32,
    ) -> Result<Buffers, Error> {
        if self.current.is_some()
            || !saved.matches(held, claim)
            || fecs.id() != saved.id()
            || self.fifo.as_ref().is_none_or(|f| {
                f.gr.is_some()
                    || f.lost.get()
                    || f.retiring
                    || f.main_bytes != fecs.allocations().main_context_word()
            })
        {
            return Err(Error::Binding);
        }
        held.control_buffers(fecs, attrib)
            .ok_or(Error::AllocationMismatch)
    }

    pub fn private_lists_match(
        &self,
        cache: engine_cache::Owner,
        actual: &[[u64; RUNLIST_BUFFERS]; RUNLIST_COUNT],
    ) -> bool {
        self.fifo
            .as_ref()
            .is_some_and(|fifo| fifo.matches(cache, actual))
    }

    /// Control-only first open uses the secure loader's existing claim.
    /// Never acquire a second claim on its GPU or enable a launch queue.
    pub fn bind_control(
        &mut self,
        held: &Layout,
        claim: &residency::Claim,
        fecs: &super::gp10x_fecs::Discovery,
        actual: EngineMemory<'_>,
        cache: &engine_cache::Published<'_>,
        channels: u32,
    ) -> Result<(), Error> {
        if self.current.is_some() || self.fifo.is_some() {
            return Err(Error::Busy);
        }
        if !held.matches_claim(claim)
            || fecs.id() != held.binding.id
            || fecs.allocations().projection() != held.binding.projection
        {
            return Err(Error::Binding);
        }
        bind_fifo(
            &mut self.fifo,
            held,
            fecs.allocations(),
            actual,
            cache,
            channels,
        )
    }
}

#[inline(never)]
fn bind_fifo(
    slot: &mut Option<Fifo>,
    held: &Layout,
    expected: &gp10x_layout::InitialAllocations,
    actual: EngineMemory<'_>,
    cache: &engine_cache::Published<'_>,
    channels: u32,
) -> Result<(), Error> {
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
    if cache.owner().gpu().0 != held.binding.id.gpu_id || channels != 4096 {
        return Err(Error::Fifo);
    }
    let capacity = init::capacity(channels, None).map_err(|_| Error::Fifo)?;
    let mut heap = InternalHeap::new(expected.main_context().end, expected.dummy().start)
        .map_err(|_| Error::Fifo)?;
    // Initialize the private slot in place. Keeping another complete
    // FIFO (including the GR state) on the kernel stack exceeds the
    // frame budget. Each empty interval starts at the arena floor.
    let floor = expected.main_context().end;
    *slot = Some(Fifo {
        queue: LaunchQueue::default(),
        pending: Cell::new(None),
        retiring: false,
        owner: cache.owner(),
        main_bytes: expected.main_context_word(),
        spans: [[Range {
            start: floor,
            end: floor,
        }; RUNLIST_BUFFERS]; 7],
        gr: None,
        lost: Cell::new(false),
    });
    let fifo = slot.as_mut().ok_or(Error::Fifo)?;
    if Stop::reserve(cache, capacity, &mut heap, &mut fifo.spans).is_err() {
        *slot = None;
        return Err(Error::Fifo);
    }
    // No partially placed pair is visible on any failure. The scheduler
    // has exactly seven physical lists. All remaining slots stay unused.
    for (index, pair) in actual.runlists.iter_mut().enumerate() {
        *pair = fifo.addresses(index);
    }
    Ok(())
}

pub struct Owner<S = residency::Residency, D = DeviceState> {
    gpu_id: u32,
    residency: S,
    state: D,
}

impl Owner {
    /// Standalone simulation only. This private slot cannot coordinate with a
    /// probe's display or firmware owners. Retained uses the device slot.
    pub const fn new(gpu_id: u32) -> Self {
        Self {
            gpu_id,
            residency: residency::Residency::new(),
            state: DeviceState {
                current: None,
                fifo: None,
            },
        }
    }
}

impl<S: BorrowMut<residency::Residency>, D: BorrowMut<DeviceState>> Owner<S, D> {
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
        // Keep the heap and the narrowed binding as separate stores. One
        // aggregate layout copy becomes a forbidden kernel memcpy libcall.
        let stored = Layout {
            heap: core::hint::black_box(layout.heap),
            ..layout
        };
        self.state.borrow_mut().current = Some((stored, claim));
        Ok(())
    }

    pub fn occupied(&self) -> bool {
        self.state.borrow().current.is_some()
    }

    pub fn bound_layout(&self, layout: &Layout, grants: Grants) -> Option<LegacyVramLayout> {
        let (held, claim) = self.state.borrow().current.as_ref()?;
        if held != layout || !grants.covers(held.binding.id) {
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
        let state = self.state.borrow_mut();
        if state.fifo.is_some() {
            return Err(Error::Busy);
        }
        let (held, _) = state.current.as_ref().ok_or(Error::Binding)?;
        if plan.binding() != held.binding || !grants.covers(held.binding.id) {
            return Err(Error::Binding);
        }
        bind_fifo(
            &mut state.fifo,
            held,
            plan.allocations(),
            actual,
            cache,
            channels,
        )
    }

    /// Revalidate the retained assignments before publication and data I/O.
    pub fn fifo_matches(
        &self,
        grants: Grants,
        cache: &engine_cache::Published<'_>,
        actual: &[[u64; RUNLIST_BUFFERS]; RUNLIST_COUNT],
    ) -> bool {
        let (Some((held, _)), Some(fifo)) =
            (&self.state.borrow().current, &self.state.borrow().fifo)
        else {
            return false;
        };
        grants.covers(held.binding.id) && fifo.matches(cache.owner(), actual)
    }

    /// Pin the four mappings of the first promoted TSG under the same
    /// reservation as all fourteen FIFO buffers. No second promotion or
    /// migration is admitted until teardown and a fresh acquisition.
    pub fn pin_resident_gr(
        &mut self,
        plan: &Plan,
        attrib_bytes: u32,
        grants: Grants,
        cache: &engine_cache::Published<'_>,
        actual: &[[u64; RUNLIST_BUFFERS]; RUNLIST_COUNT],
        io: &impl GrReadback,
    ) -> Result<(), Error> {
        if !self.fifo_matches(grants, cache, actual) {
            return Err(Error::Fifo);
        }
        let state = self.state.borrow_mut();
        let fifo = state.fifo.as_mut().ok_or(Error::Fifo)?;
        if fifo.gr.is_some() || fifo.lost.replace(true) {
            return Err(Error::Busy);
        }
        let (held, _) = state.current.as_ref().ok_or(Error::Binding)?;
        let buffers = held.resident_buffers(plan, attrib_bytes)?;
        let a = plan.allocations();
        let link = io.gr_link().ok_or(Error::Context)?;
        // Only the remaining private arena below the TSG copy can
        // contain these two independent page-aligned allocations.
        let tables = Range {
            start: a.remaining().start,
            end: buffers.group.1.start,
        };
        if a.main_context_word() != fifo.main_bytes
            || link.gpu != self.gpu_id
            || link.main != a.main_context().start
            || link.bytes != u64::from(a.main_context_word())
            || link.copy != buffers.group.1.start
            || link.instance == link.root
            || [link.instance, link.root]
                .iter()
                .any(|&p| p < tables.start || p >= tables.end || !p.is_multiple_of(Bar1::PAGE))
        {
            return Err(Error::AllocationMismatch);
        }
        let gr = ResidentGr {
            buffers,
            link,
            tables,
        };
        if gr.group_copy_signature(io, false).is_err() || gr.check_resident_gr(io).is_err() {
            return Err(Error::Context);
        }
        fifo.gr = Some(gr);
        fifo.lost.set(false);
        Ok(())
    }

    /// Recheck every assignment on both producer and completion paths.
    /// The callback cannot take the queue out of its FIFO residency.
    pub fn with_launch_queue<T>(
        &self,
        grants: Grants,
        cache: &engine_cache::Published<'_>,
        actual: &[[u64; RUNLIST_BUFFERS]; RUNLIST_COUNT],
        io: &impl GrReadback,
        f: impl FnOnce(&mut roundtrip::Channel<'_>) -> T,
    ) -> Option<T> {
        self.with_checked_channel(
            grants,
            cache,
            actual,
            io,
            &mut || self.fifo_matches(grants, cache, actual),
            f,
        )
    }

    fn with_checked_channel<T>(
        &self,
        grants: Grants,
        cache: &engine_cache::Published<'_>,
        actual: &[[u64; RUNLIST_BUFFERS]; RUNLIST_COUNT],
        io: &impl GrReadback,
        current: &mut dyn FnMut() -> bool,
        f: impl FnOnce(&mut roundtrip::Channel<'_>) -> T,
    ) -> Option<T> {
        let fifo = self.state.borrow().fifo.as_ref()?;
        let gr = fifo.gr.as_ref()?;
        if fifo.lost.get()
            || !self.fifo_matches(grants, cache, actual)
            || gr.check_resident_gr(io).is_err()
        {
            fifo.lost.set(true);
            return None;
        }
        let mut channel = roundtrip::Channel {
            fifo,
            gr,
            io,
            current,
            layout: &self.state.borrow().current.as_ref()?.0,
        };
        channel
            .admit()
            .then(|| f(&mut channel))
            .filter(|_| !fifo.lost.get())
    }

    /// Only after closing clients, quiescing DMA and retiring the secure tail.
    /// No grant, clock or firmware status is inferred from a successful return.
    pub fn release_after_quiescence(
        &mut self,
        layout: &Layout,
        grants: Grants,
        retired: bool,
        io: &mut impl pramin::Registers,
    ) -> Result<(), Error> {
        if !retired {
            return Err(Error::Busy);
        }
        self.bound_layout(layout, grants).ok_or(Error::Binding)?;
        let (_, claim) = self.state.borrow().current.as_ref().ok_or(Error::Binding)?;
        self.residency
            .borrow_mut()
            .retire_after_quiescence(claim, io)
            .map_err(Error::Residency)?;
        self.state.borrow_mut().fifo = None;
        self.state.borrow_mut().current = None;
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

impl Coverage {
    pub fn attested_grants(
        observed: &Observation<Self>,
        cache: engine_cache::Owner,
        layout: &Layout,
    ) -> Result<Grants, Error> {
        let current = owner_attested(layout.binding.id, observed)?;
        current
            .covers(cache, layout)
            .then_some(current.grants)
            .ok_or(Error::Grants)
    }

    fn covers(&self, cache: engine_cache::Owner, layout: &Layout) -> bool {
        self.cache == cache
            && self.vram == layout.grant_range()
            && self.grants.covers(layout.binding.id)
            && self.exclusive_pci == Evidence::Confirmed
            && self.d0_pinned == Evidence::Confirmed
            && self.serialized == Evidence::Confirmed
            && self.recovery_clear == Evidence::Confirmed
    }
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

/// Interface to an independently retained lease. The registered-GPU adapter
/// requires a separate PCI owner. It must own the PCI and power references,
/// the device operation lock and all exclusions until successful release,
/// including on abandoned work. It must observe current state on every call.
/// A diagnostic report, a BDF, a successful BAR read or a GoldenTrialReport
/// is never a source of owner assertions.
pub trait RetainedProvider: pramin::Registers {
    fn current_exclusion(&mut self) -> Observation<Coverage>;
    /// Called only after admission closes. Retry must be idempotent.
    fn drain_compute(&mut self) -> Observation<Quiescence>;
}

/// Accept only the owner's observation for this exact device and generation.
pub fn owner_attested<T>(id: CaptureId, observed: &Observation<T>) -> Result<&T, Error> {
    match observed {
        Observation::Supplied {
            id: actual,
            origin: Origin::OwnerAssertion,
            value,
        } if *actual == id => Ok(value),
        _ => Err(Error::Grants),
    }
}

/// Borrow the per-probe residency slot, immutable published engine table and
/// pinned provider together. Only this object can retire its claim. Dropping
/// it early deliberately leaves the shared slot occupied, including on loss
/// of the provider. No Drop I/O and no reconstruction from historical grants.
#[must_use = "retain through explicit quiescence and successful retirement"]
pub struct Retained<'a, P> {
    owner: Owner<&'a mut residency::Residency, &'a mut DeviceState>,
    provider: &'a mut P,
    cache: engine_cache::Published<'a>,
    layout: &'a Layout,
    closing: bool,
    dma_quarantined: bool,
}

impl<'a, P: RetainedProvider> Retained<'a, P> {
    /// Supply the slot and cache of this exact device under the same lock.
    /// The slot's generation watermark survives replacement of the wrapper.
    pub fn acquire(
        state: &'a mut DeviceState,
        slot: &'a mut residency::Residency,
        provider: &'a mut P,
        cache: engine_cache::Published<'a>,
        layout: &'a Layout,
    ) -> Result<Self, Error> {
        if state.current.is_some() || state.fifo.is_some() {
            return Err(Error::Busy);
        }
        let mut held = Self {
            owner: Owner {
                gpu_id: cache.owner().gpu().0,
                residency: slot,
                state,
            },
            provider,
            cache,
            layout,
            closing: false,
            dma_quarantined: false,
        };
        let grants = held.pinned_grants()?;
        held.owner.acquire(*layout, grants)?;
        Ok(held)
    }

    fn pinned_grants(&mut self) -> Result<Grants, Error> {
        Coverage::attested_grants(
            &self.provider.current_exclusion(),
            self.cache.owner(),
            self.layout,
        )
    }

    // Admission loss is sticky. A subsequent matching observation permits
    // cleanup only, even when the original capture label reappears.
    fn channel_grants(&mut self) -> Result<Grants, Error> {
        if self.closing {
            return Err(Error::Busy);
        }
        let grants = self.pinned_grants();
        self.closing = grants.is_err();
        grants
    }

    fn admitted(&mut self) -> Result<Grants, Error> {
        if self
            .owner
            .state
            .fifo
            .as_ref()
            .is_some_and(|fifo| fifo.retiring)
        {
            return Err(Error::Busy);
        }
        self.channel_grants()
    }

    pub fn bound_layout(&mut self) -> Option<LegacyVramLayout> {
        let grants = self.admitted().ok()?;
        self.owner.bound_layout(self.layout, grants)
    }

    /// Validate the engine's controller before reading any register through
    /// that engine. A matching BDF alone cannot bind a new PCI registration
    /// to a retained allocator. On mismatch allow retirement only.
    pub fn check_engine_binding(
        &mut self,
        plan: &Plan,
        same_controller: impl FnOnce(&P) -> bool,
    ) -> Result<(), Error> {
        self.admitted()?;
        if plan.binding() != self.layout.binding || !same_controller(self.provider) {
            self.closing = true;
            return Err(Error::Binding);
        }
        Ok(())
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
        let Ok(grants) = self.admitted() else {
            return false;
        };
        self.closing = !self.owner.fifo_matches(grants, &self.cache, actual);
        !self.closing
    }

    pub fn pin_resident_gr(
        &mut self,
        plan: &Plan,
        attrib_bytes: u32,
        actual: &[[u64; RUNLIST_BUFFERS]; RUNLIST_COUNT],
        io: &impl GrReadback,
    ) -> Result<(), Error> {
        let grants = self.admitted()?;
        let result =
            self.owner
                .pin_resident_gr(plan, attrib_bytes, grants, &self.cache, actual, io);
        self.closing = result.is_err();
        result?;
        self.admitted().map(|_| ())
    }

    pub fn with_launch_queue<T>(
        &mut self,
        actual: &[[u64; RUNLIST_BUFFERS]; RUNLIST_COUNT],
        io: &impl GrReadback,
        f: impl FnOnce(&mut roundtrip::Channel<'_>) -> T,
    ) -> Option<T> {
        // Retirement still needs this path to observe its pending release.
        // FIFO admission independently refuses every new producer.
        let grants = self.channel_grants().ok()?;
        // The channel walk reads many table entries. Recheck the live
        // provider after it, immediately before admitting the consumer.
        let result = self.owner.with_checked_channel(
            grants,
            &self.cache,
            actual,
            io,
            &mut || {
                Coverage::attested_grants(
                    &self.provider.current_exclusion(),
                    self.cache.owner(),
                    self.layout,
                )
                .is_ok()
            },
            f,
        );
        self.closing = result.is_none();
        result
    }

    /// A failed DMA drain with no remaining retry handle cannot be cleared
    /// by an unrelated idle sample. Preserve the residency and PCI pins.
    pub fn quarantine_dma(&mut self) {
        self.closing = true;
        self.dma_quarantined = true;
    }

    /// Stop producers before testing the in-flight slot. A pending launch
    /// keeps its GR image and all FIFO buffers pinned, even if an external
    /// provider would report an idle device. Only completion may still run.
    pub fn release_after_quiescence(&mut self) -> Result<(), Error> {
        if self.dma_quarantined {
            return Err(Error::Busy);
        }
        if let Some(fifo) = self.owner.state.fifo.as_mut() {
            fifo.retiring = true;
            if fifo.pending.get().is_some() {
                return Err(Error::Busy);
            }
        }
        self.closing = true;
        if !self.owner.occupied() {
            return Err(Error::Binding);
        }
        self.pinned_grants()?;
        let observation = self.provider.drain_compute();
        let q = owner_attested(self.layout.binding.id, &observation)?;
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
