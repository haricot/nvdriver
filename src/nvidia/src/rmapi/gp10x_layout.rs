//! Arithmetic projection of GP10x geometry to existing RMAPI consumers.
//! Neither a physical allocator nor an activation/ownership capability.
//! The initial allocation inventory is deliberately limited to the current
//! LiveEngine::activate_legacy body. Future channel/MMU/FECS allocations
//! need separate qualification; a successful preflight is not readiness.
use super::memory::{VideoRegion, FRAME};
use crate::mmu::{gp10x_geometry::Gp10xGeometry, gp10x_vram::Gp10xCapacity, vram::Range};

/// Existing RMAPI frame granularity; not a new Pascal page-format claim.
pub const USER_GRANULE: u64 = FRAME;
pub const INTERNAL_GRANULE: u64 = 0x1000;
// Mirrors kernel/rmapi_engine.rs MAX_RUNLISTS and RUNLIST_BYTES at the
// reviewed snapshot. Share these constants when wiring the live path.
pub const RUNLIST_COUNT: usize = 16;
pub const RUNLIST_BUFFERS: usize = 2;
pub const RUNLIST_BYTES: u64 = 0x2_0000;
pub const DUMMY_BYTES: u64 = INTERNAL_GRANULE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resource {
    PascalUserd,
    PascalBar1Tables,
    Bundle,
    PagePool,
    Attributes,
    MethodBuffers,
    GroupContext,
    Dummy,
    Runlist { index: usize, buffer: usize },
    MainContext,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UserAlignment,
    InternalAlignment,
    InvalidGp104Projection,
    InvalidContextWord(u32),
    InsufficientSpace {
        resource: Resource,
        required_bytes: u64,
        remaining_bytes: u64,
    },
}

/// Geometry projection with explicit capacity, not reconstructed from the
/// end of the user heap. All ranges remain physical, not heap-relative.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Projection {
    geometry: Gp10xGeometry,
    internal_end: u64,
}

impl Projection {
    pub fn new(geometry: Gp10xGeometry) -> Result<Self, Error> {
        let user = geometry.user();
        let internal = geometry.internal();
        // Do not widen or silently trim a caller's approved geometry.
        if !user.start.is_multiple_of(USER_GRANULE) || !user.end.is_multiple_of(USER_GRANULE) {
            return Err(Error::UserAlignment);
        }
        if !internal.start.is_multiple_of(INTERNAL_GRANULE)
            || !internal.end.is_multiple_of(INTERNAL_GRANULE)
        {
            return Err(Error::InternalAlignment);
        }
        Ok(Self {
            geometry,
            internal_end: internal.end,
        })
    }

    pub const fn capacity(self) -> Gp10xCapacity {
        self.geometry.capacity()
    }

    pub const fn user_region(self) -> VideoRegion {
        let user = self.geometry.user();
        // The geometry invariant proves the interval is nonempty.
        VideoRegion {
            base: user.start,
            last: user.end - 1,
        }
    }

    pub const fn user_bytes(self) -> u64 {
        let user = self.geometry.user();
        user.end - user.start
    }

    /// The live descending cursor would start at end, stop at start.
    pub const fn internal(self) -> Range {
        Range {
            start: self.geometry.internal().start,
            end: self.internal_end,
        }
    }

    /// Exclude a resident tail (including its padding) from every descending
    /// allocation. Keeping the ceiling in the projection also binds FECS and
    /// the activation plan to the same usable interval.
    pub(crate) fn below(mut self, end: u64) -> Option<Self> {
        if !end.is_multiple_of(INTERNAL_GRANULE)
            || end <= self.internal().start
            || end > self.internal_end
        {
            return None;
        }
        self.internal_end = end;
        Some(self)
    }

    /// Includes reserved memory, unused gaps and alignment loss. Does NOT
    /// claim that these bytes are all physically reserved or unaddressable.
    pub const fn outside_heaps_bytes(self) -> u64 {
        let internal = self.internal();
        self.capacity().addressable_bytes() - self.user_bytes() - (internal.end - internal.start)
    }

    /// Mirror init_pascal_userd_bar1 and bind_pascal_userd_bar1. The five
    /// table pages and instance page form one allocation below USERD.
    pub(crate) fn gp104_bar1(self) -> Result<(Self, Range, Range), Error> {
        use crate::gpu::legacy_hal::{
            chip::{profile_for_chip, ChipId},
            mmu_v2_pascal::Bar1VramSpan as Bar1,
        };
        let arena = self.internal();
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
        Bar1::new(tables.start, userd.start, bytes).ok_or(Error::InvalidGp104Projection)?;
        let projection = self.below(cursor).ok_or(Error::InvalidGp104Projection)?;
        Ok((projection, userd, tables))
    }

    /// Check the graphics projection from the GP104 secure claim. The
    /// live allocator must still start at the original graphics ceiling
    /// because it allocates USERD and the BAR1 pages itself.
    #[inline(never)]
    pub fn preflight_gp104_runtime(self, main_context_word: u32) -> Result<(), Error> {
        use crate::gpu::{gp104_compute, gp10x_secure_transport::Placement};
        // Reject an unsplit heap or a binding already narrowed for USERD.
        let (_, graphics) =
            Placement::split(Self::new(self.geometry)?).ok_or(Error::InvalidGp104Projection)?;
        if self.internal_end != graphics.internal_end {
            return Err(Error::InvalidGp104Projection);
        }
        if !gp104_compute::valid_main_context_bytes(main_context_word) {
            return Err(Error::InvalidContextWord(main_context_word));
        }
        let (projection, _, _) = self.gp104_bar1()?;
        projection.preflight(main_context_word).map(|_| ())
    }

    /// Numerically preflight the observed 32-bit FECS size word.
    /// No implicit default, no readiness proof, no MMIO or state mutation.
    // Let the runtime's validation-only caller discard the 512-byte runlist
    // array before code generation. An out-of-line return calls memcpy.
    #[inline(always)]
    pub fn preflight(self, main_context_word: u32) -> Result<InitialAllocations, Error> {
        let mut slot = None;
        self.preflight_into(main_context_word, |initial| slot.insert(initial))?;
        slot.ok_or(Error::InvalidGp104Projection)
    }

    /// Build the paired runlist ranges directly in their final storage.
    /// The caller must discard the entire result on failure. In particular,
    /// no intermediate reservation authorizes hardware access.
    #[inline(always)]
    pub(crate) fn preflight_into<'a>(
        self,
        main_context_word: u32,
        place: impl FnOnce(InitialAllocations) -> &'a mut InitialAllocations,
    ) -> Result<(), Error> {
        if main_context_word < INTERNAL_GRANULE as u32
            || main_context_word == u32::MAX
            || main_context_word >> 20 == 0xbad
        {
            return Err(Error::InvalidContextWord(main_context_word));
        }

        let heap = self.internal();
        let mut cursor = heap.end;
        let dummy = reserve(heap, &mut cursor, DUMMY_BYTES, Resource::Dummy)?;
        let allocations = place(InitialAllocations {
            projection: self,
            dummy,
            runlists: [[dummy; RUNLIST_BUFFERS]; RUNLIST_COUNT],
            main_context: dummy,
            main_context_word,
            remaining: heap,
        });
        for (index, buffers) in allocations.runlists.iter_mut().enumerate() {
            for (buffer, range) in buffers.iter_mut().enumerate() {
                *range = reserve(
                    heap,
                    &mut cursor,
                    RUNLIST_BYTES,
                    Resource::Runlist { index, buffer },
                )?;
            }
        }
        // Round up the reservation, retaining the exact requested size for
        // subsequent validated context initialization. With a 4 KiB aligned
        // cursor this matches the old descending align-down placement.
        allocations.main_context = reserve(
            heap,
            &mut cursor,
            u64::from(main_context_word),
            Resource::MainContext,
        )?;
        allocations.remaining.end = cursor;
        Ok(())
    }
}

/// All requests in this private routine are nonzero and <= u32::MAX.
/// With aligned cursor and floor, each reservation consumes whole pages.
pub(crate) fn reserve(
    heap: Range,
    cursor: &mut u64,
    bytes: u64,
    resource: Resource,
) -> Result<Range, Error> {
    let required = bytes.div_ceil(INTERNAL_GRANULE) * INTERNAL_GRANULE;
    let remaining = *cursor - heap.start;
    if required > remaining {
        return Err(Error::InsufficientSpace {
            resource,
            required_bytes: required,
            remaining_bytes: remaining,
        });
    }
    let end = *cursor;
    let start = end - required;
    *cursor = start;
    Ok(Range { start, end })
}

/// Complete arithmetic result for the 34 observed initial reservations.
/// The second GR context descriptor is not allocated in activate_legacy;
/// neither it nor later channel/MMU allocations is promised by this result.
/// The remaining interval may be empty (exact fit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitialAllocations {
    projection: Projection,
    dummy: Range,
    runlists: [[Range; RUNLIST_BUFFERS]; RUNLIST_COUNT],
    main_context: Range,
    main_context_word: u32,
    remaining: Range,
}

impl InitialAllocations {
    pub const fn projection(&self) -> Projection {
        self.projection
    }

    pub const fn dummy(&self) -> Range {
        self.dummy
    }

    pub const fn runlists(&self) -> &[[Range; RUNLIST_BUFFERS]; RUNLIST_COUNT] {
        &self.runlists
    }

    pub const fn main_context(&self) -> Range {
        self.main_context
    }

    pub const fn main_context_word(&self) -> u32 {
        self.main_context_word
    }

    pub const fn remaining(&self) -> Range {
        self.remaining
    }

    pub const fn consumed_bytes(&self) -> u64 {
        self.projection.internal().end - self.remaining.end
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        gpu::{
            gp104_vram_check::GP104_STAGE_BASE, gp10x_secure_transport::Placement,
            legacy_hal::chip::ChipId,
        },
        mmu::gp10x_geometry::{GeometryRequest, ReservationInventory},
    };

    // Arithmetic fixture with a nonzero user base and the Max-Q staging ceiling.
    fn heap(chip: ChipId, internal_bytes: u64) -> Projection {
        let capacity = Gp10xCapacity::from_register(chip, 0x208).unwrap();
        let guards = [
            Range {
                start: 0,
                end: 0x1_fd30_0000,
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
                alignment: USER_GRANULE,
                internal_bytes,
                min_user_bytes: USER_GRANULE,
            },
        )
        .unwrap();
        Projection::new(geometry).unwrap()
    }

    fn graphics(internal_bytes: u64) -> Projection {
        Placement::split(heap(ChipId::Gp104, internal_bytes))
            .unwrap()
            .1
    }

    #[test]
    fn gp104_prefix_and_main_fit_once() {
        let gr = graphics(8 << 20);
        assert_eq!(gr.preflight_gp104_runtime(0xeb100), Ok(()));
        let (below, userd, tables) = gr.gp104_bar1().unwrap();
        assert_eq!(userd.end, 0x1_fee4_0000);
        assert_eq!(userd.start, 0x1_fec4_0000);
        assert_eq!(tables.end, userd.start);
        assert_eq!(tables.start, 0x1_fec3_a000);
        let actual = below.preflight(0xeb100).unwrap();
        assert_eq!(actual.dummy().end, tables.start);
        assert_eq!(actual.main_context_word(), 0xeb100);
        assert_eq!(actual.main_context().start, 0x1_fe74_d000);
        assert_eq!(actual.remaining().end, GP104_STAGE_BASE - 0x7b3000);
        assert_eq!(below.user_region(), gr.user_region());
        // The generic preflight succeeds without the BAR1 prefix here.
        assert!(gr.preflight(0x18_0000).is_ok());
        assert_eq!(
            gr.preflight_gp104_runtime(0x18_0000),
            Err(Error::InsufficientSpace {
                resource: Resource::MainContext,
                required_bytes: 0x18_0000,
                remaining_bytes: 0x13_9000,
            })
        );
    }

    #[test]
    fn gp104_reports_the_first_short_allocation() {
        for (bytes, expected) in [
            (0x2b0000, Resource::PascalUserd),
            (0x2c0000, Resource::PascalBar1Tables),
            (
                0x2d0000,
                Resource::Runlist {
                    index: 0,
                    buffer: 0,
                },
            ),
            (
                0x6c0000,
                Resource::Runlist {
                    index: 15,
                    buffer: 1,
                },
            ),
        ] {
            assert!(matches!(
                graphics(bytes).preflight_gp104_runtime(0xeb100),
                Err(Error::InsufficientSpace { resource, .. }) if resource == expected
            ));
        }
        let gr = graphics(0x7c0000);
        assert_eq!(gr.preflight_gp104_runtime(0xf9000), Ok(()));
        assert_eq!(
            gr.preflight_gp104_runtime(0xf9100),
            Err(Error::InsufficientSpace {
                resource: Resource::MainContext,
                required_bytes: 0xfa000,
                remaining_bytes: 0xf9000,
            })
        );
    }

    #[test]
    fn gp104_rejects_foreign_or_repeated_split_and_invalid_main() {
        let gr = graphics(16 << 20);
        assert_eq!(gr.preflight_gp104_runtime(0x20_0000), Ok(()));
        for wrong in [
            heap(ChipId::Gp106, 16 << 20),
            heap(ChipId::Gp104, 16 << 20),
            gr.gp104_bar1().unwrap().0,
        ] {
            assert_eq!(
                wrong.preflight_gp104_runtime(0xeb100),
                Err(Error::InvalidGp104Projection)
            );
        }
        for word in [0, 0xf00, 0xeb104, 0x20_0100, 0xbad0_0200, u32::MAX] {
            assert_eq!(
                gr.preflight_gp104_runtime(word),
                Err(Error::InvalidContextWord(word))
            );
        }
    }
}
