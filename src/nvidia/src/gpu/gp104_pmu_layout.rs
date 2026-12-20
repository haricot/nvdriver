//! Arithmetic for the regular five-client GP104 profile. The order of
//! suballocations is local policy. No physical grant or authentication.
//! Keep separate from the three-client Linux image and its WPR mask.
use crate::{
    gpu::{
        gp10x_secure_transport as acr, legacy_hal::chip::ChipId, lsf_entry::AllocationRequest,
        pmu_bar2,
    },
    mmu::{
        gp10x_reservations::{VBIOS_GUARD_BYTES, VGA_GUARD_BYTES},
        vram::Range,
    },
    rmapi::gp10x_layout::Projection,
};

const PAGE: u64 = 4096;
/// One virtual surface in the GP104 resident DMA oracle.
pub const SURFACE_BYTES: u64 = 0x20_7a00;
/// One root, three directories and two leaf tables at the aligned VA_START.
pub const LEVELS: usize = pmu_bar2::UPPER + SURFACE_BYTES.div_ceil(1 << 21) as usize;

/// All intervals are half-open. Only the narrowed projection may be passed
/// to the graphics planner. The exclusion also covers unused tail padding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub graphics: Projection,
    pub excluded: Range,
    pub surface: Range,
    pub levels: [u64; LEVELS],
    pub instance: u64,
    pub shadow: Range,
    pub primary: Range,
    pub acr_code: Range,
    pub acr_instance: Range,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Chip,
    FirmwareGuard,
    Profile,
    Space,
}

fn take(cursor: &mut u64, bytes: u64) -> Result<Range, Error> {
    let end = *cursor;
    *cursor = end.checked_sub(bytes).ok_or(Error::Space)?;
    Ok(Range {
        start: *cursor,
        end,
    })
}

/// Only the request reproduced by both NVDEC variants on 580.178.04.
/// The inventory behind the projection must still account for every other
/// firmware, display, protection and allocator exclusion. Even an aligned
/// range inside the BAR apertures says nothing about such ownership.
#[inline(always)]
pub fn plan(full: Projection, request: AllocationRequest) -> Result<Layout, Error> {
    if full.capacity().chip() != ChipId::Gp104 {
        return Err(Error::Chip);
    }
    let area = full.internal();
    if full.user_region().base < VGA_GUARD_BYTES
        || area.end
            > full
                .capacity()
                .addressable_bytes()
                .checked_sub(VBIOS_GUARD_BYTES)
                .ok_or(Error::FirmwareGuard)?
    {
        return Err(Error::FirmwareGuard);
    }
    if request
        != AllocationRequest::for_lsf(0xc6000, false, false, false).map_err(|_| Error::Profile)?
    {
        return Err(Error::Profile);
    }
    let mut cursor = area.end;
    let acr_instance = take(&mut cursor, acr::INSTANCE_BYTES as u64)?;
    let acr_code = take(&mut cursor, acr::CODE_BYTES)?;
    // Allocation size (0xe0000) is NOT a power of two. Use the actual
    // requested alignment (0x20000) and exclude the gap below the code.
    let align = u64::from(request.alignment);
    cursor -= cursor % align;
    let primary = take(&mut cursor, u64::from(request.allocation_bytes))?;
    let shadow = take(&mut cursor, u64::from(request.allocation_bytes))?;
    let instance = take(&mut cursor, PAGE)?.start;
    let mut levels = [0; LEVELS];
    for address in &mut levels {
        *address = take(&mut cursor, PAGE)?.start;
    }
    let surface = take(&mut cursor, SURFACE_BYTES.div_ceil(PAGE) * PAGE)?;
    let graphics = full.below(cursor).ok_or(Error::Space)?;
    Ok(Layout {
        graphics,
        excluded: Range {
            start: cursor,
            end: area.end,
        },
        surface,
        levels,
        instance,
        shadow,
        primary,
        acr_code,
        acr_instance,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mmu::{
        gp10x_geometry::{GeometryRequest, Gp10xGeometry, ReservationInventory},
        gp10x_vram::Gp10xCapacity,
    };

    const TOP: u64 = 8 << 30;

    fn heap(chip: ChipId, bottom: u64, end: u64, bytes: u64) -> Projection {
        let guards = [
            Range {
                start: 0,
                end: bottom,
            },
            Range {
                start: end,
                end: TOP,
            },
        ];
        let display = [Range {
            start: 0x80_0000,
            end: 0x100_0000,
        }];
        let geometry = Gp10xGeometry::plan(
            Gp10xCapacity::from_register(chip, 0x208).unwrap(),
            ReservationInventory {
                firmware: Some(&guards),
                display: Some(if bottom == VGA_GUARD_BYTES {
                    &display
                } else {
                    &[]
                }),
                existing_allocations: Some(&[]),
                other: Some(&[]),
                vpr: Some(&[]),
                wpr: Some(&[]),
            },
            GeometryRequest {
                alignment: 0x10000,
                internal_bytes: bytes,
                min_user_bytes: 0x10000,
            },
        )
        .unwrap();
        Projection::new(geometry).unwrap()
    }

    #[test]
    fn gp104_tail_preserves_guards_and_graphics() {
        let request = AllocationRequest::for_lsf(0xc6000, false, false, false).unwrap();
        for end in [
            TOP - VBIOS_GUARD_BYTES,
            TOP - 0x110000,
            0x100000000,
            0x90000000,
        ] {
            let full = heap(ChipId::Gp104, VGA_GUARD_BYTES, end, 16 << 20);
            let layout = plan(full, request).unwrap();
            assert_eq!(layout.excluded.end, end);
            assert_eq!(layout.graphics.user_region(), full.user_region());
            assert_eq!(layout.graphics.user_region().base, 0x100_0000);
            assert_eq!(layout.graphics.internal().end, layout.excluded.start);
            let initial = layout.graphics.preflight(0xb8b00).unwrap();
            assert_eq!(initial.dummy().end, layout.surface.start);
            assert_eq!(layout.surface.start, layout.excluded.start);
            assert_eq!(layout.surface.end - layout.surface.start, 0x208000);
            assert_eq!(layout.levels.len(), 6);
            let mut cursor = layout.instance;
            for page in layout.levels {
                assert_eq!(page + PAGE, cursor);
                cursor = page;
            }
            assert_eq!(cursor, layout.surface.end);
            assert_eq!(layout.instance + PAGE, layout.shadow.start);
            assert_eq!(layout.shadow.end, layout.primary.start);
            for region in [layout.primary, layout.shadow] {
                assert_eq!(region.start % 0x20000, 0);
                assert_eq!(region.end - region.start, 0xe0000);
            }
            assert!(layout.primary.end <= layout.acr_code.start);
            assert!(layout.acr_code.start - layout.primary.end < 0x20000);
            assert_eq!(layout.acr_code.end, layout.acr_instance.start);
            assert_eq!(layout.acr_instance.end, end);
        }
    }

    #[test]
    fn gp104_refuses_unsafe_or_incompatible_tail() {
        let request = AllocationRequest::for_lsf(0xc6000, false, false, false).unwrap();
        let top = TOP - VBIOS_GUARD_BYTES;
        let full = heap(ChipId::Gp104, VGA_GUARD_BYTES, top, 16 << 20);
        assert_eq!(plan(full, request).unwrap().primary.start, 0x1_ffe0_0000);
        // The old isolated WPR fixture would intrude into the top MiB.
        assert_eq!(
            0x1_ffea_0000 + u64::from(request.allocation_bytes) - top,
            0x80000
        );
        for (chip, bottom, end, bytes, error) in [
            (ChipId::Gp106, VGA_GUARD_BYTES, top, 16 << 20, Error::Chip),
            (
                ChipId::Gp104,
                VGA_GUARD_BYTES,
                top + 0x10000,
                16 << 20,
                Error::FirmwareGuard,
            ),
            (ChipId::Gp104, 0x10000, top, 16 << 20, Error::FirmwareGuard),
            (ChipId::Gp104, VGA_GUARD_BYTES, top, 3 << 20, Error::Space),
        ] {
            assert_eq!(plan(heap(chip, bottom, end, bytes), request), Err(error));
        }
        for wrong in [
            AllocationRequest {
                allocation_bytes: acr::REGION as u32,
                ..request
            },
            AllocationRequest {
                alignment: 0,
                ..request
            },
            AllocationRequest {
                attributes: [8, 8],
                ..request
            },
            AllocationRequest {
                logical_bytes: 0,
                ..request
            },
        ] {
            assert_eq!(plan(full, wrong), Err(Error::Profile));
        }
    }
}
