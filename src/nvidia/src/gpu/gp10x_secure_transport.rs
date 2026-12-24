//! GP104 ACR residency, low-VA instance image and verified PRAMIN staging.
//! No MMIO or hardware ownership is implied by this geometry.
use crate::{
    gpu::legacy_hal::chip::ChipId,
    mmu::{pramin, vram::LegacyVramLayout},
    rmapi::gp10x_layout::Projection,
};

pub mod residency;

pub const REGION: u64 = 0x40000;
pub const CODE_BYTES: u64 = 0x10000;
pub const INSTANCE_BYTES: usize = 0x6000;
pub const CODE_VA: u64 = 0x10000;
const PAGE: u64 = 0x1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub shadow: u64,
    pub protected: u64,
    pub code: u64,
    pub instance: u64,
    pub end: u64,
}

/// Result of publishing the resident instance and preparing SEC2. These
/// fields come from the hardware owner; constructing this value does not
/// publish tables, establish ownership, or perform a reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sec2Preparation {
    pub published_instance: u64,
    pub reset: super::gp106_sec2_control::ResetStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sec2PreparationError {
    WrongInstance,
    IncompleteReset,
    ResetTimedOut,
}

impl Sec2Preparation {
    pub fn check(self, placement: Placement) -> Result<(), Sec2PreparationError> {
        use self::Sec2PreparationError::*;
        use super::gp106_sec2_control::TIMEOUT;
        use nv_rs_abi::NvStatus;
        if self.published_instance != placement.instance {
            return Err(WrongInstance);
        }
        let statuses = [self.reset.interface_scrub, self.reset.engine_scrub];
        if statuses.contains(&Some(TIMEOUT)) {
            return Err(ResetTimedOut);
        }
        if statuses != [Some(NvStatus::OK); 2] {
            return Err(IncompleteReset);
        }
        Ok(())
    }
}

/// Why the post-ACR observation cannot certify the resident claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum WprReadbackError {
    CapacityChanged = 1,
    InvalidPlacement = 2,
    Wpr1Start = 3,
    Wpr1End = 4,
    Wpr1WriteMask = 5,
    UnexpectedWpr2 = 6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedWpr {
    start: u64,
    end_inclusive: u64,
}

impl VerifiedWpr {
    pub fn bounds(self) -> (u64, u64) {
        (self.start, self.end_inclusive)
    }
}

/// Compare the signed loader's readback against an already owned placement.
/// A matching readback is not a way to acquire ownership or prove SEC2 halted;
/// the caller must independently verify a successful ACR completion first.
pub fn verify_wpr_readback(
    placement: Placement,
    expected_capacity: crate::mmu::gp10x_vram::Gp10xCapacity,
    observation: crate::mmu::gp10x_probe::Gp104WprObservations,
) -> Result<VerifiedWpr, WprReadbackError> {
    use WprReadbackError::*;
    if observation.capacity != expected_capacity {
        return Err(CapacityChanged);
    }
    if placement.protected.checked_add(REGION) != Some(placement.code)
        || !placement.protected.is_multiple_of(REGION)
        || placement.code > expected_capacity.addressable_bytes()
    {
        return Err(InvalidPlacement);
    }
    let [first, second] = observation.regions;
    if first.start != placement.protected {
        return Err(Wpr1Start);
    }
    if first.end != placement.code - 1 {
        return Err(Wpr1End);
    }
    // The WPR1 write mask is specific to this signed Linux image. Region 2
    // must not advertise either access mask; collapsed bounds alone do not
    // establish absence or grant any right to allocate.
    if first.fourth != 0xc {
        return Err(Wpr1WriteMask);
    }
    if second.start != 0 || second.end != 0 || second.third != 0 || second.fourth != 0 {
        return Err(UnexpectedWpr2);
    }
    Ok(VerifiedWpr {
        start: first.start,
        end_inclusive: first.end,
    })
}

impl Placement {
    /// Descending legacy arena placement; caller must reserve the entire span
    /// before publishing it, including alignment padding above `end`.
    pub fn plan(layout: LegacyVramLayout, cursor: u64) -> Option<Self> {
        if cursor > layout.internal_cursor() {
            return None;
        }
        Self::place(layout.internal_floor(), cursor)
    }

    /// Use the exact internal heap from reservation discovery, keeping its
    /// tail out of subsequent FECS, FIFO and context allocations.
    pub fn split(projection: Projection) -> Option<(Self, Projection)> {
        if projection.capacity().chip() != ChipId::Gp104 {
            return None;
        }
        let heap = projection.internal();
        let placement = Self::place(heap.start, heap.end)?;
        Some((placement, projection.below(placement.shadow)?))
    }

    // The bounded Max-Q trial uses the same descending placement without
    // constructing a user heap or a runtime allocator projection.
    pub(super) fn place(floor: u64, cursor: u64) -> Option<Self> {
        if cursor > 1 << 40 {
            return None;
        }
        let span = 2 * REGION + CODE_BYTES + INSTANCE_BYTES as u64;
        let shadow = cursor.checked_sub(span)? & !(REGION - 1);
        if shadow < floor {
            return None;
        }
        let protected = shadow + REGION;
        let code = protected + REGION;
        let instance = code + CODE_BYTES;
        Some(Self {
            shadow,
            protected,
            code,
            instance,
            end: instance + INSTANCE_BYTES as u64,
        })
    }

    /// Construct the six-page GP100-format instance used by Pascal ACR.
    /// The same code window is reused for load and unload, never concurrently.
    pub fn instance_image(self, bytes: usize, image: &mut [u8]) -> Option<()> {
        if bytes == 0
            || bytes as u64 > CODE_BYTES
            || image.len() != INSTANCE_BYTES
            || self.shadow & (REGION - 1) != 0
            || self.shadow.checked_add(REGION) != Some(self.protected)
            || self.protected.checked_add(REGION) != Some(self.code)
            || self.code.checked_add(CODE_BYTES) != Some(self.instance)
            || self.instance.checked_add(INSTANCE_BYTES as u64) != Some(self.end)
            || self.end > (1u64 << 40)
        {
            return None;
        }
        for byte in image.iter_mut() {
            *byte = core::hint::black_box(0);
        }
        let store = |image: &mut [u8], offset: usize, value: u64| {
            image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        };
        store(image, 0x200, (self.instance + PAGE) | (1 << 10) | (1 << 11));
        store(image, 0x208, (1u64 << 49) - 1);
        for page in 1..=3 {
            store(
                image,
                (page * PAGE) as usize,
                ((self.instance + (page + 1) * PAGE) >> 4) | 2,
            );
        }
        store(image, 0x4008, ((self.instance + 5 * PAGE) >> 4) | 2);
        for page in 0..bytes.div_ceil(PAGE as usize) {
            store(
                image,
                0x5000 + (CODE_VA as usize / PAGE as usize + page) * 8,
                ((self.code + page as u64 * PAGE) >> 4) | 1,
            );
        }
        Some(())
    }
}

/// The load and unload images share their code VA. Unload must be staged
/// only after the previous consumer has stopped using that VA.
pub enum Image<'a> {
    Load { shadow: &'a [u8], code: &'a [u8] },
    Unload { code: &'a [u8] },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StageError {
    Image,
    Window(pramin::Error),
    Mismatch { address: u64 },
}

impl From<pramin::Error> for StageError {
    fn from(error: pramin::Error) -> Self {
        Self::Window(error)
    }
}

/// Caller exclusively owns the VRAM span and the serialized window. SEC2 and
/// PMU must be quiescent. Partial writes remain owned even if readback fails.
/// Pass the same window to recover after uncertain IO.
pub fn stage(
    placement: Placement,
    image: Image<'_>,
    tables: &mut [u8],
    window: &mut pramin::Window,
    io: &mut impl pramin::Registers,
) -> Result<(), StageError> {
    let (shadow, code) = match image {
        Image::Load { shadow, code } if shadow.len() == REGION as usize => (Some(shadow), code),
        Image::Unload { code } => (None, code),
        _ => return Err(StageError::Image),
    };
    if !code.len().is_multiple_of(4) || placement.instance_image(code.len(), tables).is_none() {
        return Err(StageError::Image);
    }
    if window.recovery_required() {
        return Err(pramin::Error::Busy.into());
    }
    window.observe_window(io.read32(0x1700).map_err(pramin::Error::Register)?)?;
    // The WPR image already contains the protected address in its descriptors.
    // Upload to the shadow only. Establishing WPR belongs to signed ACR.
    // Verify the final contents after all writes. A later write through an
    // aliased window can otherwise corrupt an already verified segment.
    static ZERO_PAGE: [u8; PAGE as usize] = [0; PAGE as usize];
    let padding = code.len().next_multiple_of(PAGE as usize) - code.len();
    let segments: [(u64, &[u8]); 4] = [
        (placement.shadow, shadow.unwrap_or_default()),
        (placement.code, code),
        (placement.code + code.len() as u64, &ZERO_PAGE[..padding]),
        (placement.instance, tables),
    ];
    // Keep the original fail-fast checks before writing instance tables.
    // The final pass also covers padding exposed by the last mapped page.
    for &(address, bytes) in &segments[..3] {
        if !bytes.is_empty() {
            window.write(io, address, bytes)?;
            verify_bytes(window, io, address, bytes)?;
        }
    }
    window.write(io, placement.instance, tables)?;
    for (address, bytes) in segments {
        verify_bytes(window, io, address, bytes)?;
    }
    Ok(())
}

fn verify_bytes(
    window: &mut pramin::Window,
    io: &mut impl pramin::Registers,
    address: u64,
    image: &[u8],
) -> Result<(), StageError> {
    let mut buffer = [0u8; 32];
    for (index, expected) in image.chunks(buffer.len()).enumerate() {
        let start = address + (index * buffer.len()) as u64;
        let actual = &mut buffer[..expected.len()];
        window.read(io, start, actual)?;
        if let Some(offset) = actual.iter().zip(expected).position(|(a, b)| a != b) {
            return Err(StageError::Mismatch {
                address: start + offset as u64,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gp104_secure_placement_and_instance() {
        let layout = LegacyVramLayout::from_detected(8 << 30, 0).unwrap();
        let p = Placement::plan(layout, layout.internal_cursor()).unwrap();
        assert!(p.shadow >= layout.internal_floor());
        assert!(p.end <= layout.internal_cursor());
        assert_eq!(p.shadow % REGION, 0);
        let mut image = [0xff; INSTANCE_BYTES];
        p.instance_image(0x1001, &mut image).unwrap();
        let word = |at: usize| u64::from_le_bytes(image[at..at + 8].try_into().unwrap());
        assert_eq!(word(0x200), (p.instance + PAGE) | 0xc00);
        assert_eq!(word(0x4008), ((p.instance + 5 * PAGE) >> 4) | 2);
        assert_eq!(word(0x5080), (p.code >> 4) | 1);
        assert_eq!(word(0x5088), ((p.code + PAGE) >> 4) | 1);
        assert_eq!(word(0x5090), 0);
        assert!(Placement::plan(layout, layout.internal_floor()).is_none());
        assert!(Placement::plan(layout, layout.internal_cursor() + 1).is_none());
        assert!(p.instance_image(0, &mut image).is_none());
        assert!(p
            .instance_image(CODE_BYTES as usize + 1, &mut image)
            .is_none());
    }
}
