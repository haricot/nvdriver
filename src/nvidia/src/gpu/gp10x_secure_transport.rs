//! Offline GP104 ACR residency and low-VA instance image, derived from PR #358.
//! No MMIO or hardware ownership is implied by this geometry.
use crate::mmu::vram::LegacyVramLayout;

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

impl Placement {
    /// Descending legacy arena placement; caller must reserve the entire span
    /// before publishing it, including alignment padding above `end`.
    pub fn plan(layout: LegacyVramLayout, cursor: u64) -> Option<Self> {
        if cursor > layout.internal_cursor() {
            return None;
        }
        let span = 2 * REGION + CODE_BYTES + INSTANCE_BYTES as u64;
        let shadow = cursor.checked_sub(span)? & !(REGION - 1);
        if shadow < layout.internal_floor() {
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
        image.fill(0);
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
