//! RM 0x760101. A notification from the console client is distinct from
//! proof of physical VRAM ownership or successful recovery of the screen.
use core::num::NonZeroU64;
use nv_rs_abi::NvStatus;

/// Only the owner of the actual RM descriptor can supply an unmap.
/// CPU resource claims and the BAR3 VESA alias do not install a BAR1 map.
pub struct Bar1<'a> {
    pub aligned_bytes: NonZeroU64,
    pub unmap: &'a mut dyn FnMut(u64, u64, u32, u32) -> NvStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientConsole {
    managed: bool,
    notified: bool,
    unresolved: bool,
}

impl ClientConsole {
    pub const fn new(screen_bytes: u64) -> Self {
        Self {
            managed: screen_bytes != 0,
            notified: false,
            unresolved: false,
        }
    }

    /// _nv021606rm consumes the mapped bit even on error and reports OK.
    /// Keep a separate sticky veto so this status cannot certify retirement.
    pub fn disabled(&mut self, device_index: u32, mapping: &mut Option<Bar1<'_>>) -> NvStatus {
        if device_index == 0 {
            if let Some(map) = mapping.take() {
                let rc = (map.unmap)(0, map.aligned_bytes.get(), 1, 0x2a0);
                self.unresolved |= rc != NvStatus::OK;
            }
        }
        self.managed = true;
        self.notified = true;
        NvStatus::OK
    }

    pub const fn managed(&self) -> bool {
        self.managed
    }

    pub fn retired(&self, mapping: &Option<Bar1<'_>>) -> bool {
        self.notified && !self.unresolved && mapping.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rmapi::ctrl_ext10::{dispatch, CMD_CLS_0076_0101};

    #[test]
    fn console_release_matches_580_and_keeps_unmap_failure() {
        assert_eq!(dispatch(CMD_CLS_0076_0101, &mut []), None);
        let initial = ClientConsole::new(8_294_400);
        assert!(initial.managed());
        assert!(!initial.retired(&None));
        for index in [0, 1] {
            for mapped in [false, true] {
                for status in [NvStatus::OK, NvStatus(0x40)] {
                    let mut console = ClientConsole::new(0);
                    assert!(!console.managed());
                    let calls = core::cell::Cell::new(0);
                    let mut unmap = |offset, bytes, count, flags| {
                        assert_eq!((offset, bytes, count, flags), (0, 0x7f0000, 1, 0x2a0));
                        calls.set(calls.get() + 1);
                        status
                    };
                    let mut map = mapped.then_some(Bar1 {
                        aligned_bytes: NonZeroU64::new(0x7f0000).unwrap(),
                        unmap: &mut unmap,
                    });
                    for _ in 0..2 {
                        assert_eq!(console.disabled(index, &mut map), NvStatus::OK);
                        assert!(console.managed());
                        assert_eq!(map.is_some(), mapped && index != 0);
                        assert_eq!(calls.get(), i32::from(mapped && index == 0));
                        assert_eq!(
                            console.retired(&map),
                            !mapped || (index == 0 && status == NvStatus::OK)
                        );
                    }
                }
            }
        }
    }
}
