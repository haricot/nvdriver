// SPDX-License-Identifier: MIT
//! Safe read/write roundtrip probe for a single GP104 VRAM page via PRAMIN.
//!
//! Strictly enforces conservative exclusions covering:
//! - Low VGA / VBIOS / console memory (`[0, 32 MiB)`),
//! - Hardware `WPR1`, `WPR2`, `VPR`, and FwSec `+ca8` protection envelope
//!   (including the 211 MiB `+ca8` overshoot measured on `run-KbKtIptZ`),
//! - Caller-supplied display framebuffer and engine/WPR staging intervals,
//! - Top-of-VRAM guard (`[total - 2 MiB, total)`).
//!
//! Passing a roundtrip confirms CPU-visible PRAMIN read/write fidelity on that
//! isolated 64-byte slice and clean restoration of the original bytes and
//! `NV_PBUS_BAR0_WINDOW`. It does NOT grant VRAM ownership, VRAM reuse, or
//! cryptographic firmware authentication.
use super::{gp10x_vpr_scrub::ProtectionEnvelope, gr_golden::is_pri_error, registers::RegisterIo};

/// `NV_PBUS_BAR0_WINDOW` (1 MiB window mapped at BAR0 `0x70_0000`).
pub const BAR0_WINDOW_REG: u32 = 0x1700;
/// `NV_PRAMIN` base offset inside BAR0.
pub const PRAMIN_BASE: u32 = 0x70_0000;
/// Number of 32-bit words tested and restored inside the selected page.
pub const PROBE_DWORDS: usize = 16;
/// Window target bits `[25:24]`; `0` means `VID_MEM`.
const WINDOW_TARGET_MASK: u32 = 0x0300_0000;
/// Alignment of `NV_PBUS_BAR0_WINDOW` (64 KiB).
pub const WINDOW_ALIGN: u64 = 0x1_0000;
/// Mandatory low guard covering VGA / VBIOS / early console structures (32 MiB).
pub const LOW_VBIOS_GUARD_BYTES: u64 = 32 * 1024 * 1024;
/// Mandatory top-of-VRAM guard (2 MiB).
pub const TOP_VRAM_GUARD_BYTES: u64 = 2 * 1024 * 1024;
/// Known `wpr_blob::stage_gp104` / top staging interval on 8 GiB Max-Q.
pub const GP104_STAGE_BASE: u64 = 0x1_fef0_0000;
pub const GP104_STAGE_BYTES: u64 = 0x0100_0000;

/// Deterministic 64 KiB-aligned candidate bases tried in order.
const CANDIDATE_BASES: [u64; 10] = [
    0x1000_0000, // 256 MiB (below 467 MiB +ca8 start)
    0x0800_0000, // 128 MiB
    0x0c00_0000, // 192 MiB
    0x1400_0000, // 320 MiB
    0x1800_0000, // 384 MiB
    0x0400_0000, // 64 MiB
    0x1c00_0000, // 448 MiB
    0x2000_0000, // 512 MiB (only usable when +ca8/WPR/VPR are clear)
    0x4000_0000, // 1 GiB
    0x8000_0000, // 2 GiB
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExclusionKind {
    VgaVbios,
    DisplayBootFb,
    ProtectedEnvelope,
    EngineStaging,
    TopVramGuard,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VramExclusion {
    pub base: u64,
    pub size: u64,
    pub kind: ExclusionKind,
}

impl VramExclusion {
    pub const fn overlaps(&self, start: u64, size: u64) -> bool {
        if self.size == 0 || size == 0 {
            return false;
        }
        let Some(end) = start.checked_add(size) else {
            return true;
        };
        let Some(ex_end) = self.base.checked_add(self.size) else {
            return true;
        };
        start < ex_end && self.base < end
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VramCheckError {
    /// No candidate 64 KiB PRAMIN window cleared every mandatory exclusion.
    NoSafePage,
    /// `phys_addr` is unaligned, overflows, or `BAR0_WINDOW` holds a non-VID target.
    InvalidWindow,
    /// A register access failed or returned a PRI error word (`0xbad*` / `u32::MAX`).
    PriError,
    /// At least one written test dword did not read back as expected (originals restored cleanly).
    ReadbackMismatch { matched: u32, total: u32 },
    /// Original VRAM bytes or original `BAR0_WINDOW` could not be verified restored.
    /// Callers MUST latch strict quarantine and keep runlists suspended.
    RestoreUnverified {
        restored_dwords: u32,
        window_restored: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VramRoundtripReport {
    pub phys_addr: u64,
    pub matched_dwords: u32,
    pub restored_dwords: u32,
    pub window_restored: bool,
}

impl VramRoundtripReport {
    /// A PRAMIN roundtrip never grants VRAM ownership or firmware authentication.
    pub const fn grants_vram_ownership(&self) -> bool {
        false
    }

    pub const fn hardware_auth_verified(&self) -> bool {
        false
    }
}

/// Selects the first 64 KiB-aligned VRAM address whose entire PRAMIN window
/// `[base, base + WINDOW_ALIGN)` lies strictly inside `[0, total_vram_bytes)`
/// and does not overlap VGA/VBIOS, `ProtectionEnvelope`, top guard, or any
/// caller-supplied exclusion.
pub fn select_probe_page(
    total_vram_bytes: u64,
    envelope: &ProtectionEnvelope,
    extra_exclusions: &[VramExclusion],
) -> Result<u64, VramCheckError> {
    if total_vram_bytes <= LOW_VBIOS_GUARD_BYTES + TOP_VRAM_GUARD_BYTES + WINDOW_ALIGN {
        return Err(VramCheckError::NoSafePage);
    }
    let low_guard = VramExclusion {
        base: 0,
        size: LOW_VBIOS_GUARD_BYTES,
        kind: ExclusionKind::VgaVbios,
    };
    let top_guard = VramExclusion {
        base: total_vram_bytes - TOP_VRAM_GUARD_BYTES,
        size: TOP_VRAM_GUARD_BYTES,
        kind: ExclusionKind::TopVramGuard,
    };
    for base in CANDIDATE_BASES {
        let Some(end) = base.checked_add(WINDOW_ALIGN) else {
            continue;
        };
        if end > total_vram_bytes {
            continue;
        }
        if low_guard.overlaps(base, WINDOW_ALIGN) || top_guard.overlaps(base, WINDOW_ALIGN) {
            continue;
        }
        if envelope.interval_conflicts(base, WINDOW_ALIGN) {
            continue;
        }
        if extra_exclusions
            .iter()
            .any(|ex| ex.overlaps(base, WINDOW_ALIGN))
        {
            continue;
        }
        return Ok(base);
    }
    Err(VramCheckError::NoSafePage)
}

#[inline]
fn pattern_for(orig: u32, index: usize) -> u32 {
    orig ^ (0xa55a_5aa5 ^ ((index as u32).wrapping_mul(0x0101_0101)))
}

fn read_checked<I: RegisterIo>(io: &mut I, reg: u32) -> Result<u32, VramCheckError> {
    let val = io.read32(reg).map_err(|_| VramCheckError::PriError)?;
    if is_pri_error(val) {
        return Err(VramCheckError::PriError);
    }
    Ok(val)
}

/// Performs a bounded 16-dword (64-byte) PRAMIN read/write/verify/restore test
/// at `phys_addr` (must be 64 KiB-aligned).
///
/// Unconditionally attempts to restore all 16 original dwords and the original
/// `NV_PBUS_BAR0_WINDOW` value even on mismatch or write error. Returns
/// [`VramCheckError::RestoreUnverified`] whenever restoration cannot be proven.
#[inline(never)]
pub fn probe_page_roundtrip<I: RegisterIo>(
    io: &mut I,
    phys_addr: u64,
) -> Result<VramRoundtripReport, VramCheckError> {
    if !phys_addr.is_multiple_of(WINDOW_ALIGN) || (phys_addr >> 16) > 0x00ff_ffff {
        return Err(VramCheckError::InvalidWindow);
    }
    let orig_win = read_checked(io, BAR0_WINDOW_REG)?;
    if orig_win & WINDOW_TARGET_MASK != 0 {
        return Err(VramCheckError::InvalidWindow);
    }

    let target_win = (orig_win & 0xfc00_0000) | ((phys_addr >> 16) as u32);
    if io.write32(BAR0_WINDOW_REG, target_win).is_err() {
        let win_ok = io.write32(BAR0_WINDOW_REG, orig_win).is_ok()
            && read_checked(io, BAR0_WINDOW_REG) == Ok(orig_win);
        return if win_ok {
            Err(VramCheckError::PriError)
        } else {
            Err(VramCheckError::RestoreUnverified {
                restored_dwords: 0,
                window_restored: false,
            })
        };
    }
    if read_checked(io, BAR0_WINDOW_REG) != Ok(target_win) {
        let win_ok = io.write32(BAR0_WINDOW_REG, orig_win).is_ok()
            && read_checked(io, BAR0_WINDOW_REG) == Ok(orig_win);
        return if win_ok {
            Err(VramCheckError::InvalidWindow)
        } else {
            Err(VramCheckError::RestoreUnverified {
                restored_dwords: 0,
                window_restored: false,
            })
        };
    }

    // Save 16 original dwords before any VRAM write.
    let mut orig = [0u32; PROBE_DWORDS];
    for (i, slot) in orig.iter_mut().enumerate() {
        match read_checked(io, PRAMIN_BASE + (i as u32) * 4) {
            Ok(v) => *slot = v,
            Err(e) => {
                let win_ok = io.write32(BAR0_WINDOW_REG, orig_win).is_ok()
                    && read_checked(io, BAR0_WINDOW_REG) == Ok(orig_win);
                return if win_ok {
                    Err(e)
                } else {
                    Err(VramCheckError::RestoreUnverified {
                        restored_dwords: 0,
                        window_restored: false,
                    })
                };
            }
        }
    }

    // Write deterministic XOR pattern, flush, and read back.
    let mut write_failed = false;
    for (i, &word) in orig.iter().enumerate() {
        if io
            .write32(PRAMIN_BASE + (i as u32) * 4, pattern_for(word, i))
            .is_err()
        {
            write_failed = true;
            break;
        }
    }
    let _ = read_checked(io, BAR0_WINDOW_REG);

    let mut matched_dwords = 0u32;
    if !write_failed {
        for (i, &word) in orig.iter().enumerate() {
            if read_checked(io, PRAMIN_BASE + (i as u32) * 4) == Ok(pattern_for(word, i)) {
                matched_dwords += 1;
            }
        }
    }

    // Unconditionally restore all 16 original dwords, flush, and verify readback.
    let mut restore_write_err = false;
    for (i, &word) in orig.iter().enumerate() {
        if io.write32(PRAMIN_BASE + (i as u32) * 4, word).is_err() {
            restore_write_err = true;
        }
    }
    let _ = read_checked(io, BAR0_WINDOW_REG);
    let mut restored_dwords = 0u32;
    for (i, &word) in orig.iter().enumerate() {
        if read_checked(io, PRAMIN_BASE + (i as u32) * 4) == Ok(word) {
            restored_dwords += 1;
        }
    }

    // Unconditionally restore original BAR0_WINDOW and verify readback.
    let window_restored = io.write32(BAR0_WINDOW_REG, orig_win).is_ok()
        && read_checked(io, BAR0_WINDOW_REG) == Ok(orig_win);

    if restore_write_err || restored_dwords != PROBE_DWORDS as u32 || !window_restored {
        return Err(VramCheckError::RestoreUnverified {
            restored_dwords,
            window_restored,
        });
    }
    if write_failed {
        return Err(VramCheckError::PriError);
    }
    if matched_dwords != PROBE_DWORDS as u32 {
        return Err(VramCheckError::ReadbackMismatch {
            matched: matched_dwords,
            total: PROBE_DWORDS as u32,
        });
    }
    Ok(VramRoundtripReport {
        phys_addr,
        matched_dwords,
        restored_dwords,
        window_restored,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpu::gp10x_vpr_scrub::ProtectionSnapshot;
    use nv_rs_abi::NvStatus;

    const MAXQ_VRAM: u64 = 8192 * 1024 * 1024;

    struct MockPramin {
        window: u32,
        mem: [u32; PROBE_DWORDS],
        corrupt_readback: Option<usize>,
        ignore_restore: bool,
        ignore_window_restore: bool,
        orig_window: u32,
    }

    impl MockPramin {
        fn new() -> Self {
            let mut mem = [0u32; PROBE_DWORDS];
            for (i, slot) in mem.iter_mut().enumerate() {
                *slot = 0x1100_0000 + i as u32 * 0x1111;
            }
            Self {
                window: 0x0000_1234,
                mem,
                corrupt_readback: None,
                ignore_restore: false,
                ignore_window_restore: false,
                orig_window: 0x0000_1234,
            }
        }
    }

    impl RegisterIo for MockPramin {
        fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
            match offset {
                BAR0_WINDOW_REG => Ok(self.window),
                PRAMIN_BASE.. => {
                    let idx = ((offset - PRAMIN_BASE) / 4) as usize;
                    if idx >= PROBE_DWORDS {
                        return Err(crate::rmapi::status::INVALID_STATE);
                    }
                    let word = self.mem[idx];
                    if self.corrupt_readback == Some(idx)
                        && word != 0x1100_0000 + idx as u32 * 0x1111
                    {
                        return Ok(word ^ 0x1);
                    }
                    Ok(word)
                }
                _ => Err(crate::rmapi::status::INVALID_STATE),
            }
        }

        fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
            match offset {
                BAR0_WINDOW_REG => {
                    if self.ignore_window_restore && value == self.orig_window {
                        return Ok(());
                    }
                    self.window = value;
                    Ok(())
                }
                PRAMIN_BASE.. => {
                    let idx = ((offset - PRAMIN_BASE) / 4) as usize;
                    if idx >= PROBE_DWORDS {
                        return Err(crate::rmapi::status::INVALID_STATE);
                    }
                    if self.ignore_restore && value == 0x1100_0000 + idx as u32 * 0x1111 {
                        return Ok(());
                    }
                    self.mem[idx] = value;
                    Ok(())
                }
                _ => Err(crate::rmapi::status::INVALID_STATE),
            }
        }
    }

    #[test]
    fn select_probe_page_respects_all_exclusions_and_211_mib_envelope() {
        let snap = ProtectionSnapshot {
            vpr_start_word: 0x001d_3000,
            vpr_end_word: 0x01ef_f001,
            vpr_info: 0x0000_002a, // post-scrub unlocked (run-wkP1EL3K)
            wpr1: [0x1fff_fe02, 0x0000_0003],
            wpr2: [0x1fff_fe04, 0x0000_0005],
            fwsec_scratch: Some([7680, 0x1d3]), // stale +ca8 [0x1d30_0000, 0x1_fd30_0000)
        };
        let env = snap.protection_envelope(MAXQ_VRAM);
        let stage = [VramExclusion {
            base: GP104_STAGE_BASE,
            size: GP104_STAGE_BYTES,
            kind: ExclusionKind::EngineStaging,
        }];
        let chosen = select_probe_page(MAXQ_VRAM, &env, &stage).unwrap();
        assert_eq!(chosen, 0x1000_0000);
        assert!(!env.interval_conflicts(chosen, WINDOW_ALIGN));

        // Blocking every candidate fails closed with NoSafePage.
        let block_all = [VramExclusion {
            base: 0,
            size: MAXQ_VRAM,
            kind: ExclusionKind::DisplayBootFb,
        }];
        assert_eq!(
            select_probe_page(MAXQ_VRAM, &env, &block_all),
            Err(VramCheckError::NoSafePage)
        );
    }

    #[test]
    fn pramin_roundtrip_success_mismatch_and_restore_unverified() {
        let mut ok_io = MockPramin::new();
        let saved = ok_io.mem;
        let report = probe_page_roundtrip(&mut ok_io, 0x1000_0000).unwrap();
        assert_eq!(report.matched_dwords, PROBE_DWORDS as u32);
        assert_eq!(report.restored_dwords, PROBE_DWORDS as u32);
        assert!(report.window_restored);
        assert!(!report.grants_vram_ownership());
        assert!(!report.hardware_auth_verified());
        assert_eq!(ok_io.mem, saved);
        assert_eq!(ok_io.window, ok_io.orig_window);

        // Readback mismatch still restores original bytes and window cleanly.
        let mut bad_rd = MockPramin::new();
        bad_rd.corrupt_readback = Some(3);
        assert_eq!(
            probe_page_roundtrip(&mut bad_rd, 0x1000_0000),
            Err(VramCheckError::ReadbackMismatch {
                matched: PROBE_DWORDS as u32 - 1,
                total: PROBE_DWORDS as u32,
            })
        );
        assert_eq!(bad_rd.mem, saved);
        assert_eq!(bad_rd.window, bad_rd.orig_window);

        // Failed data restore -> RestoreUnverified (must trigger quarantine).
        let mut stuck_data = MockPramin::new();
        stuck_data.ignore_restore = true;
        assert_eq!(
            probe_page_roundtrip(&mut stuck_data, 0x1000_0000),
            Err(VramCheckError::RestoreUnverified {
                restored_dwords: 0,
                window_restored: true,
            })
        );

        // Failed window restore -> RestoreUnverified (must trigger quarantine).
        let mut stuck_win = MockPramin::new();
        stuck_win.ignore_window_restore = true;
        assert_eq!(
            probe_page_roundtrip(&mut stuck_win, 0x1000_0000),
            Err(VramCheckError::RestoreUnverified {
                restored_dwords: PROBE_DWORDS as u32,
                window_restored: false,
            })
        );

        // Non-VID target in BAR0_WINDOW is refused without writes.
        let mut sys_win = MockPramin::new();
        sys_win.window = 0x0200_1234;
        assert_eq!(
            probe_page_roundtrip(&mut sys_win, 0x1000_0000),
            Err(VramCheckError::InvalidWindow)
        );
    }
}
