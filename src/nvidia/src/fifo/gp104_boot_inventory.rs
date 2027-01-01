// SPDX-License-Identifier: MIT
//! Reservations of the first driver on the Max-Q Laboratory boot.
//! Only the SEC2 tail and an adjacent contiguous span can be reserved.
//! The private Golden trial and the initial RM use separate generations.
//! Neither can inherit or reopen the other's reservations.

use super::{Owner, ScrubIo};
use crate::{
    gpu::{
        gp104_acr_lifecycle::MaxqAcrReservation,
        gp104_compute::{ContextPrefix, Layout},
        gp104_fecs_lifecycle::GoldenTrialReport,
        gp104_vram_check::{GP104_STAGE_BASE, GP104_STAGE_BYTES},
        gp10x_vpr_scrub::ProtectionSnapshot,
        gr_golden::{bound_video_instance, context_retired, is_pri_error},
    },
    mmu::{
        gp10x_reservations::{maxq, VBIOS_GUARD_BYTES},
        vram::Range,
    },
};

/// SD-34. Only a sole first owner may select a cold reservation. Neither
/// the reservation nor its size grants access to the RM client or DMA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitialArena {
    Control,
    ReserveCompute,
    /// Separate cold reservation for a parked translation probe.
    ContextPrefix,
    /// Also withhold a disjoint, descending kernel heap for the GR group.
    ClientGroup,
}

impl InitialArena {
    pub const fn bytes(self) -> u64 {
        match self {
            Self::Control => MaxqAcrReservation::BOOT_BYTES,
            Self::ReserveCompute => Layout::RESIDENT_BYTES,
            Self::ContextPrefix => Layout::RESIDENT_BYTES + ContextPrefix::BYTES,
            Self::ClientGroup => Self::ContextPrefix.bytes() + ContextPrefix::CLIENT_HEAP_BYTES,
        }
    }

    pub const fn span(self) -> Range {
        Range {
            start: GP104_STAGE_BASE - self.bytes(),
            end: GP104_STAGE_BASE,
        }
    }
}

// Zero-initialized in the PCI provider's devres allocation. The slot is
// single-use, even on failure. Only the measurements survive retirement.
#[derive(Default)]
pub(super) struct BootInventory {
    generation: u64,
    capacity: u32,
    surfaces: [u32; 2],
    vpr: [u32; 2],
    wpr1: [u32; 2],
    floor: u64,
    shadow: u64,
    protected: u64,
    end: u64,
    main: u64,
    bound: u32,
    pages: [u32; 4],
    after_save: u32,
    retired: bool,
}

fn inactive([first, last]: [u32; 2], selector: u32) -> bool {
    !is_pri_error(first)
        && !is_pri_error(last)
        && first & 15 == selector
        && last & 15 == selector + 1
        && first >> 4 > last >> 4
}

fn valid_vpr_word(word: u32, index: u32) -> bool {
    !is_pri_error(word) && word & 3 == index
}

impl BootInventory {
    // Both values are read on every parked identity check. These are
    // display registers, never a translation of the host BAR3 address.
    pub(super) fn observe_surfaces(&mut self, values: [u32; 2]) -> Result<(), i32> {
        if values != [9, ((maxq::WORK.start >> 8) as u32) | 9] {
            return Err(-116);
        }
        self.surfaces = values;
        Ok(())
    }

    #[inline(never)]
    pub(super) fn reserve_acr(
        &mut self,
        owner: Owner,
        raw: u32,
        total: u64,
        before: [u32; 2],
        snap: &ProtectionSnapshot,
    ) -> Result<(), i32> {
        let generation = owner.cache_generation().ok_or(-116)?.get();
        if self.generation != 0 || self.surfaces[0] == 0 || total != maxq::TOP || raw != 0x208 {
            return Err(-116);
        }
        let after = snap.fwsec_scratch.ok_or(-5)?;
        // _nv045505rm. Scrub changes bits outside the base field.
        // Compare both decoded fields and reject failed reads on either side.
        if is_pri_error(before[0])
            || is_pri_error(before[1])
            || is_pri_error(after[0])
            || is_pri_error(after[1])
            || (before[0] ^ after[0]) & 0xffff != 0
            || (before[1] ^ after[1]) & 0xfffff != 0
            || !valid_vpr_word(snap.vpr_start_word, 0)
            || !valid_vpr_word(snap.vpr_end_word, 1)
            || !valid_vpr_word(snap.vpr_info, 2)
            || snap.vpr_locked()
            || !inactive(snap.wpr1, 2)
            || !inactive(snap.wpr2, 4)
        {
            return Err(-16);
        }
        let envelope = snap.protection_envelope(total);
        let fw = envelope.ca8.ok_or(-16)?;
        let (placement, tail) =
            MaxqAcrReservation::boot_span(total, &envelope).map_err(|e| e.errno())?;
        // Keep the entire lower console area, both possible workspaces,
        // the FwSec envelope and the staging/firmware tail unavailable.
        let floor = fw
            .end
            .checked_add(1)
            .ok_or(-16)?
            .max(maxq::SCREEN.end)
            .max(maxq::WORK.end);
        if floor >= tail.start || tail.end != GP104_STAGE_BASE || tail.end > maxq::DEST.start {
            return Err(-16);
        }
        self.generation = generation;
        self.capacity = raw;
        self.vpr = [snap.vpr_start_word, snap.vpr_end_word];
        self.wpr1 = snap.wpr1;
        self.floor = floor;
        self.shadow = tail.start;
        self.protected = placement.protected;
        self.end = tail.end;
        Ok(())
    }

    // Stock divergence SD-34. The initial control allocator has no
    // Golden image. Exclude its whole heap and secure tail, including
    // padding, from the independently established boot floor to staging.
    pub(super) fn reserve_initial(
        &mut self,
        owner: Owner,
        arena: InitialArena,
    ) -> Result<Range, i32> {
        // The hardware protection floor above is independent of the
        // requested size. Nouveau gp102_ram_new reserves the final MiB.
        // On this boot keep the entire GP104 staging area below it too.
        let top = crate::mmu::vram::usable_bytes(self.capacity);
        let ceiling = top
            .checked_sub(VBIOS_GUARD_BYTES + GP104_STAGE_BYTES)
            .ok_or(-16)?;
        let base = ceiling.checked_sub(arena.bytes()).ok_or(-16)?;
        if owner.cache_generation().ok_or(-116)?.get() != self.generation
            || self.end != ceiling
            // The cold PCI survey requires a nonempty withheld interval
            // above FwSec. Never accept adjacency in just one inventory.
            || base <= self.floor
            || !self.reserve_contiguous(Range {
                start: base,
                end: self.shadow,
            })
        {
            return Err(-16);
        }
        // Return the actual endpoints installed under this FIFO owner.
        // The separate PCI survey must reconcile these before publication.
        Ok(Range {
            start: self.main,
            end: self.end,
        })
    }

    pub(super) fn reserve_gr(&mut self, span: Range) -> bool {
        span.start >= GP104_STAGE_BASE - MaxqAcrReservation::BOOT_BYTES
            && self.reserve_contiguous(span)
    }

    fn reserve_contiguous(&mut self, span: Range) -> bool {
        if self.main != 0
            || self.generation == 0
            || span.start < self.floor
            || span.start >= span.end
            || span.end != self.shadow
            || span.start & 4095 != 0
        {
            return false;
        }
        self.main = span.start;
        true
    }

    // Called between FECS bind and SAVE, while the verified mappings and
    // the same seven parked lists are still held by the PCI transaction.
    pub(super) fn bind(&mut self, current: u32) -> bool {
        let instance = u64::from(current & 0x0fff_ffff) << 12;
        if self.bound != 0
            || self.main == 0
            || instance <= self.main
            || instance >= self.shadow
            || !bound_video_instance(current, instance)
        {
            return false;
        }
        self.bound = current;
        true
    }

    // Cross-check the original mapping walk against the physical backing
    // supplied by the Golden allocator before releasing any storage.
    pub(super) fn image(
        &mut self,
        scratch: Range,
        main: Range,
        globals: [(u64, Range); 3],
        post: Option<u32>,
    ) -> bool {
        let Some(post) = post else { return false };
        let instance = globals[2].1.end;
        if self.pages[3] != 0
            || scratch.start != self.main
            || scratch.end != self.shadow
            || main.start != self.main
            || main.end <= main.start
            || instance >= self.shadow
            || !bound_video_instance(self.bound, instance)
            || !(context_retired(post) || bound_video_instance(post, instance))
        {
            return false;
        }
        let mut next = main.end;
        for (page, (_, span)) in self.pages.iter_mut().zip(globals) {
            if span.start != next || span.start >= span.end || (span.start | span.end) & 4095 != 0 {
                return false;
            }
            *page = (span.start >> 12) as u32;
            next = span.end;
        }
        self.pages[3] = (instance >> 12) as u32;
        self.after_save = post;
        true
    }

    pub(super) fn retire(&mut self, report: &GoldenTrialReport) -> bool {
        let acr = &report.fecs.acr;
        if self.retired
            || self.pages[3] == 0
            || !report.golden_context_built()
            || report.ctx_phys != self.main
            || acr.placement_shadow != self.shadow
            || acr.placement_protected != self.protected
            || !acr.wpr1_verified
            || !acr.wpr1_released_after_unload
            || !acr.window_restored
        {
            return false;
        }
        self.retired = true;
        true
    }

    pub(super) fn retired(&self, owner: Owner) -> bool {
        self.retired
            && owner
                .cache_generation()
                .is_some_and(|g| g.get() == self.generation)
    }

    // Defer all extra logging until FIFO restoration. No printing or
    // extra MMIO is introduced between FECS bind and save.
    #[inline(never)]
    pub(super) fn publish(&self, io: &mut impl ScrubIo) {
        io.scrub_note(0x90, 1);
        io.scrub_note(0x91, self.generation as u32);
        io.scrub_note(0x92, (self.generation >> 32) as u32);
        io.scrub_note(0x93, self.capacity);
        for (i, &word) in self.vpr.iter().enumerate() {
            io.scrub_note(0x94 + i as u32, word);
        }
        for (i, &word) in self.wpr1.iter().enumerate() {
            io.scrub_note(0x96 + i as u32, word);
        }
        for (i, &word) in self.surfaces.iter().enumerate() {
            io.scrub_note(0x98 + i as u32, word);
        }
        for (i, &word) in self.pages.iter().enumerate() {
            io.scrub_note(0x9a + i as u32, word);
        }
        io.scrub_note(0x9e, (self.end >> 12) as u32);
        io.scrub_note(0x9f, self.after_save);
    }
}

#[cfg(test)]
mod tests {
    use super::super::{EngineCache, GpuId};
    use super::*;

    const BEFORE: [u32; 2] = [0x1e00, 0x2060_01d3];
    const SURFACES: [u32; 2] = [9, 0x20e09];

    fn snapshot() -> ProtectionSnapshot {
        ProtectionSnapshot {
            vpr_start_word: 0x001d_3000,
            vpr_end_word: 0x01ef_f001,
            vpr_info: 0x2a,
            wpr1: [0x00ff_fe02, 3],
            wpr2: [0x1fff_fe04, 5],
            fwsec_scratch: Some([0x1e00, 0x6860_01d3]),
        }
    }

    #[test]
    fn refuse_incomplete_changed_and_active_exclusions_before_acr() {
        let owner = EngineCache::<10>::new(GpuId(0x100)).unwrap().owner();
        let mut inv = BootInventory::default();
        assert!(inv.observe_surfaces([9, 0]).is_err());
        assert!(inv
            .reserve_acr(owner, 0x208, maxq::TOP, BEFORE, &snapshot())
            .is_err());
        inv.observe_surfaces(SURFACES).unwrap();
        for (raw, bytes) in [(0x207, maxq::TOP), (0x208, maxq::TOP - 4096)] {
            assert!(inv
                .reserve_acr(owner, raw, bytes, BEFORE, &snapshot())
                .is_err());
        }
        for test in 0..13 {
            let mut s = snapshot();
            let mut before = BEFORE;
            match test {
                0 => s.fwsec_scratch = None,
                1 => {
                    before[0] = 0;
                    s.fwsec_scratch = Some(before);
                }
                2 => before[0] += 1,
                3 => before[1] += 1,
                4 => before[1] = 0xbad0_01d3,
                5 => {
                    before[0] = 0x1e20;
                    s.fwsec_scratch = Some(before);
                }
                6 => s.vpr_info |= 16,
                7 => s.vpr_start_word |= 1,
                8 => s.vpr_end_word = 0xbad0_0001,
                9 => s.wpr1 = [2, 3],
                10 => s.wpr2 = [4, 21],
                11 => s.wpr1[1] = 7,
                _ => s.wpr2[0] = 0xbad0_0004,
            }
            assert!(
                inv.reserve_acr(owner, 0x208, maxq::TOP, before, &s)
                    .is_err(),
                "{test}"
            );
            assert_eq!(inv.generation, 0);
        }
        inv.reserve_acr(owner, 0x208, maxq::TOP, BEFORE, &snapshot())
            .unwrap();
        assert!(inv
            .reserve_acr(owner, 0x208, maxq::TOP, BEFORE, &snapshot())
            .is_err());
        assert!(!inv.retired(owner));
    }

    #[test]
    fn control_reservation_refuses_a_firmware_claim_below_the_secure_tail() {
        let owner = EngineCache::<10>::new(GpuId(0x100)).unwrap().owner();
        // Increase the independently sampled FwSec extent by enough to
        // cover the first MiB of the heap, leaving the SEC2 tail intact.
        let other = EngineCache::<10>::new(GpuId(0x100)).unwrap().owner();
        for (arena, limit) in [
            (InitialArena::Control, 0x1e14),
            (InitialArena::ReserveCompute, 0x1e0f),
            (InitialArena::ContextPrefix, 0x1e07),
            (InitialArena::ClientGroup, 0x1e01),
        ] {
            for size in [
                0x1e00, 0x1e01, 0x1e06, 0x1e07, 0x1e08, 0x1e0e, 0x1e0f, 0x1e10, 0x1e13, 0x1e14,
                0x1e15,
            ] {
                let mut inv = BootInventory::default();
                inv.observe_surfaces(SURFACES).unwrap();
                let mut snap = snapshot();
                let words = [size, BEFORE[1]];
                snap.fwsec_scratch = Some(words);
                inv.reserve_acr(owner, 0x208, maxq::TOP, words, &snap)
                    .unwrap();
                assert_eq!(inv.reserve_initial(other, arena), Err(-16));
                let result = inv.reserve_initial(owner, arena);
                if size < limit {
                    assert_eq!(result, Ok(arena.span()));
                    assert_eq!(inv.reserve_initial(owner, InitialArena::Control), Err(-16));
                    assert_eq!(
                        inv.reserve_initial(owner, InitialArena::ReserveCompute),
                        Err(-16)
                    );
                } else {
                    assert_eq!(result, Err(-16));
                    assert_eq!(inv.main, 0);
                }
            }
        }
    }

    #[test]
    fn check_gr_lease_and_both_first_save_outcomes() {
        let owner = EngineCache::<10>::new(GpuId(0x100)).unwrap().owner();
        for retired in [false, true] {
            let mut inv = BootInventory::default();
            inv.observe_surfaces(SURFACES).unwrap();
            inv.reserve_acr(owner, 0x208, maxq::TOP, BEFORE, &snapshot())
                .unwrap();
            let start = GP104_STAGE_BASE - MaxqAcrReservation::BOOT_BYTES;
            assert!(inv.floor < start);
            let scratch = Range {
                start,
                end: inv.shadow,
            };
            let wrong = Range {
                end: inv.shadow + 4096,
                ..scratch
            };
            assert!(!inv.reserve_gr(wrong));
            assert!(!inv.reserve_gr(Range {
                start: start - 4096,
                ..scratch
            }));
            assert!(inv.reserve_gr(scratch));
            assert!(!inv.reserve_gr(scratch));
            let span = |i: u64| Range {
                start: start + i * 4096,
                end: start + (i + 1) * 4096,
            };
            let main = span(0);
            let globals = [(0, span(1)), (0, span(2)), (0, span(3))];
            let current = 0x8000_0000 | (span(3).end >> 12) as u32;
            assert!(!inv.bind(current & 0x7fff_ffff));
            assert!(inv.bind(current));
            assert!(!inv.bind(current));
            assert!(!inv.image(wrong, main, globals, Some(current)));
            for post in [None, Some(u32::MAX), Some(current + 1)] {
                assert!(!inv.image(scratch, main, globals, post));
            }
            let mut gap = globals;
            gap[1].1 = span(3);
            assert!(!inv.image(scratch, main, gap, Some(current)));
            let post = if retired { 0 } else { current | 0x4000_0000 };
            assert!(inv.image(scratch, main, globals, Some(post)));
            assert_eq!(inv.after_save, post);
            assert!(!inv.image(scratch, main, globals, Some(post)));
            assert!(!inv.retired(owner));
        }
    }
}
