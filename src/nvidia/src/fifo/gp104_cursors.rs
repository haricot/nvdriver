//! Cursor checks for the private GP104 scheduling window.
//!
//! _nv044833rm selects VPR 0/1/2 explicitly. _nv045156rm checks a
//! two-bit echo, including 3. _nv046005rm selects 0 once and reads
//! four consecutive words. None of these readers promises that an
//! unselected read leaves the next index unchanged.
use super::{compare_word, expect, gp10x_probe, read, Io};
use gp10x_probe::{INDEXED_VPR_SELECTOR_MASK, VPR_INDEX, WPR_INDEX};

struct Cursor<const N: usize> {
    words: [u32; N],
    period: usize,
}

impl<const N: usize> Cursor<N> {
    const MASK: u32 = N as u32 - 1;

    // Local guard. Before any store, require two identical passes: a
    // fixed word, or a full ordered cycle covering every known index.
    // Bound discovery by the echo width. Passive echoes outside the WPR
    // reader's six indices never become write targets or region data.
    fn capture(
        io: &mut impl Io,
        reg: u32,
        first: u32,
        required: usize,
        note: u32,
    ) -> Result<Self, i32> {
        let mut words = [0; N];
        words[0] = first;
        let start = first & Self::MASK;
        for period in 1..=N {
            let raw = read(io, reg)?;
            let index = raw & Self::MASK;
            io.note(note + period as u32 - 1, index);
            let prev = words[period - 1] & Self::MASK;
            let fixed = period == 1 && index == start;
            let wraps = index == 0 && prev + 1 >= required as u32;
            if !fixed && !wraps && index != prev + 1 {
                return Err(-116);
            }
            if index == start {
                if period != 1 && period < required {
                    return Err(-116);
                }
                compare_word(io, reg, raw, first)?;
                for &word in &words[1..period] {
                    expect(io, reg, word)?;
                }
                return Ok(Self { words, period });
            }
            if period == N {
                return Err(-116);
            }
            words[period] = raw;
        }
        Err(-116)
    }

    // A verification read can itself consume the saved index. Complete
    // the same measured pass, checking the full words including payload.
    fn verify(&self, io: &mut impl Io, reg: u32) -> Result<u32, i32> {
        self.verify_into(io, reg, &mut [])
    }

    fn verify_into(&self, io: &mut impl Io, reg: u32, samples: &mut [u32]) -> Result<u32, i32> {
        self.verify_from(io, reg, samples, 0)
    }

    fn verify_from(
        &self,
        io: &mut impl Io,
        reg: u32,
        samples: &mut [u32],
        start: usize,
    ) -> Result<u32, i32> {
        let (prefix, rest) = self.words[..self.period].split_at(start);
        let mut first = None;
        for &word in rest.iter().chain(prefix) {
            let actual = expect(io, reg, word)?;
            first.get_or_insert(actual);
            if let Some(slot) = samples.get_mut((actual & Self::MASK) as usize) {
                *slot = actual;
            }
        }
        first.ok_or(-116)
    }

    fn check_data(&self, io: &mut impl Io, reg: u32, raw: u32) -> Result<u32, i32> {
        for &word in &self.words[..self.period] {
            if (word ^ raw) & Self::MASK == 0 {
                return compare_word(io, reg, raw, word);
            }
        }
        Ok(raw)
    }
}

pub(super) struct Cursors {
    wpr: Cursor<16>,
    vpr: Cursor<{ INDEXED_VPR_SELECTOR_MASK as usize + 1 }>,
}

/// Qualification only. Retain the six WPR data words and all four
/// VPR words in selector order. Never fill these from the saved copy.
pub(super) struct Readback([u32; 10]);

impl Readback {
    pub(super) fn wpr_permissions(&self) -> [u32; 2] {
        [self.0[0], self.0[1]]
    }

    pub(super) fn snapshot(
        &self,
        fwsec_scratch: [u32; 2],
    ) -> crate::gpu::gp10x_vpr_scrub::ProtectionSnapshot {
        let [_, _, a, b, c, d, start, end, info, _] = self.0;
        crate::gpu::gp10x_vpr_scrub::ProtectionSnapshot {
            wpr1: [a, b],
            wpr2: [c, d],
            vpr_start_word: start,
            vpr_end_word: end,
            vpr_info: info,
            fwsec_scratch: Some(fwsec_scratch),
        }
    }

    pub(super) fn report(&self, io: &mut impl Io, base: u32) {
        for (i, &raw) in self.0.iter().enumerate() {
            io.note(base + i as u32, raw);
        }
    }

    // Only the six WPR and three VPR fields consumed by ProtectionCycle.
    pub(super) fn report_protection(&self, io: &mut impl Io) {
        for (i, &raw) in self.0[..9].iter().enumerate() {
            io.scrub_note(0xc7 + i as u32, raw);
        }
    }
}

impl Cursors {
    // Stock divergence SD-34. Only after an admitted cold boot and under
    // the same parked FIFO owner. NVDEC can leave WPR_INFO at a passive
    // echo outside _nv016745rm's six selectors. Never select that echo.
    // Measure two complete, identical passes from the new head. Consume
    // the checked prefix up to the saved head and verify another full turn
    // from there. Only indices 0..5 can supply WPR data. VPR must not move.
    #[inline(never)]
    pub(super) fn after_scrub(
        io: &mut impl Io,
        positions: [u8; 2],
        phase: u32,
    ) -> Result<(Readback, [u8; 2]), i32> {
        io.owned()?;
        let first = read(io, WPR_INDEX)?;
        io.scrub_note(0xb0 + phase, first);
        let wpr = Cursor::<16>::capture(io, WPR_INDEX, first, 16, 0xb0)?;
        if wpr.period != 16 || positions[0] > 5 {
            return Err(-116);
        }
        let head = u32::from(positions[0]);
        let skip = wpr.words.iter().position(|v| v & 15 == head).ok_or(-116)?;
        io.owned()?;
        for &word in &wpr.words[..skip] {
            expect(io, WPR_INDEX, word)?;
        }
        let mut data = Readback([0; 10]);
        let restored = wpr.verify_from(io, WPR_INDEX, &mut data.0[..6], skip)? & 15;
        if restored != head {
            return Err(-116);
        }
        let first = read(io, VPR_INDEX)?;
        if first & INDEXED_VPR_SELECTOR_MASK != u32::from(positions[1]) {
            return Err(-116);
        }
        let vpr = Cursor::<4>::capture(io, VPR_INDEX, first, 4, 0xc0)?;
        if vpr.period != 4 {
            return Err(-116);
        }
        let vpr_head =
            vpr.verify_into(io, VPR_INDEX, &mut data.0[6..])? & INDEXED_VPR_SELECTOR_MASK;
        io.owned()?;
        io.scrub_note(0xb2 + phase, restored);
        Ok((data, [restored as u8, vpr_head as u8]))
    }

    pub(super) fn positions(&self) -> [u8; 2] {
        [
            (self.wpr.words[0] & Cursor::<16>::MASK) as u8,
            (self.vpr.words[0] & INDEXED_VPR_SELECTOR_MASK) as u8,
        ]
    }

    pub(super) fn wpr_entry(&self) -> u32 {
        self.wpr.words[0]
    }

    /// SD-34, tfp4XxN4. The caller has already checked the complete
    /// protection sample and the independent post-unload echo. Advance
    /// only by reading the measured prefix, then verify a full turn at 0.
    #[inline(never)]
    pub(super) fn restore_pmu_wpr(&self, io: &mut impl Io) -> Result<u32, i32> {
        if !self.full_cycles() || self.positions()[0] != 2 {
            return Err(-116);
        }
        io.owned()?;
        let skip = self.wpr.period - 2;
        for &word in &self.wpr.words[..skip] {
            expect(io, WPR_INDEX, word)?;
        }
        let head = self.wpr.verify_from(io, WPR_INDEX, &mut [], skip)?;
        if head & 15 != 0 {
            return Err(-116);
        }
        io.owned()?;
        Ok(head)
    }

    /// SD-34. The caller has already checked the complete
    /// protection sample, the independent post-unload WPR echo and that only
    /// WPR (0 -> 2) and VPR (3 -> 1) cursors moved. Advance VPR purely by
    /// reading the two measured words (1, 2), then verify a full turn at 3.
    #[inline(never)]
    pub(super) fn restore_pmu_vpr(&self, io: &mut impl Io) -> Result<u32, i32> {
        if !self.full_cycles() || self.positions()[1] != 1 {
            return Err(-116);
        }
        io.owned()?;
        let skip = self.vpr.period - 2;
        for &word in &self.vpr.words[..skip] {
            expect(io, VPR_INDEX, word)?;
        }
        let head = self.vpr.verify_from(io, VPR_INDEX, &mut [], skip)?;
        if head & INDEXED_VPR_SELECTOR_MASK != 3 {
            return Err(-116);
        }
        io.owned()?;
        Ok(head)
    }

    pub(super) fn full_cycles(&self) -> bool {
        self.wpr.period == self.wpr.words.len() && self.vpr.period == self.vpr.words.len()
    }

    #[inline(never)]
    pub(super) fn capture(io: &mut impl Io) -> Result<Self, i32> {
        io.owned()?;
        let wpr = read(io, WPR_INDEX)?;
        let vpr = read(io, VPR_INDEX)?;
        io.note(0x18, wpr);
        io.note(0x19, vpr);
        if wpr & 15 > 5 {
            return Err(-95);
        }
        Ok(Self {
            wpr: Cursor::capture(io, WPR_INDEX, wpr, 6, 0xb0)
                .inspect_err(|_| io.note(0x64, WPR_INDEX))?,
            vpr: Cursor::capture(io, VPR_INDEX, vpr, 4, 0xc0)
                .inspect_err(|_| io.note(0x64, VPR_INDEX))?,
        })
    }

    pub(super) fn verify(&self, io: &mut impl Io, note: Option<u32>) -> Result<(), i32> {
        self.verify_into(io, note, &mut [], &mut [])
    }

    pub(super) fn readback(&self, io: &mut impl Io, note: Option<u32>) -> Result<Readback, i32> {
        if !self.full_cycles() {
            return Err(-116);
        }
        let mut samples = Readback([0; 10]);
        let (wpr, vpr) = samples.0.split_at_mut(6);
        self.verify_into(io, note, wpr, vpr)?;
        Ok(samples)
    }

    fn verify_into(
        &self,
        io: &mut impl Io,
        note: Option<u32>,
        wpr: &mut [u32],
        vpr: &mut [u32],
    ) -> Result<(), i32> {
        io.owned()?;
        let wpr = self.wpr.verify_into(io, WPR_INDEX, wpr)?;
        let vpr = self.vpr.verify_into(io, VPR_INDEX, vpr)?;
        if let Some(base) = note {
            io.note(base, wpr);
            io.note(base + 1, vpr);
        }
        Ok(())
    }

    pub(super) fn transport<'a>(
        &'a self,
        io: &'a mut impl Io,
    ) -> impl gp10x_probe::Io<Error = i32> + 'a {
        Transport { saved: self, io }
    }
}

struct Transport<'a, I> {
    saved: &'a Cursors,
    io: &'a mut I,
}

// Unlike the scheduling window, ACR can legitimately change WPR payloads.
// Measure a fresh cycle after completion. Never borrow or touch VPR here.
struct AcrWpr<'a, I> {
    io: &'a mut I,
    saved: Option<Cursor<16>>,
}

/// Keep _nv016745rm's indexed reads through the persistent probe. Max-Q
/// advances the cursor on read, including the final restore check (SD-34).
#[inline(never)]
pub fn observe_acr_wpr(
    probe: &mut gp10x_probe::Probe,
    io: &mut impl Io,
) -> Result<gp10x_probe::Gp104WprObservations, gp10x_probe::Error<i32>> {
    probe.observe_gp104_wpr(super::ChipId::Gp104, &mut AcrWpr { io, saved: None })
}

impl<I: Io> gp10x_probe::Io for AcrWpr<'_, I> {
    type Error = i32;

    fn read_cursor(&mut self, offset: u32) -> Result<u32, i32> {
        if offset != WPR_INDEX {
            return Err(-22);
        }
        self.io.owned()?;
        if let Some(saved) = &self.saved {
            return saved.verify(self.io, offset);
        }
        let first = read(self.io, offset)?;
        let saved = Cursor::<16>::capture(self.io, offset, first, 6, 0xb0)?;
        if saved.period != saved.words.len() || first & Cursor::<16>::MASK > 5 {
            return Err(-95);
        }
        self.saved = Some(saved);
        Ok(first)
    }

    fn read32(&mut self, offset: u32) -> Result<u32, i32> {
        match offset {
            crate::mmu::gp10x_vram::LOCAL_MEMORY_RANGE => self.io.read32(offset),
            WPR_INDEX => {
                let saved = self.saved.as_ref().ok_or(-116)?;
                let raw = read(self.io, offset)?;
                saved.check_data(self.io, offset, raw)
            }
            _ => Err(-22),
        }
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), i32> {
        if offset != WPR_INDEX || value > 5 || self.saved.is_none() {
            return Err(-22);
        }
        self.io.write32(offset, value)
    }
}

impl<I: Io> gp10x_probe::Io for Transport<'_, I> {
    type Error = i32;

    fn read_cursor(&mut self, offset: u32) -> Result<u32, i32> {
        match offset {
            WPR_INDEX => self.saved.wpr.verify(self.io, offset),
            VPR_INDEX => self.saved.vpr.verify(self.io, offset),
            _ => Err(-22),
        }
    }

    fn read32(&mut self, offset: u32) -> Result<u32, i32> {
        let raw = read(self.io, offset)?;
        match offset {
            WPR_INDEX => self.saved.wpr.check_data(self.io, offset, raw),
            VPR_INDEX => self.saved.vpr.check_data(self.io, offset, raw),
            _ => Ok(raw),
        }
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), i32> {
        let saved_vpr = self.saved.vpr.words[0] & INDEXED_VPR_SELECTOR_MASK;
        match offset {
            WPR_INDEX if value <= 5 => (),
            VPR_INDEX if value <= 2 || value == saved_vpr => (),
            _ => return Err(-22),
        }
        self.io.write32(offset, value)
    }
}
