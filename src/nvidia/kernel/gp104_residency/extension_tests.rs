// SPDX-License-Identifier: MIT
use super::*;

const SPAN: Range = Range {
    start: 0x1_fe21_0000,
    end: 0x1_fe70_0000,
};
const SAVED: u32 = 0x4000_0123;
type Memory = [[u32; PROBE_DWORDS]; BLOCKS];

struct Io {
    selector: u32,
    memory: Memory,
    writes: usize,
    fail: usize,
    drop: usize,
    alias: bool,
    drift: bool,
    fail_flush: bool,
    bad_flush: Option<u32>,
    dirty: bool,
}

impl Io {
    fn new() -> Self {
        Self {
            selector: SAVED,
            memory: [[0x1234_5678; PROBE_DWORDS]; BLOCKS],
            writes: 0,
            fail: 0,
            drop: 0,
            alias: false,
            drift: false,
            fail_flush: false,
            bad_flush: None,
            dirty: false,
        }
    }

    fn location(&self, reg: u32) -> (usize, usize) {
        assert_eq!(self.selector >> 24, SAVED >> 24);
        let base = u64::from(self.selector & 0x00ff_ffff) << 16;
        assert!((SPAN.start..SPAN.end).contains(&base));
        assert_eq!(reg % 4, 0);
        let n = ((base - SPAN.start) / WINDOW_ALIGN) as usize;
        let i = (reg - 0x700000) as usize / 4;
        assert!(i < PROBE_DWORDS);
        (if self.alias { 0 } else { n }, i)
    }
}
impl pramin::Registers for Io {
    fn read32(&mut self, reg: u32) -> Result<u32, NvStatus> {
        if reg == BAR0_WINDOW_REG {
            return Ok(self.selector);
        }
        let (n, i) = self.location(reg);
        if self.dirty && i == 0 {
            self.dirty = false;
            if let Some(bad) = self.bad_flush.take() {
                return Ok(bad);
            }
            if core::mem::take(&mut self.fail_flush) {
                return Err(NvStatus::INVALID_LOCK_STATE);
            }
        }
        Ok(self.memory[n][i])
    }
    fn write32(&mut self, reg: u32, val: u32) -> Result<(), NvStatus> {
        if reg == BAR0_WINDOW_REG {
            self.selector = if self.drift && val == SAVED {
                SAVED + 1
            } else {
                val
            };
            return Ok(());
        }
        let (n, i) = self.location(reg);
        self.writes += 1;
        if self.writes != self.drop {
            self.memory[n][i] = val;
            self.dirty = true;
        }
        if self.writes == self.fail {
            return Err(NvStatus::INVALID_LOCK_STATE);
        }
        Ok(())
    }
}

fn probe() -> Probe {
    Probe {
        originals: [[0; BYTES]; BLOCKS],
        state: 0,
    }
}

#[test]
fn gp104_extension_samples_only_internal_blocks_and_checks_every_restore() {
    let mut io = Io::new();
    for (n, line) in io.memory.iter_mut().enumerate() {
        line[3] = n as u32;
    }
    let saved = io.memory;
    let mut p = probe();
    for pass in [Pass::BeforeAcr, Pass::AfterUnload] {
        assert_eq!(p.run(&mut io, SPAN, pass), Ok(()));
        assert_eq!(io.memory, saved);
        assert_eq!(io.selector, SAVED);
        assert_eq!(p.run(&mut io, SPAN, pass), Err(-116));
    }
    assert_eq!(io.writes, 4 * BLOCKS * PROBE_DWORDS);
    assert_eq!(p.originals, [[0; BYTES]; BLOCKS]);
    let mut a = [0; BYTES];
    let mut b = [0; BYTES];
    for n in 0..BLOCKS {
        pattern(&[0; BYTES], n, Pass::BeforeAcr, &mut a);
        pattern(&[0; BYTES], n, Pass::AfterUnload, &mut b);
        assert!(a
            .chunks_exact(4)
            .zip(b.chunks_exact(4))
            .all(|(a, b)| a != b));
    }
}

#[test]
fn gp104_extension_refuses_wrong_order_range_target_or_unreadable_data() {
    let mut io = Io::new();
    assert_eq!(probe().run(&mut io, SPAN, Pass::AfterUnload), Err(-116));
    for r in [
        Range {
            start: SPAN.start - WINDOW_ALIGN,
            ..SPAN
        },
        Range {
            end: SPAN.end + WINDOW_ALIGN,
            ..SPAN
        },
    ] {
        assert_eq!(probe().run(&mut io, r, Pass::BeforeAcr), Err(-116));
    }
    for raw in [SAVED | 1 << 24, u32::MAX, 0xbad0_0000] {
        io.selector = raw;
        assert!(probe().run(&mut io, SPAN, Pass::BeforeAcr).is_err());
    }
    io.selector = SAVED;
    io.memory[78][15] = u32::MAX;
    assert_eq!(probe().run(&mut io, SPAN, Pass::BeforeAcr), Err(-5));
    io.memory[78][15] = 0;
    io.drift = true;
    assert_eq!(probe().run(&mut io, SPAN, Pass::BeforeAcr), Err(-116));
    assert_eq!(io.writes, 0);
}

#[test]
fn gp104_extension_interrupted_writes_flush_alias_and_silent_loss_never_pass() {
    for case in 0..8 {
        let mut io = Io::new();
        match case {
            0 => io.fail = 1,
            1 => io.fail = 39 * 16 + 4,
            2 => io.fail = BLOCKS * 16,
            3 => io.fail_flush = true,
            4 => io.alias = true,
            5 => io.bad_flush = Some(u32::MAX),
            6 => io.bad_flush = Some(0xbad0_0000),
            _ => io.drop = 42,
        }
        let saved = io.memory;
        let mut p = probe();
        assert!(p.run(&mut io, SPAN, Pass::BeforeAcr).is_err());
        assert_eq!(io.memory, saved);
        assert_eq!(io.selector, SAVED);
        assert_eq!(p.run(&mut io, SPAN, Pass::BeforeAcr), Err(-116));
    }
}

#[test]
fn gp104_extension_lost_restore_or_changed_original_blocks_completion() {
    let mut io = Io::new();
    let mut p = probe();
    p.run(&mut io, SPAN, Pass::BeforeAcr).unwrap();
    io.memory[78][15] ^= 1;
    let writes = io.writes;
    assert_eq!(p.run(&mut io, SPAN, Pass::AfterUnload), Err(-116));
    assert_eq!(io.writes, writes);
    let mut p = probe();
    io.drop = io.writes + BLOCKS * PROBE_DWORDS + 1;
    let saved = io.memory;
    assert_eq!(p.run(&mut io, SPAN, Pass::BeforeAcr), Err(-5));
    assert_ne!(io.memory, saved);
    assert_eq!(io.selector, SAVED);
    assert_eq!(p.run(&mut io, SPAN, Pass::AfterUnload), Err(-116));
}
