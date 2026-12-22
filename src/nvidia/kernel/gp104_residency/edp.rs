#![cfg_attr(test, allow(unexpected_cfgs))]
//! GX501VIK VBE return, retained source only. The DCB pad number, SOR
//! number and AUX index are independent. This is the x86 shadow's path,
//! not the RM asynchronous AUX engine or an arbitrary DPCD interface.
//! Caller owns the pad, its status, the operation lock and continuous
//! PTIMER. No PCI probe path. No link training, reset or blind retry.
use super::{read, Failure, RegisterIo};
use nv_rs_core::gpu::timer::TIME_LO;

const CTRL: u32 = 0xd9a4;
const REQ: u32 = 0x0020_0000;
const GRANT: u32 = 0x0200_0000;
const BUSY: u32 = 0x10000;
const STATUS: u32 = 0xd9a8;
const POLLING: u32 = 0xd9b8;
const POWER: u32 = 0x600;

// DCB 41, connector 0, eDP on assignment D. The ROM helper at 41f6
// indexes table 5586 with 7 and extracts bits 9:5. bdde scales by 50h.
// These checks select a known layout. The ROM never supplies an MMIO
// address or executable data to this implementation.
pub(crate) fn check_rom(rom: &[u8]) -> Result<(), Failure> {
    if rom.len() != 59392 || rom.iter().fold(0u8, |a, b| a.wrapping_add(*b)) != 0 {
        return Err(Failure::Foreign);
    }
    for (offset, expected) in [
        (0, 0x74aa55u32),
        (0x18, 0x01a0),
        (0x1a0, 0x52494350),
        (0x1a4, 0x1be010de),
        (0x36, 0x54dd),
        (0x54dd, 0x08102341),
        (0x54e1, 0xbdcb5580),
        (0x54e5, 0x4cdd4edc),
        (0x54f1, 0x569a),
        (0x5500, 0x02800f76),
        (0x5504, 0x04610020),
        (0x5580, 0x040f0641),
        (0x55a2, 0x10000027),
        (0x569a, 0x04100540),
        (0x569f, 0x00020047),
        (0x4d38, 0x02005211),
        (0xc076, 0x600),
        (0xc081, 0x600),
    ] {
        let bytes = rom.get(offset..offset + 4).ok_or(Failure::Foreign)?;
        let value = u32::from_le_bytes(bytes.try_into().map_err(|_| Failure::Foreign)?);
        let mask = match offset {
            0 => 0xffffff,
            0x18 | 0x36 | 0x54f1 => 0xffff,
            _ => u32::MAX,
        };
        if value & mask != expected {
            return Err(Failure::Foreign);
        }
    }
    if rom[0x4d3c] & 0x40 != 0 {
        return Err(Failure::Foreign);
    }
    for (at, expected) in [
        (0xe8, &b"86.04.6D.00.59"[..]),
        (0xc07a, &[1, 0xf8, 1]),
        (0xc085, &[1, 0xf8, 1]),
    ] {
        for (i, &v) in expected.iter().enumerate() {
            if rom.get(at + i) != Some(&v) {
                return Err(Failure::Foreign);
            }
        }
    }
    Ok(())
}

// PTIMER is a counter. Even 0xbadxxxxx can be a valid time, so the
// generic register sentinel check would periodically abort AUX. Use the
// direct sample rule of _nv059598rm as in the GP104 console backend.
// This path cannot invoke timer recovery on an unstable low word.
fn time_low(io: &mut impl RegisterIo) -> Result<u32, Failure> {
    let low = io.read32(TIME_LO)?;
    if low & 31 != 0 {
        return Err(Failure::Readback);
    }
    Ok(low)
}

// ROM 321b. A stalled or discontinuous timer cannot complete a wait.
// Bound reads independently of PTIMER, including on the error path.
fn delay(io: &mut impl RegisterIo, ns: u32) -> Result<(), Failure> {
    let start = time_low(io)?;
    for _ in 0..65536 {
        let delta = time_low(io)?.wrapping_sub(start);
        if delta > i32::MAX as u32 {
            return Err(Failure::Interrupted);
        }
        if delta >= ns {
            return Ok(());
        }
    }
    Err(Failure::Interrupted)
}

fn control(io: &mut impl RegisterIo) -> Result<u32, Failure> {
    let c = read(io, CTRL)?;
    if c & 0x80000100 != 0 {
        return Err(Failure::Foreign);
    }
    Ok(c)
}

fn granted(c: u32) -> bool {
    c & 0x07700000 == GRANT | REQ
}

// bb28 / bbcc. Refuse an outstanding request even before a grant is
// visible. A foreign grant, an unconfirmed start or an in-flight command
// must never be cancelled by a cleanup write.
fn take(io: &mut impl RegisterIo) -> Result<(), Failure> {
    for _ in 0..1000 {
        let c = control(io)?;
        delay(io, 1000)?;
        if c & 0x07710000 == 0 {
            let idle = control(io)?;
            if idle & 0x07710000 != 0 {
                return Err(Failure::Foreign);
            }
            io.write32(CTRL, idle | REQ)?;
            for _ in 0..1000 {
                let v = control(io)?;
                delay(io, 1000)?;
                if granted(v) && v & BUSY == 0 {
                    return Ok(());
                }
                if v & 0x07710000 != REQ {
                    return Err(Failure::Foreign);
                }
            }
            // Only our outstanding, ungranted request can be withdrawn.
            let v = control(io)?;
            if v & 0x07710000 == REQ {
                io.write32(CTRL, v & !REQ)?;
            }
            return Err(Failure::Interrupted);
        }
    }
    Err(Failure::Foreign)
}

fn release(io: &mut impl RegisterIo, saved: Option<u32>) -> Result<(), Failure> {
    let c = control(io)?;
    if !granted(c) || c & BUSY != 0 {
        return Err(Failure::Interrupted);
    }
    io.write32(CTRL, c & !0x00700000)?;
    if let Some(old) = saved {
        io.write32(POLLING, old)?;
        if read(io, POLLING)? != old {
            return Err(Failure::Readback);
        }
    }
    for _ in 0..1000 {
        let v = control(io)?;
        if v & 0x07710000 == 0 {
            return Ok(());
        }
        if v & 0x07710000 != GRANT {
            return Err(Failure::Foreign);
        }
        delay(io, 1000)?;
    }
    Err(Failure::Interrupted)
}

// Only native reads of up to three bytes and the one-byte wake command.
// bbf9 / bc45 / bce2 / bdb9. A transport error is terminal for this
// ticket. Unlike a full modeset, do not pulse reset or replay a write.
#[inline(never)]
fn transfer(
    io: &mut impl RegisterIo,
    addr: u32,
    bytes: u32,
    wake: Option<u8>,
) -> Result<u32, Failure> {
    // GP104 RM +298 (_nv026228rm) suspends automatic DPCD polling
    // and checks +2a8 (_nv026160rm) for idle. We do not own automatic
    // polling and require the platform to have stopped it before entry.
    if read(io, POLLING)? & 0x10000 != 0 || read(io, STATUS)? & 0x00f00000 != 0 {
        return Err(Failure::Foreign);
    }
    take(io)?;
    let mut saved = None;
    let result = (|| {
        let ticks = ((read(io, 0xd9b4)? >> 16) as u16)
            .checked_add(1)
            .ok_or(Failure::Readback)?;
        let old = read(io, POLLING)?;
        if old & 0x10000 != 0 {
            return Err(Failure::Foreign);
        }
        saved = Some(old);
        io.write32(POLLING, (old & 0xffff0000) | u32::from(ticks))?;
        let op = if let Some(value) = wake {
            io.write32(0xd980, u32::from(value))?;
            for reg in [0xd984, 0xd988, 0xd98c] {
                io.write32(reg, 0)?;
            }
            8
        } else {
            9
        };
        // bf8c -> 167b. This board's GPIO 11h has active-low sense.
        if read(io, 0xd654)? & 0x4000 != 0 {
            return Err(Failure::Foreign);
        }
        io.write32(0xd9a0, addr)?;
        let c = control(io)?;
        if !granted(c) || c & BUSY != 0 {
            return Err(Failure::Foreign);
        }
        io.write32(CTRL, (c & 0xffff0f00) | op << 12 | (bytes - 1) | BUSY)?;
        for remaining in (0..1000).rev() {
            let v = control(io)?;
            if !granted(v) {
                return Err(Failure::Foreign);
            }
            delay(io, 1000)?;
            if v & BUSY != 0 {
                continue;
            }
            let status = read(io, STATUS)?;
            if status & 0x00f00000 != 0 {
                return Err(Failure::Interrupted);
            }
            io.write32(STATUS, status)?;
            // RM reports the low byte separately from its ACK flag.
            // A native write can return no data or the accepted count.
            // A truncated read must never become an apparent link sample.
            let count = status & 0xff;
            let complete = count == bytes || (wake.is_some() && count == 0);
            if remaining == 0 || status & 0x000f0f00 != 0 || !complete {
                return Err(Failure::Readback);
            }
            if wake.is_some() {
                return Ok(0);
            }
            for reg in [0xd99c, 0xd998, 0xd994] {
                io.read32(reg)?;
            }
            return Ok(read(io, 0xd990)? & (u32::MAX >> (32 - bytes * 8)));
        }
        Err(Failure::Interrupted)
    })();
    release(io, saved)?;
    result
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Receiver {
    caps: u32,
    config: u32,
}

impl Receiver {
    pub(super) fn capture(io: &mut impl RegisterIo) -> Result<Self, Failure> {
        let caps = transfer(io, 0, 3, None)?;
        let config = transfer(io, 0x100, 3, None)?;
        let lanes = config >> 8 & 31;
        if !(0x11..=0x14).contains(&(caps & 255))
            || !matches!(lanes, 1 | 2 | 4)
            || lanes > (caps >> 16 & 31)
            || !matches!(config & 255, 6 | 10 | 20 | 30)
            || config & 255 > (caps >> 8 & 255)
            || config >> 16 & 15 != 0
        {
            return Err(Failure::Readback);
        }
        let receiver = Self { caps, config };
        receiver.verify(io)?;
        Ok(receiver)
    }

    fn synchronized(&self, io: &mut impl RegisterIo) -> Result<(), Failure> {
        // One contiguous reply per sample. Never combine lock and
        // interlane alignment from different reads or different heads.
        let mask = match self.config >> 8 & 31 {
            1 => 0x7,
            2 => 0x77,
            4 => 0x7777,
            _ => return Err(Failure::Sequence),
        };
        for _ in 0..2 {
            let status = transfer(io, 0x202, 3, None)?;
            if status == 0x00ff_ffff || status & 0x10000 == 0 || status & mask != mask {
                return Err(Failure::Readback);
            }
        }
        Ok(())
    }

    pub(super) fn verify(&self, io: &mut impl RegisterIo) -> Result<(), Failure> {
        if transfer(io, POWER, 1, None)? & 7 != 1
            || transfer(io, 0, 3, None)? != self.caps
            || transfer(io, 0x100, 3, None)? != self.config
        {
            return Err(Failure::Readback);
        }
        self.synchronized(io)
    }

    pub(super) fn wake(&self, io: &mut impl RegisterIo) -> Result<(), Failure> {
        let power = transfer(io, POWER, 1, None)? as u8;
        match power & 7 {
            1 => {}
            2 | 5 => {
                // Both C076 and C081 in this VBIOS request D0 with the
                // same mask. Do not retry a failed or uncertain transfer.
                transfer(io, POWER, 1, Some((power & 0xf8) | 1))?;
                delay(io, 1_000_000)?;
                let again = transfer(io, POWER, 1, None)? as u8;
                if !matches!(again & 7, 1 | 2 | 5) || again & 0xf8 != power & 0xf8 {
                    return Err(Failure::Readback);
                }
                transfer(io, POWER, 1, Some((again & 0xf8) | 1))?;
                delay(io, 1_000_000)?;
            }
            _ => return Err(Failure::Readback),
        }
        self.verify(io)
    }
}

#[cfg(all(test, not(feature = "host")))]
#[path = "../../tests/gp104/edp_cases.rs"]
mod edp_cases;
