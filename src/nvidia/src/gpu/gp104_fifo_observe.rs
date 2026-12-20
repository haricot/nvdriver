//! Read-only FIFO observations on a private GP104 PCI lease after PCI drain.
//! Neither a zero status nor a matching PTOP table grants a runlist or VRAM.
use super::gp104_nvdec_ownership::{acquire_topology, CaptureError, TopologyScratch};
use crate::fifo::{load, preempt};

/// Return only a capture result. The caller must independently verify PCI
/// configuration again. No register writer or retry facility is accepted.
#[inline(never)]
pub fn capture(
    scratch: &mut TopologyScratch,
    read: impl FnMut(u32) -> Result<u32, i32>,
    note: impl FnMut(u32, u32),
) -> Result<(), i32> {
    sample_fifo(scratch, read, note, None)
}

/// Additional veto on an already owned Max-Q adapter. A quiet engine may
/// still fetch work from an enabled list. Neither this readback nor the
/// PTOP routes establish ownership of a list or of its backing buffers.
#[inline(never)]
pub fn check_parked(
    scratch: &mut TopologyScratch,
    read: impl FnMut(u32) -> Result<u32, i32>,
) -> Result<(), i32> {
    sample_fifo(scratch, read, |_, _| {}, Some(true))
}

/// Read-only precondition for an independently owned, enabled scheduler.
/// The returned topology must be associated with that same device lock.
pub fn check_enabled(
    scratch: &mut TopologyScratch,
    read: impl FnMut(u32) -> Result<u32, i32>,
) -> Result<(), i32> {
    sample_fifo(scratch, read, |_, _| {}, Some(false))
}

#[inline(never)]
fn sample_fifo(
    scratch: &mut TopologyScratch,
    mut read: impl FnMut(u32) -> Result<u32, i32>,
    mut note: impl FnMut(u32, u32),
    parked: Option<bool>,
) -> Result<(), i32> {
    let strict = parked.is_some();
    let mut sample = |reg, code| {
        let value = read(reg).and_then(|v| {
            if v == u32::MAX || v >> 20 == 0xbad {
                Err(-5)
            } else {
                Ok(v)
            }
        });
        match value {
            Err(_) => note(0x406, reg),
            Ok(v) if code != 0 => note(code, v),
            _ => {}
        }
        value
    };
    let capacity = sample(0x100ce0, 0x407)?;
    if capacity != 0x208 {
        return Err(-19);
    }
    let mut first = true;
    let mut identity = (0, 0, 0);
    acquire_topology(
        scratch,
        |reg| {
            let code = match reg {
                _ if !first => 0,
                0 => 0x409,
                0x2004 => 0x40a,
                0x200 => 0x408,
                0x2390..=0x23cc => 0x410 + (reg - 0x2390) / 4,
                0x22700..=0x227fc => 0x440 + (reg - 0x22700) / 4,
                _ => return Err(-22),
            };
            let raw = sample(reg, code)?;
            if reg == 0x227fc {
                first = false;
            }
            Ok(raw)
        },
        |t| identity = (t.boot0, t.cfg, t.pmc_enable),
    )
    .map_err(|why| match why {
        CaptureError::Read(rc) => rc,
        CaptureError::Decode(_) => -71,
        CaptureError::Changed => -116,
    })?;

    // Restrict the address set to declared host ENUMs and the device's
    // actual PBDMA count. Reject incomplete routing instead of guessing.
    let (boot, cfg, pmc) = identity;
    let count = cfg & 255;
    let mut tags = 0u32;
    let mut lists = 0u32;
    if strict && (boot != 0x134000a1 || cfg != 4 || scratch.masks[..4] != [1, 1, 0x26, 0x58]) {
        return Err(-116);
    }
    for &word in &scratch.words {
        if word & 0x23 != 0x22 {
            continue;
        }
        let route = 1 << ((word >> 21) & 15);
        let tag = 1 << ((word >> 26) & 15);
        if word & 0x38 != 0x38
            || tags & tag != 0
            || !scratch.masks[..count as usize]
                .iter()
                .any(|m| m & route != 0)
        {
            return Err(-71);
        }
        // T0, CE0 and CE1 share list zero. Each other engine has
        // its own list. Check the actual routing, not only the two counts.
        if strict && route != (if tag >= 1 << 7 { 1 } else { tag }) {
            return Err(-116);
        }
        lists |= route;
        tags |= tag;
    }
    if tags == 0 {
        return Err(-71);
    }
    if strict && (tags != 0x1ff || lists != 0x7f) {
        return Err(-116);
    }
    let expected = if parked == Some(true) { lists } else { 0 };
    // 580.178.04 _nv027923rm and _nv027859rm. Keep both engine
    // outputs (31 and 15) and the raw scheduling/preempt words.
    for base in [0x490, 0x4d0] {
        // _nv028277rm disables one bit per list. Refuse pending
        // preemptions and bracket each status pass with both reads.
        let disabled = sample(load::SCHEDULING_DISABLE, base)?;
        let pending = sample(preempt::PREEMPT, base + 1)?;
        if strict && (disabled != expected || pending != 0) {
            return Err(-16);
        }
        for lane in 0..count {
            let value = sample(load::PBDMA_STATUS + 4 * lane, base + 0x10 + lane)?;
            if strict && value & (1 << 15) != 0 {
                return Err(-16);
            }
        }
        for tag in 0..16 {
            if tags & (1 << tag) != 0 {
                let value = sample(load::ENGINE_STATUS + 8 * tag, base + 0x20 + tag)?;
                // Conservative handoff policy. Also reject transitional
                // states (15:13), beyond the original busy test (31).
                if strict && value & 0x8000_e000 != 0 {
                    return Err(-16);
                }
            }
        }
        if strict
            && (sample(preempt::PREEMPT, 0)? != 0
                || sample(load::SCHEDULING_DISABLE, 0)? != expected)
        {
            return Err(-16);
        }
        if sample(0, 0)? != boot || sample(0x2004, 0)? != cfg || sample(0x200, 0)? != pmc {
            return Err(-116);
        }
    }
    if sample(0x100ce0, 0x482)? != capacity {
        return Err(-116);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(reg: u32) -> u32 {
        match reg {
            0x100ce0 => 0x208,
            0 => 0x134000a1,
            0x2004 => 1,
            0x200 => 0x100,
            0x2390 => 4,
            0x22700 => 0x800840fd,
            0x22704 => 0x80400e3e,
            0x22708 => 67,
            0x2270c..=0x227fc | 0x2630 | 0x2638 => 0,
            0x3080 => 0x8000,
            0x2640 => 0x80000000,
            _ => panic!("unexpected register {reg:x}"),
        }
    }

    #[test]
    fn bounded_and_stops_at_every_failed_read() {
        let s = &mut TopologyScratch {
            masks: [0; 16],
            words: [0; 64],
        };
        let mut length = 0;
        let mut hits = 0;
        capture(
            s,
            |r| {
                length += 1;
                Ok(word(r))
            },
            |code, raw| match code {
                0x4a0 | 0x4e0 => {
                    assert_eq!(raw, 0x8000);
                    hits += 1;
                }
                0x4b0 | 0x4f0 => {
                    assert_eq!(raw, 0x80000000);
                    hits += 1;
                }
                _ => {}
            },
        )
        .unwrap();
        assert_eq!((hits, length), (4, 155));
        for stop in 1..=length {
            let mut n = 0;
            let result = capture(
                s,
                |r| {
                    n += 1;
                    Ok(if n == stop { 0xbad00001 } else { word(r) })
                },
                |_, _| {},
            );
            assert_eq!((result, n), (Err(-5), stop));
        }
    }

    #[test]
    fn unstable_routes_or_incomplete_inventory_stop_before_status() {
        for (reg, replacement, expected) in
            [(0x2390, 0, -116), (0x2004, 17, -71), (0x100ce0, 0, -19)]
        {
            let mut seen = 0;
            let mut scratch = TopologyScratch {
                masks: [0; 16],
                words: [0; 64],
            };
            let rc = capture(
                &mut scratch,
                |r| {
                    assert_ne!(r, load::SCHEDULING_DISABLE);
                    if r == reg {
                        seen += 1;
                        if seen > 1 || r != 0x2390 {
                            return Ok(replacement);
                        }
                    }
                    Ok(word(r))
                },
                |_, _| {},
            );
            assert_eq!(rc, Err(expected));
        }
    }
}
