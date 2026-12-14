//! GP104 Laboratory only. Two bounded, non-atomic views of inherited state.
//! This is an evidence producer. It cannot authorize a stop, mapping or write.
use crate::mmu::gv100_channel::channel_status_flags;

/// Device-managed CPU storage. Nothing in this object is DMA visible.
#[repr(C)]
pub struct Scratch {
    count: u32,
    heads: u32,
    pmc: u32,
    ready: u32,
    channels: [u64; 4096],
}

#[inline(never)]
pub fn capture(
    scratch: &mut Scratch,
    pass: u32,
    mut read: impl FnMut(u32) -> Result<u32, i32>,
    mut note: impl FnMut(u32, u32),
) -> Result<(), i32> {
    if pass > 1 || scratch.ready != pass {
        return Err(-22);
    }
    // Poison on any partial pass. A second attempt needs a new private lease.
    scratch.ready = 2;
    let base = 0x500 + pass * 0x100;
    macro_rules! rd {
        ($offset:expr) => {{
            let offset = $offset;
            match read(offset) {
                Ok(v) if v != u32::MAX && v >> 20 != 0xbad => v,
                rc => {
                    note(base + 0xfe, offset);
                    return Err(rc.err().unwrap_or(-5));
                }
            }
        }};
        ($offset:expr, $code:expr) => {{
            let word = rd!($offset);
            note(base + $code, word);
            word
        }};
    }
    // Only the captured GX501VIK layout. Revalidate routing before using
    // the seven list indices, independent of the preceding PTOP sampler.
    if rd!(0, 0) != 0x1340_00a1 || rd!(0x100ce0, 1) != 0x208 || rd!(0x2004, 2) != 4 {
        return Err(-19);
    }
    if rd!(0x2390, 3) != 1
        || rd!(0x2394, 4) != 1
        || rd!(0x2398, 5) != 0x26
        || rd!(0x239c, 6) != 0x58
    {
        return Err(-71);
    }
    let pmc = rd!(0x200, 7);
    // 580.178.04 OBJFIFO+1a8 (_nv027729rm) reports the actual count.
    let count = rd!(0x2008, 8);
    let heads = rd!(0x612004, 9);
    if count == 0 || count > 4096 || heads & 15 == 0 {
        return Err(-34);
    }
    if pass == 1 && (count != scratch.count || heads != scratch.heads || pmc != scratch.pmc) {
        return Err(-116);
    }
    scratch.count = count;
    scratch.heads = heads;
    scratch.pmc = pmc;
    for list in 0..7 {
        // _nv028191rm polls bit 20. Do not write, wait, submit or retry.
        rd!(0x2284 + list * 8, 0x10 + list);
    }
    for head in 0..4 {
        if heads & (1 << head) == 0 {
            continue;
        }
        let code = 0x20 + head * 16;
        let rg = head * 0x800;
        // _nv040140rm, _nv024397rm, _nv024568rm -> _nv013148rm.
        // Core, armed bank only. Surface offsets are relative to a DMA
        // context. In particular they are NOT physical VRAM addresses.
        let core = 0x640000 + head * 0x300;
        rd!(0x616340 + rg, code);
        rd!(0x610038 + rg, code + 1);
        rd!(core + 0x414, code + 2);
        rd!(core + 0x450, code + 3);
        rd!(core + 0x460, code + 4);
        rd!(core + 0x468, code + 5);
        rd!(core + 0x46c, code + 6);
        rd!(core + 0x470, code + 7);
        rd!(core + 0x474, code + 8);
        rd!(core + 0x480, code + 9);
        rd!(core + 0x484, code + 10);
        rd!(core + 0x48c, code + 11);
        rd!(0x616340 + rg, code + 12);
    }
    let (mut bound, mut other, mut flags, mut changed) = (0, 0, 0, 0);
    for (i, saved) in scratch.channels.iter_mut().take(count as usize).enumerate() {
        let id = i as u32;
        // OBJFIFO+360/+480 and +390/+5e8. Keep instance target bits.
        // The channel-control nibble at 19:16 is not a GP104 owner ID.
        let inst = rd!(0x800000 + 8 * id);
        let ctrl = rd!(0x800004 + 8 * id);
        let pair = u64::from(inst) | (u64::from(ctrl) << 32);
        if pass == 0 {
            *saved = pair;
        } else if pair != *saved {
            changed += 1;
        }
        if pair == 0 {
            continue;
        }
        if channel_status_flags(ctrl) != 0 {
            flags += 1;
        }
        let slot = if inst >> 31 != 0 {
            bound += 1;
            if bound > 8 {
                continue;
            }
            0x60 + 3 * (bound - 1)
        } else {
            other += 1;
            if other > 8 {
                continue;
            }
            0x80 + 3 * (other - 1)
        };
        note(base + slot, id);
        note(base + slot + 1, inst);
        note(base + slot + 2, ctrl);
    }
    note(base + 0xa0, bound);
    note(base + 0xa1, other);
    note(base + 0xa2, flags);
    note(base + 0xa3, changed);
    if rd!(0x2008, 0xa4) != count
        || rd!(0x612004, 0xa5) != heads
        || rd!(0x200, 0xa6) != pmc
        || rd!(0, 0xa7) != 0x1340_00a1
        || rd!(0x100ce0, 0xa8) != 0x208
    {
        return Err(-116);
    }
    if pass == 0 {
        scratch.ready = 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blank() -> Scratch {
        Scratch {
            count: 0,
            heads: 0,
            pmc: 0,
            ready: 0,
            channels: [0; 4096],
        }
    }

    fn word(reg: u32) -> u32 {
        match reg {
            0 => 0x1340_00a1,
            0x100ce0 => 0x208,
            0x2004 => 4,
            0x2390 | 0x2394 => 1,
            0x2398 => 0x26,
            0x239c => 0x58,
            0x2008 => 12,
            0x612004 => 9,
            0x800000..=0x80005c if reg & 4 == 0 => 0x80000000,
            _ => 0,
        }
    }

    #[test]
    fn exact_delta_beyond_print_limit_and_no_third_pass() {
        let s = &mut blank();
        capture(s, 0, |r| Ok(word(r)), |_, _| {}).unwrap();
        let mut totals = [0; 4];
        capture(
            s,
            1,
            |r| Ok(if r == 0x80005c { 1 } else { word(r) }),
            |k, v| {
                if (0x6a0..=0x6a3).contains(&k) {
                    totals[(k - 0x6a0) as usize] = v;
                }
            },
        )
        .unwrap();
        assert_eq!(totals, [12, 0, 1, 1]);
        assert_eq!(capture(s, 1, |_| panic!(), |_, _| panic!()), Err(-22));
    }

    #[test]
    fn failure_is_terminal_at_every_read() {
        // Ten identity words, seven lists, two sparse heads, 12 pairs, five checks.
        for fail in 1..=72 {
            let s = &mut blank();
            let mut n = 0;
            let rc = capture(
                s,
                0,
                |reg| {
                    n += 1;
                    Ok(if n == fail { 0xbad00001 } else { word(reg) })
                },
                |_, _| {},
            );
            assert_eq!((rc, n), (Err(-5), fail));
            assert_eq!(capture(s, 1, |_| panic!(), |_, _| panic!()), Err(-22));
        }
    }
}
