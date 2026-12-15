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
    scratch.ready = if pass == 0 { 1 } else { 3 };
    Ok(())
}

/// Two additional, separately opted-in snapshots. Never follow a DMA
/// handle, touch a selector, or use a display offset as a VRAM address.
#[inline(never)]
pub fn surfaces(
    scratch: &mut Scratch,
    pass: u32,
    mut read: impl FnMut(u32) -> Result<u32, i32>,
    mut note: impl FnMut(u32, u32),
) -> Result<(), i32> {
    if pass > 1 || scratch.ready != 3 + pass {
        return Err(-22);
    }
    scratch.ready = 2;
    let base = 0x700 + pass * 0x100;
    let mut sample = |reg, code| match read(reg) {
        Ok(v) if v != u32::MAX && v >> 20 != 0xbad => {
            note(base + code, v);
            Ok(v)
        }
        rc => {
            note(base + 0xfe, reg);
            Err(rc.err().unwrap_or(-5))
        }
    };
    if sample(0, 0)? != 0x1340_00a1
        || sample(0x100ce0, 1)? != 0x208
        || sample(0x200, 2)? != scratch.pmc
        || sample(0x2008, 3)? != scratch.count
        || sample(0x612004, 4)? != scratch.heads
        || scratch.heads & 15 == 0
    {
        return Err(-116);
    }
    // _nv024198rm -> _nv030825rm -> _nv006053rm. Only the six EVO
    // versions with matching Core, Base and Overlay windows in both HALs.
    let caps = sample(0x610018, 5)?;
    if !(0x204..=0x209).contains(&(caps >> 16)) {
        return Err(-19);
    }
    // _nv022758rm (PBCLIENT) and _nv023280rm / _nv024177rm (control).
    let config = sample(0x610010, 6)?;
    let addr = sample(0x610014, 7)?;
    sample(0x610490, 8)?;
    // GP104, display IP 0208 only. The 580.178.04 getters are
    // _nv024292/297rm, _nv060407rm and _nv060352/370rm. Bracket the
    // raster samples with independent reads. No acknowledgement, VGA
    // index, address translation or access through a sampled pointer.
    let legacy = caps >> 16 == 0x208;
    // _nv060364rm via _nv060357rm (0x50, 0x3e, 0x3d) and
    // _nv060363rm (0x3f..=0x45). Read each backing word once per
    // sample. The four VGA banks are fixed, independent of active heads.
    // No indexed VGA I/O, callback scheduling, or read-modify-write.
    let legacy_regs = [
        0x6100ac, 0x6194e8, 0x619f00, 0x619f04, 0x619494, 0x61949c, 0x619e00, 0x619e10, 0x619e20,
        0x619e30,
    ];
    // 580.178.04 _nv024408rm and _nv024405rm. Channel zero, raw view,
    // selector zero. Read both returned words for each of the 4+3 objects
    // (_nv024244rm / _nv024241rm). The +e8 path tests only the first.
    // _nv023356rm and _nv013144rm supply the final two addresses.
    // No method submission, channel acquisition, polling or interrupt ACK.
    let routes = [
        0x660200, 0x640200, 0x660220, 0x640220, 0x660240, 0x640240, 0x660260, 0x640260, 0x660300,
        0x640300, 0x660320, 0x640320, 0x660340, 0x640340, 0x611700, 0x610088,
    ];
    if legacy {
        for (i, reg) in legacy_regs.into_iter().enumerate() {
            sample(reg, 9 + i as u32)?;
        }
        let mut sor1 = scratch.heads == 0x3070_0f0f && caps == 0x0208_0000;
        for (i, reg) in routes.into_iter().enumerate() {
            let raw = sample(reg, 0xb0 + i as u32)?;
            if matches!(i, 2 | 3) {
                sor1 &= raw == 0x901;
            } else if i == 14 {
                sor1 &= raw == 0;
            }
        }
        if sor1 {
            // Same pre-transition inputs as run-yYFKmavN. Only observe
            // SOR1's _nv024849rm predicate. Never follow its write path.
            let mut tag = 0x200 + pass * 0x100;
            let mut capture = |reg| {
                let raw = sample(reg, tag)?;
                tag += 1;
                if reg == 0x612004 && raw != 0x3070_0f0f {
                    return Err(-116);
                }
                Ok(())
            };
            capture(0x61c804)?;
            // _nv024424rm(flag=1) on 0208, 4 present uncached heads.
            // Preserve repeated reads and the two different views.
            // These are pre-ACK samples, never a restore image.
            for h in 0..4 {
                let bank = 0x800 * h;
                let mut present = || {
                    capture(0x612004)?;
                    capture(0x616104 + bank)?;
                    capture(0x616108 + bank)?;
                    capture(0x61610c + bank)
                };
                // _nv024399rm -> _nv024397rm, then _nv024795rm.
                for _ in 0..3 {
                    present()?;
                }
                let armed = 0x660000 + 0x300 * h;
                let assembly = 0x640000 + 0x300 * h;
                macro_rules! fields {
                    ($window:expr, $($offset:expr),+) => {
                        $(capture($window + $offset)?;)+
                    };
                }
                fields!(
                    armed, 0x450, 0x454, 0x458, 0x408, 0x40c, 0x414, 0x418, 0x41c, 0x420, 0x424,
                    0x428, 0x498, 0x4d4, 0x4d0, 0x4b8, 0x4c4, 0x4c8, 0x494, 0x470, 0x494, 0x4d0,
                    0x4d4, 0x440, 0x448, 0x404, 0x54c
                );
                fields!(
                    assembly, 0x450, 0x454, 0x458, 0x408, 0x414, 0x418, 0x41c, 0x420, 0x424, 0x428,
                    0x4b8, 0x4c4, 0x404, 0x54c
                );
                fields!(armed, 0x528, 0x568);
                fields!(assembly, 0x528, 0x568);
                fields!(armed, 0x4a0, 0x520);
                capture(0x612004)?;
                fields!(bank, 0x616104, 0x616108, 0x61610c);
            }
            // _nv024408rm and _nv024405rm, decoded form, selector 2.
            for i in 0..4 {
                for view in [0x660200, 0x640200] {
                    capture(view + 32 * i)?;
                    capture(view + 32 * i + 16)?;
                }
            }
            for i in 0..3 {
                for view in [0x660300, 0x640300] {
                    capture(view + 32 * i)?;
                    capture(view + 32 * i + 4)?;
                    capture(view + 32 * i + 16)?;
                }
                capture(0x660300 + 32 * i)?;
                capture(0x660300 + 32 * i)?;
            }
            capture(0x61c804)?;
            // _nv057599rm PRE save on this primary VESA profile.
            // _nv060364rm selectors 46, 23 and 24, then the two bases.
            for h in 0..4 {
                capture(0x619e04 + 16 * h)?;
                capture(0x619e08 + 16 * h)?;
                capture(0x619e08 + 16 * h)?;
            }
            capture(0x619f00)?;
            capture(0x619f04)?;
            // Observe the other words read by the recovery service.
            // No selector writes, VBE calls or recovery on the host.
            for h in 0..4 {
                capture(0x619e0c + 16 * h)?;
            }
            capture(0x619480)?;
            capture(0x61940c)?;
            // 0208 only. Bracket the channel controls with the class
            // selector (_nv024775rm), head count (_nv024227rm read path)
            // and selector 17's backing word on the Core release path.
            capture(0x61000c)?;
            capture(0x612018)?;
            capture(0x619498)?;
            // _nv023267rm rejects software IDs 9..12. _nv023280rm
            // maps the other 17 to contiguous controls. Only IDs 0..8
            // also have a method port here (_nv023356rm). No requests.
            for i in 0..17 {
                capture(0x610490 + 16 * i)?;
            }
            for i in 0..9 {
                capture(0x611700 + 8 * i)?;
            }
            capture(0x619498)?;
            capture(0x612018)?;
            capture(0x61000c)?;
        }
    }
    for head in 0..4 {
        if scratch.heads & (1 << head) == 0 {
            continue;
        }
        let code = 0x20 + head * 0x20;
        let raster = 0x616340 + head * 0x800;
        let core = 0x640000 + head * 0x300;
        sample(raster, code)?;
        sample(core + 0x414, code + 1)?;
        sample(core + 0x41c, code + 2)?;
        sample(core + 0x420, code + 3)?;
        // _nv040092/93rm, _nv040098/99rm, _nv024568rm. First
        // picture only. Overlay has no second ISO handle or origin.
        let primary = 1 + head;
        let overlay = 5 + head;
        let b = 0x640000 + primary * 0x1000;
        let o = 0x640000 + overlay * 0x1000;
        sample(0x610490 + primary * 16, code + 4)?;
        sample(b + 0xc0, code + 5)?;
        sample(b + 0xc4, code + 6)?;
        sample(b + 0x400, code + 7)?;
        sample(b + 0x404, code + 8)?;
        sample(b + 0x408, code + 9)?;
        sample(b + 0x40c, code + 10)?;
        sample(b + 0x410, code + 11)?;
        sample(0x610490 + overlay * 16, code + 12)?;
        sample(o + 0xc0, code + 13)?;
        sample(o + 0x400, code + 14)?;
        sample(o + 0x408, code + 15)?;
        sample(o + 0x40c, code + 16)?;
        sample(o + 0x410, code + 17)?;
        sample(raster, code + 18)?;
    }
    if legacy {
        for (i, reg) in routes.into_iter().enumerate() {
            sample(reg, 0xc0 + i as u32)?;
        }
        for (i, reg) in legacy_regs.into_iter().enumerate() {
            sample(reg, 0x14 + i as u32)?;
        }
    }
    if sample(0x610014, 0xa0)? != addr
        || sample(0x610010, 0xa1)? != config
        || sample(0x610018, 0xa2)? != caps
        || sample(0x612004, 0xa3)? != scratch.heads
        || sample(0x2008, 0xa4)? != scratch.count
        || sample(0x200, 0xa5)? != scratch.pmc
        || sample(0x100ce0, 0xa6)? != 0x208
        || sample(0, 0xa7)? != 0x1340_00a1
    {
        return Err(-116);
    }
    scratch.ready = 4 + pass;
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
            0x610018 => 0x0208_0000,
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
    fn surface_order_and_sparse_windows() {
        let s = &mut blank();
        assert_eq!(surfaces(s, 0, |_| panic!(), |_, _| panic!()), Err(-22));
        for i in 0..2 {
            capture(s, i, |r| Ok(word(r)), |_, _| {}).unwrap();
        }
        assert_eq!(surfaces(s, 1, |_| panic!(), |_, _| panic!()), Err(-22));
        for i in 0..2 {
            let mut n = 0;
            surfaces(
                s,
                i,
                |r| {
                    if (0x641000..0x649000).contains(&r) {
                        assert!(matches!(r >> 12, 0x641 | 0x644 | 0x645 | 0x648));
                        n += 1;
                    }
                    Ok(word(r))
                },
                |_, _| {},
            )
            .unwrap();
            assert_eq!(n, 24);
        }
        assert_eq!(surfaces(s, 1, |_| panic!(), |_, _| panic!()), Err(-22));
    }

    #[test]
    fn legacy_snapshot_requires_208_and_brackets_the_raster() {
        for version in [0x204_u32, 0x207, 0x208, 0x209] {
            let s = &mut blank();
            for pass in 0..2 {
                capture(s, pass, |r| Ok(word(r)), |_, _| {}).unwrap();
            }
            for pass in 0..2 {
                let mut n = 0;
                let mut rasters = 0;
                let mut routes = 0;
                surfaces(
                    s,
                    pass,
                    |r| {
                        if r == 0x610018 {
                            return Ok(version << 16);
                        }
                        if r == 0x616340 {
                            rasters += 1;
                        }
                        if (0x660200..=0x660340).contains(&r)
                            || (0x640200..=0x640340).contains(&r)
                            || matches!(r, 0x611700 | 0x610088)
                        {
                            assert_eq!(version, 0x208);
                            assert_eq!(rasters, if routes < 16 { 0 } else { 2 });
                            let i = routes % 16;
                            let expected = match i {
                                14 => 0x611700,
                                15 => 0x610088,
                                _ => {
                                    let window = if i % 2 == 0 { 0x660000 } else { 0x640000 };
                                    let offset = if i < 8 { 0x200 } else { 0x280 };
                                    window + offset + 0x20 * (i / 2)
                                }
                            };
                            assert_eq!(r, expected);
                            routes += 1;
                        }
                        let regs = [
                            0x6100ac, 0x6194e8, 0x619f00, 0x619f04, 0x619494, 0x61949c, 0x619e00,
                            0x619e10, 0x619e20, 0x619e30,
                        ];
                        if regs.contains(&r) {
                            assert_eq!(version, 0x208);
                            assert_eq!(r, regs[n % regs.len()]);
                            assert_eq!(rasters, if n < regs.len() { 0 } else { 2 });
                            n += 1;
                        }
                        Ok(word(r))
                    },
                    |_, _| {},
                )
                .unwrap();
                assert_eq!(n, if version == 0x208 { 20 } else { 0 });
                assert_eq!(routes, if version == 0x208 { 32 } else { 0 });
            }
        }
    }

    #[test]
    fn sor1_context_only_on_matching_dual_view_and_idle_method_port() {
        for (reg, replacement, expected) in [
            (0, 0, true),
            (0x612004, 0x3070_0e0f, false),
            (0x610018, 0x0208_0001, false),
            (0x640220, 0x0900, false),
            (0x660220, 0x0801, false),
            (0x611700, 1, false),
            (0x611700, 0x80000000, false),
        ] {
            let s = &mut blank();
            let read = |r| {
                Ok(match r {
                    _ if reg != 0 && r == reg => replacement,
                    0x612004 => 0x3070_0f0f,
                    0x660220 | 0x640220 => 0x901,
                    _ => word(r),
                })
            };
            for pass in 0..2 {
                capture(s, pass, read, |_, _| {}).unwrap();
            }
            for pass in 0..2 {
                let mut next = 0x900 + pass * 0x200;
                let mut power = 0;
                surfaces(
                    s,
                    pass,
                    |r| {
                        if r == 0x61c804 {
                            power += 1;
                        }
                        read(r)
                    },
                    |code, _| {
                        if code >= 0x900 {
                            assert_eq!(code, next);
                            next += 1;
                        }
                    },
                )
                .unwrap();
                assert_eq!(power, if expected { 2 } else { 0 });
                assert_eq!(
                    next - (0x900 + pass * 0x200),
                    if expected { 342 } else { 0 }
                );
            }
        }
    }

    #[test]
    fn surface_faults_poison_lease() {
        for fail in 1..=75 {
            let s = &mut blank();
            for i in 0..2 {
                capture(s, i, |r| Ok(word(r)), |_, _| {}).unwrap();
            }
            let mut n = 0;
            let rc = surfaces(
                s,
                0,
                |reg| {
                    n += 1;
                    Ok(if n == fail { u32::MAX } else { word(reg) })
                },
                |_, _| {},
            );
            assert_eq!((rc, n), (Err(-5), fail));
            for pass in 0..2 {
                assert_eq!(surfaces(s, pass, |_| panic!(), |_, _| panic!()), Err(-22));
            }
        }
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
