// SPDX-License-Identifier: MIT

fn private_fixture() -> (
    Model<'static, 'static, 'static>,
    gp104_compute::Buffers,
    u64,
) {
    use activation::Backend;
    let mut m = Model::isolated(maxq_arena(13 << 20));
    let plan = compute_plan(m.layout, MAIN);
    for step in [
        Step::Reserve,
        Step::InitializeInternal,
        Step::PrepareEngines,
    ] {
        m.prepare(step, &plan).unwrap();
    }
    let b = m.layout.resident_buffers(&plan, ATTRIB).unwrap();
    let floor = m.layout.binding().projection.internal().start;
    let control = floor + (5 << 20);
    m.engine.vram_cursor = control;
    m.engine.vram_floor = control;
    m.mock.with(|io| {
        let top = gp104_fifo_topology();
        for (i, &word) in top.device_words[..64].iter().enumerate() {
            io.plain_regs.insert(0x22700 + 4 * i as u64, word);
        }
        for (i, &word) in top.runlist_masks[..4].iter().enumerate() {
            io.plain_regs.insert(0x2390 + 4 * i as u64, word);
        }
        io.sched_disabled = 0x7f;
        io.plain_regs.extend([
            (0x200, 0x40007121),
            (0x409b00, 0x001fe221),
            (0x400700, 0),
            (0x2004, 4),
            (0x3088, 0),
            (0x308c, 0),
            (0x2668, 0),
            (0x2670, 0),
            (0x22ac, 0),
            (0x22b4, 0),
            (0x2100, 0),
            (0x3080, 0),
            (0x3084, 0),
            (0x2640, 0),
            (0x800000, 0),
            (0x800004, 0),
        ]);
    });
    (m, b, floor)
}

#[test]
fn gp104_resident_private_cycle() {
    let (mut m, b, floor) = private_fixture();
    let old = m.engine.vram_cursor;
    let mut calls = 0;
    let mock = &m.mock;
    let obs = gp104_private::cycle(&mut m.engine, &b, floor, |e, point| {
        calls += 1;
        if calls == 2 {
            mock.with(|io| {
                // 580.178.04 GP104 HAL 0x1f, RM2, CHID/TSG 0. Check
                // the entire RAMFC after promotion, including untouched slots.
                let mut expected = [0; 128];
                for (offset, value) in [
                    (8, 0xfec40000),
                    (12, 1),
                    (0x10, 0xface),
                    (0x30, 0x7ffff902),
                    (0x48, 0x400000),
                    (0x4c, 0xa0002),
                    (0x84, 0x20400000),
                    (0x94, 0x30000001),
                    (0x9c, 0x100),
                    (0xf8, 0x10003080),
                ] {
                    expected[offset / 4] = value;
                }
                let inst = e.vram_cursor;
                for (i, w) in expected.into_iter().enumerate() {
                    assert_eq!(
                        io.vram.get(&(inst + 4 * i as u64)).copied().unwrap_or(0),
                        w,
                        "RAMFC {i:x}"
                    );
                }
                assert_eq!(io.vram[&(inst + 0x210)], 4);
                assert_eq!(io.vram[&(inst + 0x214)], 1);
            });
        }
        if point == gp104_private::Boundary::Withdrawn {
            mock.with(|io| {
                let base = e.runlist_bufs[0][0];
                assert_eq!(
                    io.runlist_writes,
                    [
                        (0x2270, 0x1fec20),
                        (0x2274, 2),
                        (0x2270, 0x1fec10),
                        (0x2274, 0)
                    ]
                );
                for (i, w) in [0x0600e000, 0, 0, 0x001fe21c].into_iter().enumerate() {
                    assert_eq!(
                        io.vram.get(&(base + 4 * i as u64)).copied().unwrap_or(0),
                        w,
                        "RAMRL {i}"
                    );
                }
            });
        }
        Ok(())
    });
    assert!(
        obs.is_ok(),
        "{obs:?} calls={calls} cursor={:x} floor={floor:x} writes={:x?}",
        m.engine.vram_cursor,
        m.mock.with(|io| io.runlist_writes.clone())
    );
    let obs = obs.unwrap();
    assert_eq!(calls, 4);
    assert_eq!(obs.chid, 0);
    assert_eq!(obs.tsg, 0);
    assert_eq!(obs.group, b.group.1.start);
    assert_eq!(obs.ring, obs.root + 4096);
    assert!(obs.instance >= floor);
    assert_eq!(m.engine.vram_cursor, old);
    assert_eq!(m.engine.vram_floor, old);
    m.mock.with(|io| {
        assert_eq!(io.sched_disabled, 0x7f);
        assert_eq!(io.plain_regs[&0x800000], 0);
        assert_eq!(io.plain_regs[&0x800004], 0);
        assert_eq!(io.runlist_writes.len(), 4);
        let base = m.engine.runlist_bufs[0][0];
        assert!(io.vram.range(base..base + 16).all(|(_, &word)| word == 0));
        assert_eq!(io.runlist_writes[1], (0x2274, 2));
        assert_eq!(io.runlist_writes[3], (0x2274, 0));
        assert!(io
            .vram
            .range(obs.instance..b.globals[2].1.start)
            .all(|(_, &word)| word == 0));
    });
}

#[test]
fn gp104_resident_private_lost_lease_never_rewinds() {
    for fail_at in 1..=4 {
        let (mut m, b, floor) = private_fixture();
        let old = m.engine.vram_cursor;
        let mut calls = 0;
        let result = gp104_private::cycle(&mut m.engine, &b, floor, |_, _| {
            calls += 1;
            if calls == fail_at {
                Err(-116)
            } else {
                Ok(())
            }
        });
        assert_eq!(result.unwrap_err(), -116);
        assert_eq!(calls, fail_at);
        if fail_at == 1 {
            assert_eq!(m.engine.vram_cursor, old);
        } else {
            assert!(m.engine.vram_cursor < old);
            assert_ne!(m.engine.rm_default_pdb, 0);
        }
        m.mock.with(|io| {
            assert_eq!(io.sched_disabled, 0x7f);
            if fail_at <= 2 {
                assert!(io.ccsr_writes.is_empty() && io.runlist_writes.is_empty());
            } else {
                assert_eq!(io.runlist_writes.len(), 4);
                let base = m.engine.runlist_bufs[0][0];
                if fail_at == 3 {
                    // The owner refused the drain. Even the old list is
                    // retained as-is, despite the completed empty flip.
                    assert_eq!(io.vram[&base], 0x0600_e000);
                    assert_eq!(io.vram[&(base + 12)], 0x001f_e21c);
                    assert_eq!(io.vram[&(m.engine.vram_cursor + 0x210)], 4);
                } else {
                    // After erasure the last grant check can still veto
                    // returning the heap to the control owner.
                    assert!(io.vram.range(base..base + 16).all(|(_, &word)| word == 0));
                }
                assert!(m.engine.check_gp104_control(m.engine.pci).is_err());
            }
        });
    }
}

#[test]
fn gp104_resident_private_refuses_unsafe_scheduler() {
    for fault in 0..=11 {
        let (mut m, b, floor) = private_fixture();
        let old = m.engine.vram_cursor;
        m.mock.with(|io| match fault {
            0 => io.sched_disabled &= !1,
            1 => *io.plain_regs.get_mut(&0x409b00).unwrap() |= 1 << 31,
            2 => *io.plain_regs.get_mut(&0x200).unwrap() |= 2,
            3 => *io.plain_regs.get_mut(&0x800000).unwrap() = 0x80123456,
            4 => *io.plain_regs.get_mut(&0x3084).unwrap() = 1 << 15,
            5 => *io.plain_regs.get_mut(&0x2640).unwrap() = 1 << 31,
            6 => io.runlist_status = 1,
            7 => *io.plain_regs.get_mut(&0x2398).unwrap() = 6,
            8 => *io.plain_regs.get_mut(&0x2670).unwrap() = 1 << 31,
            9 => *io.plain_regs.get_mut(&0x22ac).unwrap() = 1 << 20,
            10 => *io.plain_regs.get_mut(&0x308c).unwrap() = 1 << 15,
            _ => *io.plain_regs.get_mut(&0x2004).unwrap() = 3,
        });
        let result = gp104_private::cycle(&mut m.engine, &b, floor, |_, _| Ok(()));
        assert!(result.is_err(), "fault {fault}");
        if fault < 3 || fault >= 7 {
            assert_eq!(m.engine.vram_cursor, old);
        }
        m.mock
            .with(|io| assert!(io.ccsr_writes.is_empty() && io.runlist_writes.is_empty()));
    }
}

#[test]
fn gp104_resident_private_failed_bind_publish_or_preempt_pins_image() {
    for fault in 0..=4 {
        let (mut m, b, floor) = private_fixture();
        m.mock.with(|io| match fault {
            0 => io.fail_ccsr_write = Some(0x800000),
            1 => io.fail_runlist_write = Some(0x2270),
            2 => io.fail_runlist_write = Some(0x2274),
            3 => io.fail_tsg_preempt_write = true,
            // Two lane checks, runlist selection, echo, enable, then
            // _nv027717rm decodes a recovery state on the first read.
            _ => {
                io.read_seq
                    .insert(0x800004, [0, 0, 0, 0, 0, 1 << 24].into());
            }
        });
        let result = gp104_private::cycle(&mut m.engine, &b, floor, |_, _| Ok(()));
        assert!(result.is_err(), "fault {fault}");
        assert!(m.engine.check_gp104_control(m.engine.pci).is_err());
        assert_ne!(m.engine.rm_default_pdb, 0);
        m.mock.with(|io| {
            assert_eq!(io.sched_disabled, 0x7f);
            assert_eq!(io.runlist_writes.len(), [0, 1, 2, 2, 0][fault]);
            assert!(io.ccsr_unbinds.is_empty());
            assert_eq!(io.vram[&(m.engine.vram_cursor + 0x210)], 4);
        });
    }
}

#[test]
fn gp104_resident_private_late_change_prevents_reuse() {
    for fault in 0..4 {
        let (mut m, b, floor) = private_fixture();
        let mock = &m.mock;
        let result = gp104_private::cycle(&mut m.engine, &b, floor, |e, point| {
            if point == gp104_private::Boundary::Withdrawn {
                mock.with(|io| {
                    let addr = match fault {
                        0 => e.vram_cursor + 0xac,
                        1 => e.vram_cursor + 0x9c,
                        2 => b.group.1.start - 4,
                        _ => 0x1_fec4_0000 + 0x40,
                    };
                    io.vram.insert(addr, 0x55);
                });
            }
            Ok(())
        });
        assert!(result.is_err(), "fault {fault}");
        assert!(m.engine.check_gp104_control(m.engine.pci).is_err());
        assert_ne!(m.engine.rm_default_pdb, 0);
        mock.with(|io| {
            assert_eq!(io.sched_disabled, 0x7f);
            assert_eq!(io.runlist_writes.len(), 4);
            assert_eq!(io.vram[&(m.engine.vram_cursor + 0x210)], 4);
        });
    }
}
