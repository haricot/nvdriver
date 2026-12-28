// SPDX-License-Identifier: MIT
// This host model follows the programmed addresses, not a software
// completion counter. A parked submission never calls the consumer.
const PRIVATE_USERD: u64 = 0x1_fec4_0000;
const PRIVATE_PUSH: u64 = 0x1_fe21_a000;
const PRIVATE_END: u32 = 0x0040_2030;
const PRIVATE_POINTERS: u64 = 0x00402030_00402030;
const PRIVATE_SIGNAL: u64 = PRIVATE_PUSH + 4096;

fn post_private(io: &mut MockPramin, userd: u64) -> Result<(), i32> {
    assert_eq!(io.sched_disabled, 0x7f);
    assert_eq!(io.runlist_status, 2);
    assert_eq!(io.plain_regs[&0x200], 0x400071e1);
    assert_eq!(io.plain_regs[&0x104414] & 1, 0);
    assert_eq!(io.plain_regs[&0x104494] & 1, 0);
    assert_eq!(userd, PRIVATE_USERD);
    assert_eq!(io.read64(userd + 0x88), 0);
    assert_eq!(io.read64(PRIVATE_SIGNAL), 0);
    io.vram.insert(userd + 0x8c, 1);
    Ok(())
}

fn execute_private(io: &mut MockPramin, mask: u32) {
    if mask == 0x7f {
        return;
    }
    assert_eq!(mask, 0x7e);
    assert_eq!(io.plain_regs[&0x200], 0x400071e1);
    assert_eq!(io.runlist_status, 2);
    assert_eq!(io.read64(PRIVATE_USERD + 0x88), 1 << 32);
    let list = u64::from(io.plain_regs[&0x2280]) << 12;
    let instance = (io.read64(list + 8) >> 32) << 12;
    assert_eq!(instance, 0x1_fe21_c000);
    let root = io.read64(instance + 0x200) & !0xfff;
    assert_eq!(root, 0x1_fe22_9000);
    let resolve = |va: u64, ro: bool| {
        let (_, pt) = LiveEngine::walk_v2_pte4k_with_slot_using(root, va, |p| Ok(io.read64(p)))
            .unwrap()
            .unwrap();
        let entry = io.read64(pt + 8 * ((va >> 12) & 0x1ff));
        let pa = (entry >> 8) << 12;
        assert_eq!(entry, default_space_vram_pte(pa, 0, ro, false));
        pa
    };
    let ring = resolve(io.read64(instance + 0x48) & 0xff_ffff_ffff, false);
    let gp = io.read64(ring);
    // libcuda 580.178.04 at 0x433f20. 48 bytes and USER/SUBROUTINE.
    assert_eq!(gp, 0x0000_3202_0040_2000);
    let push = resolve(gp & 0xff_ffff_ffff, true);
    assert_eq!(push, PRIVATE_PUSH);
    let token = io.vram[&(push + 40)];
    assert_ne!(token, 0);
    // Unicorn replay of uvm_hal_maxwell_host_semaphore_release
    // with the GP104 WFI and MEMBAR_SYS bindings.
    for (i, w) in [
        0x2001001e, 0, 0x2004000a, 0, 0, 0, 0x28000000, 0x20040004, 2, 0x403000, token, 0x01100002,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(io.vram.get(&(push + i as u64 * 4)).copied().unwrap_or(0), w);
    }
    let signal = resolve(io.read64(push + 32).rotate_left(32), false);
    assert_eq!(signal, PRIVATE_SIGNAL);
    assert_eq!(io.read64(signal), 0);
    io.vram.insert(signal, token);
    io.write64(PRIVATE_USERD + 0x40, PRIVATE_POINTERS);
    io.vram.insert(PRIVATE_USERD + 0x88, 1);
}

#[test]
fn gp104_resident_private_execute_and_drain() {
    let (mut m, b, floor, saved) = private_fixture();
    let old = m.engine.vram_cursor;
    let mut probe = PrivateProbe::new();
    probe.execute = true;
    m.mock.with(|io| {
        io.plain_regs.extend([
            (0x104414, 0xb),
            (0x104494, 0xf),
            (0x4010c, 0x1000000),
            (0x4210c, 0x123),
        ]);
        io.private_put = Some(post_private);
        io.private_schedule = Some(execute_private);
    });
    let mut drained = false;
    let result = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |_, point| {
        if point == gp104_private::Boundary::Withdrawn {
            m.mock.with(|io| {
                assert_eq!(io.sched_disabled, 0x7f);
                assert_eq!(io.runlist_status, 0);
                assert_eq!(io.plain_regs[&0x200], 0x40007121);
                assert_eq!(io.plain_regs[&0x104414], 0xb);
                assert_eq!(io.plain_regs[&0x104494], 0xf);
                let writes: Vec<_> = io
                    .reg_writes
                    .iter()
                    .copied()
                    .filter(|(r, _)| {
                        matches!(
                            r,
                            0x200
                                | 0x104414
                                | 0x104494
                                | 0x2630
                                | 0x40108
                                | 0x4010c
                                | 0x40148
                                | 0x42108
                                | 0x4210c
                                | 0x42148
                        )
                    })
                    .collect();
                assert_eq!(
                    writes,
                    [
                        (0x200, 0x40007161),
                        (0x104414, 0xa),
                        (0x200, 0x400071e1),
                        (0x104494, 0xe),
                        (0x2630, 0x7e),
                        (0x2630, 0x7f),
                        (0x104494, 0xf),
                        (0x200, 0x40007161),
                        (0x104414, 0xb),
                        (0x200, 0x40007121),
                    ]
                );
                assert_eq!(io.plain_regs[&0x800000], 0);
                assert_ne!(io.read64(PRIVATE_SIGNAL), 0);
                assert_eq!(io.read64(PRIVATE_USERD + 0x88), 0x1_0000_0001);
            });
            drained = true;
        }
        Ok(())
    });
    assert!(
        result.is_ok(),
        "{result:?} step {:?} cursor {:x}",
        probe.step,
        m.engine.vram_cursor
    );
    assert!(drained);
    let samples = private_samples(&probe);
    assert_eq!(samples.len(), 49);
    assert_eq!(
        &samples[33..],
        &[
            0x40007121, 0x400071e1, 0x1000000, 0x123, 0, 0, 0x1000000, 0x123, 0, 0, 0x40007121,
            0x40007121, 0, 0, 0, 0
        ]
    );
    assert_eq!(samples[19], 1);
    assert!(samples[20] < 50_000_000);
    let words = userd_notes(&probe);
    assert_eq!(&words[21..23], &[0, 0]);
    assert_eq!(words[35], 1);
    for chunk in words[23..35]
        .chunks_exact(4)
        .chain(words[36..].chunks_exact(4))
    {
        assert_eq!(chunk, &[1, 1, PRIVATE_END, PRIVATE_END]);
    }
    let proof = probe.execution.unwrap();
    let token = proof[5];
    assert_ne!(token, 0);
    let retired = retirement_notes(&probe);
    assert_eq!(&retired[..7], &[token, 4, token, token, 1, 4, token]);
    for row in retired[7..].chunks_exact(4) {
        assert_eq!(row, &[1, 1, PRIVATE_END, PRIVATE_END]);
    }
    assert_eq!(
        proof,
        [0x1fe21a, 0x1fe21b, 0, 0, 0, token, 1, 0x7e, 1, token, 0x7f, token]
    );
    assert_eq!(m.engine.vram_cursor, old);
    m.mock.with(|io| {
        assert!(io.private_put.is_none());
        assert_eq!(io.read64(PRIVATE_USERD + 0x88), 0);
        assert!(io
            .vram
            .range(PRIVATE_PUSH..b.globals[2].1.start)
            .all(|(_, &w)| w == 0));
    });
}

#[test]
fn gp104_resident_private_execute_needs_both_witnesses_and_resuspension() {
    type Effect = fn(&mut MockPramin, u32);
    let faults: [(Effect, u32, i32); 7] = [
        // The channel advanced but never executed the release.
        (
            |io, mask| {
                if mask == 0x7e {
                    io.vram.insert(PRIVATE_USERD + 0x88, 1);
                }
            },
            48,
            -110,
        ),
        // A matching memory word alone cannot prove channel consumption.
        (
            |io, mask| {
                if mask == 0x7e {
                    io.vram
                        .insert(PRIVATE_SIGNAL, io.vram[&(PRIVATE_PUSH + 40)]);
                }
            },
            48,
            -110,
        ),
        (
            |io, mask| {
                if mask == 0x7e {
                    execute_private(io, mask);
                    io.vram.insert(PRIVATE_SIGNAL, 2);
                }
            },
            48,
            -116,
        ),
        (
            |io, mask| {
                if mask == 0x7e {
                    io.plain_regs.insert(0x2100, 1);
                }
            },
            47,
            -116,
        ),
        (
            |io, mask| {
                if mask == 0x7e {
                    io.sched_disabled = 0x7c;
                }
            },
            47,
            -116,
        ),
        (
            |io, mask| {
                if mask == 0x7e {
                    execute_private(io, mask)
                } else {
                    io.vram.insert(PRIVATE_SIGNAL, 0);
                }
            },
            49,
            -116,
        ),
        (
            |io, mask| {
                if mask == 0x7e {
                    execute_private(io, mask)
                } else {
                    io.sched_disabled = 0x7e;
                }
            },
            49,
            -116,
        ),
    ];
    for (index, (effect, step, rc)) in faults.into_iter().enumerate() {
        let (mut m, b, floor, saved) = private_fixture();
        let mut p = PrivateProbe::new();
        p.execute = true;
        m.mock.with(|io| {
            io.private_put = Some(post_private);
            io.private_schedule = Some(effect);
        });
        let err = private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
            assert!(!matches!(
                point,
                gp104_private::Boundary::Withdrawn | gp104_private::Boundary::Cleared
            ));
            Ok(())
        })
        .unwrap_err();
        assert_eq!((p.step as u32, err), (step, rc), "case {index}");
        assert!(p.execution.is_none());
        let mut notes = Vec::new();
        p.report(|code, value| notes.push((code, value)));
        assert_eq!(notes[0], (0x643, step));
        assert_eq!(notes[1].0, 0x660);
        assert_eq!(notes[4].0, 0x663);
        assert_eq!(m.engine.vram_cursor, PRIVATE_PUSH);
        m.mock.with(|io| {
            assert_eq!(io.sched_disabled, if index == 6 { 0x7e } else { 0x7f });
            assert_eq!(io.runlist_writes.len(), 2);
            assert_ne!(io.plain_regs[&0x800000], 0);
            assert_ne!(io.read64(PRIVATE_PUSH), 0);
        });
    }
}

#[test]
fn gp104_resident_private_execute_requires_fresh_parked_put() {
    for fail in 0..3 {
        let (mut m, b, floor, saved) = private_fixture();
        let mut p = PrivateProbe::new();
        p.execute = true;
        m.mock.with(|io| {
            io.private_schedule = Some(|_, _| panic!("premature scheduling"));
            io.private_put = match fail {
                0 => None,
                1 => Some(|_, _| Ok(())),
                _ => Some(|io, addr| {
                    post_private(io, addr)?;
                    io.vram
                        .insert(PRIVATE_SIGNAL, io.vram[&(PRIVATE_PUSH + 40)]);
                    Ok(())
                }),
            };
        });
        let err =
            private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, _| Ok(())).unwrap_err();
        assert_eq!(
            (p.step as u32, err),
            (46, if fail == 0 { -13 } else { -116 })
        );
        assert_eq!(m.engine.vram_cursor, PRIVATE_PUSH);
    }
}

#[test]
fn gp104_resident_private_execute_late_fault_pins_all_pages() {
    for fault in 0..5 {
        let (mut m, b, floor, saved) = private_fixture();
        let mut p = PrivateProbe::new();
        p.execute = true;
        m.mock.with(|io| {
            io.private_put = Some(post_private);
            io.private_schedule = Some(execute_private);
        });
        let err = private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
            if point == gp104_private::Boundary::Withdrawn {
                if fault == 0 {
                    return Err(-5);
                }
                m.mock.with(|io| {
                    let addr = match fault {
                        1 => PRIVATE_SIGNAL,
                        2 => PRIVATE_SIGNAL + 4,
                        3 => PRIVATE_PUSH + 16,
                        _ => PRIVATE_USERD + 0x88,
                    };
                    io.vram.insert(addr, 2);
                });
            }
            assert!(point != gp104_private::Boundary::Cleared);
            Ok(())
        })
        .unwrap_err();
        assert_eq!(
            (p.step as u32, err),
            if fault == 0 { (34, -5) } else { (50, -116) }
        );
        assert_eq!(m.engine.vram_cursor, PRIVATE_PUSH);
        assert!(m.engine.check_gp104_control(m.engine.pci).is_err());
    }
}

fn private_samples(p: &PrivateProbe) -> Vec<u32> {
    let mut samples = Vec::new();
    p.report_fifo(|k, v| {
        if k >= 0x6a1 {
            return;
        }
        if k < 0x691 || samples.len() >= 33 {
            assert_eq!(usize::from(k), 0x670 + samples.len());
        }
        samples.push(v);
    });
    samples
}

#[test]
fn gp104_resident_private_execute_checks_inherited_bar_before_binding() {
    for (reg, word, rc) in [
        (0x88014, 0xc000000c, -116),
        (0x88018, 1, -116),
        (0x88014, u32::MAX, -5),
        (0x88018, 0xbad00001, -5),
    ] {
        let (mut m, b, floor, saved) = private_fixture();
        let mut p = PrivateProbe::new();
        p.execute = true;
        let old = m.engine.vram_cursor;
        m.mock.with(|io| {
            io.plain_regs.insert(reg, word);
            io.private_put = Some(|_, _| panic!("GP_PUT before FIFO admission"));
            io.private_schedule = Some(|_, _| panic!("schedule before FIFO admission"));
        });
        let err =
            private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, _| Ok(())).unwrap_err();
        assert_eq!((p.step as u32, err), (52, rc));
        assert_eq!(m.engine.vram_cursor, old);
        let sample = private_samples(&p);
        assert_eq!(sample.len(), if rc == -116 { 4 } else { 0 });
        if rc == -116 {
            assert_eq!(sample[usize::from(reg == 0x88018)], word);
        }
        m.mock.with(|io| {
            assert!(io.ccsr_writes.is_empty() && io.runlist_writes.is_empty());
            assert_eq!(io.sched_disabled, 0x7f);
        });
    }
}

#[test]
fn gp104_resident_private_execute_timeout_keeps_three_distinct_snapshots() {
    // R32XKXM6 had PUT=1, GET=0 and no release. Lane and interrupt
    // values below are synthetic and must not act as completion evidence.
    let (mut m, b, floor, saved) = private_fixture();
    let mut p = PrivateProbe::new();
    p.execute = true;
    m.mock.with(|io| {
        io.private_put = Some(post_private);

        io.private_schedule = Some(|io, mask| {
            let active = mask == 0x7e;
            io.plain_regs.extend([
                (0x800004, if active { 0x12000001 } else { 1 }),
                (0x3080, if active { 0x2000 } else { 0 }),
                (0x3084, if active { 0xa000 } else { 0 }),
                (0x2640, if active { 0x8000c000 } else { 0 }),
                (0x40048, 0x400000),
                (0x42148, 0x100),
            ]);
        });
    });
    let err = private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
        assert!(!matches!(
            point,
            gp104_private::Boundary::Withdrawn | gp104_private::Boundary::Cleared
        ));
        Ok(())
    })
    .unwrap_err();
    assert_eq!((p.step as u32, err), (48, -110));
    assert!(p.execution.is_none());
    let samples = private_samples(&p);
    assert_eq!(samples.len(), 41);
    assert_eq!(&samples[..4], &[0xb000000c, 0, 0x7f, 0x10000200]);
    assert_eq!(&samples[4..9], &[0x11000001, 0, 0, 0, 2]);
    assert_eq!(
        &samples[9..14],
        &[0x12000001, 0x2000, 0xa000, 0x8000c000, 2]
    );
    assert_eq!(&samples[14..19], &[1, 0, 0, 0, 2]);
    assert!((1..=50_000).contains(&samples[19]));
    assert!(samples[19] == 50_000 || samples[20] >= 50_000_000);
    assert_eq!(
        &samples[21..33],
        &[0, 0, 0, 0, 0, 0, 0x400000, 0, 0, 0, 0, 0x100]
    );
    let mut notes = Vec::new();
    p.report(|k, v| notes.push((k, v)));
    assert_eq!(
        &notes[..4],
        &[(0x643, 48), (0x660, 0), (0x661, 1), (0x662, 0)]
    );
    // No token, so no complete parked comparison. Only the active
    // window follows the 94 existing observations.
    assert_eq!(notes.len(), 114);
    assert_eq!(notes[94], (0x700, userd_notes(&p)[1]));
    assert_eq!(internal_notes(&p).len(), 20);
    assert_eq!(
        &userd_notes(&p)[10..16],
        &[u32::MAX, u32::MAX, 0, u32::MAX, u32::MAX, 0]
    );
    m.mock.with(|io| {
        assert_eq!(io.sched_disabled, 0x7f);
        assert_ne!(io.plain_regs[&0x800000], 0);
        assert_eq!(io.runlist_status, 2);
        assert_eq!(io.read64(PRIVATE_USERD + 0x88), 1 << 32);
    });
}

#[test]
fn gp104_resident_private_execute_failed_sample_never_allows_release() {
    for (fault, step, count) in [(0, 53, 5), (1, 48, 13), (2, 49, 20), (3, 48, 20)] {
        let (mut m, b, floor, saved) = private_fixture();
        let mut p = PrivateProbe::new();
        p.execute = true;
        m.mock.with(|io| {
            io.private_put = Some(post_private);
            if fault == 0 {
                io.plain_regs.insert(0x42108, u32::MAX);
            }
            io.private_schedule = Some(match fault {
                0 => |_, _| panic!("missing preflight snapshot"),
                1 => |io, mask| {
                    if mask == 0x7e {
                        io.plain_regs.insert(0x3084, 0xbad00000);
                    }
                },
                2 => |io, mask| {
                    execute_private(io, mask);
                    if mask == 0x7f {
                        io.plain_regs.insert(0x40148, u32::MAX);
                    }
                },
                _ => |io, mask| {
                    if mask == 0x7f {
                        io.plain_regs.insert(0x42148, u32::MAX);
                    }
                },
            });
        });
        let err =
            private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, _| Ok(())).unwrap_err();
        assert_eq!(
            (p.step as u32, err),
            (step, if fault == 3 { -110 } else { -5 })
        );
        assert_eq!(private_samples(&p).len(), count);
        assert!(p.execution.is_none());
        m.mock.with(|io| {
            assert_eq!(io.sched_disabled, 0x7f);
            assert_eq!(io.private_put.is_some(), fault == 0);
            assert_eq!(
                io.plain_regs.get(&0x800000).copied().unwrap_or(0) == 0,
                fault == 0
            );
        });
    }
}

#[test]
fn gp104_resident_private_execute_raw_irq_is_terminal_even_if_masked() {
    for case in 0..6 {
        let (mut m, b, floor, saved) = private_fixture();
        let mut p = PrivateProbe::new();
        p.execute = true;
        m.mock.with(|io| {
            io.private_put = Some(post_private);
            io.private_schedule = Some(match case {
                5 => |io, mask| {
                    if mask == 0x7e {
                        io.plain_regs.extend([(0x2100, 1), (0x40108, 0x01000000)]);
                    }
                },
                // b5GC5mjE. CCSR live, PBDMA0 current, GP_GET stalled.
                0 => |io, mask| {
                    if mask == 0x7e {
                        io.plain_regs.extend([
                            (0x800004, 0x15000003),
                            (0x3080, 0x10003000),
                            (0x40048, 0x400000),
                            (0x40108, 0x01000000),
                        ]);
                    }
                },
                1 => |io, mask| {
                    execute_private(io, mask);
                    io.plain_regs
                        .insert(0x40108, if mask == 0x7e { 0x01000000 } else { 0 });
                },
                2 => |io, mask| {
                    execute_private(io, mask);
                    if mask == 0x7f {
                        io.plain_regs.insert(0x42108, 1);
                    }
                },
                3 => |io, mask| {
                    execute_private(io, mask);
                    if mask == 0x7f {
                        io.plain_regs.insert(0x4210c, 0x01000000);
                    }
                },
                _ => |io, mask| {
                    execute_private(io, mask);
                    if mask == 0x7f {
                        io.plain_regs.insert(0x40148, 1);
                    }
                },
            });
        });
        let err = private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
            assert!(!matches!(
                point,
                gp104_private::Boundary::Withdrawn | gp104_private::Boundary::Cleared
            ));
            Ok(())
        })
        .unwrap_err();
        assert_eq!((p.step as u32, err), (55, -116), "case {case}");
        assert!(p.execution.is_none());
        let samples = private_samples(&p);
        if case == 5 {
            assert_eq!(samples.len(), 17);
            assert_eq!(samples[13], 0x01000000);
            m.mock.with(|io| assert_eq!(io.sched_disabled, 0x7f));
            continue;
        }
        assert_eq!(samples.len(), 41);
        assert_eq!(samples[37], if case <= 1 { 0x01000000 } else { 0 });
        if case == 0 {
            assert_eq!(samples[28], 0x01000000);
            let mut notes = Vec::new();
            p.report(|k, v| notes.push((k, v)));
            assert_eq!(
                &notes[..4],
                &[(0x643, 55), (0x660, 0), (0x661, 1), (0x662, 0)]
            );
        }
        m.mock.with(|io| {
            assert_eq!(io.sched_disabled, 0x7f);
            assert_eq!(io.runlist_status, 2);
            assert_eq!(io.plain_regs[&0x200], 0x400071e1);
            assert_ne!(io.read64(PRIVATE_PUSH), 0);
        });
    }
}

#[test]
fn gp104_resident_private_execute_incomplete_stop_cannot_release() {
    for (case, step, rc) in [
        (0, 53, -16),
        (1, 54, -116),
        (2, 56, -16),
        (3, 56, -16),
        (4, 57, -116),
        (5, 57, -116),
        (6, 58, -116),
        (7, 58, -16),
        (8, 53, -116),
        (9, 54, -116),
        (10, 57, -16),
    ] {
        let (mut m, b, floor, saved) = private_fixture();
        let mut p = PrivateProbe::new();
        p.execute = true;
        m.mock.with(|io| {
            io.private_put = Some(post_private);
            io.private_schedule = Some(execute_private);
            match case {
                9 => {
                    io.private_power = Some(|io, reg, val| {
                        if reg == 0x200 && val == 0x400071e1 {
                            io.plain_regs.insert(0x104414, 1);
                        }
                    })
                }
                10 => {
                    io.private_power = Some(|io, reg, val| {
                        if reg == 0x200 && val == 0x40007161 && io.private_put.is_none() {
                            io.plain_regs.insert(0x2678, 0x2000);
                        }
                    })
                }
                0 => {
                    io.plain_regs.insert(0x2678, 0x2000);
                }
                1 => {
                    io.private_power = Some(|io, reg, _| {
                        if reg == 0x104494 {
                            io.plain_regs.insert(reg, 1);
                        }
                    })
                }
                2 => {
                    io.private_schedule = Some(|io, mask| {
                        execute_private(io, mask);
                        if mask == 0x7f {
                            io.plain_regs.insert(0x2678, 0x80000000);
                        }
                    })
                }
                3 => {
                    io.private_schedule = Some(|io, mask| {
                        execute_private(io, mask);
                        if mask == 0x7f {
                            io.plain_regs.insert(0x2680, 0x2000);
                        }
                    })
                }
                4 => {
                    io.private_schedule = Some(|io, mask| {
                        execute_private(io, mask);
                        if mask == 0x7f {
                            io.plain_regs.insert(0x104494, 2);
                        }
                    })
                }
                5 => {
                    io.private_power = Some(|io, reg, val| {
                        if reg == 0x200 && val == 0x40007121 {
                            io.plain_regs.insert(reg, 0x40007161);
                        }
                    })
                }
                6 => {
                    io.private_power = Some(|io, reg, val| {
                        if reg == 0x200 && val == 0x40007121 {
                            io.plain_regs.insert(0x40108, 0x01000000);
                        }
                    })
                }
                7 => {
                    io.private_power = Some(|io, reg, val| {
                        if reg == 0x200 && val == 0x40007121 {
                            io.plain_regs.insert(0x2680, 0x80000000);
                        }
                    })
                }
                _ => {
                    io.plain_regs.insert(0x40108, 0x01000000);
                }
            }
        });
        let err = private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
            assert!(!matches!(
                point,
                gp104_private::Boundary::Withdrawn | gp104_private::Boundary::Cleared
            ));
            Ok(())
        })
        .unwrap_err();
        assert_eq!((p.step as u32, err), (step, rc), "case {case}");
        if case == 2 || case == 3 {
            assert_eq!(
                &private_samples(&p)[41..],
                if case == 2 {
                    &[0x80000000, 0]
                } else {
                    &[0, 0x2000]
                }
            );
        }
        if case == 6 {
            assert_eq!(private_samples(&p)[45], 0x01000000);
        }
        assert_eq!(m.engine.vram_cursor, PRIVATE_PUSH);
        m.mock.with(|io| {
            assert_eq!(io.sched_disabled, 0x7f);
            assert_ne!(io.read64(PRIVATE_PUSH), 0);
            if case == 10 {
                assert_eq!(io.plain_regs[&0x200], 0x40007161);
            }
            if step <= 54 {
                assert!(io.private_put.is_some());
            }
        });
    }
}

fn userd_notes(probe: &PrivateProbe) -> Vec<u32> {
    let mut notes = Vec::new();
    probe.report_fifo(|key, value| {
        if (0x6a1..=0x6d0).contains(&key) {
            assert_eq!(usize::from(key), 0x6a1 + notes.len());
            notes.push(value);
        }
    });
    notes
}

#[test]
fn gp104_resident_private_execute_userd_signal_without_get_stays_parked() {
    // 4LfXfAwk: the final release was visible but GP_GET never advanced.
    // The BAR1 values here are synthetic, absent from the archived run.
    let (mut m, b, floor, saved) = private_fixture();
    let mut p = PrivateProbe::new();
    p.execute = true;
    m.mock.with(|io| {
        io.private_put = Some(post_private);
        io.private_schedule = Some(|io, mask| {
            if mask == 0x7e {
                io.vram
                    .insert(PRIVATE_SIGNAL, io.vram[&(PRIVATE_PUSH + 40)]);
            }
        });
    });
    let err = private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
        assert!(!matches!(
            point,
            gp104_private::Boundary::Withdrawn | gp104_private::Boundary::Cleared
        ));
        Ok(())
    })
    .unwrap_err();
    assert_eq!((p.step as u32, err), (48, -110));
    assert!(p.execution.is_none());
    let a = userd_notes(&p);
    let polls = private_samples(&p)[19];
    assert_eq!(a[0], polls.ilog2() + 1);
    assert_eq!(a[1], 1 << polls.ilog2());
    assert!(a[2] <= a[5]);
    assert_eq!(&a[3..5], &[u32::MAX; 2]);
    assert_eq!(&a[6..10], &[0, 0, 0, 0]);
    m.mock.with(|io| {
        assert_eq!(io.sched_disabled, 0x7f);
        assert_eq!(io.runlist_status, 2);
        assert_eq!(io.plain_regs[&0x200], 0x400071e1);
    });
}

#[test]
fn gp104_resident_private_execute_userd_crossing_requires_next_triplet() {
    for late in [false, true] {
        let (mut m, b, floor, saved) = private_fixture();
        let mut p = PrivateProbe::new();
        p.execute = true;
        m.mock.with(|io| {
            io.private_put = Some(post_private);
            io.private_schedule = Some(|io, mask| {
                if mask == 0x7e {
                    io.write64(PRIVATE_USERD + 0x40, PRIVATE_POINTERS);
                    io.vram
                        .insert(PRIVATE_SIGNAL, io.vram[&(PRIVATE_PUSH + 40)]);
                }
            });
            io.private_get = Some(if late {
                |io, addr| {
                    io.private_get = None;
                    io.vram.insert(addr + 0x88, 1);
                    Ok(0)
                }
            } else {
                |io, addr| {
                    io.private_get = None;
                    io.vram.insert(addr + 0x88, 1);
                    Ok(1)
                }
            });
        });
        private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, _| Ok(())).unwrap();
        let a = userd_notes(&p);
        assert_eq!(&a[..2], &[2, 2]);
        assert_eq!(private_samples(&p)[19], 2);
        assert!(a[2] <= a[3] && a[2] <= a[4]);
        assert!(a[3].max(a[4]) <= a[5] && a[5] < 50_000_000);
        assert_eq!(&a[6..10], &[1, 1, 1, 1]);
        assert!(p.execution.is_some());
    }
}

#[test]
fn gp104_resident_private_execute_userd_disagreement_or_failure_never_retires() {
    for fault in 0..4 {
        let (mut m, b, floor, saved) = private_fixture();
        let mut p = PrivateProbe::new();
        p.execute = true;
        m.mock.with(|io| {
            io.private_put = Some(post_private);
            io.private_schedule = Some(if fault == 0 {
                |_, _| {}
            } else {
                execute_private
            });
            io.private_get = Some(match fault {
                0 => |_, _| Ok(1),
                1 => |_, _| Ok(0),
                2 => |_, _| Err(-5),
                _ => |io, addr| {
                    io.vram.insert(addr + 0x88, 0);
                    Ok(1)
                },
            });
        });
        let err = private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
            assert!(!matches!(
                point,
                gp104_private::Boundary::Withdrawn | gp104_private::Boundary::Cleared
            ));
            Ok(())
        })
        .unwrap_err();
        assert_eq!(
            (p.step as u32, err),
            (
                48,
                match fault {
                    0 => -110,
                    2 => -5,
                    _ => -116,
                }
            )
        );
        let a = userd_notes(&p);
        match fault {
            0 => {
                assert_eq!(&a[6..10], &[0, 1, 0, 0]);
                assert_eq!(a[12], a[0]);
                assert!(a[12] >= 1 && a[13] <= a[5]);
                assert_eq!(a[14], u32::MAX);
            }
            1 => assert_eq!(&a[6..10], &[1, 0, 1, 0]),
            2 => assert!(a.is_empty()),
            _ => assert_eq!(&a[6..10], &[1, 1, 0, 0]),
        }
        assert!(p.execution.is_none());
        m.mock.with(|io| {
            assert_eq!(io.sched_disabled, 0x7f);
            assert_eq!(io.runlist_status, 2);
            assert_ne!(io.plain_regs[&0x800000], 0);
        });
    }
}

#[test]
fn gp104_resident_private_execute_visibility_then_ordinary_pair_then_drain() {
    // Replay e8YE8Lzw's first 0/1/0 with its token present. Synthetic
    // continuation: 0/1/1 at poll 2, both GP pointers at 1 on poll 3
    // but Get != Put until poll 8. Polls 5..7 must not retire the slot.
    let (mut m, b, floor, saved) = private_fixture();
    let mut p = PrivateProbe::new();
    p.execute = true;
    m.mock.with(|io| {
        io.private_put = Some(post_private);
        io.private_schedule = Some(|io, mask| {
            execute_private(io, mask);
            if mask == 0x7e {
                io.vram.insert(PRIVATE_USERD + 0x88, 0);
                io.win = 0xa000_0000;
            }
        });
        io.private_get = Some(|io, addr| {
            match io.private_get_reads {
                1 => assert_eq!(io.read64(addr + 0x88), 1 << 32),
                2 => {
                    io.vram.insert(addr + 0x88, 1);
                }
                3 | 4 => {
                    io.vram.insert(addr + 0x40, 4);
                }
                5 => {
                    io.vram.insert(addr + 0x40, PRIVATE_END);
                }
                // Restoring Put inside the previous bracket is a transition.
                6 => assert_eq!(io.read64(addr + 0x40), PRIVATE_POINTERS),
                _ => panic!("unexpected comparison"),
            }
            Ok(1)
        });
    });
    let mut drained = false;
    private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
        if point == gp104_private::Boundary::Withdrawn {
            m.mock.with(|io| {
                assert_eq!(io.sched_disabled, 0x7f);
                assert_eq!(io.runlist_status, 0);
                assert_eq!(io.plain_regs[&0x800000], 0);
                assert_eq!(io.plain_regs[&0x200], 0x40007121);
                assert_eq!(io.win, 0xa000_0000);
                assert_eq!(
                    io.read64(PRIVATE_SIGNAL) as u32,
                    io.vram[&(PRIVATE_PUSH + 40)]
                );
            });
            drained = true;
        }
        Ok(())
    })
    .unwrap();
    let a = userd_notes(&p);
    assert!(drained && p.execution.is_some());
    assert_eq!(&a[..2], &[6, 16]);
    assert_eq!(&a[6..13], &[1, 1, 1, 1, PRIVATE_END, PRIVATE_END, 1]);
    assert!(a[2] <= a[4] && a[4] <= a[13] && a[13] <= a[3] && a[3] <= a[14] && a[14] <= a[5]);
    assert_eq!(&a[15..21], &[2, 0xa000_0000, 0xa000_0000, 0, 0, 0]);
}

#[test]
fn gp104_resident_private_execute_bar1_pending_or_regression_pins_claim() {
    for case in 0..6 {
        let (mut m, b, floor, saved) = private_fixture();
        let mut p = PrivateProbe::new();
        p.execute = true;
        m.mock.with(|io| {
            io.private_put = Some(post_private);
            io.private_schedule = Some(execute_private);
            io.private_get = Some(match case {
                0 => |io, addr| {
                    io.vram.insert(addr + 0x44, 4);
                    Ok(1)
                },
                1 => |io, addr| {
                    io.vram.insert(addr + 0x40, u32::MAX);
                    Ok(1)
                },
                2 => |io, addr| {
                    io.vram.insert(addr + 0x44, u32::MAX);
                    Ok(1)
                },
                3 => |io, _| {
                    io.private_get = Some(|_, _| Ok(0));
                    Ok(1)
                },
                4 => |_, _| Ok(1),
                _ => |io, _| {
                    io.private_get = Some(|_, _| Err(-5));
                    Ok(1)
                },
            });
            if case >= 3 {
                io.private_schedule = Some(|io, mask| {
                    execute_private(io, mask);
                    if mask == 0x7e {
                        // This fixture deliberately omits the end-of-packet pair.
                        io.write64(PRIVATE_USERD + 0x40, 0);
                        io.vram.insert(PRIVATE_USERD + 0x88, 0);
                    }
                });
            }
        });
        let err = private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
            assert!(!matches!(
                point,
                gp104_private::Boundary::Withdrawn | gp104_private::Boundary::Cleared
            ));
            Ok(())
        })
        .unwrap_err();
        assert_eq!(
            err,
            match case {
                0 | 4 => -110,
                5 => -5,
                _ => -116,
            }
        );
        assert_eq!(p.step as u32, 48);
        assert!(p.execution.is_none());
        let a = userd_notes(&p);
        match case {
            0 => {
                assert_eq!(&a[10..13], &[4, PRIVATE_END, 0]);
                assert_eq!(a[15], a[0]);
            }
            1 | 2 => assert!(a.is_empty()),
            3 => assert_eq!(&a[6..13], &[0, 0, 0, 0, u32::MAX, u32::MAX, 1]),
            _ => {
                assert_eq!(&a[6..10], &[0, 1, 0, 0]);
                assert_eq!(a[12], a[0]);
                assert_eq!(a[14], u32::MAX);
                assert!(a[2] <= a[4] && a[4] <= a[13]);
            }
        }
        m.mock.with(|io| {
            assert_eq!(io.sched_disabled, 0x7f);
            assert_eq!(io.runlist_status, 2);
            assert_eq!(io.plain_regs[&0x200], 0x400071e1);
            assert_ne!(io.plain_regs[&0x800000], 0);
        });
    }
}

include!("visibility_tests.rs");
include!("private_tlb_tests.rs");

include!("userd_quad_tests.rs");
include!("pbdma_tests.rs");
