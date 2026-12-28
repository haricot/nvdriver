// SPDX-License-Identifier: MIT
// LqX7H92g supplies the last active and parked register values. Their
// occurrence at polls 4 and 8, eviction and writeback are synthetic.
const RESIDENT_INSTANCE: u64 = PRIVATE_PUSH + 8192;
const RESIDENT_FINISHED: [u32; 3] = [1, PRIVATE_END, PRIVATE_END];

fn resident_schedule(io: &mut MockPramin, mask: u32) {
    split_userd_backing(io, mask);
    if mask == 0x7e {
        io.plain_regs.extend([
            (0x800004, 3),
            (0x3080, 0x10003000),
            (0x40120, 0x2000),
            (0x3084, 0x08040480),
            (0x42120, 0),
            (0x40014, 1),
            (0x40018, PRIVATE_END),
            (0x4005c, PRIVATE_END),
            (0x42014, 0x00200000),
            (0x42018, 0x00400000),
            (0x4205c, 0x01803100),
            (0x40048, 0x00400000),
        ]);
    }
}

fn resident_evict(io: &mut MockPramin, reg: u64, value: u32) {
    consume_list(io, reg, value);
    if (reg, value) == (0x2274, 0) {
        assert_eq!(io.private_suspended_reads, 1);
        assert!(io.reg_writes.contains(&(0x2634, 0x01000000)));
        assert_eq!(io.plain_regs[&0x800000], 0x801fe21c);
        assert_eq!(io.plain_regs[&0x800004], 0x11000000);
        io.plain_regs.insert(0x3080, 0);
    }
}

fn resident_save(io: &mut MockPramin) {
    for (offset, value) in [0x14, 0x18, 0x5c].into_iter().zip(RESIDENT_FINISHED) {
        io.vram.insert(RESIDENT_INSTANCE + offset, value);
    }
}

fn resident_evict_saved(io: &mut MockPramin, reg: u64, value: u32) {
    resident_evict(io, reg, value);
    if (reg, value) == (0x2274, 0) {
        resident_save(io);
    }
}

fn resident_writeback(io: &mut MockPramin) {
    io.vram.insert(PRIVATE_USERD + 0x88, 1);
    io.write64(PRIVATE_USERD + 0x40, PRIVATE_POINTERS);
}

fn resident_cycle(
    tick: u64,
    configure: impl FnOnce(&mut MockPramin),
    drain: impl Fn(&mut MockPramin) -> Result<(), i32>,
    failure: Option<(u32, i32)>,
) -> PrivateProbe {
    let (mut m, b, floor, saved) = private_fixture();
    let old = m.engine.vram_cursor;
    let mut p = PrivateProbe::new();
    p.execute = true;
    p.resident_end = true;
    m.mock.with(|io| {
        io.private_put = Some(post_private);
        io.private_schedule = Some(resident_schedule);
        io.private_get = Some(|_, _| Ok(1));
        io.private_bar1_pair = Some([PRIVATE_END; 2]);
        io.private_suspended = Some(|_, _| Ok(RESIDENT_FINISHED));
        io.pfifo_effect = Some(resident_evict);
        configure(io);
    });
    let (mut withdrawn, mut cleared) = (false, false);
    let result = crate::clock::with_monotonic_step(tick, || {
        private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
            if point == gp104_private::Boundary::Withdrawn {
                assert!(!withdrawn && !cleared);
                withdrawn = true;
                return m.mock.with(|io| {
                    assert_eq!((io.sched_disabled, io.runlist_status), (0x7f, 0));
                    assert_eq!(io.plain_regs[&0x800000], 0);
                    assert_eq!(io.plain_regs[&0x200], 0x40007121);
                    assert_ne!(io.read64(PRIVATE_SIGNAL), 0);
                    assert_eq!(io.read64(PRIVATE_USERD + 0x88), 1 << 32);
                    drain(io)
                });
            }
            if point == gp104_private::Boundary::Cleared {
                assert!(withdrawn && !cleared);
                cleared = true;
            }
            Ok(())
        })
    });
    assert_eq!(
        result.err().map(|rc| (p.step as u32, rc)),
        failure,
        "step {:?}, internal {:x?}, USERD {:x?}",
        p.step,
        resident_notes(&p),
        userd_notes(&p)
    );
    let before_preempt = matches!(failure, Some((48 | 49, _)));
    let image_failure = failure == Some((35, -116));
    assert_eq!(cleared, failure.is_none());
    assert_eq!(
        withdrawn,
        cleared || image_failure || matches!(failure, Some((34 | 50, _)))
    );
    assert_eq!(
        m.engine.vram_cursor,
        if cleared { old } else { PRIVATE_PUSH }
    );
    m.mock.with(|io| {
        assert_eq!(io.sched_disabled, 0x7f);
        assert_eq!(
            io.reg_writes.iter().filter(|&&(r, _)| r == 0x2634).count(),
            usize::from(!before_preempt)
        );
        assert_eq!(io.runlist_status, if before_preempt { 2 } else { 0 });
        if !withdrawn {
            assert_ne!(io.plain_regs[&0x800000], 0);
            assert_eq!(io.plain_regs[&0x200], 0x400071e1);
        }
        if cleared || image_failure {
            assert_eq!(io.read64(PRIVATE_USERD + 0x88), 0);
            assert_eq!(io.read64(PRIVATE_PUSH), 0);
            assert_eq!(io.read64(PRIVATE_SIGNAL), 0);
        } else {
            assert_ne!(io.read64(PRIVATE_PUSH), 0);
            assert_ne!(io.read64(PRIVATE_USERD + 0x88), 0);
        }
        if cleared {
            assert_eq!(l2_writes(io), CLEAN_INVALIDATE);
            assert!(io
                .vram
                .range(PRIVATE_PUSH..b.globals[2].1.start)
                .all(|(_, &v)| v == 0));
        } else if image_failure {
            assert_eq!(io.plain_regs[&0x200], 0x40007121);
            assert_eq!(io.plain_regs[&0x800000], 0);
            if io.fail_read_phys.is_some() {
                assert_eq!(io.fail_read_remaining, 1, "read past first image error");
            }
        }
    });
    if before_preempt {
        assert!(p.execution.is_none());
        if matches!(failure, Some((48, _))) {
            assert!(resident_notes(&p).is_empty());
        }
    } else {
        let proof = p.execution.unwrap();
        assert_ne!(proof[5], 0);
        assert_eq!(&proof[6..11], &[1, 0x7e, 0, proof[5], 0x7f]);
        assert_eq!(
            proof[11],
            if cleared || image_failure {
                proof[5]
            } else {
                0
            }
        );
    }
    if image_failure {
        assert_ne!(m.engine.rm_default_pdb, 0);
        assert!(m.engine.check_gp104_control(m.engine.pci).is_err());
    } else {
        p.report(|key, _| assert!(!(0x647..=0x64f).contains(&key)));
    }
    p
}

#[test]
fn gp104_resident_private_execute_resident_end_requires_drain_and_full_writeback() {
    for early in [false, true] {
        let p = resident_cycle(
            1_000,
            |io| {
                if early {
                    io.pfifo_effect = Some(resident_evict_saved);
                }
            },
            |io| {
                resident_writeback(io);
                if !early {
                    resident_save(io);
                }
                Ok(())
            },
            None,
        );
        let token = p.execution.unwrap()[5];
        assert_eq!(target_notes(&p), [0; 5]);
        let views = userd_notes(&p);
        assert_eq!(&views[..2], &[4, 8]);
        assert_eq!(&views[18..23], &[2, 7, 8, 0xd, 0]);
        assert_eq!(
            &views[23..35],
            &[0, 1, 0, 0, 1, 1, PRIVATE_END, PRIVATE_END, 0, 1, 0, 0]
        );
        assert_eq!(&views[36..], &views[23..35]);
        let words = internal_notes(&p);
        assert_eq!(words.len(), 51);
        assert_eq!(words[0], 8);
        assert_eq!(&words[..20], &words[20..40]);
        assert_eq!(words[40], 4);
        assert!(words[41] > 0 && words[41] < views[5]);
        assert_eq!(&words[42..44], &[token, 1]);
        assert_eq!(
            &words[44..47],
            if early { &RESIDENT_FINISHED } else { &[0; 3] }
        );
        assert_eq!(words[47], 1);
        assert_eq!(&words[48..], &RESIDENT_FINISHED);
        let retired = retirement_notes(&p);
        assert_eq!(&retired[..7], &[token, 4, token, token, 1, 4, token]);
        for row in retired[7..].chunks_exact(4) {
            assert_eq!(row, &[1, 1, PRIVATE_END, PRIVATE_END]);
        }
    }
}

#[test]
fn gp104_resident_private_execute_resident_end_first_image_error() {
    // Synthetic faults after a successful RAMFC save. Preserve the
    // original value and the first failing address in each diagnostic.
    for (area, kind, base, offset) in [
        (5, 1, 0x1_fe22_c000, 0),
        (8, 1, RESIDENT_INSTANCE, 0xac),
        (8, 1, RESIDENT_INSTANCE, 0x210),
        (12, 1, RESIDENT_INSTANCE, 0x84),
        (12, 1, RESIDENT_INSTANCE, 0x9c),
        (12, 1, RESIDENT_INSTANCE, 0xf4),
        (4, 4, 0x1_fe74_d000, 0x24),
        (5, 2, 0x1_fe22_c000, 0x24),
        (8, 2, RESIDENT_INSTANCE, 0xac),
        (12, 2, RESIDENT_INSTANCE, 0x84),
        (12, 2, RESIDENT_INSTANCE, 0xf4),
        (13, 1, PRIVATE_USERD, 0x100),
        (14, 1, 0x1_fe22_a000, 0x1004),
    ] {
        let address = base + u64::from(offset);
        let pair = core::cell::Cell::new((0, 0));
        let p = resident_cycle(
            1_000,
            |io| io.pfifo_effect = Some(resident_evict_saved),
            |io| {
                resident_writeback(io);
                let original = io.vram.get(&address).copied().unwrap_or(0);
                if area == 13 || area == 14 {
                    // This mock matches a pair of words. The ring pair is
                    // checked twice (packet, erase) before ImageAfter.
                    io.ones_read_phys = Some(address);
                    io.ones_read_skip = if area == 14 { 4 } else { 0 };
                    io.ones_read_remaining = 1;
                    pair.set((0, u32::MAX));
                } else if kind == 1 {
                    // FIRST alone is legal on a saved header. A second
                    // changed bit must still report the full observed word.
                    let bad = original ^ if offset == 0x84 { 0x4000_0001 } else { 1 };
                    io.vram.insert(address, bad);
                    pair.set((original, bad));
                    // The last fixed RAMFC word must never be reached.
                    io.fail_read_phys = Some(RESIDENT_INSTANCE + 0xf8);
                    io.fail_read_remaining = 1;
                } else {
                    // A second read would consume the remaining fault.
                    io.fail_read_phys = Some(address);
                    // Skip the new post-drain observation to inject the
                    // original failure at the final comparison itself.
                    io.fail_read_skip = usize::from(area == 8 && offset == 0xac);
                    io.fail_read_remaining = 2;
                    pair.set((if kind == 4 { 0 } else { original }, 0));
                }
                Ok(())
            },
            Some((35, -116)),
        );
        let mut notes = Vec::new();
        p.report(|key, value| notes.push((key, value)));
        assert_eq!(notes[0], (0x643, 35));
        let (expected, observed) = pair.get();
        let detail = [
            area,
            kind,
            offset,
            address as u32,
            (address >> 32) as u32,
            expected,
            0,
            observed,
            0,
        ];
        for (i, value) in detail.into_iter().enumerate() {
            assert_eq!(notes[1 + i], (0x647 + i as u16, value), "{address:x}");
        }
        let mut fifo = Vec::new();
        p.report_fifo(|key, value| fifo.push((key, value)));
        assert_eq!(&notes[10..], fifo);
        assert_eq!(&internal_notes(&p)[48..], &RESIDENT_FINISHED);
        assert_eq!(retirement_notes(&p)[5], 4);
    }
}

#[test]
fn gp104_resident_private_execute_resident_end_reports_pte_va_and_both_halves() {
    // Fault the high word only. Log the mapped VA, never the address
    // of the page table slot or a value derived from a corrupt entry.
    for (area, va, expected) in [
        (9, 0x1_0020_1000, 0x1fe7_4b01),
        (10, 0x1_0000_1000, 0x1fe2_2d01),
        (11, FIFO_VA + 4096, 0x1fe2_2b01),
    ] {
        let p = resident_cycle(
            1_000,
            |io| io.pfifo_effect = Some(resident_evict_saved),
            |io| {
                resident_writeback(io);
                let root = io.read64(RESIDENT_INSTANCE + 0x200) & !0xfff;
                let (_, pt) =
                    LiveEngine::walk_v2_pte4k_with_slot_using(root, va, |p| Ok(io.read64(p)))
                        .unwrap()
                        .unwrap();
                let slot = pt + 8 * ((va >> 12) & 0x1ff);
                assert_eq!(io.read64(slot), u64::from(expected));
                // Command::finish verifies both ring mappings before erasure.
                io.ones_read_phys = Some(slot);
                io.ones_read_skip = if area == 11 { 3 } else { 1 };
                io.ones_read_remaining = 1;
                Ok(())
            },
            Some((35, -116)),
        );
        let mut words = Vec::new();
        p.report(|key, value| {
            if (0x647..=0x64f).contains(&key) {
                words.push(value);
            }
        });
        assert_eq!(
            words,
            [
                area,
                1,
                4096,
                va as u32,
                (va >> 32) as u32,
                expected,
                0,
                expected,
                u32::MAX
            ]
        );
    }
}

// A failed parked read can leave a gap between the active PBDMA record
// and 0x728. It must not be reported as a successful read of zero.
fn resident_notes(p: &PrivateProbe) -> Vec<u32> {
    let mut notes = Vec::new();
    p.report_fifo(|key, word| {
        if (0x728..=0x732).contains(&key) {
            assert_eq!(usize::from(key), 0x728 + notes.len());
            notes.push(word);
        }
    });
    notes
}

#[test]
fn gp104_resident_private_execute_resident_end_rejects_incomplete_active_evidence() {
    // All faults leave BAR1 and the signal at their expected endpoints.
    for fault in 0..8 {
        let p = resident_cycle(
            1_000,
            |io| {
                io.private_schedule = Some(match fault {
                    0 => |io, mask| {
                        resident_schedule(io, mask);
                        io.plain_regs.insert(0x40120, 0x2001);
                    },
                    1 => |io, mask| {
                        resident_schedule(io, mask);
                        io.plain_regs.insert(0x3084, 0x3000);
                    },
                    2 => |io, mask| {
                        resident_schedule(io, mask);
                        io.plain_regs.insert(0x4005c, PRIVATE_END - 4);
                    },
                    3 => |io, mask| {
                        resident_schedule(io, mask);
                        io.vram.insert(RESIDENT_INSTANCE + 0x18, PRIVATE_END);
                    },
                    4 => |io, mask| {
                        resident_schedule(io, mask);
                        io.plain_regs.insert(0x800004, 1);
                    },
                    _ => resident_schedule,
                });
                io.private_get = Some(match fault {
                    5 => |io, _| {
                        if io.private_get_reads == 3 {
                            io.plain_regs.insert(0x40120, 0x2001);
                        }
                        Ok(1)
                    },
                    6 => |io, _| {
                        if io.private_get_reads == 4 {
                            io.plain_regs.insert(0x40120, 0x2001);
                        }
                        Ok(1)
                    },
                    // Both brackets are locally stable. CHID on the idle
                    // lane changes strictly *between* polls 4 and 8.
                    7 => |io, _| {
                        if io.private_get_reads == 3 {
                            io.read_seq.insert(0x42120, [0, 7, 7].into());
                        }
                        Ok(1)
                    },
                    _ => |_, _| Ok(1),
                });
            },
            |_| panic!("drain after an inconsistent active comparison"),
            Some((48, -116)),
        );
        assert_eq!(userd_notes(&p)[1], if fault < 6 { 4 } else { 8 });
    }
}

#[test]
fn gp104_resident_private_execute_resident_end_requires_fresh_parked_evidence() {
    for fault in 0..5 {
        let p = resident_cycle(
            1_000,
            |io| {
                io.private_schedule = Some(match fault {
                    0 => |io, mask| {
                        resident_schedule(io, mask);
                        if mask == 0x7f {
                            io.vram.insert(PRIVATE_PUSH + 44, 0);
                        }
                    },
                    1 => |io, mask| {
                        resident_schedule(io, mask);
                        if mask == 0x7f {
                            io.plain_regs.insert(0x40014, 0);
                        }
                    },
                    _ => resident_schedule,
                });
                io.private_suspended = Some(match fault {
                    2 => |io, _| {
                        io.plain_regs.insert(0x42120, 7);
                        Ok(RESIDENT_FINISHED)
                    },
                    3 => |_, _| Ok([1, PRIVATE_END - 4, PRIVATE_END]),
                    4 => |io, _| {
                        io.vram.insert(PRIVATE_SIGNAL, 0);
                        Ok(RESIDENT_FINISHED)
                    },
                    _ => |_, _| Ok(RESIDENT_FINISHED),
                });
            },
            |_| panic!("drain after a parked veto"),
            Some((49, -116)),
        );
        let r = retirement_notes(&p);
        assert_eq!(&r[4..7], &[0; 3]);
        let notes = resident_notes(&p);
        assert_eq!(notes[2], r[0]);
        assert_eq!(&notes[3..], &[0; 8]);
    }
}

#[test]
fn gp104_resident_private_execute_resident_end_eviction_must_stay_idle() {
    for fault in 0..4 {
        let p = resident_cycle(
            1_000,
            |io| {
                io.pfifo_effect = Some(match fault {
                    0 => consume_list, // PBDMA0 remains current.
                    1 => |io, reg, value| {
                        resident_evict(io, reg, value);
                        if (reg, value) == (0x2274, 0) {
                            io.vram.insert(RESIDENT_INSTANCE + 0x14, 1);
                        }
                    },
                    2 => |io, reg, value| {
                        resident_evict(io, reg, value);
                        if (reg, value) == (0x2274, 0) {
                            io.fail_read_phys = Some(RESIDENT_INSTANCE + 0x5c);
                            io.fail_read_remaining = 1;
                        }
                    },
                    // Lane 1 wakes up on the *second* idle check, after RAMFC.
                    _ => |io, reg, value| {
                        resident_evict(io, reg, value);
                        if (reg, value) == (0x2274, 0) {
                            io.read_seq.insert(0x3084, [0, 0, 0x3000].into());
                        }
                    },
                });
            },
            |_| panic!("drain after an eviction veto"),
            Some((30, [-16, -116, -5, -16][fault])),
        );
        assert_eq!(
            &resident_notes(&p)[3..],
            &[
                u32::from(fault == 1 || fault == 3),
                u32::from(fault == 1),
                0,
                0,
                0,
                0,
                0,
                0
            ]
        );
    }
}

#[test]
fn gp104_resident_private_execute_resident_end_post_drain_veto_precedes_erase() {
    for fault in 0..6 {
        let p = resident_cycle(
            1_000,
            |_| {},
            |io| {
                if fault == 0 {
                    return Err(-5);
                }
                if fault != 1 {
                    resident_save(io);
                }
                if fault != 2 {
                    resident_writeback(io);
                }
                match fault {
                    3 => {
                        io.vram.insert(RESIDENT_INSTANCE + 0x5c, PRIVATE_END - 4);
                    }
                    4 => {
                        io.vram.insert(PRIVATE_SIGNAL, 0);
                    }
                    5 => {
                        io.vram.insert(PRIVATE_PUSH + 44, 0);
                    }
                    _ => {}
                }
                Ok(())
            },
            Some(if fault == 0 { (34, -5) } else { (50, -116) }),
        );
        let words = resident_notes(&p);
        assert_eq!(&words[3..7], &[1, 0, 0, 0]);
        assert_eq!(words[7], u32::from(fault != 0));
        assert_eq!(retirement_notes(&p)[5], [0, 3, 2, 3, 3, 3][fault]);
    }
}

#[test]
fn gp104_resident_private_execute_resident_end_last_deadline_check_vetoes_preemption() {
    // Calibrate the thread clock in ticks. Cross the limit only on the
    // last check of poll 8, after the second otherwise valid bracket.
    let reference = resident_cycle(
        1,
        |_| {},
        |io| {
            resident_save(io);
            resident_writeback(io);
            Ok(())
        },
        None,
    );
    let ticks = private_samples(&reference)[20];
    let tick = 50_000_000u64.div_ceil(u64::from(ticks));
    let p = resident_cycle(
        tick,
        |_| {},
        |_| panic!("drain after timeout"),
        Some((48, -110)),
    );
    let sample = private_samples(&p);
    assert_eq!(sample[19], 8);
    assert!(sample[20] >= 50_000_000);
    assert!(userd_notes(&p)[5] < 50_000_000);
    assert_eq!(&internal_notes(&p)[..20], &internal_notes(&p)[20..]);
    assert_eq!(&retirement_notes(&p)[4..7], &[0; 3]);
}

fn target_notes(p: &PrivateProbe) -> Vec<u32> {
    let mut notes = Vec::new();
    p.report_fifo(|key, word| {
        if key >= 0x733 {
            assert_eq!(usize::from(key), 0x733 + notes.len());
            notes.push(word);
        }
    });
    notes
}

#[test]
fn gp104_resident_private_execute_resident_end_saved_ramfc() {
    // Both headers were seen on the Max-Q. The active channel had the
    // saved TARGET after preemption, the other seven kept the initial one.
    for saved_target in [false, true] {
        let p = resident_cycle(
            1_000,
            |io| {
                io.private_schedule = Some(|io, mask| {
                    resident_schedule(io, mask);
                    if mask == 0x7e {
                        io.vram.insert(RESIDENT_INSTANCE + 0x84, 0x6040_0000);
                    }
                });
                io.pfifo_effect = Some(resident_evict_saved);
                if saved_target {
                    io.ccsr_effect = Some(|io, reg, value| {
                        private_ccsr(io, reg, value);
                        if reg == 0x800004 && value & 0x800 != 0 {
                            io.vram.insert(RESIDENT_INSTANCE + 0xac, 0x0300_0000);
                        }
                    });
                }
            },
            |io| {
                resident_writeback(io);
                Ok(())
            },
            None,
        );
        let saved = if saved_target { 0x0300_0000 } else { 0 };
        assert_eq!(target_notes(&p), [0, saved, saved, saved, saved]);
    }
}

#[test]
fn gp104_resident_private_execute_resident_end_target_tracks_the_pinned_instance() {
    // Distinct writes model the five observation boundaries. A saved
    // TARGET with one extra bit must still veto release.
    const TARGET: u64 = RESIDENT_INSTANCE + 0xac;
    let p = resident_cycle(
        1_000,
        |io| {
            io.private_schedule = Some(|io, mask| {
                resident_schedule(io, mask);
                if mask == 0x7f {
                    io.vram.insert(TARGET, 1);
                }
            });
            io.ccsr_effect = Some(|io, reg, value| {
                private_ccsr(io, reg, value);
                if reg == 0x800004 && value & 0x800 != 0 {
                    io.vram.insert(TARGET, 2);
                }
                if (reg, value) == (0x800000, 0) {
                    io.vram.insert(TARGET, 4);
                }
            });
            io.pfifo_effect = Some(|io, reg, value| {
                resident_evict_saved(io, reg, value);
                if (reg, value) == (0x2274, 0) {
                    io.vram.insert(TARGET, 3);
                }
            });
        },
        |io| {
            resident_writeback(io);
            io.vram.insert(TARGET, 0x0300_0001);
            Ok(())
        },
        Some((35, -116)),
    );
    assert_eq!(target_notes(&p), [1, 2, 3, 4, 0x0300_0001]);
    let mut notes = Vec::new();
    p.report(|k, v| notes.push((k, v)));
    assert_eq!(notes[0], (0x643, 35));
    assert_eq!(notes[1], (0x647, 8));
    assert_eq!(notes[3], (0x649, 0xac));
    assert_eq!(notes[4], (0x64a, TARGET as u32));
    assert_eq!(notes[8], (0x64e, 0x0300_0001));
}

#[test]
fn gp104_resident_private_execute_resident_end_target_read_fault_vetoes_erase() {
    for unavailable in [false, true] {
        let p = resident_cycle(
            1_000,
            |io| io.pfifo_effect = Some(resident_evict_saved),
            |io| {
                resident_writeback(io);
                if unavailable {
                    io.fail_read_phys = Some(RESIDENT_INSTANCE + 0xac);
                    io.fail_read_remaining = 1;
                } else {
                    io.vram.insert(RESIDENT_INSTANCE + 0xac, u32::MAX);
                }
                Ok(())
            },
            Some((50, -5)),
        );
        assert!(target_notes(&p).is_empty());
        assert_eq!(retirement_notes(&p)[5], 1);
    }
}
