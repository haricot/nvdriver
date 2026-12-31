// SPDX-License-Identifier: MIT
// Offline tests for the opt-in GP104 GRCE VRAM-to-VRAM dual 4 KiB copy probe.
// No hardware access: all MMIO and VRAM transactions execute against MockPramin.
const CE_COPY_START: u64 = 0x1_fe21_6000;
const CE_COPY_SIGNAL: u64 = CE_COPY_START + 0x1000;
const CE_COPY_SRC0: u64 = CE_COPY_START + 0x2000;
const CE_COPY_DST0: u64 = CE_COPY_START + 0x3000;
const CE_COPY_SRC1: u64 = CE_COPY_START + 0x4000;
const CE_COPY_DST1: u64 = CE_COPY_START + 0x5000;
const CE_COPY_END: u32 = 0x0040_209c;
const CE_COPY_FINISHED: [u32; 3] = [1, CE_COPY_END, CE_COPY_END];
const CE_COPY_POINTERS: u64 = ((CE_COPY_END as u64) << 32) | (CE_COPY_END as u64);

fn ce_pce_mask(pce_map: u32) -> u32 {
    let mut mask = 0u32;
    let mut i = 0u32;
    while i < 8 {
        if (pce_map >> i) & 1 != 0 {
            mask |= 0x7 << (4 * i);
        }
        i += 1;
    }
    mask
}

fn ce_raz_wi(io: &mut MockPramin, reg: u64, val: u32) {
    if reg == 0x10_402c {
        let pce_map = io.plain_regs.get(&0x10_4028).copied().unwrap_or(0);
        io.plain_regs.insert(reg, val & ce_pce_mask(pce_map));
    }
}

fn ce_copy_init_regs(io: &mut MockPramin, pce_map: u32, pce2lce: u32, grce: u32) {
    io.plain_regs.extend([
        (0x10_4028, pce_map),
        (0x10_402c, pce2lce),
        (0x10_4034, grce),
        (0x10_440c, 0),
        (0x10_448c, 0),
        (0x10_4410, 0),
        (0x10_4490, 0),
        (0x10_4418, 0),
        (0x10_4498, 0),
    ]);
}

fn post_private_ce(io: &mut MockPramin, userd: u64) -> Result<(), i32> {
    assert_eq!(io.sched_disabled, 0x7f);
    assert_eq!(io.runlist_status, 2);
    assert_eq!(io.plain_regs[&0x200], 0x400071e1);
    assert_eq!(io.plain_regs[&0x104414] & 1, 0);
    assert_eq!(io.plain_regs[&0x104494] & 1, 0);
    assert_eq!(userd, PRIVATE_USERD);
    assert_eq!(io.read64(userd + 0x88), 0);
    assert_eq!(io.read64(CE_COPY_SIGNAL), 0);
    io.vram.insert(userd + 0x8c, 1);
    Ok(())
}

fn ce_copy_schedule(io: &mut MockPramin, mask: u32) {
    if mask == 0x7e {
        // Simulate hardware executing the two 4 KiB VRAM copies on GRCE0.
        let token = io.vram.get(&(CE_COPY_START + 37 * 4)).copied().unwrap();
        assert_eq!(io.vram.get(&CE_COPY_START).copied(), Some(0x2001_8000));
        assert_eq!(io.vram.get(&(CE_COPY_START + 4)).copied(), Some(0x0000_c0b5));
        assert_eq!(io.vram.get(&(CE_COPY_START + 2 * 4)).copied(), Some(0x2004_8100));
        assert_eq!(io.vram.get(&(CE_COPY_START + 18 * 4)).copied(), Some(0x2004_8100));
        for idx in 0..1024u64 {
            let off = idx * 4;
            let a = io.vram.get(&(CE_COPY_SRC0 + off)).copied().unwrap();
            let b = io.vram.get(&(CE_COPY_SRC1 + off)).copied().unwrap();
            io.vram.insert(CE_COPY_DST0 + off, a);
            io.vram.insert(CE_COPY_DST1 + off, b);
        }
        io.vram.insert(CE_COPY_SIGNAL, token);
        io.vram.insert(PRIVATE_USERD + 0x88, 0);
        io.write64(PRIVATE_USERD + 0x40, 0);
        io.plain_regs.insert(0x12006c, 8);
        io.plain_regs.extend([
            (0x2678, 0x1000_3000),
            (0x800004, 3),
            (0x3080, 0x10003000),
            (0x40120, 0x2000),
            (0x3084, 0x08040480),
            (0x42120, 0),
            (0x40014, 1),
            (0x40018, CE_COPY_END),
            (0x4005c, CE_COPY_END),
            (0x42014, 0x00200000),
            (0x42018, 0x00400000),
            (0x4205c, 0x01803100),
            (0x40048, 0x00400000),
        ]);
    }
}

fn ce_copy_cycle(
    pce_map: u32,
    pce2lce: u32,
    grce: u32,
    configure: impl FnOnce(&mut MockPramin),
    after_run: impl FnOnce(&mut MockPramin),
    failure: Option<(u32, i32)>,
) -> (PrivateProbe, Vec<(u64, u32)>) {
    let (mut m, b, floor, saved) = private_fixture();
    let old = m.engine.vram_cursor;
    let mut p = PrivateProbe::new();
    p.execute = true;
    p.resident_end = true;
    p.ce_copy = true;
    m.mock.with(|io| {
        ce_copy_init_regs(io, pce_map, pce2lce, grce);
        io.private_put = Some(post_private_ce);
        io.private_schedule = Some(ce_copy_schedule);
        io.private_get = Some(|_, _| Ok(1));
        io.private_bar1_pair = Some([CE_COPY_END; 2]);
        io.private_suspended = Some(|_, _| Ok(CE_COPY_FINISHED));
        io.pfifo_effect = Some(resident_evict_saved_ce);
        // Simulate hardware RAZ/WI behavior for unimplemented PCE2LCE nibbles.
        io.private_power = Some(ce_raz_wi);
        configure(io);
    });
    let mut after_run = Some(after_run);
    let mut cleared = false;
    let result = crate::clock::with_monotonic_step(1000, || {
        private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
            if point == gp104_private::Boundary::Withdrawn {
                return m.mock.with(|io| {
                    io.vram.insert(PRIVATE_USERD + 0x88, 1);
                    io.write64(PRIVATE_USERD + 0x40, CE_COPY_POINTERS);
                    if let Some(f) = after_run.take() {
                        f(io);
                    }
                    Ok(())
                });
            }
            if point == gp104_private::Boundary::Cleared {
                cleared = true;
            }
            Ok(())
        })
    });
    assert_eq!(
        result.err().map(|rc| (p.step as u32, rc)),
        failure,
        "step {:?}",
        p.step
    );
    assert_eq!(cleared, failure.is_none());
    if failure.is_none() {
        assert_eq!(m.engine.vram_cursor, old);
        m.mock.with(|io| {
            for page in 0..6u64 {
                for off in (0..4096u64).step_by(4) {
                    assert_eq!(io.vram.get(&(CE_COPY_START + page * 4096 + off)).copied().unwrap_or(0), 0);
                }
            }
        });
    }
    let writes = m.mock.with(|io| io.reg_writes.clone());
    (p, writes)
}

fn resident_evict_saved_ce(io: &mut MockPramin, reg: u64, value: u32) {
    consume_list(io, reg, value);
    if (reg, value) == (0x2274, 0) {
        assert_eq!(io.private_suspended_reads, 1);
        assert!(io.reg_writes.contains(&(0x2634, 0x01000000)));
        io.plain_regs.insert(0x3080, 0);
        io.plain_regs.insert(0x2678, 0x1003_1003);
        for (offset, val) in [0x14, 0x18, 0x5c].into_iter().zip(CE_COPY_FINISHED) {
            io.vram.insert(RESIDENT_INSTANCE + offset, val);
        }
        // Real GP104 Max-Q hardware observations:
        // - Targeting CE0 (tag 7) saves 0x0000_0007 in INSTANCE +0xac (`NV_RAMFC_TARGET`).
        // - Submitting CE methods sets 0x0000_0010 (`HCE_SUBCHSW`) in RAMFC +0xe4 (`NV_RAMFC_HCE_CTRL`).
        io.vram.insert(RESIDENT_INSTANCE + 0xac, 0x0000_0007);
        io.vram.insert(RESIDENT_INSTANCE + 0x84, 0x6040_0000);
        io.vram.insert(RESIDENT_INSTANCE + 0xe4, 0x0000_0010);
    }
}

#[test]
fn gp104_ce_copy_dual_4k_programs_verifies_and_restores_mapping() {
    let (p, writes) = ce_copy_cycle(0x0000_0007, 0x0000_0210, 0x0000_0000, |_| {}, |_| {}, None);
    let mapping_writes: Vec<(u64, u32)> = writes
        .into_iter()
        .filter(|&(reg, _)| matches!(reg, 0x10_402c | 0x10_4034))
        .collect();
    assert_eq!(
        mapping_writes,
        vec![
            (0x10_4034, 0),
            (0x10_402c, 0x7777_7321),
            (0x10_4034, 0x0000_0009),
            (0x10_4034, 0),
            (0x10_402c, 0x0000_0210),
            (0x10_4034, 0x0000_0000),
        ]
    );
    let mut notes = Vec::new();
    p.report_fifo(|k, v| {
        if (0x740..=0x74f).contains(&k) {
            notes.push((k, v));
        }
    });
    assert_eq!(notes.len(), 12);
    assert_eq!(notes[0], (0x740, 0x0000_0007));
    assert_eq!(notes[1], (0x741, 0x0000_0210));
    assert_eq!(notes[2], (0x742, 0x0000_0000));
    assert_eq!(notes[3], (0x743, 1));
    assert_eq!(notes[4], (0x744, 1024));
    assert_eq!(notes[6], (0x746, 1024));
    assert_eq!(notes[8], (0x748, 0));
    assert_eq!(notes[9], (0x749, 0));
    assert_eq!(notes[10], (0x74a, 0));
    assert_eq!(notes[11], (0x74b, 0));
    assert_ne!(notes[5].1, notes[7].1); // distinct FNV-1a hashes for pattern A vs B
}

#[test]
fn gp104_ce_copy_skips_mapping_writes_when_already_default() {
    let (p, writes) = ce_copy_cycle(0x0000_0007, 0x0000_0321, 0x0000_0009, |_| {}, |_| {}, None);
    let mapping_writes: Vec<(u64, u32)> = writes
        .into_iter()
        .filter(|&(reg, _)| matches!(reg, 0x10_402c | 0x10_4034))
        .collect();
    assert!(mapping_writes.is_empty(), "{mapping_writes:x?}");
    let mut applied = None;
    p.report_fifo(|k, v| {
        if k == 0x743 {
            applied = Some(v);
        }
    });
    assert_eq!(applied, Some(0));
}

#[test]
fn gp104_ce_copy_pce_mask_table_07_0f_ff() {
    for (pce_map, expected, orig) in [
        (0x0000_0007u32, 0x0000_0321u32, 0x0000_0210u32),
        (0x0000_000fu32, 0x0000_7321u32, 0x0000_7210u32),
        (0x0000_00ffu32, 0x7777_7321u32, 0x7777_7210u32),
    ] {
        // Already at masked default -> 0 writes.
        let (p0, w0) = ce_copy_cycle(pce_map, expected, 0x0000_0009, |_| {}, |_| {}, None);
        assert!(w0.iter().all(|&(r, _)| !matches!(r, 0x10_402c | 0x10_4034)));
        let mut s0 = Vec::new();
        p0.report_fifo(|k, v| {
            if (0x740..=0x743).contains(&k) {
                s0.push((k, v));
            }
        });
        assert_eq!(s0, vec![(0x740, pce_map), (0x741, expected), (0x742, 9), (0x743, 0)]);

        // Modified -> writes 0x7777_7321, reads back RAZ-masked expected, restores orig.
        let (p1, w1) = ce_copy_cycle(pce_map, orig, 0x0000_0000, |_| {}, |_| {}, None);
        let mw: Vec<(u64, u32)> = w1.into_iter().filter(|&(r, _)| matches!(r, 0x10_402c | 0x10_4034)).collect();
        assert_eq!(mw, vec![(0x10_4034, 0), (0x10_402c, 0x7777_7321), (0x10_4034, 9), (0x10_4034, 0), (0x10_402c, orig), (0x10_4034, 0)]);
        let mut s1 = Vec::new();
        p1.report_fifo(|k, v| {
            if (0x740..=0x743).contains(&k) {
                s1.push((k, v));
            }
        });
        assert_eq!(s1, vec![(0x740, pce_map), (0x741, orig), (0x742, 0), (0x743, 1)]);
    }
}

#[test]
fn gp104_ce_copy_reproduces_phase58_and_phase59_and_preserves_ce_init() {
    let early = |p: &PrivateProbe| {
        let mut out = Vec::new();
        p.report_fifo(|k, v| {
            if (0x74c..=0x74f).contains(&k) {
                out.push((k, v));
            }
        });
        out
    };

    // Phase 58 reproduction: PRI bad on LAUNCHERR (0x104418) -> -5, 3 early CE notes preserved.
    let (p58, _) = ce_copy_cycle(
        0x0000_0007,
        0x0000_0210,
        0x0000_0000,
        |io| {
            io.plain_regs.insert(0x10_4418, 0xbadf_1000);
        },
        |_| {},
        Some((54, -5)),
    );
    assert_eq!(p58.sample, Some((0x10_4418, 0xbadf_1000)));
    assert_eq!(early(&p58), vec![(0x74c, 0x0000_0007), (0x74d, 0x0000_0210), (0x74e, 0x0000_0000)]);

    // Phase 59 mismatch reproduction: write 0x7777_7321, read back wrong 0x0000_0320 -> -116, 4 early CE notes preserved.
    let (p59, _) = ce_copy_cycle(
        0x0000_0007,
        0x0000_0210,
        0x0000_0000,
        |io| {
            io.private_power = Some(|io, reg, val| {
                if reg == 0x10_402c && val == 0x7777_7321 {
                    io.plain_regs.insert(0x10_402c, 0x0000_0320);
                }
            });
        },
        |_| {},
        Some((54, -116)),
    );
    assert_eq!(p59.sample, Some((0x10_402c, 0x0000_0320)));
    assert_eq!(
        early(&p59),
        vec![(0x74c, 0x0000_0007), (0x74d, 0x0000_0210), (0x74e, 0x0000_0000), (0x74f, 1)]
    );

    // Out-of-range PCE_MAP bit >= 8 is refused with 0x74c preserved.
    let (pbad, _) = ce_copy_cycle(0x0000_0107, 0x0000_0321, 0x0000_0009, |_| {}, |_| {}, Some((54, -116)));
    assert_eq!(pbad.sample, Some((0x10_4028, 0x0000_0107)));
    assert_eq!(early(&pbad), vec![(0x74c, 0x0000_0107)]);
}

#[test]
fn gp104_ce_copy_rejects_corruption_and_engine_errors() {
    // 1. 1-bit flip in DST0 before finish.
    ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |_| {},
        |io| {
            let v = io.vram.get(&(CE_COPY_DST0 + 200)).copied().unwrap();
            io.vram.insert(CE_COPY_DST0 + 200, v ^ 1);
        },
        Some((50, -116)),
    );
    // 2. 1-bit flip in DST1 before finish.
    ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |_| {},
        |io| {
            let v = io.vram.get(&(CE_COPY_DST1 + 4092)).copied().unwrap();
            io.vram.insert(CE_COPY_DST1 + 4092, v ^ 0x8000_0000);
        },
        Some((50, -116)),
    );
    // 3. 1-bit flip in SRC0 before finish.
    ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |_| {},
        |io| {
            let v = io.vram.get(&CE_COPY_SRC0).copied().unwrap();
            io.vram.insert(CE_COPY_SRC0, v ^ 2);
        },
        Some((50, -116)),
    );
    // 4. PCE0 absent in 0x104028.
    ce_copy_cycle(0x0000_000e, 0x0000_0321, 0x0000_0009, |_| {}, |_| {}, Some((54, -116)));
    // 5. Non-zero LAUNCHERR on CE0 at start.
    let (p5, _) = ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |io| {
            io.plain_regs.insert(0x10_4418, 1);
        },
        |_| {},
        Some((54, -116)),
    );
    assert_eq!(p5.sample, Some((0x10_4418, 1)));
    // 6. Non-zero INTR_STATUS on CE1 at start.
    ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |io| {
            io.plain_regs.insert(0x10_4490, 2);
        },
        |_| {},
        Some((54, -116)),
    );
    // 7. Copy not performed (DST0 still holds sentinel).
    ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |io| {
            io.private_schedule = Some(|io, mask| {
                if mask == 0x7e {
                    let token = io.vram.get(&(CE_COPY_START + 37 * 4)).copied().unwrap();
                    io.vram.insert(CE_COPY_SIGNAL, token);
                    io.vram.insert(PRIVATE_USERD + 0x88, 0);
                    io.write64(PRIVATE_USERD + 0x40, 0);
                    io.plain_regs.insert(0x12006c, 8);
                    io.plain_regs.extend([
                        (0x800004, 3),
                        (0x3080, 0x10003000),
                        (0x40120, 0x2000),
                        (0x3084, 0x08040480),
                        (0x42120, 0),
                        (0x40014, 1),
                        (0x40018, CE_COPY_END),
                        (0x4005c, CE_COPY_END),
                        (0x42014, 0x00200000),
                        (0x42018, 0x00400000),
                        (0x4205c, 0x01803100),
                        (0x40048, 0x00400000),
                    ]);
                }
            });
        },
        |_| {},
        Some((49, -116)),
    );
}

#[test]
fn gp104_ce_copy_rejects_mapping_restore_failure_at_stop() {
    // Force readback mismatch when Window::stop restores 0x10402c.
    ce_copy_cycle(
        0x0000_0007,
        0x0000_0210,
        0x0000_0000,
        |io| {
            io.private_power = Some(|io, reg, val| {
                if reg == 0x10_402c && val == 0x0000_0210 {
                    io.plain_regs.insert(0x10_402c, 0x0000_0321);
                } else {
                    ce_raz_wi(io, reg, val);
                }
            });
        },
        |_| {},
        Some((57, -116)),
    );
    // Force readback mismatch when Window::stop restores 0x104034.
    ce_copy_cycle(
        0x0000_0007,
        0x0000_0210,
        0x0000_0000,
        |io| {
            io.private_power = Some(|io, reg, val| {
                if reg == 0x10_4034 && val == 0x0000_0000
                    && io.plain_regs.get(&0x10_402c).copied() == Some(0x0000_0210)
                {
                    io.plain_regs.insert(0x10_4034, 0x0000_0009);
                } else {
                    ce_raz_wi(io, reg, val);
                }
            });
        },
        |_| {},
        Some((57, -116)),
    );
}

#[test]
fn gp104_ce_copy_rejects_routing_drift_at_stop_when_already_default() {
    // Even when cfg.applied == false, drift in 0x10402c or 0x104034 before Window::stop
    // must fail at EngineStop (57).
    ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |io| {
            io.pfifo_effect = Some(|io, reg, val| {
                resident_evict_saved_ce(io, reg, val);
                if (reg, val) == (0x2274, 0) {
                    io.plain_regs.insert(0x10_402c, 0x0000_0210);
                }
            });
        },
        |_| {},
        Some((57, -116)),
    );
    ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |io| {
            io.pfifo_effect = Some(|io, reg, val| {
                resident_evict_saved_ce(io, reg, val);
                if (reg, val) == (0x2274, 0) {
                    io.plain_regs.insert(0x10_4034, 0x0000_0000);
                }
            });
        },
        |_| {},
        Some((57, -116)),
    );
}

#[test]
fn gp104_ce_copy_immediate_gp_get_convergence_emits_stats_without_target() {
    let (mut m, b, floor, saved) = private_fixture();
    let old = m.engine.vram_cursor;
    let mut p = PrivateProbe::new();
    p.execute = true;
    p.resident_end = true;
    p.ce_copy = true;
    m.mock.with(|io| {
        ce_copy_init_regs(io, 0x0000_0007, 0x0000_0321, 0x0000_0009);
        io.private_put = Some(post_private_ce);
        io.private_schedule = Some(|io, mask| {
            ce_copy_schedule(io, mask);
            if mask == 0x7e {
                // Immediate PRAMIN convergence: GP_GET=1 and final Get/Put visible before L2/resident path.
                io.vram.insert(PRIVATE_USERD + 0x88, 1);
                io.write64(PRIVATE_USERD + 0x40, CE_COPY_POINTERS);
            }
        });
        io.private_get = Some(|_, _| Ok(1));
        io.private_bar1_pair = Some([CE_COPY_END; 2]);
        io.private_suspended = Some(|_, _| Ok(CE_COPY_FINISHED));
        io.pfifo_effect = Some(|io, reg, value| {
            consume_list(io, reg, value);
            if (reg, value) == (0x2274, 0) {
                io.plain_regs.insert(0x3080, 0);
                io.plain_regs.insert(0x2678, 0x1003_1003);
            }
        });
    });
    let mut cleared = false;
    let result = crate::clock::with_monotonic_step(1000, || {
        private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
            if point == gp104_private::Boundary::Cleared {
                cleared = true;
            }
            Ok(())
        })
    });
    assert!(result.is_ok(), "step {:?} err {:?}", p.step, result);
    assert!(cleared);
    assert_eq!(m.engine.vram_cursor, old);
    let mut target_notes = Vec::new();
    let mut ce_notes = Vec::new();
    p.report_fifo(|k, v| {
        if (0x733..=0x737).contains(&k) {
            target_notes.push((k, v));
        } else if (0x740..=0x74b).contains(&k) {
            ce_notes.push((k, v));
        }
    });
    assert!(target_notes.is_empty(), "{target_notes:x?}");
    assert_eq!(ce_notes.len(), 12);
    assert_eq!(ce_notes[0], (0x740, 0x0000_0007));
    assert_eq!(ce_notes[1], (0x741, 0x0000_0321));
    assert_eq!(ce_notes[2], (0x742, 0x0000_0009));
    assert_eq!(ce_notes[3], (0x743, 0));
    assert_eq!(ce_notes[4], (0x744, 1024));
    assert_eq!(ce_notes[6], (0x746, 1024));
    assert_eq!(ce_notes[8], (0x748, 0));
    assert_eq!(ce_notes[9], (0x749, 0));
    assert_eq!(ce_notes[10], (0x74a, 0));
    assert_eq!(ce_notes[11], (0x74b, 0));
    m.mock.with(|io| {
        for page in 0..6u64 {
            for off in (0..4096u64).step_by(4) {
                assert_eq!(
                    io.vram.get(&(CE_COPY_START + page * 4096 + off)).copied().unwrap_or(0),
                    0
                );
            }
        }
    });
}

#[test]
fn gp104_ce_copy_fnv1a_matches_python_report_decoder() {
    for (token, expected0, expected1) in [
        (0x513d_a229u32, 0x8987_56fbu32, 0x3491_9f58u32),
        (0x0000_0fa1u32, 0xe188_8ff7u32, 0x1945_6f40u32),
    ] {
        assert_eq!(gp104_private::ce_copy_checksums(token), (expected0, expected1));
    }
}

#[test]
fn gp104_ce_copy_records_pri_bad_and_mismatch_samples_in_engine_enable_and_stop() {
    let (p1, _) = ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |io| {
            io.plain_regs.insert(0x10_4418, 0xbadf_1000);
        },
        |_| {},
        Some((54, -5)),
    );
    assert_eq!(p1.sample, Some((0x10_4418, 0xbadf_1000)));

    let (p2, _) = ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |io| {
            io.plain_regs.insert(0x10_4028, 0xffff_ffff);
        },
        |_| {},
        Some((54, -5)),
    );
    assert_eq!(p2.sample, Some((0x10_4028, 0xffff_ffff)));

    let (p3, _) = ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |io| {
            io.pfifo_effect = Some(|io, reg, val| {
                resident_evict_saved_ce(io, reg, val);
                if (reg, val) == (0x2274, 0) {
                    io.plain_regs.insert(0x10_4498, 0xbadf_1000);
                }
            });
        },
        |_| {},
        Some((57, -5)),
    );
    assert_eq!(p3.sample, Some((0x10_4498, 0xbadf_1000)));

    let (p4, _) = ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |io| {
            io.plain_regs.insert(0x10_4490, 2);
        },
        |_| {},
        Some((54, -116)),
    );
    assert_eq!(p4.sample, Some((0x10_4490, 2)));
}

#[test]
fn gp104_ce_copy_allows_resident_ce0_tsg0_or_chid0_and_rejects_invalid_status() {
    // Happy path with CE0 bound to CHID 0 (0x0000_2000) while resident, cleared at preemption.
    let (p_chid, _) = ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |io| {
            io.private_schedule = Some(|io, mask| {
                ce_copy_schedule(io, mask);
                if mask == 0x7e {
                    io.plain_regs.insert(0x2678, 0x0000_2000);
                }
            });
        },
        |_| {},
        None,
    );
    let mut has_ce_stats = false;
    p_chid.report_fifo(|k, _| {
        if k == 0x740 {
            has_ce_stats = true;
        }
    });
    assert!(has_ce_stats);

    // Negative cases during L2 phase 1 guard (ExecWait=48, -EBUSY=-16).
    for (reg, bad_val) in [
        (0x2678u64, 0x8000_3000u32), // CE0 BUSY bit 31 set
        (0x2678u64, 0x1000_3001u32), // CE0 bound to wrong TSG ID 1
        (0x2678u64, 0x0000_8000u32), // CE0 CTXSW transition bit 15
        (0x2680u64, 0x1000_3000u32), // CE1 bound while only CE0 may be resident
    ] {
        let (p, _) = ce_copy_cycle(
            0x0000_0007,
            0x0000_0321,
            0x0000_0009,
            |io| {
                io.private_schedule = Some(match (reg, bad_val) {
                    (0x2678, 0x8000_3000) => |io, mask| {
                        ce_copy_schedule(io, mask);
                        if mask == 0x7e {
                            io.plain_regs.insert(0x2678, 0x8000_3000);
                        }
                    },
                    (0x2678, 0x1000_3001) => |io, mask| {
                        ce_copy_schedule(io, mask);
                        if mask == 0x7e {
                            io.plain_regs.insert(0x2678, 0x1000_3001);
                        }
                    },
                    (0x2678, 0x0000_8000) => |io, mask| {
                        ce_copy_schedule(io, mask);
                        if mask == 0x7e {
                            io.plain_regs.insert(0x2678, 0x0000_8000);
                        }
                    },
                    _ => |io, mask| {
                        ce_copy_schedule(io, mask);
                        if mask == 0x7e {
                            io.plain_regs.insert(0x2680, 0x1000_3000);
                        }
                    },
                });
            },
            |_| {},
            Some((48, -16)),
        );
        // Must preserve progress (0x660..0x663) rather than overwriting with p.sample.
        assert_eq!(p.sample, None);
        let mut has_progress = false;
        p.report(|k, _| {
            if k == 0x660 {
                has_progress = true;
            }
        });
        assert!(has_progress);
    }

    // Reproduces Phase 60 exact refusal: if CE0 stays bound (0x1000_3000) after preemption,
    // Window::stop must strictly reject it at EngineIdle (56, -16).
    ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |io| {
            io.pfifo_effect = Some(|io, reg, val| {
                resident_evict_saved_ce(io, reg, val);
                if (reg, val) == (0x2274, 0) {
                    io.plain_regs.insert(0x2678, 0x1000_3000);
                }
            });
        },
        |_| {},
        Some((56, -16)),
    );
}

#[test]
fn gp104_ce_copy_ramfc_target_accepts_ce0_tag_7_and_rejects_other_tags() {
    // 0x0000_0007 is exercised by resident_evict_saved_ce; verify 0x0300_0000 also passes.
    let (p_host, _) = ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |io| {
            io.pfifo_effect = Some(|io, reg, val| {
                resident_evict_saved_ce(io, reg, val);
                if (reg, val) == (0x2274, 0) {
                    io.vram.insert(RESIDENT_INSTANCE + 0xac, 0x0300_0000);
                }
            });
        },
        |_| {},
        None,
    );
    assert!(p_host.sample.is_none());

    // Any other tag (e.g. CE1 tag 8) or bit 31 set must fail at ImageAfter (35, -116)
    // with exact Area::Instance, offset 0xac.
    for bad in [0x0000_0008u32, 0x8000_0007u32] {
        let (p_bad, _) = ce_copy_cycle(
            0x0000_0007,
            0x0000_0321,
            0x0000_0009,
            |io| {
                io.pfifo_effect = Some(if bad == 0x0000_0008 {
                    |io, reg, val| {
                        resident_evict_saved_ce(io, reg, val);
                        if (reg, val) == (0x2274, 0) {
                            io.vram.insert(RESIDENT_INSTANCE + 0xac, 0x0000_0008);
                        }
                    }
                } else {
                    |io, reg, val| {
                        resident_evict_saved_ce(io, reg, val);
                        if (reg, val) == (0x2274, 0) {
                            io.vram.insert(RESIDENT_INSTANCE + 0xac, 0x8000_0007);
                        }
                    }
                });
            },
            |_| {},
            Some((35, -116)),
        );
        let mut notes = Vec::new();
        p_bad.report(|k, v| notes.push((k, v)));
        let map: std::collections::BTreeMap<u16, u32> = notes.into_iter().collect();
        assert_eq!(map.get(&0x647).copied(), Some(8)); // Area::Instance
        assert_eq!(map.get(&0x649).copied(), Some(0xac));
        assert_eq!(map.get(&0x64e).copied(), Some(bad));
    }
}

#[test]
fn gp104_ce_copy_reproduces_phase61_and_phase62_hardware_refusals() {
    // Helper: run non-CE execute path with a single mutated RAMFC/INSTANCE word.
    let run_non_ce_with = |off: u64, val: u32, exp_area: u32| {
        let (mut m, b, floor, saved) = private_fixture();
        let mut p = PrivateProbe::new();
        p.execute = true;
        p.resident_end = true;
        p.ce_copy = false;
        m.mock.with(|io| {
            io.private_put = Some(post_private);
            io.private_schedule = Some(resident_schedule);
            io.private_get = Some(|_, _| Ok(1));
            io.private_bar1_pair = Some([0x0040_2030; 2]);
            io.private_suspended = Some(|_, _| Ok([1, 0x0040_2030, 0x0040_2030]));
            io.pfifo_effect = Some(resident_evict_saved);
        });
        let mut cleared = false;
        let result = crate::clock::with_monotonic_step(1000, || {
            private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
                if point == gp104_private::Boundary::Withdrawn {
                    m.mock.with(|io| {
                        io.vram.insert(RESIDENT_INSTANCE + off, val);
                        io.vram.insert(PRIVATE_USERD + 0x88, 1);
                        io.write64(PRIVATE_USERD + 0x40, 0x0040_2030_0040_2030);
                    });
                }
                if point == gp104_private::Boundary::Cleared {
                    cleared = true;
                }
                Ok(())
            })
        });
        assert_eq!(result.err(), Some(-116));
        assert_eq!(p.step as u32, 35);
        assert!(!cleared);
        let mut notes = Vec::new();
        p.report(|k, v| notes.push((k, v)));
        let map: std::collections::BTreeMap<u16, u32> = notes.into_iter().collect();
        assert_eq!(map.get(&0x647).copied(), Some(exp_area));
        assert_eq!(map.get(&0x648).copied(), Some(1)); // Kind::Mismatch
        assert_eq!(map.get(&0x649).copied(), Some(off as u32));
        assert_eq!(map.get(&0x64c).copied(), Some(0));
        assert_eq!(map.get(&0x64e).copied(), Some(val));
    };
    // Phase 61 hardware refusal reproduction: non-CE Executed rejects INSTANCE +0xac = 0x7.
    run_non_ce_with(0xac, 0x0000_0007, 8);
    // Phase 62 hardware refusal reproduction: non-CE Executed rejects RAMFC +0xe4 = 0x10.
    run_non_ce_with(0xe4, 0x0000_0010, 12);

    // CE copy path with clean RAMFC +0xe4 = 0x0 also passes completely (0x10 is tested in resident_evict_saved_ce).
    let (p_zero, _) = ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |_| {},
        |io| {
            io.vram.insert(RESIDENT_INSTANCE + 0xe4, 0x0000_0000);
        },
        None,
    );
    assert!(p_zero.sample.is_none());

    // CE copy path rejects every invalid bit/combo on RAMFC +0xe4 and preserves quarantine.
    for bad in [
        0x0000_0001u32,
        0x0000_0004,
        0x0000_0011,
        0x0000_0020,
        0x0000_0030,
        0x8000_0010,
    ] {
        let (p_bad, _) = ce_copy_cycle(
            0x0000_0007,
            0x0000_0321,
            0x0000_0009,
            |_| {},
            |io| {
                io.vram.insert(RESIDENT_INSTANCE + 0xe4, bad);
            },
            Some((35, -116)),
        );
        let mut notes = Vec::new();
        p_bad.report(|k, v| notes.push((k, v)));
        let map: std::collections::BTreeMap<u16, u32> = notes.into_iter().collect();
        assert_eq!(map.get(&0x647).copied(), Some(12)); // Area::Ramfc
        assert_eq!(map.get(&0x648).copied(), Some(1)); // Kind::Mismatch
        assert_eq!(map.get(&0x649).copied(), Some(0xe4));
        assert_eq!(map.get(&0x64c).copied(), Some(0));
        assert_eq!(map.get(&0x64e).copied(), Some(bad));
    }

    // CE copy path rejects unreadable RAMFC +0xe4 (Kind::Unreadable = 2) and preserves quarantine.
    // Skip pbdma_observation::saved()'s two binding() reads of +0xe8 (MockPramin matches target and target+4).
    let (p_unr, _) = ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |_| {},
        |io| {
            io.fail_read_phys = Some(RESIDENT_INSTANCE + 0xe4);
            io.fail_read_skip = 2;
            io.fail_read_remaining = 1;
        },
        Some((35, -116)),
    );
    let mut notes = Vec::new();
    p_unr.report(|k, v| notes.push((k, v)));
    let map: std::collections::BTreeMap<u16, u32> = notes.into_iter().collect();
    assert_eq!(map.get(&0x647).copied(), Some(12)); // Area::Ramfc
    assert_eq!(map.get(&0x648).copied(), Some(2)); // Kind::Unreadable
    assert_eq!(map.get(&0x649).copied(), Some(0xe4));
}

#[test]
fn gp104_ce_copy_rejects_last_three_ramfc_words_and_post_image_restitution_faults() {
    // Individual corruptions of the last 3 RAMFC words checked after +0xe4.
    // Note: +0xe8 (CHID) is already double-checked by pbdma_observation::saved at ExecReadback (50, -116).
    ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |_| {},
        |io| {
            io.vram.insert(RESIDENT_INSTANCE + 0xe8, 1);
        },
        Some((50, -116)),
    );
    for (off, expected, bad) in [
        (0xf4u64, 0u32, 0x100u32),
        (0xf8, 0x1000_3080, 0x1000_3081),
    ] {
        let (p_bad, _) = ce_copy_cycle(
            0x0000_0007,
            0x0000_0321,
            0x0000_0009,
            |_| {},
            |io| {
                io.vram.insert(RESIDENT_INSTANCE + off, bad);
            },
            Some((35, -116)),
        );
        let mut notes = Vec::new();
        p_bad.report(|k, v| notes.push((k, v)));
        let map: std::collections::BTreeMap<u16, u32> = notes.into_iter().collect();
        assert_eq!(map.get(&0x647).copied(), Some(12)); // Area::Ramfc
        assert_eq!(map.get(&0x648).copied(), Some(1)); // Kind::Mismatch
        assert_eq!(map.get(&0x649).copied(), Some(off as u32));
        assert_eq!(map.get(&0x64c).copied(), Some(expected));
        assert_eq!(map.get(&0x64e).copied(), Some(bad));
    }

    // Step::CheckWithdrawal (36): non-zero CCSR status after ImageAfter passes.
    let (p36, _) = ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |_| {},
        |io| {
            io.plain_regs.insert(0x800004, 1);
        },
        Some((36, -116)),
    );
    assert_eq!(p36.sample, Some((0x800004, 1)));

    // Step::EraseList (37): non-zero readback on runlist buffer 0 after zeroing.
    let (mut m37, b37, floor37, saved37) = private_fixture();
    let rl0 = m37.engine.runlist_bufs[0][0];
    let mut p37 = PrivateProbe::new();
    p37.execute = true;
    p37.resident_end = true;
    p37.ce_copy = true;
    m37.mock.with(|io| {
        ce_copy_init_regs(io, 0x0000_0007, 0x0000_0321, 0x0000_0009);
        io.private_put = Some(post_private_ce);
        io.private_schedule = Some(ce_copy_schedule);
        io.private_get = Some(|_, _| Ok(1));
        io.private_bar1_pair = Some([CE_COPY_END; 2]);
        io.private_suspended = Some(|_, _| Ok(CE_COPY_FINISHED));
        io.pfifo_effect = Some(resident_evict_saved_ce);
        io.private_power = Some(ce_raz_wi);
    });
    let mut cleared37 = false;
    let r37 = crate::clock::with_monotonic_step(1000, || {
        private_cycle(&mut m37.engine, &b37, floor37, saved37, &mut p37, |_, point| {
            if point == gp104_private::Boundary::Withdrawn {
                m37.mock.with(|io| {
                    io.vram.insert(PRIVATE_USERD + 0x88, 1);
                    io.write64(PRIVATE_USERD + 0x40, CE_COPY_POINTERS);
                    io.ones_read_phys = Some(rl0);
                    io.ones_read_remaining = 1;
                });
            }
            if point == gp104_private::Boundary::Cleared {
                cleared37 = true;
            }
            Ok(())
        })
    });
    assert_eq!(r37.err(), Some(-116));
    assert_eq!(p37.step as u32, 37);
    assert!(!cleared37);

    // Step::EraseTables (38): non-zero readback inside [CE_COPY_START, start) during EraseTables.
    // RESIDENT_INSTANCE + 0x300 is untouched by Command::finish and verify_image.
    ce_copy_cycle(
        0x0000_0007,
        0x0000_0321,
        0x0000_0009,
        |_| {},
        |io| {
            io.ones_read_phys = Some(RESIDENT_INSTANCE + 0x300);
            io.ones_read_skip = 0;
            io.ones_read_remaining = 1;
        },
        Some((38, -116)),
    );

    // Step::CheckFinal (39): lost lease at Boundary::Cleared preserves quarantine.
    let (mut m39, b39, floor39, saved39) = private_fixture();
    let old39 = m39.engine.vram_cursor;
    let mut p39 = PrivateProbe::new();
    p39.execute = true;
    p39.resident_end = true;
    p39.ce_copy = true;
    m39.mock.with(|io| {
        ce_copy_init_regs(io, 0x0000_0007, 0x0000_0321, 0x0000_0009);
        io.private_put = Some(post_private_ce);
        io.private_schedule = Some(ce_copy_schedule);
        io.private_get = Some(|_, _| Ok(1));
        io.private_bar1_pair = Some([CE_COPY_END; 2]);
        io.private_suspended = Some(|_, _| Ok(CE_COPY_FINISHED));
        io.pfifo_effect = Some(resident_evict_saved_ce);
        io.private_power = Some(ce_raz_wi);
    });
    let r39 = crate::clock::with_monotonic_step(1000, || {
        private_cycle(&mut m39.engine, &b39, floor39, saved39, &mut p39, |_, point| {
            if point == gp104_private::Boundary::Withdrawn {
                m39.mock.with(|io| {
                    io.vram.insert(PRIVATE_USERD + 0x88, 1);
                    io.write64(PRIVATE_USERD + 0x40, CE_COPY_POINTERS);
                });
            }
            if point == gp104_private::Boundary::Cleared {
                return Err(-116);
            }
            Ok(())
        })
    });
    assert_eq!(r39.err(), Some(-116));
    assert_eq!(p39.step as u32, 39);
    assert_ne!(m39.engine.vram_cursor, old39);
}
