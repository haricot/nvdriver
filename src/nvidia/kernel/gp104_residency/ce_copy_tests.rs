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

fn ce_copy_init_regs(io: &mut MockPramin, pce_map: u32, pce2lce: u32, grce: u32) {
    io.plain_regs.extend([
        (0x10_4028, pce_map),
        (0x10_402c, pce2lce),
        (0x10_4034, grce),
        (0x10_440c, 0),
        (0x10_448c, 0),
        (0x10_4410, 0),
        (0x10_4490, 0),
        (0x10_6000, 0),
        (0x10_6004, 0),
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
        for (offset, val) in [0x14, 0x18, 0x5c].into_iter().zip(CE_COPY_FINISHED) {
            io.vram.insert(RESIDENT_INSTANCE + offset, val);
        }
        io.vram.insert(RESIDENT_INSTANCE + 0xac, 0x0300_0000);
        io.vram.insert(RESIDENT_INSTANCE + 0x84, 0x6040_0000);
    }
}

#[test]
fn gp104_ce_copy_dual_4k_programs_verifies_and_restores_mapping() {
    let (p, writes) = ce_copy_cycle(0x0000_000f, 0x7777_7210, 0x0000_0000, |_| {}, |_| {}, None);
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
            (0x10_402c, 0x7777_7210),
            (0x10_4034, 0x0000_0000),
        ]
    );
    let mut notes = Vec::new();
    p.report_fifo(|k, v| {
        if (0x740..=0x74b).contains(&k) {
            notes.push((k, v));
        }
    });
    assert_eq!(notes.len(), 12);
    assert_eq!(notes[0], (0x740, 0x0000_000f));
    assert_eq!(notes[1], (0x741, 0x7777_7210));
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
    let (p, writes) = ce_copy_cycle(0x0000_000f, 0x7777_7321, 0x0000_0009, |_| {}, |_| {}, None);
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
fn gp104_ce_copy_rejects_corruption_and_engine_errors() {
    // 1. 1-bit flip in DST0 before finish.
    ce_copy_cycle(
        0x0000_000f,
        0x7777_7321,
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
        0x0000_000f,
        0x7777_7321,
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
        0x0000_000f,
        0x7777_7321,
        0x0000_0009,
        |_| {},
        |io| {
            let v = io.vram.get(&CE_COPY_SRC0).copied().unwrap();
            io.vram.insert(CE_COPY_SRC0, v ^ 2);
        },
        Some((50, -116)),
    );
    // 4. PCE0 absent in 0x104028.
    ce_copy_cycle(0x0000_000e, 0x7777_7321, 0x0000_0009, |_| {}, |_| {}, Some((54, -116)));
    // 5. Non-zero LAUNCHERR on CE0 at start.
    ce_copy_cycle(
        0x0000_000f,
        0x7777_7321,
        0x0000_0009,
        |io| {
            io.plain_regs.insert(0x10_6000, 1);
        },
        |_| {},
        Some((54, -116)),
    );
    // 6. Non-zero INTR_STATUS on CE1 at start.
    ce_copy_cycle(
        0x0000_000f,
        0x7777_7321,
        0x0000_0009,
        |io| {
            io.plain_regs.insert(0x10_4490, 2);
        },
        |_| {},
        Some((54, -116)),
    );
    // 7. Copy not performed (DST0 still holds sentinel).
    ce_copy_cycle(
        0x0000_000f,
        0x7777_7321,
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
        0x0000_000f,
        0x7777_7210,
        0x0000_0000,
        |io| {
            io.private_power = Some(|io, reg, val| {
                if reg == 0x10_402c && val == 0x7777_7210 {
                    io.plain_regs.insert(0x10_402c, 0x7777_7321);
                }
            });
        },
        |_| {},
        Some((57, -116)),
    );
    // Force readback mismatch when Window::stop restores 0x104034.
    ce_copy_cycle(
        0x0000_000f,
        0x7777_7210,
        0x0000_0000,
        |io| {
            io.private_power = Some(|io, reg, val| {
                if reg == 0x10_4034 && val == 0x0000_0000
                    && io.plain_regs.get(&0x10_402c).copied() == Some(0x7777_7210)
                {
                    io.plain_regs.insert(0x10_4034, 0x0000_0009);
                }
            });
        },
        |_| {},
        Some((57, -116)),
    );
}
