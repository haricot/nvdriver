// SPDX-License-Identifier: MIT
// Compare actual MMIO writes. The model's tlb_commands records a snapshot
// of the last selected PDB even when no selector was written this time.
const TLB_TRIGGER: u64 = 0x100cbc;
const GLOBAL_TRIGGER: (u64, u32) = (TLB_TRIGGER, 0x800000c3);

fn tlb_writes(io: &MockPramin) -> Vec<(u64, u32)> {
    io.reg_writes
        .iter()
        .copied()
        .filter(|(r, _)| matches!(*r, 0x100cb8 | 0x100cec | TLB_TRIGGER))
        .collect()
}

fn private_tlb_trace(io: &MockPramin, globals: usize) {
    // The targeted BAR1 binding still selects both PDB words.
    let mut expected = vec![
        (0x100cb8, 0x01fec3a0),
        (0x100cec, 0),
        (TLB_TRIGGER, 0x800000c5),
    ];
    expected.extend(core::iter::repeat_n(GLOBAL_TRIGGER, globals));
    assert_eq!(tlb_writes(io), expected);
}

#[test]
fn gp104_resident_private_execute_tlb_trace_and_drain_boundaries() {
    use gp104_private::Boundary::*;
    for failure in 0..=4 {
        let (mut m, b, floor, saved) = private_fixture();
        let initial = m.engine.vram_cursor;
        let mut p = PrivateProbe::new();
        p.execute = true;
        m.mock.with(|io| {
            io.private_put = Some(|io, addr| {
                private_tlb_trace(io, 7);
                post_private(io, addr)
            });
            io.private_schedule = Some(execute_private);
        });
        let mut observed = Vec::new();
        let result = crate::clock::with_monotonic_step(1000, || {
            private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
                let globals = match point {
                    Entry => 0,
                    Prepared => 5,
                    Withdrawn => 7,
                    Cleared => 8,
                };
                observed.push(globals);
                m.mock.with(|io| private_tlb_trace(io, globals));
                if point == Withdrawn {
                    if failure == 1 {
                        return Err(-5);
                    }
                    m.mock.with(|io| match failure {
                        2 => io.mmu_ctrl_val = 0x8000, // no space for the last trigger
                        3 => io.fail_tlb_remaining = 1,
                        4 => io.mmu_ctrl_post_trigger_val = Some(0x10000), // no acknowledgement
                        _ => {}
                    });
                }
                Ok(())
            })
        });
        assert!(!m.engine.gp104_private_execute);
        if failure == 0 {
            assert!(result.is_ok());
            assert_eq!(observed, [0, 5, 7, 8]);
            assert_eq!(m.engine.vram_cursor, initial);
        } else {
            assert_eq!(result.unwrap_err(), -5);
            assert_eq!(observed, [0, 5, 7]);
            assert_eq!(p.step as u32, if failure == 1 { 34 } else { 38 });
            assert_ne!(m.engine.vram_cursor, initial);
            assert_ne!(m.engine.rm_default_pdb, 0);
            m.mock
                .with(|io| private_tlb_trace(io, if failure <= 2 { 7 } else { 8 }));
        }
    }
}

#[test]
fn gp104_resident_private_execute_tlb_scope_and_acknowledgement() {
    let (mut m, _, _, _) = private_fixture();
    let e = &mut m.engine;
    let root = 0x1_fe22_9000;
    e.rm_default_pdb = root;
    for (private, chip, vidmem, phys) in [
        (false, ChipId::Gp104, true, root),
        (true, ChipId::Gp100, true, root),
        (true, ChipId::Gp104, false, root),
        (true, ChipId::Gp104, true, root + 4096),
        (true, ChipId::Gp104, true, root),
    ] {
        e.arch_mode = EngineArchMode::Pascal(chip);
        e.gp104_private_execute = private;
        let before = m.mock.with(|io| {
            io.reg_writes.clear();
            io.read_seq
                .insert(0x100c80, [0x8000, 0x10000, 0x10000, 0x8000].into());
            io.bus_flushes
        });
        e.flush_tlb_for_root_checked(UvmPageDirectoryRoot { phys, vidmem })
            .unwrap();
        m.mock.with(|io| {
            let mut expected = Vec::new();
            if !private || chip != ChipId::Gp104 || !vidmem || root != phys {
                expected.extend([
                    (0x100cb8, (phys >> 8) as u32 | if vidmem { 0 } else { 2 }),
                    (0x100cec, 0),
                ]);
            }
            expected.extend([GLOBAL_TRIGGER, (0x70000, 1)]);
            assert_eq!(io.reg_writes, expected);
            assert_eq!(io.bus_flushes, before + 1);
            assert!(io.read_seq[&0x100c80].is_empty());
        });
    }
    // GP104 post-acknowledgement flush (_nv018613rm). A response
    // of 2 must not pass even though bit zero is already clear.
    m.mock.with(|io| {
        io.read_seq.insert(0x70000, [2, 0].into());
    });
    let video = UvmPageDirectoryRoot {
        phys: root,
        vidmem: true,
    };
    assert_eq!(e.flush_tlb_for_root_checked(video), Ok(()));
    m.mock.with(|io| {
        assert!(io.read_seq[&0x70000].is_empty());
        io.bus_flush_readback = 2;
    });
    assert_eq!(e.flush_tlb_for_root_checked(video), Err(status::TIMEOUT));
    m.mock.with(|io| io.bus_flush_readback = 0);
    for bad in [0xbad18000, u32::MAX] {
        for triggered in [false, true] {
            m.mock.with(|io| {
                io.reg_writes.clear();
                let mut words = std::collections::VecDeque::new();
                if triggered {
                    words.push_back(0x10000);
                }
                words.push_back(bad);
                io.read_seq.insert(0x100c80, words);
            });
            assert_eq!(
                e.flush_tlb_for_root_checked(UvmPageDirectoryRoot {
                    phys: root,
                    vidmem: true
                }),
                Err(status::INVALID_STATE)
            );
            m.mock
                .with(|io| assert_eq!(io.reg_writes, &[GLOBAL_TRIGGER][..usize::from(triggered)]));
        }
    }
}

#[test]
fn gp104_resident_private_execute_tlb_rollback_stays_scoped() {
    let (mut m, b, floor, saved) = private_fixture();
    let mut p = PrivateProbe::new();
    p.execute = true;
    m.mock.with(|io| io.fail_tlb_remaining = 1);
    let result = private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
        assert!(point == gp104_private::Boundary::Entry);
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(p.step as u32, 11);
    assert!(!m.engine.gp104_private_execute);
    assert!(p.execution.is_none());
    m.mock.with(|io| {
        // Failed trigger, rollback of the leaves, retirement of created links.
        private_tlb_trace(io, 3);
        assert_eq!(io.sched_disabled, 0x7f);
        assert_eq!(io.plain_regs[&0x200], 0x40007121);
    });
}
