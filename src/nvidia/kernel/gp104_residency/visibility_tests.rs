// SPDX-License-Identifier: MIT
// V8OOFnm9 reached both low pointers at PUSH+48. Delay the independent
// PRAMIN counter, even when the status reads all complete.
fn delayed_userd(io: &mut MockPramin, mask: u32) {
    execute_private(io, mask);
    if mask == 0x7e {
        io.vram.insert(PRIVATE_USERD + 0x88, 0);
        io.write64(PRIVATE_USERD + 0x40, 0x00402030_00402030);
        io.plain_regs.insert(0x12006c, 8);
    }
}

fn l2_writes(io: &MockPramin) -> Vec<(u64, u32)> {
    io.reg_writes
        .iter()
        .copied()
        .filter(|(r, _)| matches!(r, 0x17e2a4 | 0x17e2a0))
        .collect()
}

const CLEAN_INVALIDATE: [(u64, u32); 2] = [(0x17e2a4, 0x70010301), (0x17e2a0, 0x70000301)];

#[test]
fn gp104_resident_private_execute_l2_convergence_requires_new_sample_and_drain() {
    // Host scheduling delays must not consume the simulated command's deadline.
    crate::clock::with_monotonic_step(1_000, verify_l2_convergence);
}

fn verify_l2_convergence() {
    let (mut m, b, floor, saved) = private_fixture();
    let mut p = PrivateProbe::new();
    p.execute = true;
    m.mock.with(|io| {
        io.private_put = Some(post_private);
        io.private_schedule = Some(delayed_userd);
        io.private_get = Some(|io, addr| {
            match io.private_get_reads {
                1 => {
                    io.read_seq.insert(0x70000, [3, 2, 1, 0].into());
                    for i in 0..8 {
                        for r in [0x1402a4, 0x1402a0] {
                            io.read_seq.insert(r + i * 0x2000, [3, 1, 2].into());
                        }
                    }
                }
                2 => assert!(l2_writes(io).is_empty()),
                3 => {
                    assert_eq!(l2_writes(io), CLEAN_INVALIDATE);
                    assert!(io.read_seq.values().all(|q| q.is_empty()));
                    // This triplet is still 0/1/1.
                    io.vram.insert(addr + 0x88, 1);
                }
                4 => assert_eq!(io.read64(addr + 0x88), 0x1_0000_0001),
                _ => panic!("unexpected comparison"),
            }
            Ok(1)
        });
    });
    let mut retired = 0;
    let result = private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
        match point {
            gp104_private::Boundary::Withdrawn => {
                assert_eq!(retired, 0);
                m.mock.with(|io| {
                    assert_eq!((io.sched_disabled, io.runlist_status), (0x7f, 0));
                    assert_eq!(io.plain_regs[&0x200], 0x40007121);
                    assert_eq!(io.plain_regs[&0x800000], 0);
                    assert_ne!(io.read64(PRIVATE_SIGNAL), 0);
                });
                retired = 1;
            }
            gp104_private::Boundary::Cleared => {
                assert_eq!(retired, 1);
                retired = 2;
            }
            _ => {}
        }
        Ok(())
    });
    let a = userd_notes(&p);
    assert!(result.is_ok(), "{result:?} {a:?} step {:?}", p.step);
    assert_eq!(retired, 2);
    assert!(p.execution.is_some());
    assert_eq!(&a[..2], &[4, 5]);
    assert_eq!(&a[6..10], &[1, 1, 1, 1]);
    assert_eq!(&a[18..21], &[2, 7, 8]);
    m.mock.with(|io| {
        assert_eq!(l2_writes(io), CLEAN_INVALIDATE);
        assert_eq!(io.read64(PRIVATE_SIGNAL), 0);
    });
}

fn refuse_visibility(
    inject: impl FnOnce(&mut MockPramin),
    phase: u32,
    rc: i32,
    writes: usize,
) -> PrivateProbe {
    let (mut m, b, floor, saved) = private_fixture();
    let mut p = PrivateProbe::new();
    p.execute = true;
    m.mock.with(|io| {
        io.private_put = Some(post_private);
        io.private_schedule = Some(delayed_userd);
        io.private_get = Some(|_, _| Ok(1));
        inject(io);
    });
    let err = private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
        assert!(!matches!(
            point,
            gp104_private::Boundary::Withdrawn | gp104_private::Boundary::Cleared
        ));
        Ok(())
    })
    .unwrap_err();
    let a = userd_notes(&p);
    assert_eq!((err, p.step as u32), (rc, 48), "{a:?}");
    assert!(p.execution.is_none());
    assert_eq!(
        &a[18..21],
        &[
            if phase == 0 { 0 } else { 2 },
            phase,
            if phase >= 4 { 8 } else { 0 }
        ]
    );
    m.mock.with(|io| {
        assert_eq!(l2_writes(io), &CLEAN_INVALIDATE[..writes]);
        assert_eq!((io.sched_disabled, io.runlist_status), (0x7f, 2));
        assert_ne!(io.plain_regs[&0x800000], 0);
        assert_eq!(io.plain_regs[&0x200], 0x400071e1);
    });
    p
}

#[test]
fn gp104_resident_private_execute_l2_deadline_during_clean_prevents_invalidation() {
    const STEP_NS: u32 = 100_000;
    let p = crate::clock::with_monotonic_step(u64::from(STEP_NS), || {
        refuse_visibility(
            |io| {
                // LTC0 would clear well before the 10,000-read bound, but
                // the shared 50 ms budget expires during these busy reads.
                io.read_seq.insert(0x1402a4, [1; 600].into());
            },
            4,
            -110,
            1,
        )
    });
    // wait() detects the limit at 50 ms. The next clock read timestamps the refusal.
    assert_eq!(&private_samples(&p)[19..21], &[2, 50_000_000 + STEP_NS]);
}

#[test]
fn gp104_resident_private_execute_l2_persistent_split_and_endpoint_regression() {
    refuse_visibility(|_| {}, 7, -110, 2);
    refuse_visibility(
        |io| {
            io.private_get = Some(|io, addr| {
                if io.private_get_reads == 3 {
                    io.write64(addr + 0x40, 0);
                }
                Ok(1)
            })
        },
        7,
        -116,
        2,
    );
    refuse_visibility(
        |io| {
            io.private_get = Some(|io, addr| {
                io.write64(addr + 0x40, 0);
                Ok(1)
            })
        },
        0,
        -110,
        0,
    );
}

#[test]
fn gp104_resident_private_execute_l2_guard_translation_and_topology() {
    for offset in [0x5200, 0x5208, 0, 0x1000, 0x2000, 0x3010, 0x3018, 0x4000] {
        for half in [0, 4] {
            // The very first internal snapshot now verifies the same
            // translation before BAR1 sampling or any L2 operation.
            let p = internal_refusal(
                |io| {
                    let address = 0x1_fec3_a000 + offset + half;
                    *io.vram.entry(address).or_default() ^= 1;
                    io.private_schedule = Some(delayed_userd);
                    io.private_get = Some(|_, _| panic!("BAR1 after translation failure"));
                },
                48,
                -116,
            );
            assert!(internal_notes(&p).is_empty());
            assert!(userd_notes(&p).is_empty());
        }
    }
    refuse_visibility(
        |io| {
            io.private_get = Some(|io, _| {
                io.plain_regs.insert(0x12006c, 7);
                Ok(1)
            })
        },
        3,
        -116,
        0,
    );
    refuse_visibility(
        |io| {
            io.private_get = Some(|io, _| {
                io.bus_flush_readback = 0xbad00000;
                Ok(1)
            })
        },
        2,
        -5,
        0,
    );
}

#[test]
fn gp104_resident_private_execute_l2_checks_every_controller_and_stops_on_fault() {
    for (phase, offset) in [(4, 0x2a4), (5, 0x2a0)] {
        for i in 0..8 {
            refuse_visibility(
                |io| {
                    io.plain_regs
                        .insert(0x140000 + offset + 0x2000 * i, 0xbad00000);
                },
                phase,
                -5,
                (phase - 3) as usize,
            );
        }
        refuse_visibility(
            |io| {
                io.plain_regs.insert(0x140000 + offset, 1);
            },
            phase,
            -110,
            (phase - 3) as usize,
        );
    }
}
