// SPDX-License-Identifier: MIT
// Every case below pins the claim. Even a perfect post-suspension sample
// must not resurrect an expired command or allow a channel withdrawal.
fn refused_quad(
    configure: impl FnOnce(&mut MockPramin),
    step: u32,
    rc: i32,
    suspended_reads: u32,
) -> Vec<u32> {
    let (mut m, b, floor, saved) = private_fixture();
    let mut p = PrivateProbe::new();
    p.execute = true;
    m.mock.with(|io| {
        io.private_put = Some(post_private);
        io.private_schedule = Some(execute_private);
        configure(io);
    });
    let err = crate::clock::with_monotonic_step(50_000, || {
        private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
            assert!(!matches!(
                point,
                gp104_private::Boundary::Withdrawn | gp104_private::Boundary::Cleared
            ));
            Ok(())
        })
        .unwrap_err()
    });
    assert_eq!((p.step as u32, err), (step, rc));
    assert!(p.execution.is_none());
    m.mock.with(|io| {
        assert_eq!(io.private_suspended_reads, suspended_reads);
        assert_eq!((io.sched_disabled, io.runlist_status), (0x7f, 2));
        assert_ne!(io.plain_regs[&0x800000], 0);
        assert_eq!(io.plain_regs[&0x200], 0x400071e1);
        assert_ne!(io.read64(PRIVATE_SIGNAL), 0);
    });
    userd_notes(&p)
}

#[test]
fn gp104_resident_private_execute_quad_late_alignment_never_retires() {
    // uYxt05wR supplied the active GP pair. Ordinary PRAMIN pointers
    // and every post-suspend value in this fixture are synthetic.
    let a = refused_quad(
        |io| {
            io.private_schedule = Some(|io, mask| {
                delayed_userd(io, mask);
                if mask == 0x7f {
                    io.vram.insert(PRIVATE_USERD + 0x88, 1);
                }
            });
            io.private_get = Some(|_, _| Ok(1));
        },
        48,
        -110,
        1,
    );
    assert_eq!(a.len(), 48);
    assert_eq!(&a[6..9], &[0, 1, 0]);
    assert_eq!((a[3], a[14]), (u32::MAX, u32::MAX));
    assert_eq!(&a[18..23], &[2, 7, 8, 1, 0]);
    assert_eq!(a[35], 1);
    assert_eq!(&a[23..27], &[0, 1, PRIVATE_END, PRIVATE_END]);
    assert_eq!(&a[31..35], &a[23..27]);
    for row in a[36..].chunks_exact(4) {
        assert_eq!(row, &[1, 1, PRIVATE_END, PRIVATE_END]);
    }
}

#[test]
fn gp104_resident_private_execute_quad_distinguishes_pointer_splits() {
    for (offset, mask) in [(0x44, 4), (0x40, 8)] {
        let a = refused_quad(
            |io| {
                io.private_schedule = Some(if offset == 0x44 {
                    |io, disabled| {
                        delayed_userd(io, disabled);
                        io.vram.insert(PRIVATE_USERD + 0x44, 0);
                    }
                } else {
                    |io, disabled| {
                        delayed_userd(io, disabled);
                        io.vram.insert(PRIVATE_USERD + 0x40, 0);
                    }
                });
                io.private_get = Some(|_, _| Ok(1));
                io.private_bar1_pair = Some([PRIVATE_END; 2]);
                io.private_suspended = Some(|_, _| Ok([1, PRIVATE_END, PRIVATE_END]));
            },
            48,
            -110,
            1,
        );
        assert_eq!(&a[21..23], &[1 | mask, 0]);
        assert_eq!(a[35], 1);
        assert_eq!(&a[36..], &a[23..35]);
    }
}

#[test]
fn gp104_resident_private_execute_quad_parked_veto_and_partial_reads() {
    for (fault, rc) in [(0, -116), (1, -116), (2, -5), (3, -5)] {
        let a = refused_quad(
            |io| {
                io.private_suspended = Some(match fault {
                    0 => |_, _| Ok([0, PRIVATE_END, PRIVATE_END]),
                    1 => |io, addr| {
                        io.vram.insert(addr + 0x40, PRIVATE_END - 4);
                        Ok([1, PRIVATE_END, PRIVATE_END])
                    },
                    2 => |_, _| Err(-5),
                    _ => |io, addr| {
                        io.fail_read_phys = Some(addr + 0x44);
                        io.fail_read_remaining = 1;
                        Ok([1, PRIVATE_END, PRIVATE_END])
                    },
                });
            },
            49,
            rc,
            1,
        );
        assert_eq!(&a[21..23], &[0, 0]);
        if fault < 2 {
            assert_eq!(a[35], 1);
            assert_eq!(
                a[if fault == 0 { 40 } else { 47 }],
                if fault == 0 { 0 } else { PRIVATE_END - 4 }
            );
        } else {
            assert_eq!(a[35], 2);
            assert_eq!(&a[36..], &[0; 12]);
        }
    }
}

#[test]
fn gp104_resident_private_execute_quad_first_error_is_terminal() {
    // A transport timeout is not a normal expiry of the poll loop.
    let a = refused_quad(
        |io| {
            io.private_schedule = Some(delayed_userd);
            io.private_get = Some(|io, _| {
                if io.private_get_reads == 1 {
                    Ok(1)
                } else {
                    Err(-110)
                }
            });
        },
        48,
        -110,
        0,
    );
    assert_eq!(a[0], 1);
    assert_eq!(&a[35..], &[0; 13]);
    let a = refused_quad(
        |io| {
            io.private_schedule = Some(delayed_userd);
            io.private_get = Some(|_, _| Ok(1));
            io.private_suspended = Some(|_, _| Err(-5));
        },
        48,
        -110,
        1,
    );
    assert_eq!(a[35], 2);
    assert_eq!(&a[36..], &[0; 12]);
}

#[test]
fn gp104_resident_private_execute_quad_post_l2_transition_refuses() {
    let a = refused_quad(
        |io| {
            io.private_schedule = Some(delayed_userd);
            io.private_bar1_pair = Some([PRIVATE_END; 2]);
            io.private_get = Some(|io, addr| {
                if io.private_get_reads == 3 {
                    io.vram.insert(addr + 0x88, 1);
                }
                if io.private_get_reads == 4 {
                    io.vram.insert(addr + 0x44, 0);
                }
                Ok(1)
            });
        },
        48,
        -116,
        0,
    );
    assert_eq!(&a[6..9], &[1, 1, 1]);
    assert_eq!(&a[18..23], &[2, 7, 8, 1, 5]);
    assert_eq!(a[35], 0);
}

// Model a resident channel whose backing page still contains the posted
// GP_PUT and three zero words. The semaphore lives on a separate page.
fn split_userd_backing(io: &mut MockPramin, mask: u32) {
    delayed_userd(io, mask);
    if mask == 0x7e {
        io.write64(PRIVATE_USERD + 0x40, 0);
    }
}

#[test]
fn gp104_resident_private_execute_quad_three_stale_words_pin_the_channel() {
    let a = refused_quad(
        |io| {
            io.private_schedule = Some(split_userd_backing);
            io.private_get = Some(|_, _| Ok(1));
            io.private_bar1_pair = Some([PRIVATE_END; 2]);
            io.private_suspended = Some(|_, _| Ok([1, PRIVATE_END, PRIVATE_END]));
        },
        48,
        -110,
        1,
    );
    assert_ne!(a[2], u32::MAX);
    assert_eq!(a[3], u32::MAX);
    assert_eq!(&a[18..23], &[2, 7, 8, 0xd, 0]);
    assert_eq!(a[35], 1);
    let bracket = [0, 1, 0, 0, 1, 1, PRIVATE_END, PRIVATE_END, 0, 1, 0, 0];
    assert_eq!(&a[23..35], &bracket);
    assert_eq!(&a[36..], &bracket);
}

#[test]
fn gp104_resident_private_execute_quad_equal_short_pointers_are_incomplete() {
    // The ordinary FIFO pending predicate would clear both pairs.
    // Even unanimous reads and a fresh token cannot move the packet end.
    let short = PRIVATE_END - 4;
    let a = refused_quad(
        |io| {
            io.private_schedule = Some(|io, mask| {
                execute_private(io, mask);
                if mask == 0x7e {
                    for off in [0x40, 0x44] {
                        io.vram.insert(PRIVATE_USERD + off, PRIVATE_END - 4);
                    }
                }
            });
        },
        48,
        -110,
        1,
    );
    assert_ne!(a[2], u32::MAX);
    assert_eq!(&a[18..23], &[0; 5]);
    assert_eq!(a[35], 1);
    for row in a[23..35].chunks_exact(4).chain(a[36..].chunks_exact(4)) {
        assert_eq!(row, &[1, 1, short, short]);
    }
}

#[test]
fn gp104_resident_private_execute_quad_convergence_requires_fresh_signal_at_park() {
    // Synthetic continuation. The third bracket crosses from stale to
    // current. Only the next stable bracket can complete the active wait.
    for lose_signal in [false, true] {
        let (mut m, b, floor, saved) = private_fixture();
        let mut p = PrivateProbe::new();
        p.execute = true;
        m.mock.with(|io| {
            io.private_put = Some(post_private);
            io.private_schedule = Some(if lose_signal {
                |io, mask| {
                    split_userd_backing(io, mask);
                    if mask == 0x7f {
                        assert_ne!(io.read64(PRIVATE_SIGNAL), 0);
                        io.vram.insert(PRIVATE_SIGNAL, 0);
                    }
                }
            } else {
                split_userd_backing
            });
            io.private_bar1_pair = Some([PRIVATE_END; 2]);
            io.private_get = Some(|io, addr| {
                if io.private_get_reads == 3 {
                    assert_eq!(l2_writes(io), CLEAN_INVALIDATE);
                    io.vram.insert(addr + 0x88, 1);
                    io.write64(addr + 0x40, PRIVATE_POINTERS);
                }
                Ok(1)
            });
        });
        let mut withdrawn = false;
        let result = crate::clock::with_monotonic_step(1_000, || {
            private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
                if point == gp104_private::Boundary::Withdrawn {
                    assert!(!lose_signal);
                    withdrawn = true;
                }
                Ok(())
            })
        });
        let a = userd_notes(&p);
        assert_eq!(&a[..2], &[4, 5]);
        assert_eq!(&a[18..23], &[2, 7, 8, 0xd, 0xd]);
        assert_eq!(
            (withdrawn, p.execution.is_some()),
            (!lose_signal, !lose_signal)
        );
        if lose_signal {
            assert_eq!((p.step as u32, result.unwrap_err()), (49, -116));
            assert_eq!(a[35], 0);
            m.mock.with(|io| {
                assert_eq!((io.sched_disabled, io.runlist_status), (0x7f, 2));
                assert_ne!(io.plain_regs[&0x800000], 0);
                assert_ne!(io.vram[&(PRIVATE_PUSH + 40)], 0);
            });
        } else {
            result.unwrap();
            assert_eq!(a[35], 1);
            let proof = p.execution.unwrap();
            assert_ne!(proof[5], 0);
            assert_eq!((proof[9], proof[11]), (proof[5], proof[5]));
        }
    }
}
