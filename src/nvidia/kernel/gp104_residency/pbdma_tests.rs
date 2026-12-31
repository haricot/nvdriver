// SPDX-License-Identifier: MIT
// Synthetic internal registers. The hardware archives contain no CHID,
// PBDMA cursor or RAMFC cursor readings for the resident channel.
fn internal_notes(p: &PrivateProbe) -> Vec<u32> {
    let mut notes = Vec::new();
    p.report_fifo(|key, word| {
        if (0x700..=0x732).contains(&key) {
            assert_eq!(key as usize, 0x700 + notes.len());
            notes.push(word);
        }
    });
    notes
}

fn internal_refusal(
    configure: impl FnOnce(&mut MockPramin),
    step: u32,
    error: i32,
) -> PrivateProbe {
    let (mut m, b, floor, saved) = private_fixture();
    let mut probe = PrivateProbe::new();
    probe.execute = true;
    m.mock.with(|io| {
        io.private_put = Some(post_private);
        io.private_schedule = Some(execute_private);
        configure(io);
    });
    let err = crate::clock::with_monotonic_step(50_000, || {
        private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |_, point| {
            assert!(!matches!(
                point,
                gp104_private::Boundary::Withdrawn | gp104_private::Boundary::Cleared
            ));
            Ok(())
        })
        .unwrap_err()
    });
    assert_eq!((probe.step as u32, err), (step, error));
    assert!(probe.execution.is_none());
    m.mock.with(|io| {
        if userd_notes(&probe).is_empty() {
            assert!(l2_writes(io).is_empty());
        }
        assert_eq!((io.sched_disabled, io.runlist_status), (0x7f, 2));
        assert_ne!(io.plain_regs[&0x800000], 0);
        assert_ne!(io.read64(PRIVATE_SIGNAL), 0);
        assert_eq!(io.plain_regs[&0x200], 0x400071e1);
        assert!(!io.reg_writes.iter().any(|&(reg, _)| reg == 0x2634));
    });
    probe
}

#[test]
fn gp104_resident_private_execute_internal_pairs_both_lanes_with_the_right_view() {
    // All values other than the two user views and TSG status are
    // artificial. Even a matching PBDMA triplet cannot lift the timeout.
    let p = internal_refusal(
        |io| {
            io.private_schedule = Some(|io, mask| {
                split_userd_backing(io, mask);
                let instance = PRIVATE_PUSH + 8192;
                if mask == 0x7e {
                    io.plain_regs.extend([
                        (0x3080, 0x10003000),
                        (0x40120, 0x2000),
                        (0x3084, 0x08040480),
                        (0x42120, 7),
                        (0x40014, 1),
                        (0x40018, PRIVATE_END),
                        (0x4005c, PRIVATE_END),
                        (0x42014, 3),
                        (0x42018, 4),
                        (0x4205c, 5),
                        (0x40050, 0xbad00000),
                        (0x40060, u32::MAX),
                    ]);
                } else {
                    io.plain_regs.extend([
                        (0x3080, 0),
                        (0x40120, 8),
                        (0x3084, 0x3000),
                        (0x42120, 0x2000),
                        (0x42014, 1),
                        (0x42018, 6),
                        (0x4205c, 7),
                    ]);
                    io.vram.extend([
                        (instance + 0x14, 1),
                        (instance + 0x18, 8),
                        (instance + 0x5c, 9),
                    ]);
                }
            });
            io.private_get = Some(|_, _| Ok(1));
            io.private_bar1_pair = Some([PRIVATE_END; 2]);
            io.private_suspended = Some(|_, _| Ok([1, PRIVATE_END, PRIVATE_END]));
        },
        48,
        -110,
    );
    let words = internal_notes(&p);
    let views = userd_notes(&p);
    assert_eq!(words.len(), 40);
    assert_eq!(words[0], views[1]);
    assert!(words[0] > 2);
    assert_eq!(words[20], views[1]);
    assert_eq!(
        &words[1..6],
        &[0x801fe21c, 0x10003000, 0x2000, 0x08040480, 7]
    );
    assert_eq!(&words[15..20], &words[1..6]);
    assert_eq!(
        &words[6..15],
        &[1, PRIVATE_END, PRIVATE_END, 3, 4, 5, 0, 0, 0]
    );
    assert_eq!(&words[21..26], &[0x801fe21c, 0, 8, 0x3000, 0x2000]);
    assert_eq!(&words[35..40], &words[21..26]);
    assert_eq!(
        &words[26..35],
        &[1, PRIVATE_END, PRIVATE_END, 1, 6, 7, 1, 8, 9]
    );
    assert_eq!(&views[21..23], &[0xd, 0]);
    assert_eq!(&views[23..35], &views[36..48]);
}

#[test]
fn gp104_resident_private_execute_internal_no_splicing_across_a_fault() {
    // Interrupt the second comparison after its BAR1 read. Preserve
    // the entire first comparison, including the changing CHID.
    let p = internal_refusal(
        |io| {
            io.private_schedule = Some(|io, mask| {
                delayed_userd(io, mask);
                io.plain_regs
                    .extend([(0x3080, 0x3000), (0x40120, 0x2000), (0x40014, 1)]);
            });
            io.private_get = Some(|io, _| {
                if io.private_get_reads == 1 {
                    io.plain_regs.extend([(0x40120, 0x2001), (0x40014, 2)]);
                } else {
                    io.plain_regs.insert(0x42120, 0xbad00000);
                }
                Ok(1)
            });
        },
        48,
        -5,
    );
    let words = internal_notes(&p);
    assert_eq!(words.len(), 20);
    assert_eq!(
        (words[0], words[3], words[6], words[17]),
        (1, 0x2000, 1, 0x2001)
    );
    assert_eq!(&userd_notes(&p)[..2], &[1, 1]);
}

#[test]
fn gp104_resident_private_execute_internal_rejects_bad_reads_and_changed_bindings() {
    for fault in 0..5 {
        let p = internal_refusal(
            |io| {
                io.private_schedule = Some(match fault {
                    0 => |io, mask| {
                        execute_private(io, mask);
                        io.plain_regs.insert(0x4205c, u32::MAX);
                    },
                    1 => |io, mask| {
                        execute_private(io, mask);
                        io.fail_read_phys = Some(PRIVATE_PUSH + 8192 + 0x14);
                        io.fail_read_remaining = 1;
                    },
                    2 => |io, mask| {
                        execute_private(io, mask);
                        io.vram.insert(PRIVATE_PUSH + 8192 + 0x5c, u32::MAX);
                    },
                    3 => |io, mask| {
                        execute_private(io, mask);
                        io.plain_regs.insert(0x800000, 0x801fe221);
                    },
                    _ => |io, mask| {
                        execute_private(io, mask);
                        io.vram.insert(PRIVATE_PUSH + 8192 + 8, 0);
                    },
                });
            },
            48,
            if fault < 3 { -5 } else { -116 },
        );
        assert!(internal_notes(&p).is_empty());
        assert!(userd_notes(&p).is_empty());
    }
}

#[test]
fn gp104_resident_private_execute_internal_parked_mapping_change_vetoes_retirement() {
    let p = internal_refusal(
        |io| {
            io.private_suspended = Some(|io, _| {
                io.vram.insert(PRIVATE_PUSH + 8192 + 0x48, 0);
                Ok([1, PRIVATE_END, PRIVATE_END])
            });
        },
        49,
        -116,
    );
    assert_eq!(internal_notes(&p).len(), 20);
    assert_eq!(userd_notes(&p)[35], 2);
}

#[test]
fn gp104_resident_private_execute_internal_advance_inside_identity_window() {
    crate::clock::with_monotonic_step(1_000, || {
        for after_l2 in [false, true] {
            let (mut m, b, floor, saved) = private_fixture();
            let mut p = PrivateProbe::new();
            p.execute = true;
            m.mock.with(|io| {
                io.private_put = Some(post_private);
                io.private_schedule = Some(if after_l2 {
                    |io, mask| {
                        execute_private(io, mask);
                        if mask == 0x7e {
                            io.plain_regs.insert(0x12006c, 8);
                            // Three GP_GET reads at polls 1 and 2, one
                            // at poll 3, then the outer read at poll 4.
                            io.read_seq.insert(0x700088, [0; 8].into());
                        }
                    }
                } else {
                    |io, mask| {
                        execute_private(io, mask);
                        if mask == 0x7e {
                            io.read_seq.insert(0x700088, [0].into());
                        }
                    }
                });
                io.private_get = Some(|_, _| Ok(1));
            });
            let result = private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, _| Ok(()));
            let a = userd_notes(&p);
            assert!(result.is_ok(), "{result:?} {a:?} step {:?}", p.step);
            assert_eq!(&a[6..10], &[1, 1, 1, 0]);
            if after_l2 {
                assert_eq!(&a[..2], &[4, 5]);
                assert_eq!(&a[18..21], &[2, 7, 8]);
                assert!(a[4] < a[3] && a[3] < a[14]);
                assert_eq!(a[14], a[5]);
            } else {
                assert_eq!(&a[..2], &[2, 2]);
                assert!(a[3] < a[4]);
                assert_eq!(a[14], u32::MAX);
            }
        }
    });
}

include!("resident_end_tests.rs");
include!("ce_copy_tests.rs");
include!("sm61_compute_tests.rs");
