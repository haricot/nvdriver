// SPDX-License-Identifier: MIT
// This host model follows the programmed addresses, not a software
// completion counter. A parked submission never calls the consumer.
const PRIVATE_USERD: u64 = 0x1_fec4_0000;
const PRIVATE_PUSH: u64 = 0x1_fe21_a000;
const PRIVATE_SIGNAL: u64 = PRIVATE_PUSH + 4096;

fn post_private(io: &mut MockPramin, userd: u64) -> Result<(), i32> {
    assert_eq!(io.sched_disabled, 0x7f);
    assert_eq!(io.runlist_status, 2);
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
    io.vram.insert(PRIVATE_USERD + 0x88, 1);
}

#[test]
fn gp104_resident_private_execute_and_drain() {
    let (mut m, b, floor, saved) = private_fixture();
    let old = m.engine.vram_cursor;
    let mut probe = PrivateProbe::new();
    probe.execute = true;
    m.mock.with(|io| {
        io.private_put = Some(post_private);
        io.private_schedule = Some(execute_private);
    });
    let mut drained = false;
    let result = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |_, point| {
        if point == gp104_private::Boundary::Withdrawn {
            m.mock.with(|io| {
                assert_eq!(io.sched_disabled, 0x7f);
                assert_eq!(io.runlist_status, 0);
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
    let proof = probe.execution.unwrap();
    let token = proof[5];
    assert_ne!(token, 0);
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
