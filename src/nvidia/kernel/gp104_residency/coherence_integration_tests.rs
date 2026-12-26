// SPDX-License-Identifier: MIT
// Run each attempt under the same retained owner and promoted GR channel.
#[test]
fn gp104_resident_dma_requires_live_gr_independent_echo_and_retirement() {
    use transfer::coherence::tests::{run, Fault::*};
    active_gr_tests::registered(|m, _| {
        active_gr_tests::with_active(m, |active| {
            for (fault, rc) in [
                (NoAdmission, -16),
                (Allocation, -12),
                (ForeignPci, -116),
                (ForeignCache, -116),
                (ForeignGeneration, -116),
                (ChangedClass, -116),
                (LostGrant, -116),
                (NoProducer, -110),
                (ReleaseOnly, -5),
                (NoRelease, -110),
                (StaleRelease, -5),
                (StaleWords, -5),
                (WrongData, -5),
                (Source, -5),
                (Guard, -5),
                (Ambiguous, -110),
                (Undrained, -16),
                (CopyFailed, -61),
                (ChangedAfterCopy, -116),
            ] {
                assert_eq!(run(active, m.mock.pci(), fault), Err(rc), "{fault:?}");
            }
            transfer::coherence::tests::exercise(active, m.mock.pci())
        })
        .unwrap();
    });
}

#[test]
fn gp104_resident_ce_joins_queue_before_returning_prepared_dma() {
    active_gr_tests::registered(|m, _| {
        active_gr_tests::with_active(m, |active| {
            transfer::coherence::tests::producer::exercise_queue(active, m.mock.pci());
            Ok(())
        })
        .unwrap();
    });
}

#[test]
fn gp104_resident_terminal_keeps_the_loan_if_either_drain_is_missing() {
    active_gr_tests::registered(|m, _| {
        active_gr_tests::with_active(m, |active| {
            transfer::coherence::tests::producer::exercise_terminal_failure(active, m.mock.pci());
            Ok(())
        })
        .unwrap();
    });
}

// The provider models only the exclusive PCI/CCSR admission and independent
// CE execution/idle observations. The driver owns the page tables, runlist
// buffers, submissions, preemption, unbind and retirement.
mod scheduled {
    use super::*;
    use crate::rmapi_engine::gp104_ce::{Exclusive, Port};
    use activation::Backend;
    use transfer::coherence::{
        ce_owner::{Route, Scheduled},
        nv_rs_gp104_before_copy, nv_rs_gp104_measure_terminal,
        tests::producer::{Break, Peer},
        Target,
    };

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Fault {
        None,
        Ring,
        Push,
        Root,
        Userd,
        Volta,
        Ccsr,
        Redirect,
        Cursor,
        ScrubPending,
        Pending,
        Busy,
        Selector,
        Lane,
        Engine,
        Transition,
        Preempt,
        Unreadable,
        Submit,
        LateReply,
        RouteChanged,
    }

    struct Board<'a> {
        mock: &'a MockPraminGuard,
        peer: Peer,
        base: Option<u64>,
        fault: Fault,
        terminal: bool,
        parked: bool,
        observations: usize,
    }

    // SAFETY: all addresses belong to the isolated PCI/DMA fixture.
    unsafe impl Exclusive for Board<'_> {
        fn current(&mut self) -> Result<Port, i32> {
            assert!(!self.parked, "DMA permission checked after terminal drain");
            self.peer.poll()?;
            self.observations += 1;
            let mut port = self.peer.port();
            if self.observations == 2 && self.fault == Fault::RouteChanged {
                port.tsg += 1;
            }
            Ok(port)
        }
        fn bound(&mut self, r: Route, userd: u64) -> Result<(), i32> {
            let instance = r.instance;
            assert_eq!(r.ring_va, 0x1_0000_0000);
            assert_eq!(r.push_va, 0x1_0000_1000);
            let root = instance + 4096;
            self.mock.with(|m| {
                let pt = root + 0x5000;
                for (offset, addr) in [(0, userd + 4096), (8, userd + 8192)] {
                    assert_eq!(m.read64(pt + offset), (addr >> 4) | 0xd);
                }
                // Independent parent indices for the 4 GiB window.
                for (offset, child) in [
                    (0, 0x1000),
                    (0x1000, 0x2000),
                    (0x2040, 0x3000),
                    (0x3008, 0x5000),
                ] {
                    assert_eq!(m.read64(root + offset), ((root + child) >> 4) | 2);
                }
                assert_eq!(m.read64(root + 0x3000), 0);
                assert_eq!(m.read64(instance + 8), userd | 2);
                assert_eq!(m.read64(instance + 0x200), root | 0xc00);
                assert_eq!(m.read64(instance + 0x208), 0x1_ffff_ffff_ffff);
                // Entire _nv028300rm image from the GP104 instruction
                // oracle, with the subsequent USERD store checked above.
                for offset in (0..0x200).step_by(4) {
                    let expected = match offset {
                        8 => userd as u32 | 2,
                        0x10 => 0xface,
                        0x30 => 0x7fff_f902,
                        0x4c => 0x90001,
                        0x84 => 0x2040_0000,
                        0x94 => 0x3000_0001,
                        0x9c => 0x100,
                        0xe4 => 0x20,
                        0xe8 => 3,
                        0xf8 => 0x1000_3080,
                        _ => 0,
                    };
                    assert_eq!(
                        m.vram.get(&(instance + offset)).copied().unwrap_or(0),
                        expected,
                        "{offset:#x}"
                    );
                }
                let reg = 0x800000 + 8 * u64::from(r.chid);
                assert_eq!(m.plain_regs[&reg], 0x8000_0000 | (instance >> 12) as u32);
                assert!(m.ccsr_writes.ends_with(&[
                    (reg + 4, 0x50000),
                    (reg, m.plain_regs[&reg]),
                    (reg + 4, 0x50400)
                ]));
                match self.fault {
                    Fault::Submit => m.fail_runlist_write = Some(0x2274),
                    Fault::Ring => m.write64(pt, m.read64(pt + 8)),
                    Fault::Push => m.write64(pt + 8, m.read64(pt)),
                    Fault::Root => m.write64(root, 0xffff_ffff_ffff_ffff),
                    Fault::Userd => m.write64(instance + 8, userd),
                    Fault::Volta => {
                        m.vram.insert(instance + 0xf4, 0x1120);
                    }
                    Fault::Ccsr => {
                        m.read_seq.entry(reg + 4).or_default().push_back(6 << 16);
                    }
                    _ => {}
                }
            });
            self.base = Some(userd);
            self.peer.arm(r, userd)
        }
        fn idle(&mut self, r: Route, base: u64) -> Result<(), i32> {
            if self.fault == Fault::Submit {
                self.mock.with(|m| m.fail_runlist_write = None);
            }
            self.peer.retire(r, base)
        }
        fn withdrawn(&mut self, r: Route) -> Result<(), i32> {
            let base = self.base.take().unwrap();
            self.mock.with(|m| {
                let reg = 0x800000 + 8 * u64::from(r.chid);
                assert_eq!(m.plain_regs[&reg], 0);
                assert_eq!(m.ccsr_unbinds.last(), Some(&reg));
                assert_eq!(m.ccsr_disables.last(), Some(&(reg + 4)));
                // INST unbind leaves the selector in the mock. Explicit
                // zero samples are needed before clearing tables, after
                // removal, and on both sides of a successful continuation.
                // Never clear the backing word to simulate a driver write.
                assert_eq!(m.plain_regs[&(reg + 4)], 5 << 16);
                assert_eq!(m.ccsr_writes.last(), Some(&(reg, 0)));
                let samples = m.read_seq.entry(reg + 4).or_default();
                assert!(samples.is_empty());
                samples.extend([0; 2]);
                if self.fault == Fault::None {
                    if !self.terminal {
                        samples.extend([0; 2]);
                    }
                    assert_eq!(m.runlist_writes.last(), Some(&(0x2274, 5 << 20)));
                }
            });
            self.peer.stop(r, base)
        }
        fn park_dma(&mut self, port: Port) -> Result<(), i32> {
            assert!(self.terminal && !self.parked);
            assert!(port == self.peer.port());
            assert!(self.base.is_none());
            self.peer.check_retired_mappings();
            self.parked = true;
            Ok(())
        }
    }

    fn set_topology(io: &mut MockPramin) {
        let top = gp104_fifo_topology();
        for (i, &word) in top.device_words[..64].iter().enumerate() {
            io.plain_regs.insert(0x22700 + 4 * i as u64, word);
        }
        io.plain_regs.insert(0x2004, 4);
        for (i, &word) in top.runlist_masks[..4].iter().enumerate() {
            io.plain_regs.insert(0x2390 + 4 * i as u64, word);
        }
    }

    fn run(m: &mut Model<'_, '_, '_>, plan: &Plan, fault: Fault, terminal: bool) {
        let failure = if fault == Fault::LateReply {
            Break::LateReply
        } else {
            Break::None
        };
        let peer =
            active_gr_tests::with_active(m, |a| Ok(Peer::new(a, m.mock.pci(), failure))).unwrap();
        let ClaimSource::Registered { held, .. } = &mut m.claim else {
            panic!()
        };
        let mark = m.engine.vram_cursor;
        let start = mark - 7 * 4096;
        if terminal {
            assert!(m.private_ring);
            assert_eq!(mark, 0x1_fe21_c000);
            assert_eq!(start, 0x1_fe21_5000);
            assert_eq!(start - m.engine.vram_floor, 5 * Bar1::PAGE);
        } else {
            assert_eq!(GP104_STAGE_BASE - start + USER_GRANULE, 0xcf9000);
            assert_eq!(start - m.engine.vram_floor, 0x7000);
        }
        let before = m.mock.with(|io| {
            set_topology(io);
            if fault == Fault::Redirect {
                io.plain_regs.insert(0x2398, 6);
            }
            io.plain_regs
                .insert(0x800018, u32::from(fault == Fault::Busy));
            io.plain_regs.insert(
                0x80001c,
                match fault {
                    Fault::Selector => 5 << 16,
                    Fault::Unreadable => 0xbad0_0001,
                    _ => 0,
                },
            );
            io.plain_regs
                .insert(0x2638, u32::from(fault == Fault::Preempt) << 5);
            io.plain_regs
                .insert(0x3088, u32::from(fault == Fault::Lane) << 15);
            io.plain_regs
                .insert(0x2668, u32::from(fault == Fault::Engine) << 31);
            if fault == Fault::Transition {
                io.read_seq.entry(0x2668).or_default().extend([0, 1 << 13]);
            }
            io.plain_regs
                .insert(0x22ac, u32::from(fault == Fault::Pending) << 20);
            io.runlist_writes.len()
        });
        m.engine.scrub_ce.retire_pending = fault == Fault::ScrubPending;
        let mut board = Board {
            mock: &m.mock,
            peer,
            base: None,
            fault,
            terminal,
            parked: false,
            observations: 0,
        };
        let mut copies = 0;
        if fault == Fault::Cursor {
            m.engine.vram_cursor += 4096
        }
        let target = Target {
            engine: &mut m.engine,
            table: &m.channels,
            client: CLIENT,
            channel: CHANNEL,
        };
        let result = if terminal {
            nv_rs_gp104_measure_terminal(held.get_mut(), plan, target, &mut board)
        } else {
            nv_rs_gp104_before_copy(held.get_mut(), plan, target, &mut board, &mut || {
                copies += 1;
                m.mock.with(|io| {
                    assert!((start..mark).step_by(4).all(|a| io
                        .vram
                        .get(&a)
                        .copied()
                        .unwrap_or(0)
                        == 0));
                });
                Ok(())
            })
        };
        assert_eq!(board.parked, terminal);
        assert_eq!(
            m.engine.scrub_ce.retire_pending,
            fault == Fault::ScrubPending
        );
        m.engine.scrub_ce.retire_pending = false;
        let expected = match fault {
            Fault::None => Ok(()),
            Fault::Busy
            | Fault::ScrubPending
            | Fault::Pending
            | Fault::Selector
            | Fault::Lane
            | Fault::Engine
            | Fault::Transition
            | Fault::Preempt => Err(-16),
            Fault::Submit | Fault::Unreadable | Fault::LateReply => Err(-5),
            _ => Err(-116),
        };
        assert_eq!(result, expected, "{fault:?}");
        assert_eq!(copies, u32::from(!terminal && fault == Fault::None));
        if fault == Fault::Cursor {
            assert_eq!(m.engine.vram_cursor, mark + 4096);
            m.engine.vram_cursor = mark;
        }
        assert_eq!(m.engine.vram_cursor, mark);
        assert!(m.engine.tsg_runlist_of(4).is_none());
        assert!(!m.engine.tracked_channels.as_slice().contains(&3));
        if !matches!(
            fault,
            Fault::Cursor
                | Fault::ScrubPending
                | Fault::Redirect
                | Fault::Busy
                | Fault::Pending
                | Fault::Selector
                | Fault::Lane
                | Fault::Engine
                | Fault::Transition
                | Fault::Preempt
                | Fault::Unreadable
                | Fault::RouteChanged
        ) {
            board
                .peer
                .completed(u32::from(matches!(fault, Fault::None | Fault::LateReply)) * 2);
        }
        m.mock.with(|io| {
            assert!(io.read_seq.values().all(|q| q.is_empty()));
            let writes = &io.runlist_writes[before..];
            if fault == Fault::Submit {
                assert_eq!(writes.len(), 4);
                assert_eq!(writes[1], (0x2274, 0x0050_0002));
                assert_eq!(writes[3], (0x2274, 0x0050_0000));
            } else if matches!(fault, Fault::None | Fault::LateReply) {
                let idx = usize::from(m.engine.runlist_flip[5]);
                let a = m.engine.runlist_bufs[5][idx];
                let b = m.engine.runlist_bufs[5][1 - idx];
                assert_eq!(
                    writes,
                    &[
                        (0x2270, (a >> 12) as u32),
                        (0x2274, 0x0050_0002),
                        (0x2270, (b >> 12) as u32),
                        (0x2274, 0x0050_0000)
                    ]
                );
                assert_eq!(io.read64(a), 0x0600_e004);
                assert_eq!(io.read64(a + 8), ((start >> 12) << 32) | 3);
            } else {
                assert!(writes.is_empty());
            }
        });
    }

    // No queue producer or physical DMA. Inject a late status only after
    // the provider reports idle and the driver has submitted the empty list.
    struct LateStatus<'a> {
        port: Port,
        mock: &'a MockPraminGuard,
        register: u64,
        word: u32,
        after_unbind: bool,
    }

    // SAFETY: this test owns a fresh in-memory board and synthetic mappings
    // for the whole call. No client, adapter or thread can submit packets.
    unsafe impl Exclusive for LateStatus<'_> {
        fn current(&mut self) -> Result<Port, i32> {
            Ok(self.port)
        }
        fn bound(&mut self, _: Route, _: u64) -> Result<(), i32> {
            Ok(())
        }
        fn idle(&mut self, r: Route, _: u64) -> Result<(), i32> {
            self.mock.with(|m| {
                assert_eq!(
                    m.runlist_writes.last(),
                    Some(&(0x2274, u32::from(r.runlist) << 20))
                );
                if !self.after_unbind {
                    m.read_seq
                        .entry(self.register)
                        .or_default()
                        .extend([0, self.word]);
                }
            });
            Ok(())
        }
        fn withdrawn(&mut self, _: Route) -> Result<(), i32> {
            assert!(self.after_unbind);
            self.mock.with(|m| {
                m.read_seq.entry(0x80001c).or_default().push_back(0);
                m.read_seq
                    .entry(self.register)
                    .or_default()
                    .extend([0, self.word]);
            });
            Ok(())
        }
        fn park_dma(&mut self, _: Port) -> Result<(), i32> {
            unreachable!()
        }
    }

    #[test]
    fn gp104_resident_ce_retains_tables_on_late_pbdma_or_engine_status() {
        use crate::rmapi_engine::gp104_ce::Scheduler;
        use transfer::{coherence::Binding, pascal_copy::Class};

        for (ce, list, reg, word, after_unbind, rc) in [
            // A valid channel, even though bit 15 is clear.
            (2, 5, 0x3088, 0x2003, false, -16),
            (3, 6, 0x308c, 0x3004, true, -16),
            (2, 5, 0x3088, 0x4000, false, -16),
            (3, 6, 0x308c, 0x6000, false, -16),
            (2, 5, 0x2668, 1 << 31, false, -16),
            (3, 6, 0x2670, 1 << 13, true, -16),
            (2, 5, 0x3088, 0xbad0_0001, false, -5),
        ] {
            let mut m = Model::isolated(maxq_arena(13 << 20));
            m.private_ring = true;
            let plan = compute_plan(m.layout, MAIN);
            for step in [
                Step::Reserve,
                Step::InitializeInternal,
                Step::PrepareEngines,
                Step::StageConsumers,
                Step::Publish,
            ] {
                m.prepare(step, &plan).unwrap();
            }
            let ClaimSource::Isolated(local) = &m.claim else {
                panic!()
            };
            let port = Port {
                owner: Binding {
                    id: plan.binding().id,
                    cache: local.cache.owner(),
                    pci: m.mock.pci(),
                    class: Class::PascalB,
                },
                ce,
                runlist: list,
                pbdma: ce,
                chid: 3,
                tsg: 4,
            };
            m.mock.with(|io| {
                set_topology(io);
                io.plain_regs.extend([
                    (0x800018, 0),
                    (0x80001c, 0),
                    (0x2638, 0),
                    // Captured inactive lanes can have stale IDs.
                    (0x3088, 0x112f_0080),
                    (0x308c, 0x0080_0800),
                    (0x2668, 0),
                    (0x2670, 0),
                    (0x22ac, 0),
                    (0x22b4, 0),
                ]);
            });
            let mut provider = LateStatus {
                port,
                mock: &m.mock,
                register: reg,
                word,
                after_unbind,
            };
            let mark = m.engine.vram_cursor;
            let base = 0x210000;
            let result = Scheduler::with_private(
                &RefCell::new(&mut m.engine),
                &plan,
                mark,
                port,
                &mut provider,
                |s| {
                    let r = s.observe(None)?;
                    s.install(r, base)?;
                    s.stop(r, base)
                },
            );
            assert_eq!(result, Err(rc), "register {reg:#x}, word {word:#x}");
            let instance = mark - 7 * Bar1::PAGE;
            assert_eq!(m.engine.vram_cursor, instance);
            assert!(m.engine.tracked_channels.as_slice().contains(&port.chid));
            m.mock.with(|io| {
                assert!(io.read_seq.values().all(|q| q.is_empty()));
                assert_eq!(io.ccsr_unbinds.contains(&0x800018), after_unbind);
                assert_eq!(io.read64(instance + 8), base | 2);
                assert_eq!(io.read64(instance + 0x200), (instance + 4096) | 0xc00);
            });
        }
    }

    struct During<'a, 'b, 'c>(Model<'a, 'b, 'c>, bool);
    impl Backend for During<'_, '_, '_> {
        fn binding(&self) -> Option<Binding> {
            self.0.binding()
        }
        fn prepare(&mut self, step: Step, plan: &Plan) -> Result<(), NvStatus> {
            self.0.prepare(step, plan)?;
            if step == Step::Publish {
                active_gr_tests::bind(&self.0);
                for fault in [
                    Fault::Cursor,
                    Fault::ScrubPending,
                    Fault::Pending,
                    Fault::Redirect,
                    Fault::Busy,
                    Fault::Selector,
                    Fault::Lane,
                    Fault::Engine,
                    Fault::Transition,
                    Fault::Preempt,
                    Fault::Unreadable,
                    Fault::Ring,
                    Fault::Push,
                    Fault::Root,
                    Fault::Userd,
                    Fault::Volta,
                    Fault::Ccsr,
                    Fault::Submit,
                    Fault::LateReply,
                    Fault::RouteChanged,
                    Fault::None,
                ] {
                    run(&mut self.0, plan, fault, self.1);
                }
                active_gr_tests::unload(&self.0);
            }
            Ok(())
        }
        fn undo(&mut self, step: Undo, plan: &Plan) -> Result<(), NvStatus> {
            self.0.undo(step, plan)
        }
    }

    fn exercise(terminal: bool) {
        transfer::with_test_cession(|held, layout, pci| {
            let mut m = Model::registered(held, layout, pci);
            m.private_ring = terminal;
            let guard = layout.grant_range().start..layout.binding().projection.internal().start;
            if terminal {
                assert_eq!(guard.end - guard.start, USER_GRANULE);
                m.mock.with(|io| {
                    for p in guard.clone().step_by(4) {
                        io.vram.insert(p, 0x5a5a_a5a5 ^ p as u32);
                    }
                });
            }
            let mut tx = Transaction::new(compute_plan(layout, MAIN), During(m, terminal));
            tx.activate().unwrap();
            tx.retire().unwrap();
            if terminal {
                tx.backend().0.mock.with(|io| {
                    for p in guard.step_by(4) {
                        assert_eq!(io.vram.get(&p), Some(&(0x5a5a_a5a5 ^ p as u32)));
                    }
                });
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn gp104_resident_ce_uses_private_tables_and_submits_then_withdraws_pascal_list() {
        exercise(false);
    }

    #[test]
    fn gp104_resident_terminal_drains_pci_only_after_withdrawal_with_pages_held() {
        exercise(true);
    }
}
