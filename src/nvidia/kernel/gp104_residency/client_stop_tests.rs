// SPDX-License-Identifier: MIT
// Synthetic MMIO only. No driver device, context creation or live GPU.
mod gp104_client_stop {
    use super::*;
    use crate::rmapi_engine::client_stop::{start, stop};
    use nv_rs_core::gpu::gr_golden as gr;

    include!("client_ce_hw_tests.rs");
    const GROUP: u32 = 37;
    const LOADED: u64 = 0x4_0000;
    const EMPTY: u64 = 0x6_0000;
    const MEMBERS: [(u32, u64); 8] = [
        (4, 0x1_0001_0000),
        (1, 0x1_0001_1000),
        (9, 0x1_0001_2000),
        (3, 0x1_0001_3000),
        (6, 0x1_0001_4000),
        (8, 0x1_0001_5000),
        (7, 0x1_0001_6000),
        (2, 0x1_0001_7000),
    ];

    fn slot(id: u32) -> u64 {
        CCSR_BASE + 8 * u64::from(id)
    }

    const HEADER: [u32; 4] = [0x8003_0001, 8, GROUP, 0];

    fn transition(io: &mut MockPramin, reg: u64, value: u32) {
        assert_eq!(io.sched_disabled, 0x7f);
        assert!(io.ccsr_unbinds.is_empty());
        if reg == 0x2a00 {
            assert_eq!(value, 1);
            io.plain_regs.insert(0x2a00, 0);
            io.plain_regs.insert(0x2100, 0);
            return;
        }
        let base = if value == 9 {
            assert_eq!(io.runlist_status, 0);
            assert!(io.ccsr_disables.is_empty());
            assert_eq!(io.read64(LOADED), 0x2200_e000 | u64::from(GROUP));
            for (i, (id, addr)) in MEMBERS.into_iter().enumerate() {
                assert_eq!(
                    io.read64(LOADED + 8 * (i as u64 + 1)),
                    ((addr >> 12) << 32) | u64::from(id)
                );
                assert_eq!(io.plain_regs[&slot(id)], 0x8000_0000 | (addr >> 12) as u32);
            }
            LOADED
        } else {
            assert_eq!(value, 0);
            assert_eq!(io.runlist_status, 9);
            assert_eq!(io.ccsr_disables.len(), 8);
            EMPTY
        };
        assert_eq!(reg, RUNLIST_SUBMIT_REG);
        assert_eq!(
            io.runlist_writes[io.runlist_writes.len() - 2],
            (RUNLIST_BASE_REG, (base >> 12) as u32)
        );
        io.runlist_status = value;
        io.plain_regs.insert(0x2280, (base >> 12) as u32);
        io.plain_regs.insert(0x2a00, 1);
        io.plain_regs.insert(0x2100, PFIFO_INTR_0_RUNLIST_EVENT);
    }

    fn idle() -> (MockPraminGuard, LiveEngine) {
        use nv_rs_core::mmu::bar1_setup::BAR1_BLOCK;
        let mock = MockPraminGuard::install();
        let mut e = LiveEngine::new();
        e.arch_mode = EngineArchMode::Pascal(ChipId::Gp104);
        e.pci = mock.pci();
        e.active = true;
        e.runlist_bufs[0] = [LOADED, EMPTY];
        e.pascal_userd_bar1 = Some(PascalUserdBar1 {
            data: 0x80_0000,
            bytes: 0x20_0000,
            previous_block: 0,
            previous_userd: 0,
            programmed_block: 0x8000_0001,
            programmed_userd: 0x1000_0200,
            ready: true,
        });
        mock.with(|io| {
            let top = gp104_fifo_topology();
            for (i, &word) in top.device_words[..64].iter().enumerate() {
                io.plain_regs.insert(0x22700 + 4 * i as u64, word);
            }
            for (i, &word) in top.runlist_masks[..4].iter().enumerate() {
                io.plain_regs.insert(0x2390 + 4 * i as u64, word);
            }
            io.plain_regs.insert(0x2004, 4);
            io.plain_regs.insert(u64::from(BAR1_BLOCK), 0x8000_0001);
            io.plain_regs
                .insert(u64::from(BAR1_USERD_BASE), 0x1000_0200);
            io.sched_disabled = 0x7f;
            io.plain_regs.insert(0x200, 0x4000_71e1);
            io.pfifo_effect = Some(transition);
            io.ccsr_effect = Some(|io, reg, val| {
                if reg % 8 == 4 {
                    let status = match val & 0xc00 {
                        0 => val,
                        0x400 => 0x1100_0001,
                        0x800 => val & 0x1100_0000,
                        _ => panic!("conflicting commands"),
                    };
                    io.plain_regs.insert(reg, status);
                } else {
                    if val == 0 {
                        assert_eq!(io.runlist_status, 0);
                        assert_eq!(io.plain_regs[&0x2100], 0);
                    }
                    io.plain_regs.insert(reg, val);
                    io.plain_regs.insert(reg + 4, 0);
                }
            });
        });
        (mock, e)
    }

    fn fixture() -> (MockPraminGuard, LiveEngine) {
        let (mock, mut e) = idle();
        e.runlist_flip[0] = 1;
        e.used_runlists = 1;
        e.record_tsg(GROUP, 0);
        mock.with(|io| {
            io.sched_disabled = 0x7e;
            io.plain_regs.insert(0x2280, (LOADED >> 12) as u32);
            io.runlist_status = 9;
            io.write64(LOADED, 0x2200_e000 | u64::from(GROUP));
            for (i, (id, addr)) in MEMBERS.into_iter().enumerate() {
                e.record_channel(id);
                io.write64(
                    LOADED + 8 * (i as u64 + 1),
                    ((addr >> 12) << 32) | u64::from(id),
                );
                io.plain_regs
                    .insert(slot(id), 0x8000_0000 | (addr >> 12) as u32);
                io.plain_regs
                    .insert(slot(id) + 4, if i == 2 { 3 } else { 0x1100_0001 });
            }
        });
        (mock, e)
    }

    #[test]
    fn one_load_and_one_empty_transition_under_exclusive_ownership() {
        let (mock, mut e) = idle();
        assert_eq!(start(&mut e, GROUP, HEADER, &MEMBERS), Ok(()));
        retained(&e);
        mock.with(|io| assert_eq!((io.sched_disabled, io.runlist_status), (0x7e, 9)));
        assert!(start(&mut e, GROUP, HEADER, &MEMBERS).is_err());
        assert_eq!(stop(&mut e, GROUP, &MEMBERS), Ok(()));
        mock.with(|io| {
            assert_eq!((io.sched_disabled, io.runlist_status), (0x7f, 0));
            assert_eq!(io.runlist_writes.len(), 4);
            assert_eq!(io.ccsr_unbinds.len(), 8);
            assert!(io.reg_writes.iter().all(|&(reg, _)| reg != 0x200));
        });
        assert!(stop(&mut e, GROUP, &MEMBERS).is_err());
    }

    #[test]
    fn no_scheduling_on_an_incomplete_or_uncertain_publication() {
        for fault in 0..8 {
            let (mock, mut e) = idle();
            mock.with(|io| match fault {
                0 => {
                    io.plain_regs.insert(0x2284 + 8, 1);
                }
                1 => {
                    io.plain_regs.insert(slot(MEMBERS[7].0), 0x8000_0001);
                }
                2 => io.fail_ccsr_write = Some(slot(MEMBERS[4].0)),
                3 => io.fail_write_phys = Some(LOADED + 8 * 8),
                4 => io.fail_runlist_write = Some(RUNLIST_SUBMIT_REG),
                5 => io.pfifo_effect = None,
                6 => {
                    io.pfifo_effect = Some(|io, reg, value| {
                        transition(io, reg, value);
                        if reg == RUNLIST_SUBMIT_REG {
                            io.write64(LOADED + 8 * 8, 0);
                        }
                    })
                }
                _ => io.fail_sched_disable_write = true,
            });
            assert!(
                start(&mut e, GROUP, HEADER, &MEMBERS).is_err(),
                "fault {fault}"
            );
            mock.with(|io| {
                assert_eq!(io.sched_disabled, 0x7f);
                assert!(io.ccsr_unbinds.is_empty());
                if fault < 2 {
                    assert!(io.ccsr_writes.is_empty());
                }
                if fault < 4 {
                    assert!(io.runlist_writes.is_empty());
                }
            });
            if fault >= 4 {
                retained(&e);
            }
        }
    }

    fn retained(e: &LiveEngine) {
        assert_eq!(e.tracked_channels.len(), 8);
        assert_eq!(e.tsg_runlist_of(GROUP), Some(0));
        assert_eq!(e.used_runlists, 1);
    }

    #[test]
    fn all_disables_precede_preempt_and_all_snapshots_precede_unbind() {
        let (mock, mut e) = fixture();
        assert_eq!(stop(&mut e, GROUP, &MEMBERS), Ok(()));
        assert_eq!(e.used_runlists, 0);
        assert!(e.tracked_channels.is_empty() && e.tracked_tsgs.is_empty());
        mock.with(|io| {
            assert_eq!(io.sched_disabled, 0x7f);
            assert_eq!(io.ccsr_disables, MEMBERS.map(|(id, _)| slot(id) + 4));
            assert_eq!(io.ccsr_unbinds, MEMBERS.map(|(id, _)| slot(id)));
            let mut preempts = 0;
            let mut disables = 0;
            for &(reg, word) in &io.reg_writes {
                assert_ne!(reg, 0x2100);
                if reg == TSG_PREEMPT_REG {
                    assert_eq!(disables, 8);
                    assert_eq!(word, 0x0100_0000 | GROUP);
                    preempts += 1;
                } else if io.ccsr_disables.contains(&reg) {
                    disables += 1;
                } else if reg == RUNLIST_BASE_REG || io.ccsr_unbinds.contains(&reg) {
                    assert_eq!(preempts, 8);
                }
            }
            assert_eq!(preempts, 8);
        });
    }

    #[test]
    fn refuse_foreign_group_duplicate_or_modified_list() {
        let (mock, mut e) = fixture();
        assert!(stop(&mut e, GROUP + 1, &MEMBERS).is_err());
        let mut duplicate = MEMBERS;
        duplicate[7].1 = duplicate[0].1;
        assert!(stop(&mut e, GROUP, &duplicate).is_err());
        mock.with(|io| {
            assert!(io.reg_writes.is_empty());
            io.write64(LOADED + 8 * 8, 0);
        });
        assert!(stop(&mut e, GROUP, &MEMBERS).is_err());
        retained(&e);
        mock.with(|io| assert!(io.ccsr_writes.is_empty() && io.runlist_writes.is_empty()));
    }

    #[test]
    fn uncertain_removal_retains_all_instances() {
        for fault in 0..10 {
            let (mock, mut e) = fixture();
            mock.with(|io| match fault {
                0 => io.fail_sched_disable_write = true,
                1 => io.fail_ccsr_write = Some(slot(MEMBERS[5].0) + 4),
                2 => io.fail_tsg_preempt_write = true,
                3 => io.tsg_preempt_read = Ok(0xbad0_0000),
                4 => io.fail_runlist_write = Some(RUNLIST_SUBMIT_REG),
                5 => io.pfifo_effect = None,
                6 => {
                    io.plain_regs.insert(0x3084, 1 << 13);
                }
                7 => {
                    io.plain_regs.insert(0x409b00, 0x8000_0001);
                }
                8 => {
                    io.plain_regs.insert(0x42108, 1);
                }
                _ => {
                    // The last CCSR goes idle, then pending again. No
                    // earlier INST may have been cleared by that time.
                    io.read_seq
                        .insert(slot(MEMBERS[7].0) + 4, [1, 0, 0x1100_0000].into());
                }
            });
            assert!(stop(&mut e, GROUP, &MEMBERS).is_err(), "fault {fault}");
            retained(&e);
            mock.with(|io| {
                assert!(io.ccsr_unbinds.is_empty(), "fault {fault}");
                if fault <= 3 {
                    assert!(io.runlist_writes.is_empty());
                }
                assert_eq!(io.fecs_last_method, 0);
            });
        }
    }

    #[test]
    fn last_unbind_and_vacancy_are_mandatory() {
        for fail_write in [true, false] {
            let (mock, mut e) = fixture();
            let last = slot(MEMBERS[7].0);
            mock.with(|io| {
                if fail_write {
                    io.fail_ccsr_write = Some(last);
                } else {
                    let bound = io.plain_regs[&last];
                    io.read_seq
                        .insert(last, [bound, bound, bound, 0, bound].into());
                }
            });
            assert!(stop(&mut e, GROUP, &MEMBERS).is_err());
            retained(&e);
            mock.with(|io| assert_eq!(io.ccsr_unbinds.len(), if fail_write { 7 } else { 8 }));
        }
    }

    #[test]
    fn only_a_member_context_can_be_saved_and_a_failed_save_cannot_clear_valid() {
        for fail in [true, false] {
            let (mock, mut e) = fixture();
            let instance = gr::inst_block_word(MEMBERS[5].1, Aperture::Video);
            mock.with(|io| {
                io.fecs_golden_ok = true;
                io.read_seq
                    .insert(u64::from(gr::GR_CUR_CTX), [instance, instance].into());
                if fail {
                    io.read_seq
                        .insert(u64::from(gr::FECS_MAILBOX0), [0x10, 0x02].into());
                }
            });
            assert_eq!(stop(&mut e, GROUP, &MEMBERS).is_err(), fail);
            mock.with(|io| {
                assert_eq!(io.fecs_last_method, gr::FECS_METHOD_SAVE);
                assert_eq!(
                    io.reg_writes
                        .contains(&(u64::from(gr::GR_CUR_CTX), instance & 0x7fff_ffff)),
                    !fail
                );
                if fail {
                    assert!(io.ccsr_unbinds.is_empty());
                }
            });
            if fail {
                retained(&e);
            }
        }
    }
}
