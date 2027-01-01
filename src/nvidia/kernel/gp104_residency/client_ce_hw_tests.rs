// SPDX-License-Identifier: MIT
// Synthetic MMIO for the two CE lanes, exercising the real Rust port.
// The eight primary channels remain bound across every replacement.
const PRIMARY: [(u32, u64); 8] = [
    (0, 0x100010000),
    (1, 0x100011000),
    (2, 0x100012000),
    (3, 0x100013000),
    (4, 0x100014000),
    (5, 0x100015000),
    (6, 0x100016000),
    (7, 0x100017000),
];

fn combined_pfifo(io: &mut MockPramin, reg: u64, value: u32) {
    if reg == 0x2a00 {
        assert_eq!(io.plain_regs[&reg], value);
        io.plain_regs.insert(reg, 0);
        io.plain_regs.insert(0x2100, 0);
        return;
    }
    let list = value >> 20;
    assert!(matches!(list, 0 | 5 | 6));
    let count = value & 0xffff;
    assert_ne!(io.sched_disabled & (1 << list), 0);
    let (cmd, page) = io.runlist_writes[io.runlist_writes.len() - 2];
    assert_eq!(cmd, RUNLIST_BASE_REG);
    let off = 8 * u64::from(list);
    io.plain_regs.insert(0x2280 + off, page);
    if list == 0 {
        assert!(count == 9 || count == 0);
        assert_eq!(io.sched_disabled, 0x7f);
        io.runlist_status = count;
    } else {
        assert_eq!(io.runlist_status, 9);
        assert_eq!(io.sched_disabled & 1, 0);
        assert!(count <= 8 && count % 2 == 0);
        let mut last = 0;
        for i in 0..count / 2 {
            let at = (u64::from(page) << 12) + u64::from(i) * 16;
            let ch = io.read64(at + 8);
            let id = ch as u32;
            assert!(id > last && (8..16).contains(&id));
            assert_eq!(5 + (id - 8) / 4, list);
            assert_eq!(io.read64(at), u64::from(0x0600_e001 + id - 8));
            assert_eq!(ch >> 32, u64::from(30 + id - 8));
            assert_eq!(io.plain_regs[&slot(id)], 0x80000000 | (30 + id - 8));
            last = id;
        }
        io.plain_regs.insert(0x2284 + off, count);
    }
    io.plain_regs.insert(0x2a00, 1 << list);
    io.plain_regs.insert(0x2100, PFIFO_INTR_0_RUNLIST_EVENT);
}

fn combined() -> (
    MockPraminGuard,
    LiveEngine,
    nv_rs_core::rmapi::channel::Group,
) {
    let (mock, mut e) = idle();
    e.gpu_id = 0x100;
    e.runlist_bufs[5] = [0x80000, 0x90000];
    e.runlist_bufs[6] = [0xa0000, 0xb0000];
    mock.with(|io| {
        io.plain_regs.insert(0x104028, 7);
        io.plain_regs.insert(0x10402c, 0x321);
        io.plain_regs.insert(0x104034, 9);
        io.plain_regs.insert(0x104514, 1);
        io.plain_regs.insert(0x104594, 1);
        io.plain_regs.insert(0x22700 + 4 * 9, 0x94a3aa3e);
        io.plain_regs.insert(0x22700 + 4 * 24, 0x98c52c3e);
        io.plain_regs.insert(0x22700 + 4 * 11, 0x081040dd);
        io.plain_regs.insert(0x22700 + 4 * 26, 0x0c1040e5);
        io.private_schedule = Some(|_, _| {});
        io.pfifo_effect = Some(combined_pfifo);
        io.ccsr_effect = Some(|io, reg, val| {
            if reg % 8 == 4 {
                let v = match val & 0xc00 {
                    0 => val,
                    0x400 => (val & 0xf0000) | 1,
                    0x800 => val & 0xf0000,
                    _ => panic!(),
                };
                io.plain_regs.insert(reg, v);
            } else {
                if val == 0 {
                    assert_eq!(io.plain_regs[&0x2100], 0);
                }
                io.plain_regs.insert(reg, val);
                if val == 0 {
                    io.plain_regs.insert(reg + 4, 0);
                }
            }
        });
    });
    let group = nv_rs_core::rmapi::channel::Group {
        client: 1,
        handle: 2,
        gpu: e.gpu_id,
        space: Some(3),
        error_notifier: 0,
        engine_param: 0,
        id: GROUP,
        unique_id: 1,
        runlist: 0,
        runlist_assigned: true,
        timeslice_us: 0,
        interleave_level: 0,
        legacy: true,
        subcontexts: 0,
        method_buffers: [0; 2],
        context: 0,
        graphics_context: 0,
        legacy_shares: [0; 2],
        in_use: true,
        schedule_pending: false,
    };
    e.test_ce_source(&group);
    e.client_aux_power(true).unwrap();
    start(&mut e, GROUP, HEADER, &PRIMARY).unwrap();
    (mock, e, group)
}

fn change(
    e: &mut LiveEngine,
    g: &nv_rs_core::rmapi::channel::Group,
    lane: u32,
    before: u8,
    after: u8,
) -> NvStatus {
    use nv_rs_core::rmapi::{channel::Gp104CeSlot, channel_image};
    let mut members = [Gp104CeSlot::default(); 4];
    for (i, s) in members.iter_mut().enumerate() {
        if (before | after) & (1 << i) == 0 {
            continue;
        }
        let j = lane * 4 + i as u32;
        *s = Gp104CeSlot {
            header: channel_image::runlist_header(128, 3, 1, j + 1),
            group: j + 1,
            generation: j + 2,
            id: 8 + j,
            instance: u64::from(30 + j) * 4096,
            token: u64::from(20 + j),
        };
    }
    e.transition_client_ce(g, &members, before, after)
}

#[test]
fn gp104_client_three_lists_replace_and_drain_both_orders() {
    for first in [0, 1] {
        let (mock, mut e, g) = combined();
        for lane in [0, 1] {
            for (a, b) in [(0, 1), (1, 3), (3, 7), (7, 15)] {
                assert_eq!(change(&mut e, &g, lane, a, b), status::OK);
            }
        }
        mock.with(|io| assert_eq!((io.sched_disabled, io.runlist_status), (0x1e, 9)));
        assert_eq!(e.used_runlists, 0x61);
        assert!(stop(&mut e, GROUP, &PRIMARY).is_err());
        assert!(e.client_aux_power(false).is_err());
        for lane in [first, 1 - first] {
            for (a, b) in [(15, 13), (13, 5), (5, 4), (4, 0)] {
                assert_eq!(change(&mut e, &g, lane, a, b), status::OK);
            }
        }
        assert_eq!(e.used_runlists, 1);
        stop(&mut e, GROUP, &PRIMARY).unwrap();
        e.client_aux_power(false).unwrap();
        mock.with(|io| {
            assert_eq!((io.sched_disabled, io.runlist_status), (0x7f, 0));
            assert_eq!(io.plain_regs[&0x200], 0x400071e1);
            assert_eq!(io.ccsr_unbinds.len(), 16);
            assert_eq!(io.runlist_writes.len(), 36);
        });
    }
}

#[test]
fn gp104_client_ce_no_release_on_live_pbdma_or_failed_confirmation() {
    for fault in 0..6 {
        let (mock, mut e, g) = combined();
        assert_eq!(change(&mut e, &g, 0, 0, 1), status::OK);
        assert_eq!(change(&mut e, &g, 1, 0, 1), status::OK);
        mock.with(|io| match fault {
            0 => {
                io.plain_regs.insert(0x308c, 0x3005);
            }
            1 => {
                io.plain_regs.insert(0x2670, 0x200c);
            }
            2 => io.fail_tsg_preempt_write = true,
            3 => io.fail_runlist_write = Some(RUNLIST_SUBMIT_REG),
            4 => {
                io.plain_regs.insert(0x104598, 1);
            }
            _ => io.write64(0xa0000, 0),
        });
        assert_eq!(change(&mut e, &g, 1, 1, 0), status::INVALID_STATE);
        assert!(e.is_ce_pin(24, 34 * 4096));
        assert_eq!(change(&mut e, &g, 0, 1, 0), status::INVALID_STATE);
        mock.with(|io| assert!(io.ccsr_unbinds.is_empty()));
    }
}

#[test]
fn gp104_client_poll_owns_only_live_lists() {
    let (mock, mut e, group) = combined();
    let gpu = e.gpu_id;
    assert_eq!(
        e.gp104_client_interrupts(gpu + 1, u32::MAX),
        status::INVALID_STATE
    );
    assert_eq!(e.gp104_client_interrupts(gpu, 1), status::NOT_SUPPORTED);
    assert_eq!(e.gp104_client_interrupts(gpu, u32::MAX), status::OK);
    for lane in [0, 1] {
        for (a, b) in [(0, 1), (1, 3), (3, 7), (7, 15)] {
            assert_eq!(change(&mut e, &group, lane, a, b), status::OK);
        }
    }
    for list in [0, 5, 6] {
        mock.with(|io| {
            io.plain_regs.insert(0x2100, 0x40000000);
            io.plain_regs.insert(0x2a00, 1 << list);
        });
        assert_eq!(e.gp104_client_interrupts(gpu, u32::MAX), status::OK);
        mock.with(|io| assert_eq!(io.plain_regs[&0x2a00], 0));
        assert_eq!(e.used_runlists, 0x61);
    }
}

#[test]
fn gp104_client_poll_keeps_foreign_or_faulted_sources() {
    for (reg, word) in [
        (0, u32::MAX),
        (0x100, 0xbad00001),
        (0x100, 0x200),
        (0x400100, 16),
        (0x40108, 1),
        (0x2100, 1),
        (0x2a00, 32),
        (0x2a00, 33),
    ] {
        let (mock, mut e, group) = combined();
        mock.with(|io| {
            if reg == 0x2a00 {
                io.plain_regs.insert(0x2100, 0x40000000);
            }
            io.plain_regs.insert(reg, word);
        });
        assert_eq!(
            e.gp104_client_interrupts(e.gpu_id, u32::MAX),
            status::INVALID_STATE
        );
        mock.with(|io| {
            assert_eq!(io.plain_regs[&reg], word);
            assert!(io.ccsr_unbinds.is_empty());
        });
        assert!(!e.primary_running(&group));
        assert!(!e.group_quiet());
    }
}
