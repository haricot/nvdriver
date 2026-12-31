// SPDX-License-Identifier: MIT
// Offline tests for the opt-in GP104 SM61 `add_sm61` VRAM and DMA probes.
// No hardware access: all MMIO, VRAM, and straight-line SASS execution run
// against MockPramin.
const SM61_START: u64 = 0x1_fe21_4000;
const SM61_SIGNAL: u64 = SM61_START + 0x1000;
const SM61_INPUT: u64 = SM61_START + 0x2000;
const SM61_OUTPUT: u64 = SM61_START + 0x3000;
const SM61_PROGRAM: u64 = SM61_START + 0x4000;
const SM61_CB0: u64 = SM61_START + 0x5000;
const SM61_QMD: u64 = SM61_START + 0x6000;
const SM61_SPAN: u64 = SM61_START + 0x7000;
const SM61_END: u32 = 0x0040_82e8;
const SM61_FINISHED: [u32; 3] = [1, SM61_END, SM61_END];
const SM61_POINTERS: u64 = ((SM61_END as u64) << 32) | (SM61_END as u64);

fn sm61_init_regs(io: &mut MockPramin) {
    io.fecs_golden_ok = true;
    io.plain_regs.extend([
        (0x40_0100, 0),
        (0x40_0108, 0),
        (0x40_013c, 0x1234_0000),
        (0x40_060c, 0),
        (0x40_0700, 0),
        (0x40_9b00, 0x001f_e221),
    ]);
}

fn post_private_sm61(io: &mut MockPramin, userd: u64) -> Result<(), i32> {
    assert_eq!(io.sched_disabled, 0x7f);
    assert_eq!(io.runlist_status, 2);
    assert_eq!(io.plain_regs[&0x200], 0x400071e1);
    assert_eq!(userd, PRIVATE_USERD);
    assert_eq!(io.read64(userd + 0x88), 0);
    assert_eq!(io.read64(SM61_SIGNAL), 0);
    assert_eq!(io.vram.get(&(SM61_SIGNAL + 0x10)).copied().unwrap_or(0), 0);
    io.vram.insert(userd + 0x8c, 1);
    Ok(())
}

/// Straight-line behavioral execution of the staged `add_sm61` cubin against
/// the staged CB0 and QMD pages in MockPramin.
fn sm61_execute_kernel(io: &mut MockPramin) {
    use crate::gp104_residency::compute::pascal_sm61 as s;
    assert_eq!(io.vram.get(&SM61_START).copied(), Some(0x2001_2000));
    assert_eq!(io.vram.get(&(SM61_START + 4)).copied(), Some(0x0000_c1c0));
    assert_eq!(
        io.vram.get(&(SM61_START + 138 * 4)).copied(),
        Some(0x2003_2080)
    );
    assert_eq!(
        io.vram.get(&(SM61_START + 139 * 4)).copied(),
        Some((s::SPAN_VA >> 32) as u32)
    );
    assert_eq!(
        io.vram.get(&(SM61_START + 140 * 4)).copied(),
        Some(s::SPAN_VA as u32)
    );
    assert_eq!(io.vram.get(&(SM61_START + 141 * 4)).copied(), Some(0x1000));
    assert_eq!(
        io.vram.get(&(SM61_START + 168 * 4)).copied(),
        Some(0x2001_20ad)
    );
    assert_eq!(
        io.vram.get(&(SM61_START + 169 * 4)).copied(),
        Some((s::QMD_VA >> 8) as u32)
    );
    assert_eq!(
        io.vram.get(&(SM61_START + 170 * 4)).copied(),
        Some(0x2001_20af)
    );
    assert_eq!(io.vram.get(&(SM61_START + 171 * 4)).copied(), Some(3));
    for (i, &w) in s::ADD_SM61_SASS.iter().enumerate() {
        assert_eq!(
            io.vram.get(&(SM61_PROGRAM + i as u64 * 4)).copied(),
            Some(w)
        );
    }
    let threads = io.vram.get(&(SM61_QMD + 18 * 4)).copied().unwrap() >> 16;
    assert_eq!(threads, s::SM61_THREADS);
    let qmd_payload = io.vram.get(&(SM61_QMD + 25 * 4)).copied().unwrap();
    let out_va = u64::from(io.vram.get(&(SM61_CB0 + 80 * 4)).copied().unwrap())
        | (u64::from(io.vram.get(&(SM61_CB0 + 81 * 4)).copied().unwrap()) << 32);
    let in_va = u64::from(io.vram.get(&(SM61_CB0 + 82 * 4)).copied().unwrap())
        | (u64::from(io.vram.get(&(SM61_CB0 + 83 * 4)).copied().unwrap()) << 32);
    let delta = io.vram.get(&(SM61_CB0 + 84 * 4)).copied().unwrap();
    let in_off = in_va.checked_sub(s::INPUT_VA).unwrap();
    let out_off = out_va.checked_sub(s::OUTPUT_VA).unwrap();
    assert_eq!(in_off, 0x100);
    assert_eq!(out_off, 0x100);
    for tid in 0..u64::from(threads) {
        let inp = io
            .vram
            .get(&(SM61_INPUT + in_off + tid * 4))
            .copied()
            .unwrap();
        io.vram
            .insert(SM61_OUTPUT + out_off + tid * 4, inp.wrapping_add(delta));
    }
    let qmd_lo = io.vram.get(&(SM61_QMD + 23 * 4)).copied().unwrap();
    let qmd_hi = io.vram.get(&(SM61_QMD + 24 * 4)).copied().unwrap() & 0xff;
    let qmd_va = u64::from(qmd_lo) | (u64::from(qmd_hi) << 32);
    assert_eq!(qmd_va, s::QMD_COMPLETION_VA);
    // GPU QMD release completes BEFORE host semaphore release after WFI+MEMBAR_SYS.
    io.vram.insert(SM61_SIGNAL + 0x10, qmd_payload);
    // Simulate Pascal SKED updating HW_ONLY_* fields in QMD (words 50..=53) and SPAN buffer.
    io.vram.insert(SM61_QMD + 50 * 4, 0x0000_0001);
    io.vram.insert(SM61_QMD + 51 * 4, 0x0000_0002);
    io.vram.insert(SM61_QMD + 52 * 4, 0x8000_0001);
    io.vram.insert(SM61_QMD + 53 * 4, 0x0000_0000);
    io.vram.insert(SM61_SPAN, 0x1234_5678);
    let host_token = io.vram.get(&(SM61_START + 184 * 4)).copied().unwrap();
    io.vram.insert(SM61_SIGNAL, host_token);
}

fn sm61_schedule(io: &mut MockPramin, mask: u32) {
    if mask == 0x7e {
        if SM61_MMU_FAULT_ON_RUN.with(|c| c.get()) {
            io.plain_regs.insert(0x2100, 0x1000_0000);
            io.plain_regs.insert(0x259c, 0x0000_0001);
            io.plain_regs.insert(0x2800, 0x801f_e21c);
            io.plain_regs.insert(0x2804, 0x0040_60c8);
            io.plain_regs.insert(0x2808, 0x0000_0002);
            io.plain_regs.insert(0x280c, 0x0000_01c6);
            return;
        }
        let (cur, _, _) = SM61_EVICT_CFG.with(|c| c.get());
        io.plain_regs.insert(0x40_9b00, cur);
        sm61_execute_kernel(io);
        io.vram.insert(PRIVATE_USERD + 0x88, 0);
        io.write64(PRIVATE_USERD + 0x40, 0);
        io.plain_regs.insert(0x12006c, 8);
        io.plain_regs.extend([
            (0x2678, 0x1003_1003),
            (0x800004, 3),
            (0x3080, 0x10003000),
            (0x40120, 0x2000),
            (0x3084, 0x08040480),
            (0x42120, 0),
            (0x40014, 1),
            (0x40018, SM61_END),
            (0x4005c, SM61_END),
            (0x42014, 0x00200000),
            (0x42018, 0x00400000),
            (0x4205c, 0x01803100),
            (0x40048, 0x00400000),
        ]);
    }
}

fn sm61_evict_factory(
    cur_ctx_after_preempt: u32,
    save_group_words: bool,
    group_phys: u64,
) -> fn(&mut MockPramin, u64, u32) {
    // Use thread_local config to keep a plain fn pointer for MockPramin::pfifo_effect.
    SM61_EVICT_CFG.with(|c| c.set((cur_ctx_after_preempt, save_group_words, group_phys)));
    fn evict(io: &mut MockPramin, reg: u64, value: u32) {
        consume_list(io, reg, value);
        if (reg, value) == (0x2274, 0) {
            let (_, save_group, group_start) = SM61_EVICT_CFG.with(|c| c.get());
            let eng0 = SM61_ENG0_AFTER_PREEMPT.with(|c| c.get());
            if eng0 != 0 {
                io.plain_regs.insert(0x2640, eng0);
            }
            assert_eq!(io.private_suspended_reads, 1);
            assert!(io.reg_writes.contains(&(0x2634, 0x01000000)));
            io.plain_regs.insert(0x3080, 0);
            io.plain_regs.insert(0x2678, 0x1003_1003);
            for (offset, val) in [0x14, 0x18, 0x5c].into_iter().zip(SM61_FINISHED) {
                io.vram.insert(RESIDENT_INSTANCE + offset, val);
            }
            // Phase 52/65 stock 0xc1c0 RAMFC mutations: +0x84, +0xac, and HCE_SUBCHSW (+0xe4 = 0x10).
            io.vram.insert(RESIDENT_INSTANCE + 0xac, 0x0300_0000);
            io.vram.insert(RESIDENT_INSTANCE + 0x84, 0x6040_0000);
            io.vram.insert(RESIDENT_INSTANCE + 0xe4, 0x0000_0010);
            if save_group {
                for off in (0..16u64).step_by(4) {
                    let prev = io.vram.get(&(group_start + off)).copied().unwrap_or(0);
                    io.vram.insert(group_start + off, prev ^ 0x5a00_0001);
                }
            }
        }
    }
    evict
}

std::thread_local! {
    static SM61_EVICT_CFG: core::cell::Cell<(u32, bool, u64)> = const { core::cell::Cell::new((0x001f_e21c, true, 0)) };
    static SM61_ENG0_AFTER_PREEMPT: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
    static SM61_MMU_FAULT_ON_RUN: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

fn sm61_cycle(
    cur_ctx_after_preempt: u32,
    save_group_words: bool,
    configure: impl FnOnce(&mut MockPramin),
    after_run: impl FnOnce(&mut MockPramin, u64),
    failure: Option<(u32, i32)>,
) -> (PrivateProbe, Vec<(u64, u32)>) {
    let (mut m, b, floor, saved) = private_fixture();
    let old = m.engine.vram_cursor;
    let main_phys = m.engine.gr_ctx_vram;
    let group_phys = b.group.1.start;
    let mut p = PrivateProbe::new();
    p.execute = true;
    p.resident_end = true;
    p.sm61_compute = true;
    m.mock.with(|io| {
        sm61_init_regs(io);
        io.private_put = Some(post_private_sm61);
        io.private_schedule = Some(sm61_schedule);
        io.private_get = Some(|_, _| Ok(1));
        io.private_bar1_pair = Some([SM61_END; 2]);
        io.private_suspended = Some(|_, _| Ok(SM61_FINISHED));
        io.pfifo_effect = Some(sm61_evict_factory(
            cur_ctx_after_preempt,
            save_group_words,
            group_phys,
        ));
        configure(io);
    });
    let mut after_run = Some(after_run);
    let mut cleared = false;
    let result = crate::clock::with_monotonic_step(1000, || {
        private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
            if point == gp104_private::Boundary::Withdrawn {
                return m.mock.with(|io| {
                    io.vram.insert(PRIVATE_USERD + 0x88, 1);
                    io.write64(PRIVATE_USERD + 0x40, SM61_POINTERS);
                    if let Some(f) = after_run.take() {
                        f(io, main_phys);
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
            for page in 0..8u64 {
                for off in (0..4096u64).step_by(4) {
                    assert_eq!(
                        io.vram
                            .get(&(SM61_START + page * 4096 + off))
                            .copied()
                            .unwrap_or(0),
                        0
                    );
                }
            }
        });
    }
    let writes = m.mock.with(|io| io.reg_writes.clone());
    (p, writes)
}

#[test]
fn gp104_sm61_runs_257_threads_with_retired_or_fecs_unloaded_gr() {
    for save_group in [true, false] {
        let (p, writes) = sm61_cycle(0x001f_e21c, save_group, |_| {}, |_, _| {}, None);
        let fecs_pushes = writes.iter().filter(|&&(r, _)| r == 0x40_9504).count();
        assert_eq!(fecs_pushes, 0);
        let mut notes = Vec::new();
        p.report_fifo(|k, v| {
            if (0x750..=0x75f).contains(&k) {
                notes.push((k, v));
            }
        });
        assert_eq!(notes.len(), 16);
        assert_eq!(notes[0], (0x750, 257));
        assert_eq!(notes[3], (0x753, 257));
        assert_eq!(notes[5], (0x755, 767));
        assert_eq!(notes[8], (0x758, 0x001f_e21c));
        assert_eq!(notes[9], (0x759, 0));
        assert_eq!(notes[10].1 & 0x8000_0000, 0);
        assert_eq!(notes[11], (0x75b, 0));
        assert_eq!(notes[12], (0x75c, 0));
        assert!(notes[13].1 >= 64);
        assert_eq!(notes[14].1, if save_group { 4 } else { 0 });
        assert_eq!(notes[15].1 & 0x8000_0000, 0);
    }
    // Bound GR_CUR_CTX (0x801f_e21c) invokes fecs_unload_ctx (BIND 0x03, SAVE 0x01,
    // GR_CUR_CTX clear bit 31). MockPramin does not mutate plain_regs[0x40_9b00] on
    // pci_write32, so the strict re-read also verifies stale-bit rejection at step 25.
    let (p, writes) = sm61_cycle(0x801f_e21c, true, |_| {}, |_, _| {}, Some((25, -116)));
    let fecs_pushes: Vec<u32> = writes
        .iter()
        .filter(|&&(r, _)| r == 0x40_9504)
        .map(|&(_, v)| v)
        .collect();
    assert_eq!(fecs_pushes, [0x03, 0x01]);
    assert!(writes.contains(&(0x40_9b00, 0x001f_e21c)));
    assert_eq!(p.sample, Some((0x40_9b00, 0x801f_e21c)));
}

#[test]
fn gp104_sm61_refuses_corrupt_outputs_guards_signals_gr_faults_and_ce_words() {
    // 1. Missing QMD signal (+0x10 == 0) and wrong QMD payload.
    for bad in [Some(0u32), Some(0xdead_beef)] {
        let _ = sm61_cycle(
            0x001f_e21c,
            true,
            |_| {},
            move |io, _| {
                io.vram.insert(SM61_SIGNAL + 0x10, bad.unwrap());
            },
            Some((50, -116)),
        );
    }
    // 2. Single-bit flips on active threads (0, 128, 256), lead guard (0, 63),
    //    tail guard (321, 1023), and input page.
    for (base, word_idx) in [
        (SM61_OUTPUT, 0u64),
        (SM61_OUTPUT, 63),
        (SM61_OUTPUT, 64),
        (SM61_OUTPUT, 64 + 128),
        (SM61_OUTPUT, 64 + 256),
        (SM61_OUTPUT, 64 + 257),
        (SM61_OUTPUT, 1023),
        (SM61_INPUT, 64 + 10),
    ] {
        let _ = sm61_cycle(
            0x001f_e21c,
            true,
            |_| {},
            move |io, _| {
                let addr = base + word_idx * 4;
                let prev = io.vram.get(&addr).copied().unwrap();
                io.vram.insert(addr, prev ^ 1);
            },
            Some((50, -116)),
        );
    }
    // 3. GR_INTR / GR_EXCEPTION non-zero before engine start refuses immediately.
    for reg in [0x40_0100u64, 0x40_0108] {
        let (p, _) = sm61_cycle(
            0x001f_e21c,
            true,
            move |io| {
                io.plain_regs.insert(reg, 1);
            },
            |_, _| {},
            Some((54, -116)),
        );
        assert_eq!(p.sample, Some((reg as u32, 1)));
    }
    // 4. MAIN corruption refused even though buffers.group may change on FECS save.
    let (p, _) = sm61_cycle(
        0x001f_e21c,
        true,
        |_| {},
        |io, main| {
            *io.vram.entry(main + 0x1000).or_default() ^= 1;
        },
        Some((35, -116)),
    );
    assert_eq!(p.image.unwrap().area, gp104_compute::image::Area::Nonzero);
    // 5. CE-only INSTANCE +0xac = 0x7 and wrong RAMFC +0xe4 = 0x20 are strictly REFUSED under SM61!
    for (off, val) in [(0xacu64, 0x0000_0007u32), (0xe4u64, 0x0000_0020u32)] {
        let (p, _) = sm61_cycle(
            0x001f_e21c,
            true,
            |_| {},
            move |io, _| {
                io.vram.insert(RESIDENT_INSTANCE + off, val);
            },
            Some((35, -116)),
        );
        let f = p.image.unwrap();
        assert_eq!(f.offset, off as u32);
        assert_eq!(f.observed, u64::from(val));
    }
    // 5b. Immutable QMD words (e.g. PROGRAM_OFFSET 8, CTA_DIM 18, CB0_VA 32) and tail word 64 are refused.
    for qmd_word in [8u64, 18, 32, 64] {
        let _ = sm61_cycle(
            0x001f_e21c,
            true,
            |_| {},
            move |io, _| {
                let addr = SM61_QMD + qmd_word * 4;
                let prev = io.vram.get(&addr).copied().unwrap_or(0);
                io.vram.insert(addr, prev ^ 1);
            },
            Some((50, -116)),
        );
    }
    // 5c. Bound GR_CUR_CTX (0x801f_e21c) with ENGINE_STATUS(0) = 0x0000_3000 (CTX_STATUS=VALID,
    //     BUSY=0, FAULTED=0) after preemption still reaches fecs_unload_ctx rather than failing early on eng0.
    SM61_ENG0_AFTER_PREEMPT.with(|c| c.set(0x0000_3000));
    let (p, writes) = sm61_cycle(0x801f_e21c, true, |_| {}, |_, _| {}, Some((25, -116)));
    SM61_ENG0_AFTER_PREEMPT.with(|c| c.set(0));
    let fecs_pushes: Vec<u32> = writes
        .iter()
        .filter(|&&(r, _)| r == 0x40_9504)
        .map(|&(_, v)| v)
        .collect();
    assert_eq!(fecs_pushes, [0x03, 0x01]);
    assert_eq!(p.sample, Some((0x40_9b00, 0x801f_e21c)));
    // 5d. Reproduce Phase 64 MMU fault (0x2100 = 0x1000_0000, HUB write RO_VIOLATION on QMD_VA+0xc8)
    //     at ExecEnable (47) and confirm read-only capture (no writes to 0x2100 or 0x259c) into notes 0x764..=0x769.
    SM61_MMU_FAULT_ON_RUN.with(|c| c.set(true));
    let (p, writes) = sm61_cycle(0x001f_e21c, true, |_| {}, |_, _| {}, Some((47, -116)));
    SM61_MMU_FAULT_ON_RUN.with(|c| c.set(false));
    assert!(!writes.iter().any(|&(r, _)| r == 0x2100 || r == 0x259c));
    assert_eq!(p.sample, Some((0x2100, 0x1000_0000)));
    let mut fault_notes = Vec::new();
    p.report_fifo(|k, v| {
        if (0x764..=0x769).contains(&k) {
            fault_notes.push((k, v));
        }
    });
    assert_eq!(
        fault_notes,
        [
            (0x764, 0x1000_0000),
            (0x765, 0x0000_0001),
            (0x766, 0x801f_e21c),
            (0x767, 0x0040_60c8),
            (0x768, 0x0000_0002),
            (0x769, 0x0000_01c6),
        ]
    );
    // 6. Unrelated GR_CUR_CTX after preemption is refused.
    let _ = sm61_cycle(0x801f_e999, true, |_| {}, |_, _| {}, Some((25, -116)));
    // 7. Mutual exclusion with ce_copy is enforced at Window::start.
    let (m, b, floor, saved) = private_fixture();
    let mut p = PrivateProbe::new();
    p.execute = true;
    p.resident_end = true;
    p.ce_copy = true;
    p.sm61_compute = true;
    assert!(!p.ce_copy_enabled() && !p.sm61_compute_enabled());
    let _ = (m, b, floor, saved);
}

const SM61_DMA_ORIG_FLUSH: u32 = 0x1234;

fn sm61_dma_pte_slot(io: &MockPramin, va: u64) -> u64 {
    let root = io.read64(RESIDENT_INSTANCE + 0x200) & !0xfff;
    assert_eq!(root, 0x1_fe22_9000);
    let (_, pt) = LiveEngine::walk_v2_pte4k_with_slot_using(root, va, |p| Ok(io.read64(p)))
        .unwrap()
        .unwrap();
    pt + 8 * ((va >> 12) & 0x1ff)
}

fn sm61_dma_execute_kernel(io: &mut MockPramin) {
    use crate::gp104_residency::compute::pascal_sm61 as s;
    let list = u64::from(io.plain_regs[&0x2280]) << 12;
    assert_eq!((io.read64(list + 8) >> 32) << 12, RESIDENT_INSTANCE);
    let threads = io.vram.get(&(SM61_QMD + 18 * 4)).copied().unwrap() >> 16;
    assert_eq!(threads, s::SM61_THREADS);
    let qmd_payload = io.vram.get(&(SM61_QMD + 25 * 4)).copied().unwrap();
    let delta = io.vram.get(&(SM61_CB0 + 84 * 4)).copied().unwrap();
    let input = io.read64(SM61_CB0 + 82 * 4);
    let output = io.read64(SM61_CB0 + 80 * 4);
    assert_eq!(input, s::INPUT_VA + 0x100);
    assert_eq!(output, s::OUTPUT_VA + 0x100);
    // Decode the actual CB0 pointers and leaf entries. Do not reuse the
    // production encoder as an oracle for its own aperture, VOL and RO bits.
    gp104_private::execute::mock_dma::STATE.with(|cell| {
        let mut st = cell.borrow_mut();
        assert!(st.allocated && st.master_active && st.master_used);
        assert_eq!(io.sysmem_flush_addr, (st.addrs[0] >> 8) as u32);
        let resolve = |va, expected: usize, flags: u64| {
            let pte = io.read64(sm61_dma_pte_slot(io, va));
            assert_eq!(pte, ((st.addrs[expected] >> 12) << 8) | flags);
            let dma = (pte >> 8) << 12;
            let slot = st.addrs.iter().position(|&addr| addr == dma).unwrap();
            (slot, (va as usize & 0xfff) / 4)
        };
        let (src, in_off) = resolve(input, 1, 0x4d);
        let (dst, out_off) = resolve(output, 2, 0x0d);
        for tid in 0..threads as usize {
            let inp = st.pages[src][in_off + tid];
            st.pages[dst][out_off + tid] = inp.wrapping_add(delta);
        }
    });
    // VRAM input/output slots must remain completely untouched (zero).
    assert_eq!(io.vram.get(&(SM61_INPUT + 0x100)).copied().unwrap_or(0), 0);
    assert_eq!(io.vram.get(&(SM61_OUTPUT + 0x100)).copied().unwrap_or(0), 0);
    io.vram.insert(SM61_SIGNAL + 0x10, qmd_payload);
    io.vram.insert(SM61_QMD + 50 * 4, 0x0000_0001);
    io.vram.insert(SM61_SPAN, 0x1234_5678);
    let host_token = io.vram.get(&(SM61_START + 184 * 4)).copied().unwrap();
    io.vram.insert(SM61_SIGNAL, host_token);
}

fn sm61_dma_schedule(io: &mut MockPramin, mask: u32) {
    if mask == 0x7e {
        let (cur, _, _) = SM61_EVICT_CFG.with(|c| c.get());
        io.plain_regs.insert(0x40_9b00, cur);
        sm61_dma_execute_kernel(io);
        io.vram.insert(PRIVATE_USERD + 0x88, 0);
        io.write64(PRIVATE_USERD + 0x40, 0);
        io.plain_regs.insert(0x12006c, 8);
        io.plain_regs.extend([
            (0x2678, 0x1003_1003),
            (0x800004, 3),
            (0x3080, 0x10003000),
            (0x40120, 0x2000),
            (0x3084, 0x08040480),
            (0x42120, 0),
            (0x40014, 1),
            (0x40018, SM61_END),
            (0x4005c, SM61_END),
            (0x42014, 0x00200000),
            (0x42018, 0x00400000),
            (0x4205c, 0x01803100),
            (0x40048, 0x00400000),
        ]);
    }
}

fn sm61_dma_effect(io: &mut MockPramin, reg: u64, value: u32) {
    consume_list(io, reg, value);
    if (reg, value) == (0x2274, 0) {
        let (_, save_group, group_start) = SM61_EVICT_CFG.with(|c| c.get());
        io.plain_regs.insert(0x3080, 0);
        io.plain_regs.insert(0x2678, 0x1003_1003);
        for (offset, val) in [0x14, 0x18, 0x5c].into_iter().zip(SM61_FINISHED) {
            io.vram.insert(RESIDENT_INSTANCE + offset, val);
        }
        io.vram.insert(RESIDENT_INSTANCE + 0xac, 0x0300_0000);
        io.vram.insert(RESIDENT_INSTANCE + 0x84, 0x6040_0000);
        io.vram.insert(RESIDENT_INSTANCE + 0xe4, 0x0000_0010);
        gp104_private::execute::mock_dma::STATE.with(|s| {
            let st = s.borrow();
            assert!(st.master_active && st.allocated);
            io.mmu_ctrl_post_trigger_val = st.post_preempt_ctrl;
            if st.context_collision {
                // A late small-page alias in the fourth target slot.
                let (slot, _) = LiveEngine::walk_v2_pte4k_with_slot_using(
                    0x1_fe22_9000,
                    gp104_private::FIFO_VA,
                    |p| Ok(io.read64(p)),
                )
                .unwrap()
                .unwrap();
                io.write64(slot + 4 * 16, 2);
            }
            if let Some(word) = st.post_preempt_flush {
                io.sysmem_flush_addr = word;
            }
        });
        if save_group {
            for off in (0..16u64).step_by(4) {
                let prev = io.vram.get(&(group_start + off)).copied().unwrap_or(0);
                io.vram.insert(group_start + off, prev ^ 0x5a00_0001);
            }
        }
    }
}

fn sm61_dma_cycle(
    reflect_set: bool,
    reflect_restore: bool,
    configure_dma: impl FnOnce(&mut gp104_private::execute::mock_dma::State),
    after_run: impl FnOnce(&mut MockPramin, &mut gp104_private::execute::mock_dma::State),
    failure: Option<(u32, i32)>,
) -> (PrivateProbe, Vec<(u64, u32)>) {
    gp104_private::execute::mock_dma::reset();
    gp104_private::execute::mock_dma::STATE.with(|s| configure_dma(&mut s.borrow_mut()));
    let (mut m, b, floor, saved) = private_fixture();
    let old = m.engine.vram_cursor;
    let group_phys = b.group.1.start;
    SM61_EVICT_CFG.with(|c| c.set((0x001f_e21c, true, group_phys)));
    let mut p = PrivateProbe::new();
    p.execute = true;
    p.resident_end = true;
    p.sm61_dma = true;
    if gp104_private::execute::mock_dma::STATE.with(|s| s.borrow().context) {
        p.context_steps = Some(0);
    }
    m.mock.with(|io| {
        sm61_init_regs(io);
        // MockPramin handles this register separately from the PFIFO callbacks.
        io.sysmem_flush_addr = SM61_DMA_ORIG_FLUSH;
        if !reflect_set {
            io.read_seq
                .insert(0x10_0c10, [SM61_DMA_ORIG_FLUSH; 2].into());
        }
        io.private_put = Some(|io, userd| {
            gp104_private::execute::mock_dma::STATE.with(|s| {
                let st = s.borrow();
                assert!(st.allocated && !st.master_used && !st.master_active);
                assert_eq!(io.sysmem_flush_addr, (st.addrs[0] >> 8) as u32);
            });
            post_private_sm61(io, userd)
        });
        io.private_schedule = Some(sm61_dma_schedule);
        io.private_get = Some(|_, _| Ok(1));
        io.private_bar1_pair = Some([SM61_END; 2]);
        io.private_suspended = Some(|_, _| Ok(SM61_FINISHED));
        io.pfifo_effect = Some(sm61_dma_effect);
    });
    let mut after_run = Some(after_run);
    let mut withdrawal = None;
    let mut cleared = false;
    let result = crate::clock::with_monotonic_step(1000, || {
        private_cycle(&mut m.engine, &b, floor, saved, &mut p, |_, point| {
            if point == gp104_private::Boundary::Withdrawn {
                return m.mock.with(|io| {
                    use crate::gp104_residency::compute::pascal_sm61 as s;
                    withdrawal = Some((
                        sm61_dma_pte_slot(io, s::INPUT_VA),
                        sm61_dma_pte_slot(io, s::OUTPUT_VA),
                        io.tlb_commands.len(),
                    ));
                    io.vram.insert(PRIVATE_USERD + 0x88, 1);
                    io.write64(PRIVATE_USERD + 0x40, SM61_POINTERS);
                    io.reject_sysmem_flush_restore = !reflect_restore;
                    gp104_private::execute::mock_dma::STATE.with(|s| {
                        let mut st = s.borrow_mut();
                        assert!(st.allocated && st.master_used && !st.master_active);
                        assert_eq!((st.disable_calls, st.free_calls), (1, 0));
                        assert_eq!(io.sysmem_flush_addr, (st.addrs[0] >> 8) as u32);
                        after_run.take().unwrap()(io, &mut st);
                    });
                    Ok(())
                });
            }
            if point == gp104_private::Boundary::Cleared {
                let (input, output, commands) = withdrawal.unwrap();
                m.mock.with(|io| {
                    assert_eq!((io.read64(input), io.read64(output)), (0, 0));
                    assert!(io.tlb_commands.len() > commands);
                    assert_eq!(io.tlb_commands.last().unwrap().2, 0x8000_00c3);
                    assert!(!io.reg_writes.contains(&(0x10_0c10, SM61_DMA_ORIG_FLUSH)));
                });
                gp104_private::execute::mock_dma::STATE.with(|s| {
                    let st = s.borrow();
                    assert!(st.allocated && !st.master_active);
                    assert_eq!(st.free_calls, 0);
                });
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
    assert_eq!(
        cleared,
        failure.is_none_or(|(step, _)| step == gp104_private::Step::CheckFinal as u32)
    );
    if failure.is_some() {
        gp104_private::execute::mock_dma::STATE.with(|s| {
            let st = s.borrow();
            assert!(st.allocated || st.fail_alloc.is_some());
            assert_eq!(st.free_calls, u32::from(cleared && st.fail_free.is_some()));
            if st.context {
                // Interrupt each boundary. Decode the actual words left in
                // the pinned tree independently of the driver's PTE encoder.
                // All four pages must coexist, then retire in order 2,3,4,1.
                let masks = [0u32, 1, 3, 7, 15, 13, 9, 1, 0];
                let idx = st.fail_context_check.saturating_sub(1) as usize / 2;
                m.mock.with(|io| {
                    let (slot, _) = LiveEngine::walk_v2_pte4k_with_slot_using(
                        0x1_fe22_9000,
                        gp104_private::FIFO_VA,
                        |p| Ok(io.read64(p)),
                    )
                    .unwrap()
                    .unwrap();
                    for i in 0..4 {
                        let address = slot + (i + 1) * 16;
                        let pte = io.read64(address - 8);
                        let expected = 0x1fda_00c9 + i * 0x2_0000;
                        assert_eq!(
                            pte,
                            if masks[idx] & (1 << i) != 0 {
                                expected
                            } else {
                                0
                            }
                        );
                        assert_eq!(
                            io.read64(address),
                            if st.context_collision && i == 3 { 2 } else { 0 }
                        );
                    }
                });
            }
        });
    }
    if failure.is_none() {
        assert_eq!(m.engine.vram_cursor, old);
        assert_eq!(m.mock.with(|io| io.sysmem_flush_addr), SM61_DMA_ORIG_FLUSH);
    }
    let writes = m.mock.with(|io| io.reg_writes.clone());
    (p, writes)
}

#[test]
fn gp104_sm61_dma_context_prefix_only_when_parked() {
    let (p, _) = sm61_dma_cycle(
        true,
        true,
        |st| st.context = true,
        |io, st| {
            assert_eq!(st.context_checks, 17);
            let (slot, _) = LiveEngine::walk_v2_pte4k_with_slot_using(
                0x1_fe22_9000,
                gp104_private::FIFO_VA,
                |p| Ok(io.read64(p)),
            )
            .unwrap()
            .unwrap();
            for i in 1..=4 {
                assert_eq!(io.read64(slot + i * 16 - 8), 0);
                assert_eq!(io.read64(slot + i * 16), 0);
            }
            assert!(io.tlb_commands.len() >= 9);
            for cmd in io.tlb_commands.iter().rev().take(9) {
                assert_eq!(cmd.2, 0x8000_00c3);
            }
        },
        None,
    );
    let mut notes = Vec::new();
    p.report_fifo(|k, v| {
        if (0x76e..=0x771).contains(&k) {
            notes.push((k, v));
        }
    });
    assert_eq!(
        notes,
        [
            (0x76e, 0x200010),
            (0x76f, 0x1fda00),
            (0x770, 0x1fe200),
            (0x771, 8)
        ]
    );
}

#[test]
fn gp104_sm61_dma_context_prefix_pins_on_collision_or_lost_lease() {
    for fail in 0..=17 {
        let (p, _) = sm61_dma_cycle(
            true,
            true,
            |st| {
                st.context = true;
                st.context_collision = fail == 0;
                st.fail_context_check = fail;
            },
            |_, _| unreachable!(),
            Some((32, -116)),
        );
        assert_eq!(p.context_steps.map(u32::from), Some(fail.saturating_sub(2) / 2));
        assert!(p.dma_flush_after_ack.is_none());
        gp104_private::execute::mock_dma::STATE.with(|s| {
            let st = s.borrow();
            assert!(st.allocated && !st.master_active);
            assert_eq!((st.disable_calls, st.free_calls), (1, 0));
        });
    }
}

#[test]
fn gp104_sm61_dma_happy_path_and_strict_teardown() {
    let (p, writes) = sm61_dma_cycle(true, true, |_| {}, |_, _| {}, None);
    let mut notes = Vec::new();
    p.report_fifo(|k, v| {
        if (0x750..=0x75f).contains(&k) || (0x76a..=0x76e).contains(&k) {
            notes.push((k, v));
        }
    });
    assert_eq!(notes.len(), 21);
    assert_eq!(notes[0], (0x750, 257));
    assert_eq!(notes[3], (0x753, 257));
    assert_eq!(notes[5], (0x755, 767));
    assert_eq!(notes[16], (0x76a, 0x20001));
    assert_eq!(notes[17], (0x76b, 0x20002));
    assert_eq!(notes[18], (0x76c, 0x20003));
    assert_eq!(notes[19], (0x76d, SM61_DMA_ORIG_FLUSH));
    assert_eq!(notes[20], (0x76e, 0x0020_0010));
    assert!(writes.contains(&(0x10_0c10, 0x0020_0010)));
    assert!(writes.contains(&(0x10_0c10, SM61_DMA_ORIG_FLUSH)));
    gp104_private::execute::mock_dma::STATE.with(|s| {
        let st = s.borrow();
        assert_eq!(st.enable_calls, 1);
        assert_eq!(st.disable_calls, 1);
        assert_eq!(st.free_calls, 1);
        assert!(!st.allocated && !st.master_active && st.master_used);
    });
}

#[test]
fn gp104_sm61_dma_ack_failure_still_attempts_drain_and_pins_the_page() {
    // Faults start at preemption, not during the initial tables' invalidation.
    for (ctrl, drift, stop, rc) in [
        (Some(0x0001_0000), None, None, -110),
        (Some(0xbadf_8000), None, None, -5),
        (None, Some(0x1234), None, -116),
        (Some(0x0001_0000), None, Some(-16), -16),
    ] {
        let (p, writes) = sm61_dma_cycle(
            true,
            true,
            |s| {
                s.post_preempt_ctrl = ctrl;
                s.post_preempt_flush = drift;
                s.fail_master_off = stop;
            },
            |_, _| unreachable!(),
            Some((32, rc)),
        );
        assert!(p.dma_flush_after_ack.is_none());
        assert!(!writes.contains(&(0x10_0c10, SM61_DMA_ORIG_FLUSH)));
        gp104_private::execute::mock_dma::STATE.with(|s| {
            let st = s.borrow();
            assert_eq!((st.enable_calls, st.disable_calls, st.free_calls), (1, 1, 0));
            assert!(st.allocated);
            assert_eq!(st.master_active, stop.is_some());
        });
    }
}

#[test]
fn gp104_sm61_dma_rejects_corruptions_flush_failures_and_unparked_master() {
    // 1. Single-bit flip in OUTPUT_HOST active thread, guard word, INPUT_HOST, FLUSH_HOST.
    for (slot, word_idx) in [(2usize, 64usize), (2, 10), (1, 100), (0, 0)] {
        let _ = sm61_dma_cycle(
            true,
            true,
            |_| {},
            move |_, st| {
                st.pages[slot][word_idx] ^= 1;
            },
            Some((50, -116)),
        );
    }
    // 2. Non-zero word in VRAM input/output slot must fail (no VRAM fallback).
    for addr in [SM61_INPUT, SM61_OUTPUT + 0x100] {
        let _ = sm61_dma_cycle(
            true,
            true,
            |_| {},
            move |io, _| {
                io.vram.insert(addr, 1);
            },
            Some((50, -116)),
        );
    }
    // 3. 0x100c10 write-verify failure rejects BEFORE enabling MASTER.
    let _ = sm61_dma_cycle(false, true, |_| {}, |_, _| {}, Some((45, -116)));
    gp104_private::execute::mock_dma::STATE.with(|s| {
        let st = s.borrow();
        assert_eq!(st.enable_calls, 0);
        assert!(!st.master_active && !st.master_used);
    });
    // 4. 0x100c10 restore failure rejects WITHOUT calling dma_free.
    let _ = sm61_dma_cycle(true, false, |_| {}, |_, _| {}, Some((39, -116)));
    gp104_private::execute::mock_dma::STATE.with(|s| {
        let st = s.borrow();
        assert_eq!(st.free_calls, 0);
        assert!(st.allocated);
    });
    // 5. dma_master(false) failure rejects WITHOUT calling dma_free.
    let _ = sm61_dma_cycle(
        true,
        true,
        |st| st.fail_master_off = Some(-16),
        |_, _| {},
        Some((32, -16)),
    );
    gp104_private::execute::mock_dma::STATE.with(|s| {
        let st = s.borrow();
        assert_eq!(st.disable_calls, 1);
        assert_eq!(st.free_calls, 0);
        assert!(st.allocated && st.master_active);
    });
    // 6. Mutual exclusion: sm61_dma cannot combine with sm61_compute or ce_copy.
    for (ce, sm) in [(true, false), (false, true), (true, true)] {
        let mut p = PrivateProbe::new();
        p.execute = true;
        p.resident_end = true;
        p.sm61_dma = true;
        p.ce_copy = ce;
        p.sm61_compute = sm;
        assert!(!p.sm61_dma_enabled());
    }
}

#[test]
fn gp104_sm61_dma_requires_distinct_aligned_pages_and_one_master_window() {
    for (slot, addr, rc) in [
        (0, 0, -34),
        (1, 0x2000_2001, -34),
        (2, 1_u64 << 32, -34),
        (0, 0x2000_3000, -5),
        (1, 0x2000_3000, -5),
    ] {
        let (_, writes) = sm61_dma_cycle(
            true,
            true,
            |st| st.addrs[slot] = addr,
            |_, _| unreachable!(),
            Some((44, rc)),
        );
        assert!(!writes.iter().any(|&(reg, _)| reg == 0x10_0c10));
        gp104_private::execute::mock_dma::STATE.with(|s| assert_eq!(s.borrow().enable_calls, 0));
    }
    let (_, writes) = sm61_dma_cycle(
        true,
        true,
        |st| st.fail_master_on = Some(-16),
        |_, _| unreachable!(),
        Some((47, -16)),
    );
    assert!(!writes.contains(&(0x2630, 0x7e)));
    gp104_private::execute::mock_dma::STATE.with(|s| {
        let st = s.borrow();
        assert_eq!((st.enable_calls, st.disable_calls), (1, 0));
        assert!(!st.master_active && !st.master_used);
    });
}

#[test]
fn gp104_sm61_dma_keeps_pages_on_drift_or_unconfirmed_retirement() {
    use crate::gp104_residency::compute::pascal_sm61 as s;
    for (va, mask) in [
        (s::INPUT_VA, 0x40),   // input unexpectedly writable
        (s::OUTPUT_VA, 0x08),  // VOL lost
        (s::OUTPUT_VA, 0x04),  // coherent aperture lost
        (s::OUTPUT_VA, 0x100), // different physical page
    ] {
        sm61_dma_cycle(
            true,
            true,
            |_| {},
            |io, _| {
                let slot = sm61_dma_pte_slot(io, va);
                io.write64(slot, io.read64(slot) ^ mask);
            },
            Some((50, -116)),
        );
    }
    // A changed target must not be overwritten. Host reads are forbidden
    // while MASTER is active, even if an earlier cutoff succeeded.
    for (fault, expected) in [(0, (50, -116)), (1, (50, -13)), (2, (38, -5))] {
        let (_, writes) = sm61_dma_cycle(
            true,
            true,
            |_| {},
            |io, st| match fault {
                0 => io.sysmem_flush_addr ^= 0x10,
                1 => st.master_active = true,
                _ => io.fail_tlb_remaining = 1,
            },
            Some(expected),
        );
        assert!(!writes.contains(&(0x10_0c10, SM61_DMA_ORIG_FLUSH)));
    }
    // The failed free retains the allocation, with no second attempt.
    sm61_dma_cycle(
        true,
        true,
        |st| st.fail_free = Some(-16),
        |_, _| {},
        Some((39, -16)),
    );
    gp104_private::execute::mock_dma::STATE.with(|s| {
        let st = s.borrow();
        assert_eq!(
            (st.enable_calls, st.disable_calls, st.free_calls),
            (1, 1, 1)
        );
        assert!(st.allocated && !st.master_active);
    });
}
