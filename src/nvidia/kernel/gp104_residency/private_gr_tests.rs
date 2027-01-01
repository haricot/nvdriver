// SPDX-License-Identifier: MIT

use gp104_private::{cycle as private_cycle, Probe as PrivateProbe};

// Check the values consumed by the report decoder, including the absence
// of register data when a read failed or only an RM status was returned.
fn assert_private_report(
    probe: &PrivateProbe,
    step: u32,
    sample: Option<(u32, u32)>,
    rm: Option<u32>,
) {
    assert_eq!(probe.step as u32, step, "{:?}", probe.step);
    assert_eq!((probe.sample, probe.rm), (sample, rm));
    let mut notes = [(0, 0); 3];
    let mut count = 0;
    probe.report(|code, value| {
        notes[count] = (code, value);
        count += 1;
    });
    let header = (0x643, step);
    let actual = &notes[..count];
    match (sample, rm) {
        (Some((reg, value)), None) => assert_eq!(actual, [header, (0x644, reg), (0x645, value)]),
        (None, Some(status)) => assert_eq!(actual, [header, (0x646, status)]),
        (None, None) => assert_eq!(actual, [header]),
        _ => panic!("a single failure cannot have both diagnostics"),
    }
}

// Simulated PFIFO reads the submitted VRAM descriptor. It never uses the
// engine's software flip or entry count to populate the current list.
fn consume_list(io: &mut MockPramin, reg: u64, value: u32) {
    assert_eq!(io.sched_disabled, 0x7f);
    if reg == 0x2a00 {
        assert_eq!(value, 1);
        assert_eq!(io.plain_regs[&reg], value);
        io.plain_regs.insert(reg, 0);
        io.plain_regs.insert(0x2100, 0);
        return;
    }
    assert_eq!(reg, 0x2274);
    let writes = &io.runlist_writes;
    let (base_reg, page) = writes[writes.len() - 2];
    assert_eq!(base_reg, 0x2270);
    if value == 2 {
        let start = u64::from(page) << 12;
        assert_eq!(io.read64(start), 0x0600_e000);
        assert_eq!(io.read64(start + 8), 0x001f_e21c_0000_0000);
        assert_eq!(io.plain_regs[&0x800000], 0x801f_e21c);
    } else {
        assert_eq!(value, 0);
        assert_eq!(io.runlist_status, 2);
    }
    io.plain_regs.insert(0x2280, page);
    io.runlist_status = value;
    io.plain_regs.insert(0x2a00, 1);
    io.plain_regs.insert(0x2100, 1 << 30);
}

// Samples from separate Max-Q runs: enabled (I3x4ViE9), then disabled
// but still bound after TSG preemption (qfSu69Ni). The first bound
// sample comes from the 580 trace. Clearing status at unbind is a
// simulated outcome, tested separately from a persistent status.
fn private_ccsr(io: &mut MockPramin, reg: u64, value: u32) {
    match (reg, value) {
        (0x800000, inst) => {
            io.plain_regs.insert(reg, inst);
            io.plain_regs
                .insert(0x800004, if inst == 0 { 0 } else { 0x1100_0000 });
        }
        (0x800004, command) => {
            let next = match command & 0xc00 {
                0x400 => 0x1100_0001,
                0x800 => 0x1100_0000,
                0 => command,
                _ => panic!("conflicting CCSR commands"),
            };
            io.plain_regs.insert(reg, next);
        }
        _ => panic!("unexpected private slot {reg:x}"),
    }
}

fn private_fixture() -> (
    Model<'static, 'static, 'static>,
    gp104_compute::Buffers,
    u64,
    (u32, u32),
) {
    use activation::Backend;
    let mut m = Model::isolated(maxq_arena(13 << 20));
    let plan = compute_plan(m.layout, MAIN);
    for step in [
        Step::Reserve,
        Step::InitializeInternal,
        Step::PrepareEngines,
    ] {
        m.prepare(step, &plan).unwrap();
    }
    let b = m.layout.resident_buffers(&plan, ATTRIB).unwrap();
    let floor = m.layout.binding().projection.internal().start;
    let control = floor + (5 << 20);
    m.engine.vram_cursor = control;
    m.engine.vram_floor = control;
    m.mock.with(|io| {
        let top = gp104_fifo_topology();
        for (i, &word) in top.device_words[..64].iter().enumerate() {
            io.plain_regs.insert(0x22700 + 4 * i as u64, word);
        }
        for (i, &word) in top.runlist_masks[..4].iter().enumerate() {
            io.plain_regs.insert(0x2390 + 4 * i as u64, word);
        }
        io.sched_disabled = 0x7f;
        io.ccsr_effect = Some(private_ccsr);
        io.pfifo_effect = Some(consume_list);
        io.plain_regs.insert(0x2280, 0);
        io.plain_regs.insert(0x88014, 0xb000_000c);
        io.plain_regs.insert(0x88018, 0);
        io.plain_regs.insert(0x2a00, 0);
        io.plain_regs.extend([
            (0x200, 0x40007121),
            (0x409b00, 0x001fe221),
            (0x400700, 0),
            (0x40060c, 0),
            (0x2004, 4),
            (0x3088, 0),
            (0x308c, 0),
            (0x2668, 0),
            (0x2670, 0),
            (0x22ac, 0),
            (0x22b4, 0),
            (0x2100, 0),
            (0x40048, 0),
            (0x40108, 0),
            (0x40148, 0),
            (0x42048, 0),
            (0x42108, 0),
            (0x42148, 0),
            (0x3080, 0),
            (0x3084, 0),
            (0x2640, 0),
            (0x800000, 0),
            (0x800004, 0),
        ]);
    });
    let saved = saved_main_signature(&m.mock, m.engine.gr_ctx_vram);
    (m, b, floor, saved)
}

#[test]
fn gp104_context_group_replays_explicit_vaspace_and_recycles_private_pages() {
    use nv_rs_core::rmapi::{channel, vaspace::VaSpace};

    // Both 580 libraries submitted these 20 bytes for A06C after four
    // external mappings in TCG. Only the space handle is needed here.
    // The host fixture below also supplies a UVM page directory. No scheduling.
    const PARAMS: [u8; channel::GROUP_PARAMS] = [
        0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0x5c, 1, 0, 0, 0, 0, 0, 0, 0,
    ];
    const SPACE: u32 = 0x5c00_0005;
    const NOTIFIER: u32 = 0x5c00_0016;
    const FIFO_MEMORY: u32 = 0x5c00_0012;
    struct ExplicitSpace(Option<channel::PageDir>);
    let detached = ExplicitSpace(None);
    impl channel::Resolver for ExplicitSpace {
        fn space(&self, client: u32, handle: u32) -> Result<channel::SpaceInfo, NvStatus> {
            if (client, handle) != (CLIENT, SPACE) {
                return Err(status::OBJECT_NOT_FOUND);
            }
            Ok(channel::SpaceInfo {
                handle,
                space: VaSpace {
                    externally_owned: true,
                    ..VaSpace::DEVICE_DEFAULT
                },
                directory: self.0,
            })
        }

        fn memory(&self, client: u32, handle: u32) -> Option<channel::MemoryInfo> {
            if client != CLIENT {
                return None;
            }
            let size = match handle {
                NOTIFIER => 4096,
                FIFO_MEMORY => 32 << 20,
                _ => return None,
            };
            Some(channel::MemoryInfo {
                handle,
                size,
                backing: nv_rs_core::rmapi::memory::Backing::System {
                    pages: u64::from(handle),
                    contiguous: false,
                    cache: 0,
                    gpu_cacheable: false,
                    kernel_mapped: false,
                    shared: false,
                    pte_kind: 0,
                },
            })
        }
    }

    let (mut m, b, floor, saved) = private_fixture();
    let e = &mut m.engine;
    let table = &mut m.channels;
    let request = channel::GroupRequest {
        client: CLIENT,
        handle: TSG,
        gpu: e.gpu_id,
        va_mode: 2,
        params: &PARAMS,
        internal: &|parent, class| {
            assert_eq!(parent, TSG);
            match class {
                channel::CLASS_GROUP_CONTEXT => Some(0x101),
                channel::CLASS_GRAPHICS_CONTEXT => Some(0x102),
                _ => None,
            }
        },
    };
    // Space resolution precedes the missing-engine refusal.
    let mut missing = channel::NoEngine;
    assert_eq!(table.group_alloc(&mut missing, &DefaultSpace, &request), status::OBJECT_NOT_FOUND);
    assert_eq!(table.group_alloc(&mut missing, &detached, &request), status::NOT_SUPPORTED);
    assert!(table.group(CLIENT, TSG).is_none());

    e.gp104_globals = b
        .saved_global_mappings(e.gr_ctx_vram, e.gr_ctx_sizes[0].size, floor)
        .unwrap();
    let pages = [b.methods.start, b.methods.start + Bar1::PAGE];
    assert_eq!(pages[1] + Bar1::PAGE, b.methods.end);
    e.vram_cursor = b.methods.end;
    // If only the first method page fits it must be returned to the pool.
    e.vram_floor = pages[1];
    assert_eq!(table.group_alloc(e, &detached, &request), status::NO_MEMORY);
    assert!(table.group(CLIENT, TSG).is_none());
    assert_eq!(e.free_blocks.as_slice(), &[pages[1]]);
    assert!(e.raw_method_bufs.is_empty());

    e.vram_floor = floor;
    // The pair is allocated top down. Lose the second page after the
    // first one was cleared, including failures at the end of readback.
    for failure in 0..4 {
        m.mock.with(|io| {
            io.vram.insert(pages[0] + 0x800, 0xdead_beef);
            match failure {
                0 => io.fail_write_phys = Some(pages[0] + 0x800),
                1 => {
                    io.fail_read_phys = Some(pages[0] + Bar1::PAGE - 4);
                    io.fail_read_remaining = 1;
                }
                2 => io.fail_bus_flush_after = Some(io.bus_flushes + 1),
                _ => io.fail_window_restore_after_zeroing = Some(pages[0]),
            }
        });
        let result = table.group_alloc(e, &detached, &request);
        assert_eq!(result, status::INVALID_STATE, "fault {failure}");
        assert!(table.group(CLIENT, TSG).is_none());
        assert!(e.raw_method_bufs.is_empty());
        assert_eq!(e.free_blocks.as_slice(), &pages);
        assert_eq!(e.vram_cursor, pages[0]);
        m.mock.with(|io| {
            io.fail_write_phys = None;
            io.fail_read_phys = None;
            io.fail_bus_flush_after = None;
            assert_eq!(io.fail_read_remaining, 0);
            assert!(io.fail_window_restore_after_zeroing.is_none());
            assert!(!io.fail_window_restore_armed);
        });
    }
    // An instance can reuse a method page. A failed clear must leave
    // both pages available and must not publish that instance either.
    m.mock.with(|io| io.fail_write_phys = Some(pages[1] + 4));
    assert!(matches!(e.instance_alloc(e.gpu_id, 0), Err(status::INVALID_STATE)));
    assert_eq!(e.free_blocks.as_slice(), &pages);
    m.mock.with(|io| io.fail_write_phys = None);

    for _ in 0..2 {
        m.mock.with(|io| {
            for addr in (b.methods.start..b.methods.end).step_by(4) {
                io.vram.insert(addr, 0x1234_5678);
            }
        });
        assert_eq!(table.group_alloc(e, &detached, &request), status::OK);
        let group = table.group(CLIENT, TSG).unwrap();
        assert_eq!(group.space, Some(SPACE));
        assert_eq!(group.engine_param, channel::ENGINE_GR0);
        assert_eq!((group.context, group.graphics_context), (0x101, 0x102));
        let mut allocated = group.method_buffers;
        allocated.sort_unstable();
        assert_eq!(allocated, pages);
        assert!(e.free_blocks.is_empty());
        m.mock.with(|io| {
            assert!(io.vram.range(b.methods.start..b.methods.end).all(|(_, w)| *w == 0));
        });
        let (phys, size) = e.gr_context_buffer_for_group(group.id, table).unwrap();
        assert_eq!((phys, size), (b.group.1.start, u64::from(MAIN)));
        assert_eq!(saved_main_signature(&m.mock, phys), saved);
        assert_eq!(e.vram_cursor, phys);
        table.group_free(e, CLIENT, TSG);
        assert!(table.group(CLIENT, TSG).is_none());
        assert!(e.raw_method_bufs.is_empty());
        assert_eq!(e.free_blocks.len(), 2);
        assert!(e.tsg_gr_ctxs.iter().all(|slot| !slot.active));
    }

    // Start the external-space fixture with a fresh arena. The previous
    // cases exercised the private eager golden copy. An external C1C0
    // must not use that cache, even when the numeric TSG ID matches.
    e.tsg_gr_ctxs.clear_and_free();
    e.vram_cursor = b.methods.start;
    // Repeat through the same engine registry used by UVM and RM. The
    // mock owns the MMIO and backing store. No TLB result is injected.
    let _lock = crate::rmapi_node::lock_test_engine_pool();
    struct Restore<'a>(&'a mut LiveEngine);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            // SAFETY: the test lock outlives this guard, including on panic.
            unsafe {
                let pool = &mut *crate::rmapi_node::test_engine_pool();
                core::mem::swap(self.0, &mut pool.engines[0]);
            }
        }
    }
    // SAFETY: serialized by the host-only lock. End the borrow before UVM.
    unsafe {
        let pool = &mut *crate::rmapi_node::test_engine_pool();
        assert!(pool.engines[0].available() && !pool.retains_gpu(request.gpu));
        core::mem::swap(e, &mut pool.engines[0]);
    }
    let guard = Restore(e);
    let triggers = || m.mock.with(|io| {
        io.reg_writes.iter().filter(|&&(reg, _)| reg == 0x100cbc).count()
    });
    let before = triggers();
    crate::uvm_node::with_gp104_test_prefix(request.gpu, |root, sysmem| {
        let linked = ExplicitSpace(Some(channel::PageDir {
            address: root,
            entries: 512,
            sysmem: true,
        }));
        assert_eq!(triggers(), before + 4);
        // SAFETY: held under the fixture's RM lock with no tree operation in flight.
        unsafe {
            crate::rmapi_node::with_live_engines_locked(|pool| {
                assert_eq!(table.group_alloc(pool, &linked, &request), status::OK);
                let engine = pool.by_gpu_mut(request.gpu).unwrap();
                assert!(engine.tsg_gr_ctxs.is_empty());
                assert!(engine.client_images.is_empty());
            });
        }
        // Never re-enter the pool from a page-table callback.
        sysmem(true);
        assert_eq!(triggers(), before + 6);
        // SAFETY: same host-only lock, no mapping operation in progress.
        unsafe {
            crate::rmapi_node::with_live_engines_locked(|pool| {
                // Both libcuda 580 builds sent this 368-byte C06F request.
                let mut params = [0; channel::CHANNEL_PARAMS];
                le::idx::put_u32(&mut params, 0, NOTIFIER);
                le::idx::put_u32(&mut params, 4, FIFO_MEMORY);
                le::idx::put_u64(&mut params, 8, 0x2_0020_0000);
                le::idx::put_u32(&mut params, 16, 1024);
                let next = core::cell::Cell::new(0x102u32);
                unsafe extern "C" {
                    fn nv_rs_test_userd_file(gpu: u32, block: u32, owner: u64);
                }
                struct UserdFile;
                impl Drop for UserdFile {
                    fn drop(&mut self) {
                        // SAFETY: release this test thread's one mapping.
                        unsafe { nv_rs_test_userd_file(0, 0, 0) };
                    }
                }
                let _file = UserdFile;
                nv_rs_test_userd_file(request.gpu, 0, 1);
                assert!(!pool.userd_block_available(request.gpu, 0, 2));
                assert!(!pool.userd_block_available(request.gpu, 1, 1));
                let alloc = |table: &mut gp104_private::Channels, pool: &mut LiveEnginePool| {
                    let mut params = params;
                    table.channel_alloc(
                        pool,
                        &mut nv_rs_core::rmapi::memory::NoOs,
                        &linked,
                        &|_| Some(1),
                        &mut channel::ChannelRequest {
                            class: channel::CLASS_CHANNEL_PASCAL,
                            client: CLIENT,
                            handle: CHANNEL,
                            parent: TSG,
                            parent_is_group: true,
                            va_mode: 2,
                            gpu: request.gpu,
                            admin: false,
                            allow_sysmem_userd: false,
                            owner: channel::IsolationId(1),
                            userd_owner: channel::UserdFileOwner(1),
                            params: &mut params,
                            internal: &|_, _| {
                                next.set(next.get() + 1);
                                Some(next.get())
                            },
                        },
                    )
                };
                let addr = pool.by_gpu_mut(request.gpu).unwrap().vram_cursor - Bar1::PAGE;
                for half in 0..2 {
                    m.mock.with(|io| {
                        // Skip both zeros from the initial instance clear.
                        io.fail_write_phys = Some(addr + 0x208);
                        io.skip_fail_write_hits = 2 + half;
                    });
                    let rc = alloc(table, pool);
                    assert_eq!(rc, status::INVALID_STATE, "RAMIN limit half {half}");
                    assert!(table.channel(CLIENT, CHANNEL).is_none());
                    let engine = pool.by_gpu_mut(request.gpu).unwrap();
                    assert_eq!(engine.free_blocks.as_slice(), &[addr]);
                    m.mock.with(|io| {
                        io.fail_write_phys = None;
                        assert_eq!(io.skip_fail_write_hits, 0);
                        assert_eq!(io.read64(addr + 0x200), 0);
                    });
                }
                // Each barrier, including the final USERD unmap, must fail
                // the allocation independently of the preceding writes.
                for completed in 0..7 {
                    m.mock.with(|io| io.fail_bus_flush_after = Some(io.bus_flushes + completed));
                    let rc = alloc(table, pool);
                    assert_eq!(rc, status::INVALID_STATE, "barrier {completed}");
                    assert!(table.channel(CLIENT, CHANNEL).is_none());
                    let engine = pool.by_gpu_mut(request.gpu).unwrap();
                    assert_eq!(engine.pramin_depth, 0);
                    assert_eq!(engine.free_blocks.as_slice(), &[addr]);
                    m.mock.with(|io| io.fail_bus_flush_after = None);
                }
                let rc = alloc(table, pool);
                assert_eq!(rc, status::OK);
                let ch = table.channel(CLIENT, CHANNEL).unwrap();
                assert_eq!((ch.space, ch.gpfifo, ch.entries), (SPACE, 0x2_0020_0000, 1024));
                assert_eq!(ch.notifier.unwrap().memory, NOTIFIER);
                assert!(ch.pascal_bar1_userd);
                assert!(!ch.bound && !ch.enabled && !ch.on_runlist);
                m.mock.with(|io| {
                    // Same UVM root and coherent sysmem target in the RAMIN image.
                    assert_eq!(ch.instance.address, addr);
                    assert_eq!(io.read64(addr + 0x208), VaSpace::DEVICE_DEFAULT.limit | 0xfff);
                    let pdb = io.read64(ch.instance.address + 0x200);
                    assert_eq!(pdb & !0xfff, root);
                    assert_eq!(pdb & 7, 6);
                });
                // NVOS33 on the first C06F followed by RM_ALLOC C1C0.
                // Compare the active Pascal BAR1 translation with the 512-byte
                // request, including the isolation block; no userspace mapping.
                let engine = pool.by_gpu_mut(request.gpu).unwrap();
                assert_eq!(ch.id, 0);
                assert_eq!(engine.pascal_userd_offset(ch.userd, 512, 0), Some(Bar1::VA));
                assert_eq!(engine.pascal_userd_offset(ch.userd, 513, 0), None);
                assert_eq!(engine.pascal_userd_offset(ch.userd, 512, 1), None);

                // Replay the class and parent only. The GR constructor takes
                // its descriptor from the class, not from allocation parameters.
                // A software object alone must never expose the FECS image.
                use nv_rs_core::rmapi::providers::class_db::{Stage, records_for_arch};
                const OBJECT: u32 = 0x5c00_0018;
                let object = channel::ObjectRequest {
                    client: CLIENT,
                    handle: OBJECT,
                    parent: CHANNEL,
                    class: channel::CLASS_COMPUTE_PASCAL_B,
                    params: &[],
                    class_on: &|class, desc| {
                        records_for_arch([0x130, 4, 0], Stage::Constructed)
                            .any(|p| p == (class, desc))
                    },
                };
                let start = addr - 0xed000;
                let globals = start - 0x543000;
                engine.set_gp104_client_geometry(Some(0x40f800));
                let golden: std::vec::Vec<_> = (0..0xeb100u32/4).map(|w| 0x37b10000+w).collect();
                let maps = std::vec![0x58585858u32; 0x100000/4];
                // Synthetic backing is held by the mock for the full lifetime.
                {
                    assert!(engine.install_gp104_template(1, [[1,2,2];4], &golden, &maps).is_err());
                    assert!(engine.install_gp104_template(0x4_0000_0000, [[2,2,2];4], &golden, &maps).is_err());
                    engine.install_gp104_template(0x4_0000_0000, [[1,2,2];4], &golden, &maps).unwrap();
                }
                // Withhold the final page. Neither a partial allocation nor
                // a failed scrub may make a descriptor or owner visible.
                engine.vram_floor = globals + 4096;
                assert_eq!(table.object_alloc(pool, &linked, &object), status::NO_MEMORY);
                assert!(table.object(CLIENT, OBJECT).is_none());
                for fault in [start - 4, addr - 4] {
                    let engine = pool.by_gpu_mut(request.gpu).unwrap();
                    assert_eq!(engine.vram_cursor, addr);
                    assert!(engine.client_globals.is_none());
                    engine.vram_floor = globals;
                    m.mock.with(|io| {
                        io.fail_read_phys = Some(fault);
                        io.fail_read_remaining = 1;
                    });
                    assert_eq!(table.object_alloc(pool, &linked, &object), status::INVALID_STATE);
                    assert!(table.object(CLIENT, OBJECT).is_none());
                    let engine = pool.by_gpu_mut(request.gpu).unwrap();
                    assert_eq!(engine.vram_cursor, addr);
                    assert!(engine.client_images.is_empty() && engine.client_members.is_empty());
                    assert!(engine.client_globals.is_none());
                    m.mock.with(|io| {
                        assert_eq!(io.fail_read_remaining, 0);
                        io.fail_read_phys = None;
                    });
                }
                m.mock.with(|io| {
                    for off in [0, 0xeb100, 0xebffc, 0xec000, 0xecffc] {
                        io.vram.insert(start + off, u32::MAX);
                    }
                    for off in [0, 0x3000, 0x23000, 0x442ffc, 0x443000, 0x542ffc] {
                        io.vram.insert(globals + off, u32::MAX);
                    }
                });
                assert_eq!(table.object_alloc(pool, &linked, &object), status::OK);
                let compute = table.object(CLIENT, OBJECT).unwrap();
                assert_eq!((compute.class, compute.engine), (0xc1c0, channel::ENGINE_GR0));
                let ch = table.channel(CLIENT, CHANNEL).unwrap();
                assert!(ch.runlist_set && ch.runlist == 0);
                assert!(!ch.bound && !ch.enabled && !ch.on_runlist);
                let engine = pool.by_gpu_mut(request.gpu).unwrap();
                assert_eq!(engine.uvm_global_ctx_buffers_phys(), Err(status::INVALID_STATE));
                assert_eq!(engine.vram_cursor, globals);
                assert!(engine.tsg_gr_ctxs.is_empty());
                assert_eq!(saved_main_signature(&m.mock, engine.gr_ctx_vram), saved);
                m.mock.with(|io| {
                    assert!(io.vram.range(globals..addr).all(|(_, value)| *value == 0));
                    assert_eq!(io.read64(addr + 0x210), 0);
                });
                let token = (u64::from(CLIENT) << 32) | u64::from(CHANNEL);
                let retain = |engine: &LiveEngine, table: &mut gp104_private::Channels, pdb| {
                    let mut spans = [(0, 0); 8];
                    engine.retain_gp104_images(table, CLIENT, CHANNEL, token, 55, pdb, &mut spans)
                        .map(|group| (group, spans))
                };
                for wrong in [(root, false), (root + 4096, true)] {
                    assert_eq!(retain(engine, table, wrong), Err(status::INVALID_STATE));
                    assert_eq!(table.uvm_pinned_tree(token), None);
                }
                let (id, spans) = retain(engine, table, (root, true)).unwrap();
                assert_eq!(id, table.group(CLIENT, TSG).unwrap().id);
                assert_eq!(spans, [
                    (start, 0xec000), (start + 0xec000, 4096), (globals, 0x3000),
                    (globals + 0x3000, 0x20000), (globals + 0x23000, 0x420000),
                    ((1 << 63) | 0x4_0000_0000, 0x10000),
                    (globals + 0x443000, 0x80000), (globals + 0x4c3000, 0x80000),
                ]);
                let mut resolved = [(0, 0); 8];
                assert_eq!(engine.resolve_gp104_images(table, CLIENT, CHANNEL, (root, true), &mut resolved), Ok(id));
                assert_eq!(resolved, spans);
                assert_eq!(retain(engine, table, (root, true)), Err(status::INVALID_STATE));
                assert_eq!(table.uvm_pinned_tree(token), Some(55));
                assert_eq!(table.uvm_unpin(token), None); // distinct FFI namespace
                assert_eq!(table.uvm_pinned_tree(token), Some(55));
                let va = 0x2_0520_0000;
                let mut next = va;
                let mut index = 0;
                let bindings = [0, 2, 3, 4, 5, 9, 10, 11].map(|id| {
                    let this = (id, next);
                    next += spans[index].1;
                    index += 1;
                    this
                });
                assert_eq!(next, va+0x640000);
                assert_eq!(engine.promote_gp104_client(table,CLIENT,CHANNEL,56,&bindings),Some(status::INVALID_STATE));
                m.mock.with(|io| {
                    io.fail_read_phys=Some(start+0xec000+816);
                    io.fail_read_remaining=1;
                });
                assert_eq!(engine.promote_gp104_client(table,CLIENT,CHANNEL,55,&bindings),Some(status::INVALID_STATE));
                m.mock.with(|io| {
                    assert_eq!(io.fail_read_remaining,0);
                    io.fail_read_phys=None;
                    assert_eq!(io.read64(addr+0x210),0);
                });
                assert!(!table.channel(CLIENT,CHANNEL).unwrap().context_bound);
                assert_eq!(engine.promote_gp104_client(table,CLIENT,CHANNEL,55,&bindings),Some(status::OK));
                assert!(table.channel(CLIENT,CHANNEL).unwrap().context_bound);
                m.mock.with(|io| {
                    assert_eq!(io.read64(addr+0x210),va|4);
                    assert_eq!(io.read64(start+0xec000+816),0x1000041befc);
                    assert_eq!(io.read64(start+0xeb100),0);
                    io.fail_read_phys=Some(addr+0x214);
                    io.fail_read_remaining=1;
                });
                assert!(!engine.detach_gp104_client(table,CLIENT,CHANNEL));
                assert!(table.channel(CLIENT,CHANNEL).unwrap().context_bound);
                assert_eq!(table.uvm_pinned_tree(token),Some(55));
                m.mock.with(|io|io.fail_read_phys=None);
                assert!(engine.detach_gp104_client(table,CLIENT,CHANNEL));
                m.mock.with(|io|assert_eq!(io.read64(addr+0x210),4));
                assert!(!table.channel(CLIENT,CHANNEL).unwrap().context_bound);
                // After the last detach the group can move. Retire the RM
                // handle first and identify the old block through its pin.
                let moved = bindings.map(|(id, addr)| (id, addr + 0x1000000));
                assert_eq!(engine.promote_gp104_client(table, CLIENT, CHANNEL, 55, &moved), Some(status::OK));
                m.mock.with(|io|assert_eq!(io.read64(addr+0x210),(va+0x1000000)|4));
                table.object_free(pool, &linked, CLIENT, OBJECT);
                assert!(table.object(CLIENT, OBJECT).is_none());
                table.channel_free(pool, CLIENT, CHANNEL);
                assert!(table.channel(CLIENT, CHANNEL).is_none());
                let engine = pool.by_gpu_mut(request.gpu).unwrap();
                assert_eq!(table.uvm_pinned_instance(token), Some((request.gpu, addr, true)));
                assert!(engine.detach_gp104_client(table, CLIENT, CHANNEL));
                m.mock.with(|io|assert_eq!(io.read64(addr+0x210),4));
                assert!(table.channels.iter().all(Option::is_none));
            });
        }
        sysmem(false);
        // SAFETY: the last DMA mapping has been retired and the lock is held.
        unsafe {
            crate::rmapi_node::with_live_engines_locked(|pool| {
                table.group_free(pool, CLIENT, TSG);
                assert!(table.group(CLIENT, TSG).is_none());
                let token = (u64::from(CLIENT) << 32) | u64::from(CHANNEL);
                table.uvm_unpin_tree(pool, token, 56);
                let engine = pool.by_gpu_mut(request.gpu).unwrap();
                assert_eq!(engine.client_members.len(), 1);
                assert_eq!(engine.free_blocks.len(), 2);
                table.uvm_unpin_tree(pool, token, 55);
                let engine = pool.by_gpu_mut(request.gpu).unwrap();
                assert!(engine.client_members.is_empty());
                assert_eq!(table.uvm_pinned_tree(token), None);
            });
        }
    });
    assert_eq!(triggers(), before + 12);
    drop(guard);
    assert!(e.raw_method_bufs.is_empty());
    assert_eq!(e.free_blocks.len(), 3);
}

#[test]
fn gp104_saved_globals_are_scoped_to_the_verified_channel() {
    for fail in [false, true] {
        let (mut m, b, floor, saved) = private_fixture();
        let zero = [(0, 0, 0); 3];
        let expected = b.globals.map(|(va, r)| (va, r.start, r.end - r.start));
        assert_eq!(expected.map(|g| g.2), [0x3000, 0x20000, 0x410000]);
        assert_eq!(m.engine.global_ctx_buffers_phys(), zero);
        assert_eq!(m.engine.uvm_global_ctx_buffers_phys(), Err(status::INVALID_STATE));
        let mut prepared = false;
        let mut probe = PrivateProbe::new();
        let result = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |e, point| {
            if point == gp104_private::Boundary::Prepared {
                prepared = true;
                assert_eq!(e.global_ctx_buffers_phys(), expected);
                assert_eq!(e.uvm_global_ctx_buffers_phys(), Err(status::INVALID_STATE));
                if fail {
                    return Err(-116);
                }
            }
            if point == gp104_private::Boundary::Withdrawn {
                assert_eq!(e.global_ctx_buffers_phys(), expected);
            }
            Ok(())
        });
        assert!(prepared);
        assert_eq!(result.err(), fail.then_some(-116));
        assert_eq!(m.engine.global_ctx_buffers_phys(), zero);
    }
}

#[test]
fn gp104_rejects_mismatched_global_handoff_before_group_allocation() {
    for case in 0..6 {
        let (mut m, mut b, floor, saved) = private_fixture();
        let cursor = m.engine.vram_cursor;
        match case {
            0 => b.globals[0].0 += 4096,
            1 => b.globals[1].1.start -= 4096,
            2 => b.globals[2].1.end += 4096,
            3 => b.globals[2].1.start = b.globals[2].1.end,
            4 => b.group.1.start += 4096,
            _ => b.methods.end -= 4096,
        }
        let mut probe = PrivateProbe::new();
        let result = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |_, _| Ok(()));
        assert_eq!(result.err(), Some(-116));
        assert_eq!(m.engine.vram_cursor, cursor);
        assert_eq!(m.engine.global_ctx_buffers_phys(), [(0, 0, 0); 3]);
    }
}

#[test]
fn gp104_resident_private_cycle() {
    let (mut m, b, floor, saved) = private_fixture();
    let old = m.engine.vram_cursor;
    let mut calls = 0;
    let mock = &m.mock;
    let mut probe = PrivateProbe::new();
    let obs = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |e, point| {
        calls += 1;
        if calls == 2 {
            mock.with(|io| {
                // 580.178.04 GP104 HAL 0x1f, RM2, CHID/TSG 0. Check
                // the entire RAMFC after promotion, including untouched slots.
                let mut expected = [0; 128];
                for (offset, value) in [
                    (8, 0xfec40000),
                    (12, 1),
                    (0x10, 0xface),
                    (0x30, 0x7ffff902),
                    (0x48, 0x400000),
                    (0x4c, 0xa0002),
                    (0x84, 0x20400000),
                    (0x94, 0x30000001),
                    (0x9c, 0x100),
                    (0xf8, 0x10003080),
                ] {
                    expected[offset / 4] = value;
                }
                let inst = e.vram_cursor;
                for (i, w) in expected.into_iter().enumerate() {
                    assert_eq!(
                        io.vram.get(&(inst + 4 * i as u64)).copied().unwrap_or(0),
                        w,
                        "RAMFC {i:x}"
                    );
                }
                assert_eq!(io.vram[&(inst + 0x210)], 4);
                assert_eq!(io.vram[&(inst + 0x214)], 1);
            });
        }
        if point == gp104_private::Boundary::Withdrawn {
            mock.with(|io| {
                let base = e.runlist_bufs[0][0];
                assert_eq!(
                    io.runlist_writes,
                    [
                        (0x2270, 0x1fec20),
                        (0x2274, 2),
                        (0x2270, 0x1fec10),
                        (0x2274, 0)
                    ]
                );
                for (i, w) in [0x0600e000, 0, 0, 0x001fe21c].into_iter().enumerate() {
                    assert_eq!(
                        io.vram.get(&(base + 4 * i as u64)).copied().unwrap_or(0),
                        w,
                        "RAMRL {i}"
                    );
                }
            });
        }
        Ok(())
    });
    assert!(
        obs.is_ok(),
        "{obs:?} step={:?} sample={:x?} calls={calls} cursor={:x} floor={floor:x} writes={:x?}",
        probe.step,
        probe.sample,
        m.engine.vram_cursor,
        m.mock.with(|io| io.runlist_writes.clone())
    );
    let obs = obs.unwrap();
    assert_eq!((probe.sample, probe.rm), (None, None));
    assert_eq!(calls, 4);
    assert_eq!(
        obs.words(0),
        [
            0x1fe21c, 0x1fe229, 0x1fe22a, 0x1fe22c, 0, 0, 0x1fec20, 2, 0x1fec10, 0, 0, 0, 0x7f, 0,
            3,
        ]
    );
    assert_eq!(obs.chid, 0);
    assert_eq!(obs.tsg, 0);
    assert_eq!(obs.group, b.group.1.start);
    assert_eq!(obs.ring, obs.root + 4096);
    assert!(obs.instance >= floor);
    assert_eq!(m.engine.vram_cursor, old);
    assert_eq!(m.engine.vram_floor, old);
    m.mock.with(|io| {
        assert_eq!(io.sched_disabled, 0x7f);
        assert_eq!(io.plain_regs[&0x800000], 0);
        assert_eq!(io.plain_regs[&0x800004], 0);
        assert_eq!(
            io.ccsr_writes,
            [
                (0x800004, 0),
                (0x800000, 0x801f_e21c),
                (0x800004, 0x1100_0400),
                (0x800004, 0x1100_0801),
                (0x800000, 0),
            ]
        );
        assert_eq!(io.runlist_writes.len(), 4);
        let base = m.engine.runlist_bufs[0][0];
        assert!(io.vram.range(base..base + 16).all(|(_, &word)| word == 0));
        assert_eq!(io.runlist_writes[1], (0x2274, 2));
        assert_eq!(io.runlist_writes[3], (0x2274, 0));
        assert!(io
            .vram
            .range(obs.instance..b.globals[2].1.start)
            .all(|(_, &word)| word == 0));
    });
}

#[test]
fn gp104_resident_private_lost_lease_never_rewinds() {
    for fail_at in 1..=4 {
        let (mut m, b, floor, saved) = private_fixture();
        let old = m.engine.vram_cursor;
        let mut calls = 0;
        let mut probe = PrivateProbe::new();
        let result = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |_, _| {
            calls += 1;
            if calls == fail_at {
                Err(-116)
            } else {
                Ok(())
            }
        });
        assert_eq!(result.unwrap_err(), -116);
        assert_eq!(calls, fail_at);
        // Wire step IDs for Entry, Prepared, Withdrawn and Cleared.
        assert_private_report(&probe, [6, 14, 34, 39][fail_at - 1], None, None);
        if fail_at == 1 {
            assert_eq!(m.engine.vram_cursor, old);
        } else {
            assert!(m.engine.vram_cursor < old);
            assert_ne!(m.engine.rm_default_pdb, 0);
        }
        m.mock.with(|io| {
            assert_eq!(io.sched_disabled, 0x7f);
            if fail_at <= 2 {
                assert!(io.ccsr_writes.is_empty() && io.runlist_writes.is_empty());
            } else {
                assert_eq!(io.runlist_writes.len(), 4);
                let base = m.engine.runlist_bufs[0][0];
                if fail_at == 3 {
                    // The owner refused the drain. Even the old list is
                    // retained as-is, despite the completed empty flip.
                    assert_eq!(io.vram[&base], 0x0600_e000);
                    assert_eq!(io.vram[&(base + 12)], 0x001f_e21c);
                    assert_eq!(io.vram[&(m.engine.vram_cursor + 0x210)], 4);
                } else {
                    // After erasure the last grant check can still veto
                    // returning the heap to the control owner.
                    assert!(io.vram.range(base..base + 16).all(|(_, &word)| word == 0));
                }
                assert!(m.engine.check_gp104_control(m.engine.pci).is_err());
            }
        });
    }
}

#[test]
fn gp104_resident_private_refuses_unsafe_scheduler() {
    for fault in 0..=16 {
        let (mut m, b, floor, saved) = private_fixture();
        let old = m.engine.vram_cursor;
        m.mock.with(|io| match fault {
            0 => io.sched_disabled &= !1,
            1 => *io.plain_regs.get_mut(&0x409b00).unwrap() |= 1 << 31,
            2 => *io.plain_regs.get_mut(&0x200).unwrap() |= 2,
            3 => *io.plain_regs.get_mut(&0x800000).unwrap() = 0x80123456,
            4 => *io.plain_regs.get_mut(&0x3084).unwrap() = 1 << 15,
            5 => *io.plain_regs.get_mut(&0x2640).unwrap() = 1 << 31,
            6 => io.runlist_status = 1,
            7 => *io.plain_regs.get_mut(&0x2398).unwrap() = 6,
            8 => *io.plain_regs.get_mut(&0x2670).unwrap() = 1 << 31,
            9 => *io.plain_regs.get_mut(&0x22ac).unwrap() = 1 << 20,
            10 => *io.plain_regs.get_mut(&0x308c).unwrap() = 1 << 15,
            11 => *io.plain_regs.get_mut(&0x40060c).unwrap() = 1,
            12 => *io.plain_regs.get_mut(&0x2004).unwrap() = 3,
            13 => io.tsg_preempt_read = Ok(1 << 20),
            14 => io.tsg_preempt_read = Ok(0xbad0_0001),
            15 => io.tsg_preempt_read = Err(status::INVALID_STATE),
            _ => {
                io.read_seq.insert(0x40060c, [u32::MAX, 0].into());
            }
        });
        let mut probe = PrivateProbe::new();
        let result = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |_, _| Ok(()));
        assert!(result.is_err(), "fault {fault}");
        let sample = match fault {
            0 => Some((0x2630, 0x7e)),
            1 => Some((0x409b00, 0x801fe221)),
            2 => Some((0x200, 0x40007123)),
            3 => Some((0x800000, 0x80123456)),
            11 => Some((0x40060c, 1)),
            _ => None,
        };
        let step = match fault {
            3..=5 => 17,      // occupied channel or active engine
            6 => 16,          // initial list not empty
            7..=10 | 12 => 8, // dedicated CE routes
            _ => 7,           // initial parked check
        };
        assert_private_report(&probe, step, sample, None);
        if fault < 3 || fault >= 7 {
            assert_eq!(m.engine.vram_cursor, old);
        }
        m.mock.with(|io| {
            if fault == 16 {
                assert_eq!(io.read_seq[&0x40060c].len(), 1);
            }
            assert!(io.ccsr_writes.is_empty() && io.runlist_writes.is_empty());
        });
    }
}

#[test]
fn gp104_resident_private_failed_bind_publish_or_preempt_pins_image() {
    for fault in 0..=5 {
        let (mut m, b, floor, saved) = private_fixture();
        m.mock.with(|io| match fault {
            0 => io.fail_ccsr_write = Some(0x800000),
            1 => io.fail_runlist_write = Some(0x2270),
            2 => io.fail_runlist_write = Some(0x2274),
            3 => io.fail_tsg_preempt_write = true,
            // Two lane checks, runlist selection, echo, enable, then
            // PENDING without ENABLE or BUSY is not a valid enabled slot.
            4 => {
                io.read_seq
                    .insert(0x800004, [0, 0, 0, 0, 0, 1 << 24, 0].into());
            }
            // The invalid state can also first appear after SUBMIT.
            _ => {
                io.read_seq.insert(
                    0x800004,
                    [0, 0, 0, 0, 0x11000000, 0x11000001, 0x11000001, 1 << 24, 0].into(),
                );
            }
        });
        let mut probe = PrivateProbe::new();
        let result = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |_, _| Ok(()));
        assert!(result.is_err(), "fault {fault}");
        let step = [18, 21, 21, 24, 18, 23][fault];
        let rm = matches!(fault, 1..=3).then_some(status::INVALID_STATE.0);
        let sample = (fault >= 4).then_some((0x800004, 1 << 24));
        assert_private_report(&probe, step, sample, rm);
        assert!(m.engine.check_gp104_control(m.engine.pci).is_err());
        assert_ne!(m.engine.rm_default_pdb, 0);
        m.mock.with(|io| {
            if fault >= 4 {
                // A diagnostic re-read would consume this healthy sample.
                assert_eq!(io.read_seq[&0x800004].len(), 1);
            }
            assert_eq!(io.sched_disabled, 0x7f);
            assert_eq!(io.runlist_writes.len(), [0, 1, 2, 2, 0, 2][fault]);
            assert!(io.ccsr_unbinds.is_empty());
            assert_eq!(io.vram[&(m.engine.vram_cursor + 0x210)], 4);
        });
    }
}

#[test]
fn gp104_resident_private_rejects_saved_words_before_execution() {
    for (offset, value) in [(0xac, 0x0300_0000), (0x84, 0x6040_0000)] {
        for prepared in [true, false] {
            let (mut m, b, floor, saved) = private_fixture();
            let mut probe = PrivateProbe::new();
            // An execution request cannot relax admission. With no request
            // the image is still pristine after withdrawing the parked list.
            probe.execute = prepared;
            let result = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |e, point| {
                if (prepared && point == gp104_private::Boundary::Prepared)
                    || (!prepared && point == gp104_private::Boundary::Withdrawn)
                {
                    m.mock.with(|io| {
                        io.vram.insert(e.vram_cursor + offset, value);
                    });
                }
                Ok(())
            });
            assert_eq!(result.err(), Some(-116));
            assert_eq!(probe.step as u32, if prepared { 15 } else { 35 });
            assert_eq!((probe.sample, probe.rm), (None, None));
            assert!(probe.execution.is_none());
            assert_eq!(m.engine.vram_floor, floor);
            m.mock.with(|io| {
                assert_eq!(io.sched_disabled, 0x7f);
                assert_eq!(io.runlist_writes.len(), if prepared { 0 } else { 4 });
                if prepared {
                    assert!(io.ccsr_writes.is_empty());
                }
            });
            if !prepared {
                assert!(m.engine.check_gp104_control(m.engine.pci).is_err());
                assert_ne!(m.engine.rm_default_pdb, 0);
            }
        }
    }
}

#[test]
fn gp104_resident_private_late_change_prevents_reuse() {
    for fault in 0..4 {
        let (mut m, b, floor, saved) = private_fixture();
        let mock = &m.mock;
        let mut probe = PrivateProbe::new();
        let result = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |e, point| {
            if point == gp104_private::Boundary::Withdrawn {
                mock.with(|io| {
                    let addr = match fault {
                        0 => e.vram_cursor + 0xac,
                        1 => e.vram_cursor + 0x9c,
                        2 => b.group.1.start - 4,
                        _ => 0x1_fec4_0000 + 0x40,
                    };
                    io.vram.insert(addr, 0x55);
                });
            }
            Ok(())
        });
        assert!(result.is_err(), "fault {fault}");
        assert_private_report(&probe, 35, None, None);
        assert!(m.engine.check_gp104_control(m.engine.pci).is_err());
        assert_ne!(m.engine.rm_default_pdb, 0);
        mock.with(|io| {
            assert_eq!(io.sched_disabled, 0x7f);
            assert_eq!(io.runlist_writes.len(), 4);
            assert_eq!(io.vram[&(m.engine.vram_cursor + 0x210)], 4);
        });
    }
}

#[test]
fn gp104_resident_private_main_copy_rejects_stale_or_failed_words() {
    for fault in 0..3 {
        let (mut m, b, floor, saved) = private_fixture();
        let main = m.engine.gr_ctx_vram;
        let dst = b.group.1.start;
        m.mock.with(|io| match fault {
            0 => {
                // Both images will agree, but FECS saved a different word.
                *io.vram.entry(main + 0x1000).or_default() ^= 1;
            }
            1 => {
                io.fail_read_phys = Some(main + 0x1000);
                io.fail_read_remaining = 1;
            }
            _ => io.fail_write_phys = Some(dst + 0x1000),
        });
        let mut probe = PrivateProbe::new();
        let result = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |_, _| Ok(()));
        assert!(result.is_err(), "fault {fault}");
        // A stale saved signature reaches image validation. Transport
        // errors stop earlier, while copying MAIN to the new group.
        if fault == 0 {
            assert_private_report(&probe, 15, None, None);
        } else {
            assert_private_report(&probe, 9, None, Some(status::INVALID_STATE.0));
        }
        assert_eq!(m.engine.vram_floor, floor);
        m.mock.with(|io| {
            assert_eq!(io.sched_disabled, 0x7f);
            assert!(io.ccsr_writes.is_empty() && io.runlist_writes.is_empty());
            if fault == 1 {
                assert_eq!(io.fail_read_remaining, 0);
            }
        });
    }
}

#[test]
fn gp104_resident_private_lost_pramin_selector_blocks_store() {
    let (m, b, _, _) = private_fixture();
    let dst = b.group.1.start;
    let src = m.engine.gr_ctx_vram;
    m.mock.with(|io| {
        io.win = 0x5a;
        io.vram.insert(dst, 0x1111);
        io.vram.insert(src, 0x2222);
        // Initial selector, good source echo, wrong destination echo.
        io.read_seq
            .insert(PRAMIN_WIN_REG, [0x5a, (src >> 16) as u32, 0].into());
    });
    assert!(m.engine.pramin_copy(dst, src, 4).is_err());
    m.mock.with(|io| {
        assert_eq!(io.vram[&dst], 0x1111);
        assert_eq!(io.win, 0x5a);
        assert!(io.read_seq[&PRAMIN_WIN_REG].is_empty());
    });
}

#[test]
fn gp104_resident_private_requires_live_pfifo_transitions() {
    // All these cases could finish the original pending-bit wait. None
    // permits unbinding the slot or recycling the channel image.
    for fault in 0..12 {
        let (mut m, b, floor, saved) = private_fixture();
        m.mock.with(|io| match fault {
            0 => io.pfifo_effect = None,
            1 => {
                io.pfifo_effect = Some(|io, r, v| {
                    consume_list(io, r, v);
                    io.plain_regs.insert(0x2280, 0x1fec10);
                })
            }
            2 => {
                io.pfifo_effect = Some(|io, r, v| {
                    consume_list(io, r, v);
                    io.runlist_status = 0;
                })
            }
            3 => {
                io.pfifo_effect = Some(|io, r, v| {
                    if r != 0x2274 || v != 0 {
                        consume_list(io, r, v);
                    }
                })
            }
            4 => {
                io.pfifo_effect = Some(|io, r, v| {
                    consume_list(io, r, v);
                    if v == 0 {
                        io.plain_regs.insert(0x2280, 0x1fec20);
                    }
                })
            }
            5 => {
                io.pfifo_effect = Some(|io, r, v| {
                    consume_list(io, r, v);
                    io.read_seq.insert(0x2a00, [3, 0].into());
                })
            }
            6 => {
                io.pfifo_effect = Some(|io, r, v| {
                    if r != 0x2a00 {
                        consume_list(io, r, v);
                    }
                })
            }
            7 => {
                io.pfifo_effect = Some(|io, r, v| {
                    consume_list(io, r, v);
                    io.read_seq.insert(0x2100, [0x40000001, 0].into());
                })
            }
            8 => {
                io.pfifo_effect = Some(|io, r, v| {
                    consume_list(io, r, v);
                    if r == 0x2a00 {
                        io.plain_regs.insert(0x2280, 0xbad00001);
                    }
                })
            }
            9 => {
                io.pfifo_effect = Some(|io, r, v| {
                    consume_list(io, r, v);
                    if r == 0x2274 {
                        io.read_seq.insert(0x2284, [0xbad0_0001].into());
                    }
                })
            }
            10 => {
                io.pfifo_effect = Some(|io, r, v| {
                    consume_list(io, r, v);
                    if r == 0x2274 && v == 0 {
                        io.plain_regs.insert(0x3084, 1 << 13);
                    }
                })
            }
            _ => {
                io.pfifo_effect = Some(|io, r, v| {
                    consume_list(io, r, v);
                    if v == 0 {
                        io.runlist_status = 2;
                    }
                })
            }
        });
        let mut probe = PrivateProbe::new();
        let result = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |_, _| Ok(()));
        assert!(result.is_err(), "fault {fault}");
        let sample = match fault {
            5 => Some((0x2a00, 3)),
            6 => Some((0x2100, 1 << 30)),
            7 => Some((0x2100, 0x40000001)),
            _ => None,
        };
        let step = match fault {
            0..=2 | 9 => 21, // load submission
            5..=7 => 22,     // load event
            8 => 23,         // post-event list check
            10 => 30,        // post-withdrawal PBDMA
            _ => 27,         // empty submission
        };
        let rm = (fault == 9).then_some(status::INVALID_STATE.0);
        assert_private_report(&probe, step, sample, rm);
        assert_ne!(m.engine.rm_default_pdb, 0);
        m.mock.with(|io| {
            assert!(io.ccsr_unbinds.is_empty());
            assert_eq!(io.sched_disabled, 0x7f);
            assert_eq!(io.vram[&(m.engine.vram_cursor + 0x210)], 4);
            if matches!(fault, 5 | 7) {
                let reg = if fault == 5 { 0x2a00 } else { 0x2100 };
                assert_eq!(io.read_seq[&reg].len(), 1);
                assert!(!io.reg_writes.iter().any(|&(r, _)| r == 0x2a00));
            }
        });
    }
}

#[test]
fn gp104_resident_private_stale_event_or_base_prevents_submission() {
    for (reg, value) in [(0x2a00, 1), (0x2280, 0x1fec20), (0x2280, u32::MAX)] {
        let (mut m, b, floor, saved) = private_fixture();
        m.mock.with(|io| {
            io.plain_regs.insert(reg, value);
        });
        let mut probe = PrivateProbe::new();
        let result = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |_, _| Ok(()));
        assert!(result.is_err());
        if reg == 0x2a00 {
            assert_private_report(&probe, 7, Some((0x2a00, 1)), None);
        } else {
            assert_private_report(&probe, 16, None, None);
        }
        m.mock.with(|io| {
            assert!(io.ccsr_writes.is_empty() && io.runlist_writes.is_empty());
            assert!(!io.reg_writes.iter().any(|&(r, _)| r == 0x2a00));
        });
    }
}

#[test]
fn gp104_resident_private_pending_tsg_blocks_preempt_and_detach() {
    for late in [false, true] {
        let (mut m, b, floor, saved) = private_fixture();
        m.mock.with(|io| {
            io.pfifo_effect = if late {
                Some(|io, reg, value| {
                    consume_list(io, reg, value);
                    if reg == 0x2274 && value == 0 {
                        io.tsg_preempt_read = Ok(1 << 20);
                    }
                })
            } else {
                Some(|io, reg, value| {
                    consume_list(io, reg, value);
                    if reg == 0x2a00 {
                        // Pass the post-event sample, then race the command.
                        io.read_seq.insert(0x2634, [0, 1 << 20].into());
                    }
                })
            };
        });
        let mut probe = PrivateProbe::new();
        let result = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |_, _| Ok(()));
        assert!(result.is_err());
        if late {
            assert_private_report(&probe, 28, None, None);
        } else {
            assert_private_report(&probe, 24, None, Some(status::INVALID_STATE.0));
        }
        assert_ne!(m.engine.rm_default_pdb, 0);
        m.mock.with(|io| {
            assert_eq!(io.reg_writes.iter().any(|&(r, _)| r == 0x2634), late);
            assert_eq!(io.runlist_writes.len(), if late { 4 } else { 2 });
            assert!(io.ccsr_unbinds.is_empty());
            assert_eq!(io.sched_disabled, 0x7f);
        });
    }
}

#[test]
fn gp104_resident_private_masked_irq_still_requires_both_list_readbacks() {
    let (mut m, b, floor, saved) = private_fixture();
    m.mock.with(|io| {
        io.pfifo_effect = Some(|io, r, v| {
            assert_eq!(r, 0x2274);
            io.tsg_preempt_read = Ok(0x0100_0fff);
            consume_list(io, r, v);
            io.plain_regs.insert(0x2a00, 0);
            io.plain_regs.insert(0x2100, 0);
        })
    });
    let mut probe = PrivateProbe::new();
    let obs = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |_, _| Ok(())).unwrap();
    assert_eq!((probe.sample, probe.rm), (None, None));
    assert_eq!(
        &obs.words(0)[6..],
        &[0x1fec20, 2, 0x1fec10, 0, 0, 0, 0x7f, 0, 0]
    );
}

#[test]
fn gp104_resident_private_drain_cannot_hide_a_late_list_change() {
    for sample in [
        None,
        Some((0x800000, 0x801fe21c)),
        Some((0x800004, 1 << 24)),
        Some((0x2630, 0x7e)),
    ] {
        let (mut m, b, floor, saved) = private_fixture();
        let mut probe = PrivateProbe::new();
        let result = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |_, point| {
            if point == gp104_private::Boundary::Withdrawn {
                m.mock.with(|io| {
                    if let Some((reg, word)) = sample {
                        // Pass the parked check. A simultaneous mask change
                        // must not replace the first failing CCSR word.
                        io.read_seq.insert(0x2630, [0x7f, 0x7e, 0x7f].into());
                        if reg != 0x2630 {
                            io.read_seq.insert(u64::from(reg), [word, 0].into());
                        }
                    } else {
                        io.plain_regs.insert(0x2280, 0x1fec20);
                    }
                });
            }
            Ok(())
        });
        assert_eq!(result.unwrap_err(), -116);
        assert_private_report(&probe, 36, sample, None);
        assert_ne!(m.engine.rm_default_pdb, 0);
        m.mock.with(|io| {
            if let Some((reg, _)) = sample {
                assert_eq!(io.read_seq[&u64::from(reg)].len(), 1);
            }
            assert_eq!(io.vram[&(m.engine.vram_cursor + 0x210)], 4);
            assert_eq!(io.read64(m.engine.runlist_bufs[0][0]), 0x0600e000);
        });
    }
}

#[test]
fn gp104_resident_private_ccsr_phase_and_copy_isolation() {
    use gp104_ce::SlotCheck::*;
    for state in 0..16 {
        for bits in 0..8 {
            let raw = state << 24 | (bits >> 2) << 28 | (bits & 3);
            // The complete stock enable wrapper accepts the observed
            // 0x11000001. Only idle/enabled and this pending/busy state
            // satisfy the suspended owner's additional checks.
            let expected = matches!(raw, 1 | 0x1100_0001);
            for check in [AfterEnable, BeforePreempt] {
                assert_eq!(check.accepts(0, raw), expected, "{raw:x}");
                for unexpected in [1 << 16, 1 << 22, 1 << 23, 1 << 31] {
                    assert!(!check.accepts(0, raw | unexpected));
                }
            }
            assert_eq!(AfterPreempt.accepts(0, raw), matches!(raw, 0 | 0x1100_0000));
            assert_eq!(StillIdle.accepts(0, raw), raw == 0);
            for unexpected in [1 << 10, 1 << 16, 1 << 22, 1 << 23, 1 << 31] {
                assert!(!AfterPreempt.accepts(0, raw | unexpected));
            }
            for list in [5, 6] {
                let ce = raw | (u32::from(list) << 16);
                let flags = nv_rs_core::mmu::gv100_channel::channel_status_flags(ce);
                assert_eq!(AfterEnable.accepts(list, ce), flags & 0x1c == 0);
                assert!(BeforePreempt.accepts(list, ce));
                assert!(AfterPreempt.accepts(list, ce));
                assert!(!BeforePreempt.accepts(list, raw));
            }
        }
    }
}

// Script only STATUS. INST, TSG, the two list changes and both PBDMAs
// still have to pass the normal checks. No extra reads for diagnostics.
fn status_reads(io: &mut MockPramin, tail: &[u32]) {
    // Two vacancies, selection and echo, before/after ENABLE, bound,
    // loaded list, then the read for DISABLE.
    let mut reads = vec![0, 0, 0, 0, 0x1100_0000];
    reads.extend([0x1100_0001; 4]);
    reads.extend_from_slice(tail);
    io.read_seq.insert(0x800004, reads.into());
}

#[test]
fn gp104_resident_private_disabled_can_quiesce_before_unbind() {
    for disabled in [0, 0x1100_0000] {
        let (mut m, b, floor, saved) = private_fixture();
        m.mock.with(|io| status_reads(io, &[disabled, 0, 0, 0, 0]));
        let mut probe = PrivateProbe::new();
        private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |_, _| Ok(())).unwrap();
        m.mock.with(|io| {
            assert!(io.read_seq[&0x800004].is_empty());
            assert_eq!(io.ccsr_unbinds, [0x800000]);
            assert_eq!(io.runlist_writes.len(), 4);
        });
    }
}

#[test]
fn gp104_resident_private_rejects_reactivation_and_pending_regression() {
    for (disabled, empty, step, bad) in [
        (0x1100_0001, 0, 25, 0x1100_0001),
        (0x1100_0000, 0x1100_0001, 30, 0x1100_0001),
        (0, 0x1100_0000, 30, 0x1100_0000),
    ] {
        let (mut m, b, floor, saved) = private_fixture();
        m.mock.with(|io| status_reads(io, &[disabled, empty, 0]));
        let mut probe = PrivateProbe::new();
        let result = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |_, _| Ok(()));
        assert_eq!(result.unwrap_err(), -116);
        assert_private_report(&probe, step, Some((0x800004, bad)), None);
        assert_ne!(m.engine.rm_default_pdb, 0);
        m.mock.with(|io| {
            assert_eq!(io.sched_disabled, 0x7f);
            assert_eq!(io.runlist_writes.len(), if step == 30 { 4 } else { 2 });
            assert!(io.ccsr_unbinds.is_empty());
            assert_eq!(io.plain_regs[&0x800000], 0x801f_e21c);
            assert_eq!(io.read_seq[&0x800004].len(), if step == 30 { 1 } else { 2 });
        });
    }
}

#[test]
fn gp104_resident_private_pending_cannot_prove_retirement() {
    // Any pending/busy sample after clearing INST, including after
    // drainage, must pin the image even if a later read would be zero.
    for index in 0..3 {
        let (mut m, b, floor, saved) = private_fixture();
        let mut tail = [0x1100_0000, 0x1100_0000, 0, 0, 0, 0];
        tail[index + 2] = 0x1100_0000;
        m.mock.with(|io| status_reads(io, &tail));
        let mut probe = PrivateProbe::new();
        let result = private_cycle(&mut m.engine, &b, floor, saved, &mut probe, |_, _| Ok(()));
        let (step, rc) = if index == 2 { (36, -116) } else { (32, -16) };
        assert_eq!(result.unwrap_err(), rc);
        assert_private_report(&probe, step, Some((0x800004, 0x1100_0000)), None);
        assert_ne!(m.engine.rm_default_pdb, 0);
        m.mock.with(|io| {
            assert_eq!(io.sched_disabled, 0x7f);
            assert_eq!(io.runlist_writes.len(), 4);
            assert_eq!(io.ccsr_unbinds, [0x800000]);
            assert_eq!(io.plain_regs[&0x800000], 0);
            assert_eq!(io.read_seq[&0x800004].len(), 3 - index);
            assert_eq!(io.vram[&(m.engine.vram_cursor + 0x210)], 4);
        });
    }
}

include!("execute_tests.rs");

#[test]
fn gp104_client_gr_shares_only_in_one_generation_and_scrubs_reuse() {
    use nv_rs_core::rmapi::channel::{Engine, GrObject};
    let (mut model, layout, floor, _) = private_fixture();
    let engine = &mut model.engine;
    engine.vram_floor = floor - 0x543000;
    engine.set_gp104_client_geometry(Some(0x40f800));
    engine.vram_cursor = layout.methods.end;
    let gpu = engine.gpu_id;
    engine.method_buffers_alloc(gpu, 0).unwrap();
    let a = GrObject {
        client: CLIENT,
        space: 5,
        generation: 1,
        root: Some((0x1000, true)),
        group: 0,
        channel: 0,
        veid: 0,
        instance: engine.instance_alloc(gpu, 0).unwrap(),
        external_space: true,
        first_in_group: true,
    };
    let b = GrObject {
        channel: 1,
        instance: engine.instance_alloc(gpu, 1).unwrap(),
        first_in_group: false,
        ..a
    };
    assert_eq!(engine.gr_object_alloc(gpu, &a), status::OK);
    let spans = engine.gp104_client_spans(&a).unwrap();
    let cursor = engine.vram_cursor;
    for foreign in [
        GrObject { client: CLIENT + 1, ..b },
        GrObject { space: 6, ..b },
        GrObject { generation: 2, ..b },
        GrObject { root: Some((0x2000, true)), ..b },
    ] {
        assert_eq!(engine.gr_object_alloc(gpu, &foreign), status::INVALID_STATE);
        assert!(engine.gp104_client_spans(&foreign).is_err());
    }
    assert_eq!(engine.gr_object_alloc(gpu, &b), status::OK);
    assert_eq!(engine.gr_object_alloc(gpu, &b), status::OK);
    assert_eq!(engine.vram_cursor, cursor);
    engine.gr_object_free(gpu, &b);
    assert_eq!(engine.gp104_client_spans(&b), Ok(spans));
    engine.gr_object_free(gpu, &a);
    assert!(engine.gp104_client_spans(&a).is_err());
    engine.gr_object_free(gpu, &b);
    assert!(engine.gp104_client_spans(&b).is_err());
    engine.instance_free(gpu, 1, b.instance);
    engine.method_buffers_free(gpu, 0);
    // Simulate delayed instance release due to a retain. Only one
    // complete region fits, so no other generation can acquire one.
    assert!(engine.client_gr_busy());
    engine.method_buffers_alloc(gpu, 0).unwrap();
    let next = GrObject {
        generation: 2,
        instance: engine.instance_alloc(gpu, 0).unwrap(),
        ..a
    };
    assert_eq!(engine.gr_object_alloc(gpu, &next), status::NO_MEMORY);
    engine.instance_free(gpu, 0, a.instance);
    assert!(!engine.client_gr_busy());
    let tail = spans[1].0 - 4;
    model.mock.with(|io| { io.vram.insert(tail, 0x1234_5678); });
    assert_eq!(engine.gr_object_alloc(gpu, &next), status::OK);
    assert_eq!(engine.gp104_client_spans(&next), Ok(spans));
    model.mock.with(|io| assert_eq!(io.vram.get(&tail).copied().unwrap_or(0), 0));
    assert_eq!(engine.vram_cursor, cursor);
    engine.gr_object_free(gpu, &next);
    engine.instance_free(gpu, 0, next.instance);
    engine.method_buffers_free(gpu, 0);
    assert!(!engine.client_gr_busy());
}

include!("client_stop_tests.rs");
