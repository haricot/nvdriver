// SPDX-License-Identifier: MIT
//! Host RM API fixture. This tests the local veto, never cession.
use super::check_local_vacancy;
use crate::rmapi_node as rm;
use nv_rs_abi::{CardInfo, NvStatus, Wire};
use nv_rs_core::rmapi::{
    escape::ROOT_CLIENT_CLASS,
    gpu::DmaMapRecord,
    memory::{Backing, Mapping, Object},
    server::{Alloc, Caller, NoObjects},
    system::Gpu,
};

const GPU: u32 = 0x100;
const OTHER: u32 = 0x200;
const VIDEO: Backing = Backing::Video {
    offset: 0x2000_0000,
    bytes: 4096,
    page: 4096,
    pte_kind: 0,
    scatter_id: 0,
};

struct LocalNode(rm::TestRmapiNode);

impl LocalNode {
    fn edit(&mut self, f: impl FnOnce(&mut rm::Node)) {
        // SAFETY: this test owns the installed node and pool. End every
        // exclusive borrow before calling the shared, locked probe check.
        f(unsafe { &mut *self.0.node });
    }
}

fn fixture(run: impl FnOnce(&mut LocalNode)) {
    let _lock = rm::lock_test_engine_pool();
    let mut node = LocalNode(rm::test_rmapi_node());
    assert_eq!(check_local_vacancy(), Ok(()));
    run(&mut node);
}

#[test]
fn bar1_reservation_and_unconfirmed_retirement_outlive_activation() {
    fixture(|_| {
        let engines = rm::test_engine_pool();
        // SAFETY: the serial fixture owns the engine pool. Each mutable
        // borrow ends before the vacancy check reads the shared state.
        unsafe {
            let slot = (*engines).reserve_runtime_bar1(GPU, 1).unwrap();
            assert!((*engines).by_gpu(GPU).is_none());
            assert_eq!(check_local_vacancy(), Err(-16));
            (*engines).complete_runtime_bar1(slot, None);
            assert_eq!(check_local_vacancy(), Ok(()));
            (*engines).set_test_unmap_recovery(GPU);
            assert_eq!(check_local_vacancy(), Err(-16));
            assert!((*engines).has_retained_recovery(GPU));
            (*engines).clear_test_engine();
            assert_eq!(check_local_vacancy(), Ok(()));
        }
    });
}

#[test]
fn contention_never_unlocks_another_owner() {
    std::thread_local! {
        static RELEASED: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    }
    rm::with_vacant_node_for_test(|| {
        let before = rm::test_node_locks();
        rm::test_after_next_node_unlock(|| RELEASED.set(true));
        rm::test_busy_next_node_trylock();
        assert_eq!(check_local_vacancy(), Err(-16));
        assert_eq!(rm::test_node_locks(), before);
        assert!(!RELEASED.get());
        assert_eq!(check_local_vacancy(), Ok(()));
        assert_eq!(rm::test_node_locks(), before + 1);
        assert!(RELEASED.replace(false));
    });
}

#[test]
fn published_gpu_and_sticky_clients_are_separate_vetoes() {
    fixture(|fixture| {
        let caller = Caller {
            owner: 7,
            pid: 0,
            admin: false,
            gpu_access: 0,
            pinned: false,
        };
        let mut alloc = Alloc {
            root: 0,
            parent: 0,
            new: 0,
            class: ROOT_CLIENT_CLASS,
            flags: 0,
        };
        fixture.edit(|node| {
            let mut card = CardInfo::decode(&[0; CardInfo::SIZE]).unwrap();
            card.gpu_id = GPU;
            node.gpus
                .add(Gpu {
                    card,
                    extra: 0,
                    excluded: false,
                    attached: None,
                    facts: None,
                    opens: 0,
                })
                .unwrap();
        });
        assert_eq!(check_local_vacancy(), Err(-16));
        fixture.edit(|node| {
            node.gpus.remove(GPU).unwrap();
            assert_eq!(
                node.server
                    .alloc(&caller, &mut alloc, false, &mut [], &mut NoObjects),
                NvStatus::OK
            );
            node.server.record_client_gpu(alloc.new, OTHER);
        });
        assert_eq!(check_local_vacancy(), Ok(()));
        fixture.edit(|node| node.server.record_client_gpu(alloc.new, GPU));
        assert_eq!(check_local_vacancy(), Err(-16));
        fixture.edit(|node| {
            assert!(node.server.free_client_by_handle(alloc.new, &mut NoObjects));
        });
        assert_eq!(check_local_vacancy(), Ok(()));
    });
}

#[test]
fn allocations_and_export_and_file_pins_survive_independently() {
    fixture(|fixture| {
        fixture.edit(|node| {
            let memory = &mut node.classes.memory;
            memory
                .insert(Object {
                    client: 0,
                    handle: 77,
                    gpu: GPU,
                    size: 4096,
                    backing: VIDEO,
                    p2p: 0,
                    device_read_only: false,
                    duped: false,
                })
                .unwrap();
        });
        assert_eq!(check_local_vacancy(), Err(-16));
        fixture.edit(|node| {
            let memory = &mut node.classes.memory;
            assert!(memory.pin_export(GPU, VIDEO));
            memory.remove(0, 77).unwrap();
            assert!(memory.video_extent(GPU, 0).is_none());
        });
        assert_eq!(check_local_vacancy(), Err(-16));
        fixture.edit(|node| {
            let memory = &mut node.classes.memory;
            let slot = memory.reserve_cpu_map_pin().unwrap();
            memory.commit_cpu_map_pin(slot, 3, GPU, VIDEO);
            memory.unpin_export(GPU, VIDEO);
        });
        assert_eq!(check_local_vacancy(), Err(-16));
        fixture.edit(|node| node.classes.memory.release_cpu_map_pins(3));
        assert_eq!(check_local_vacancy(), Ok(()));
    });
}

#[test]
fn stale_userd_shared_directory_and_pending_peer_dma_block_reuse() {
    fixture(|fixture| {
        fixture.edit(|node| {
            node.classes
                .memory
                .add_mapping(Mapping {
                    client: 1,
                    memory: 2,
                    gpu: GPU,
                    address: 0x2000,
                    video: true,
                    kernel: false,
                    phys_only: false,
                    kernel_io: false,
                    userd_cookie: 12,
                    bar1_cookie: 0,
                    runtime_bar1: true,
                })
                .unwrap();
        });
        assert_eq!(check_local_vacancy(), Err(-16));
        fixture.edit(|node| {
            let mem = &mut node.classes.memory;
            mem.take_mapping(1, 2, 0x2000).unwrap();
            mem.record_dma_va_transactional(1, 2, 3, 4, 4096, 4096, 4096, true, Some((GPU, 0)))
                .unwrap();
        });
        assert_eq!(check_local_vacancy(), Err(-16));
        fixture.edit(|node| {
            let mem = &mut node.classes.memory;
            assert_eq!(mem.take_dma_va(1, 2, 3, 4, 4096, 0), Ok(Some(4096)));
        });
        assert_eq!(check_local_vacancy(), Ok(()));
        fixture.edit(|node| {
            node.classes
                .record_dma_map(DmaMapRecord {
                    client: 0,
                    dma: 0,
                    memory: 4,
                    resolved_mem: 4,
                    gpu: OTHER,
                    space_pdb: 0,
                    space_id: 0,
                    va: 0x2000,
                    size: 4096,
                    phys_gpu: GPU,
                    phys_size: 4096,
                    phys_backing: Some(VIDEO),
                    pending_cleanup: true,
                    hw_mapped: true,
                    mem_mapper_cleanup: false,
                    dma_sparse: false,
                })
                .unwrap();
        });
        assert_eq!(check_local_vacancy(), Err(-16));
    });
}

#[test]
fn retired_pages_and_unfinished_scrub_remain_reserved() {
    fixture(|fixture| {
        fixture.edit(|node| node.classes.memory.set_retired_pfns(GPU, &[2]).unwrap());
        assert_eq!(check_local_vacancy(), Err(-16));
        fixture.edit(|node| node.classes.memory.set_retired_pfns(GPU, &[]).unwrap());
        assert_eq!(check_local_vacancy(), Ok(()));
        fixture.edit(|node| assert!(node.classes.memory.mark_pinned(GPU, 0x1000, 4096)));
        assert_eq!(check_local_vacancy(), Err(-16));
    });
}

#[test]
fn rm_dma_ledgers_reject_contention_target_mappings_and_anonymous_bar_contexts() {
    use rm::memory_os as maps;
    rm::with_vacant_node_for_test(|| {
        let mut opaque = 0u8;
        let token = core::ptr::from_mut(&mut opaque).cast();
        {
            let _guard = maps::RM_MAP_TEST_SERIAL.lock().unwrap();
            assert_eq!(check_local_vacancy(), Err(-16));
            // SAFETY: the serial fixture owns the table and token. None of
            // the opaque allocation, device or DMA keys are dereferenced.
            unsafe {
                assert_eq!(
                    maps::nv_rs_dma_reg_insert(token, GPU, token, token, false),
                    0
                );
            }
        }
        assert_eq!(check_local_vacancy(), Err(-16));
        assert_eq!(rm::check_gpu_vacancy(OTHER), Ok(()));
        {
            let _guard = maps::RM_MAP_TEST_SERIAL.lock().unwrap();
            // SAFETY: remove the exact fake mapping before staging a
            // file-only IO context, which lacks an attributable GPU.
            unsafe {
                assert_eq!(maps::nv_rs_dma_reg_remove(token, GPU, token), token);
                assert_eq!(maps::nv_rs_file_map_insert_io(1, 0x1000, 4096, 3, 2), 0);
            }
        }
        assert_eq!(check_local_vacancy(), Err(-16));
        {
            let _guard = maps::RM_MAP_TEST_SERIAL.lock().unwrap();
            // SAFETY: only the serial fixture's empty tables remain.
            unsafe {
                maps::nv_rs_file_map_remove(1);
                maps::nv_rs_alloc_reg_release_storage();
            }
        }
        assert_eq!(check_local_vacancy(), Ok(()));
    });
}

#[test]
fn uvm_dma_contention_live_mapping_and_detached_chain_block_reuse() {
    use nv_rs_core::rmapi::alloc_registry::UvmCpuDmaRecord;
    use rm::memory_os as dma;
    rm::with_vacant_node_for_test(|| {
        let mut opaque = 0u8;
        let token = core::ptr::from_mut(&mut opaque).cast();
        {
            let _guard = dma::UVM_DMA_TEST_SERIAL.lock().unwrap();
            assert_eq!(check_local_vacancy(), Err(-16));
            // SAFETY: the fixture holds the ledger mutex. Opaque keys
            // are compared by address and never dereferenced.
            let rc = unsafe {
                dma::nv_rs_uvm_dma_insert(token, token, GPU, token, 4096, core::ptr::null_mut())
            };
            assert_eq!(rc, 0);
        }
        assert_eq!(check_local_vacancy(), Err(-16));
        assert_eq!(rm::check_gpu_vacancy(OTHER), Ok(()));
        let mut head = {
            let _guard = dma::UVM_DMA_TEST_SERIAL.lock().unwrap();
            // SAFETY: detach the single matching fake device under lock.
            unsafe { dma::nv_rs_uvm_dma_detach_dev(token) }
        };
        assert_ne!(head, 0);
        assert_eq!(check_local_vacancy(), Err(-16));
        {
            let _guard = dma::UVM_DMA_TEST_SERIAL.lock().unwrap();
            let mut out = UvmCpuDmaRecord::default();
            // SAFETY: the fixture owns the chain and one output record.
            unsafe {
                assert_eq!(
                    dma::nv_rs_uvm_dma_pop_detached_batch(&mut head, &mut out, 1),
                    1
                );
                assert_eq!(out.gpu_id, GPU);
                dma::nv_rs_uvm_dma_release_storage();
            }
        }
        assert_eq!(check_local_vacancy(), Ok(()));
    });
}
