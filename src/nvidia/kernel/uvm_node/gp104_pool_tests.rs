// SPDX-License-Identifier: MIT
// Use distinct noncontiguous IOVAs; the unit page allocator's CPU
// addresses cannot accidentally satisfy the ledger predicate.
fn gp104_pool_test_tree() -> SysmemPageTree {
    let mut t = SysmemPageTree::new();
    t.owner = 1;
    t.gpu_id = 0x100;
    t.active = true;
    assert_eq!(t.alloc_page(0), Some(0));
    t.root_phys = t.pages.as_slice()[0].phys;
    t
}

fn gp104_pool_fixture(count: usize) -> SemaphorePoolTable {
    let mut table = SemaphorePoolTable::new();
    assert_eq!(
        table.alloc(1, 0x205e00000, count as u64 * PAGE_4K),
        status::OK
    );
    let pool = &mut table.pools.as_mut_slice()[0];
    pool.kernel_va = GP104_POOL_START;
    for n in 0..count {
        pool.iovas
            .push(0x700000000 + n as u64 * PAGE_4K * 3)
            .unwrap();
    }
    assert_eq!(table.gp104_root.push(gp104_pool_test_tree()), Some(0));
    table
}

fn gp104_pool_test_ledger(gpu: u32, cpu: *mut c_void, dma: u64) -> bool {
    gpu == 0x100 && !cpu.is_null() && dma != cpu as u64 && dma >= 0x700000000
}

#[test]
fn gp104_pool_512_distinct_iovas_two_roots_and_teardown() {
    let _tlb = TlbInvalidateGuard::completes();
    let mut table = gp104_pool_fixture(512);
    assert_eq!(
        table.gp104_pool_reserve(PAGE_4K),
        Ok(GP104_POOL_START + PAGE_2M)
    );
    assert_eq!(
        table.gp104_pool_reserve(128 << 30),
        Err(status::UVM_ADDRESS_IN_USE)
    );
    let mut user = gp104_pool_test_tree();
    let pool = &mut table.pools.as_mut_slice()[0];
    let root = &mut table.gp104_root.as_mut_slice()[0];
    assert_ne!(root.root_phys, user.root_phys);
    root.gp104_pool_install(pool, None, gp104_pool_test_ledger)
        .unwrap();
    let s = user.semaphore_pool_slot(0).unwrap();
    let template = user.sysmem_pte_template(Protection::ReadOnly, true, mmu_v2::PTE_KIND_PITCH);
    user.gp104_pool_install(pool, Some((s, 0, template)), gp104_pool_test_ledger)
        .unwrap();
    assert_eq!(pool.tree_refs, 1);
    for (n, &dma) in pool.iovas.iter().enumerate() {
        let offset = n as u64 * PAGE_4K;
        let kp = mmu_v2::make_pte_4k(dma, false, Protection::ReadWriteAtomic, false);
        let up = mmu_v2::make_pte_4k(dma, false, Protection::ReadOnly, true);
        assert_ne!(kp, up);
        root.gp104_verify_sysmem_4k(pool.kernel_va + offset, kp)
            .unwrap();
        user.gp104_verify_sysmem_4k(pool.base + offset, up).unwrap();
        root.gp104_verify_sysmem_4k(pool.base + offset, 0).unwrap();
        user.gp104_verify_sysmem_4k(pool.kernel_va + offset, 0)
            .unwrap();
    }
    let base = pool.base;
    assert_eq!(table.gp104_retire_pool(0), Err(status::BUSY_RETRY));
    table
        .release_pool(0, slice::from_mut(&mut user), |_, _| {
            panic!("lost root aperture")
        })
        .unwrap();
    assert!(table.gp104_root.is_empty());
    assert!(table.pools.as_slice()[0].pages.is_empty());
    for i in 0..512 {
        user.gp104_verify_sysmem_4k(base + i * PAGE_4K, 0).unwrap();
    }
    user.destroy(&mut table);
    table.pools.clear_and_free();
}

#[test]
fn gp104_pool_rejects_stale_dma_bad_leaf_and_lost_root() {
    let _tlb = TlbInvalidateGuard::completes();
    let mut table = gp104_pool_fixture(3);
    let pool = &mut table.pools.as_mut_slice()[0];
    let root = &mut table.gp104_root.as_mut_slice()[0];
    let orig = pool.iovas.as_slice()[1];
    for wrong in [0, orig + 1, 1 << 58] {
        pool.iovas.as_mut_slice()[1] = wrong;
        assert_eq!(
            root.gp104_pool_install(pool, None, |_, _, _| true),
            Err(status::INVALID_ADDRESS)
        );
        assert_eq!(pool.kernel_written, 0);
    }
    pool.iovas.as_mut_slice()[1] = orig;
    assert_eq!(
        root.gp104_pool_install(pool, None, |_, _, dma| dma != orig),
        Err(status::INVALID_ADDRESS)
    );
    assert_eq!(pool.kernel_written, 0);
    root.vid_lost = true;
    assert!(root
        .gp104_pool_install(pool, None, gp104_pool_test_ledger)
        .is_err());
    root.vid_lost = false;
    root.gp104_pool_install(pool, None, gp104_pool_test_ledger)
        .unwrap();
    let va = pool.kernel_va + PAGE_4K;
    let altered = mmu_v2::make_pte_4k(orig + PAGE_4K, false, Protection::ReadWriteAtomic, false);
    assert!(root.write_pte_4k(va, altered));
    assert_eq!(
        root.gp104_pool_verify(
            pool,
            pool.kernel_va,
            gp104_pool_template(),
            gp104_pool_test_ledger
        ),
        Err(status::INVALID_STATE)
    );
    assert_eq!(
        table.release_pool(0, &mut [], |_, _| Ok(())),
        Err(status::INVALID_STATE)
    );
    assert_eq!(table.pools.as_slice()[0].pages.len(), 3);
    let root = &mut table.gp104_root.as_mut_slice()[0];
    root.gp104_verify_sysmem_4k(va, altered).unwrap();
    assert!(root.write_pte_4k(
        va,
        mmu_v2::make_pte_4k(orig, false, Protection::ReadWriteAtomic, false)
    ));
    table.release_pool(0, &mut [], |_, _| Ok(())).unwrap();
    table.pools.clear_and_free();
}

#[test]
fn gp104_pool_timeout_retains_both_mappings_until_checked_retry() {
    let _tlb = TlbInvalidateGuard::completes();
    let mut table = gp104_pool_fixture(2);
    let mut user = gp104_pool_test_tree();
    let pool = &mut table.pools.as_mut_slice()[0];
    table.gp104_root.as_mut_slice()[0]
        .gp104_pool_install(pool, None, gp104_pool_test_ledger)
        .unwrap();
    let s = user.semaphore_pool_slot(0).unwrap();
    {
        let _fail = TlbInvalidateGuard::fails();
        let timeout = nv_rs_core::rmapi::status::TIMEOUT;
        assert_eq!(
            user.gp104_pool_install(
                pool,
                Some((s, 0, gp104_pool_template())),
                gp104_pool_test_ledger
            ),
            Err(timeout)
        );
        assert_eq!(
            table.release_pool(0, slice::from_mut(&mut user), |_, _| Ok(())),
            Err(timeout)
        );
        assert_eq!(table.pools.as_slice()[0].tree_refs, 1);
        assert_eq!(table.pools.as_slice()[0].iovas.len(), 2);
    }
    let pool = &mut table.pools.as_mut_slice()[0];
    user.unmap_semaphore_pool(0, pool, |_, _| panic!("lost root aperture"))
        .unwrap();
    {
        let _fail = TlbInvalidateGuard::fails();
        assert_eq!(
            table.release_pool(0, &mut [], |_, _| Ok(())),
            Err(nv_rs_core::rmapi::status::TIMEOUT)
        );
        assert_eq!(table.pools.as_slice()[0].tree_refs, 0);
        assert_eq!(table.pools.as_slice()[0].pages.len(), 2);
        assert_eq!(table.gp104_root.len(), 1);
    }
    table.release_pool(0, &mut [], |_, _| Ok(())).unwrap();
    assert!(table.gp104_root.is_empty());
    user.destroy(&mut table);
    table.pools.clear_and_free();
}
