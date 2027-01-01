// SPDX-License-Identifier: MIT
const SKED_VA: u64 = 0x7f8d_fac0_0000;

fn sked_test_owner(t: &SysmemPageTree) -> bool {
    t.owner == 1 && t.gpu_id == 0x100
}

#[test]
fn gp104_sked_exact_word_and_two_checked_invalidations() {
    let _tlb = TlbInvalidateGuard::completes();
    let mut t = gp104_pool_test_tree();
    let calls = std::rc::Rc::new(std::cell::Cell::new(0));
    let seen = calls.clone();
    let _hook = TlbInvalidateHookGuard::install(move || seen.set(seen.get() + 1));
    let va = SKED_VA;
    let neighbor = expected_sysmem_pte(0x1_2300_0000, false);
    assert!(t.write_pte_4k(va + PAGE_4K, neighbor));
    assert_eq!(
        t.gp104_sked_install(va, PAGE_4K, sked_test_owner),
        SkedMap::Mapped
    );
    assert_eq!(calls.get(), 1);
    let word = 0xca00_0000_0000_0001;
    assert_eq!(t.gp104_leaf(va), Some((word, PAGE_4K)));
    assert!(t.gp104_verify_sysmem_4k(va, word).is_err());
    assert_eq!(t.gp104_sked_remove(va, PAGE_4K, sked_test_owner), Ok(()));
    assert_eq!(calls.get(), 2);
    assert_eq!(t.gp104_leaf(va), Some((0, 0)));
    assert_eq!(t.gp104_verify_sysmem_4k(va + PAGE_4K, neighbor), Ok(()));
    t.destroy(&mut SemaphorePoolTable::new());
}

#[test]
fn gp104_sked_retains_after_failed_rollback_and_retries_zero_leaf() {
    let _tlb = TlbInvalidateGuard::completes();
    let mut t = gp104_pool_test_tree();
    let va = SKED_VA;
    let timeout = nv_rs_core::rmapi::status::TIMEOUT;
    {
        let _fail = TlbInvalidateGuard::fails();
        assert_eq!(
            t.gp104_sked_install(va, PAGE_4K, sked_test_owner),
            SkedMap::Retiring(timeout)
        );
        assert!(t.tlb_rollback_pending);
        assert_eq!(t.gp104_leaf(va), Some((0, 0)));
        assert_eq!(
            t.gp104_sked_remove(va, PAGE_4K, sked_test_owner),
            Err(timeout)
        );
    }
    assert_eq!(t.gp104_sked_remove(va, PAGE_4K, sked_test_owner), Ok(()));
    assert!(!t.tlb_rollback_pending);
    assert_eq!(
        t.gp104_sked_install(va, PAGE_4K, sked_test_owner),
        SkedMap::Mapped
    );
    {
        let _fail = TlbInvalidateGuard::fails();
        assert_eq!(
            t.gp104_sked_remove(va, PAGE_4K, sked_test_owner),
            Err(timeout)
        );
    }
    assert!(t.tlb_rollback_pending);
    let replacement = expected_sysmem_pte(0x1_2300_0000, false);
    assert!(t.write_pte_4k(va, replacement));
    assert_eq!(
        t.gp104_sked_remove(va, PAGE_4K, sked_test_owner),
        Err(status::INVALID_STATE)
    );
    assert_eq!(t.gp104_verify_sysmem_4k(va, replacement), Ok(()));
    assert!(t.tlb_rollback_pending);
    t.destroy(&mut SemaphorePoolTable::new());
}

#[test]
fn gp104_sked_rejects_bad_paths_and_ownership_changes() {
    let _tlb = TlbInvalidateGuard::completes();
    let mut t = gp104_pool_test_tree();
    let va = SKED_VA;
    let reject = SkedMap::Rejected(status::INVALID_STATE);
    for addr in [va + 1, va | (1 << 49), u64::MAX] {
        assert_eq!(t.gp104_sked_install(addr, PAGE_4K, sked_test_owner), reject);
    }
    assert_eq!(t.gp104_sked_install(va, PAGE_4K, |_| false), reject);
    assert_eq!(
        t.gp104_sked_install(va, PAGE_2M, sked_test_owner),
        SkedMap::Rejected(status::NOT_SUPPORTED)
    );
    assert!(t.gp104_sked_remove(va, PAGE_4K, sked_test_owner).is_err());
    t.hold = TreeHold::Unstopped;
    assert_eq!(t.gp104_sked_install(va, PAGE_4K, sked_test_owner), reject);
    t.hold = TreeHold::Normal;
    assert_eq!(
        t.gp104_sked_install(va, PAGE_4K, sked_test_owner),
        SkedMap::Mapped
    );
    assert_eq!(t.gp104_sked_install(va, PAGE_4K, sked_test_owner), reject);
    assert!(t.gp104_sked_remove(va, PAGE_4K, |_| false).is_err());
    t.root_phys ^= PAGE_4K;
    assert!(t.gp104_sked_remove(va, PAGE_4K, sked_test_owner).is_err());
    t.root_phys ^= PAGE_4K;
    assert_eq!(t.gp104_leaf(va), Some((0xca00_0000_0000_0001, PAGE_4K)));
    assert_eq!(t.gp104_sked_remove(va, PAGE_4K, sked_test_owner), Ok(()));
    t.destroy(&mut SemaphorePoolTable::new());
}
