// SPDX-License-Identifier: MIT
// Included from uvm_node::tests to reuse the existing DMA inspection hook.
#[test]
fn gp104_visibility_checks_root_every_directory_and_small_leaf() {
    let mut tree = tree_with_root(0x100);
    let va = 0x1_8000_0000_0000;
    let word = expected_sysmem_pte(0x1_2300_0000, false);
    assert_eq!(tree.gp104_verify_sysmem_4k(va, 0), Ok(()));
    assert!(tree.write_pte_4k(va, word));
    assert_eq!(tree.gp104_verify_sysmem_4k(va, word), Ok(()));
    assert!(tree.gp104_verify_sysmem_4k(va + 1, word).is_err());
    assert!(tree.gp104_verify_sysmem_4k(va + (1 << 49), word).is_err());
    for corrupt in [
        0,
        word ^ 2,
        word ^ 8,
        word ^ 0x40,
        word ^ 0x80,
        word ^ 0x100,
        word ^ (1 << 56),
    ] {
        assert!(tree.gp104_verify_sysmem_4k(va, corrupt).is_err());
    }
    tree.root_phys ^= PAGE_4K;
    assert!(tree.gp104_verify_sysmem_4k(va, word).is_err());
    tree.root_phys ^= PAGE_4K;
    let (a, b, c, slot, _) = tree.indices(va);
    let mut parent = 0;
    for (part, offset) in [
        (a, 8 * u32::from(a)),
        (b, 8 * u32::from(b)),
        (c, 8 * u32::from(c)),
        (slot, 16 * u32::from(slot) + 8),
    ] {
        let pde = tree.read64(parent, offset).unwrap();
        for wrong in [0, pde ^ 6, pde ^ 0x100] {
            assert!(tree.write64(parent, offset, wrong));
            assert!(tree.gp104_verify_sysmem_4k(va, word).is_err());
            assert!(tree.gp104_verify_sysmem_4k(va, 0).is_err());
        }
        assert!(tree.write64(parent, offset, pde));
        parent = tree.find_child(parent, part).unwrap();
    }
    assert!(tree.unmap_page_4k(va));
    assert_eq!(tree.gp104_verify_sysmem_4k(va, 0), Ok(()));
    let cpu = tree.pages.as_slice()[parent].cpu;
    tree.pages.as_mut_slice()[parent].cpu = ptr::null_mut();
    assert!(tree.gp104_verify_sysmem_4k(va, 0).is_err());
    tree.pages.as_mut_slice()[parent].cpu = cpu;
    tree.destroy(&mut SemaphorePoolTable::new());
}

#[test]
fn gp104_visibility_compares_every_dma_page_in_promoted_and_fragmented_windows() {
    let mut tree = tree_with_root(0x100);
    let base = 0x2_2000_0000;
    let token = 73;
    let start = 11;
    let template = expected_sysmem_pte(0, false);
    for (offset, bytes, stride) in [
        (0, PAGE_2M, 1u64),
        (PAGE_2M, PAGE_64K, 1),
        (PAGE_2M + PAGE_64K, PAGE_64K, 3),
    ] {
        let va = base + offset;
        let phys = 0x3_0000_0000 + offset;
        let dma = move |page: u64| phys + (page - start) * PAGE_4K * stride;
        map_external_sysmem_runs_into(
            &mut tree,
            &mut [0; 512],
            va,
            bytes,
            start,
            Protection::ReadWriteAtomic,
            false,
            mmu_v2::PTE_KIND_GENERIC_16BX2,
            |first, out| {
                for (i, p) in out.iter_mut().enumerate() {
                    *p = dma(first + i as u64);
                }
                0
            },
        )
        .unwrap();
        let verify = |tpl| tree.gp104_verify_external(va, bytes, token, start, tpl);
        for corruption in [0, 1, PAGE_4K, 1 << 58] {
            let _guard = PeekDmaGuard::install(move |gpu, owner, first, out| {
                assert_eq!((gpu, owner), (0x100, token));
                assert!(first >= start && first + out.len() as u64 <= start + bytes / PAGE_4K);
                for (i, p) in out.iter_mut().enumerate() {
                    let page = first + i as u64;
                    *p = dma(page);
                    if page + 1 == start + bytes / PAGE_4K {
                        *p ^= corruption;
                    }
                }
                0
            });
            assert_eq!(verify(template).is_ok(), corruption == 0);
            assert!(verify(template ^ 8).is_err());
        }
        let _refused = PeekDmaGuard::install(|_, _, _, _| status::INVALID_ADDRESS.0);
        assert_eq!(verify(template), Err(status::INVALID_ADDRESS));
        if stride == 1 {
            assert!(tree
                .gp104_verify_sysmem_4k(va, expected_sysmem_pte(phys, false))
                .is_err());
        }
    }
    assert!(tree.unmap_range(base, 2 * PAGE_2M));
    for page in 0..1024 {
        assert_eq!(
            tree.gp104_verify_sysmem_4k(base + page * PAGE_4K, 0),
            Ok(())
        );
    }
    tree.destroy(&mut SemaphorePoolTable::new());
}
