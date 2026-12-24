// SPDX-License-Identifier: MIT
//! Host-only UVM tables under the same test locks as the other UVM fixtures.
use super::*;
use crate::rmapi_node as rm;

const GPU: u32 = 0x100;

#[test]
fn blocks_a_kept_tree_an_unresolved_uuid_and_a_contended_table() {
    rm::with_vacant_node_for_test(|| {
        let uuid = [7; 16];
        let mut tree = SysmemPageTree::new();
        tree.active = true;
        tree.gpu_id = GPU;
        tree.hold = TreeHold::Unstopped;
        tree.owner = KEPT_OWNER;
        {
            let _guard = tests::PAGE_TREES_LOCK.lock().unwrap();
            assert_eq!(rm::check_gpu_vacancy(GPU), Err(-16));
            // SAFETY: this serial fixture installs a tree with no page buffers.
            unsafe { &mut *ptr::addr_of_mut!(PAGE_TREES) }
                .push(tree)
                .unwrap();
        }
        assert_eq!(rm::check_gpu_vacancy(GPU), Err(-16));
        assert_eq!(rm::check_gpu_vacancy(GPU + 1), Ok(()));
        {
            let _guard = tests::PAGE_TREES_LOCK.lock().unwrap();
            // SAFETY: the serial fixture owns both lists under their mutex.
            unsafe {
                let trees = &mut *ptr::addr_of_mut!(PAGE_TREES);
                assert!(trees.pop_owned().unwrap().active);
                trees.clear_and_free();
                (*ptr::addr_of_mut!(PARENT_GPU_SLOTS))
                    .retain(&uuid)
                    .unwrap();
            }
        }
        assert_eq!(rm::check_gpu_vacancy(GPU), Err(-16));
        {
            let _guard = tests::PAGE_TREES_LOCK.lock().unwrap();
            // SAFETY: release exactly the registration installed above.
            unsafe { (*ptr::addr_of_mut!(PARENT_GPU_SLOTS)).release(&uuid) };
        }
        assert_eq!(rm::check_gpu_vacancy(GPU), Ok(()));
    });
}
