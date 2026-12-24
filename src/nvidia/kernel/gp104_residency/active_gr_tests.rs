// SPDX-License-Identifier: MIT
// Included in the kernel-unit GP104 model, using its registered mock board.
mod active_gr_tests {
    use super::*;
    use nv_rs_core::{
        gpu::{gp104_compute::GrReadback, gr_golden as gr},
        mmu::ramin::Aperture,
    };
    use transfer::active_gr;

    const CURRENT: u64 = gr::GR_CUR_CTX as u64;

    pub(super) fn bind(model: &Model) -> u32 {
        assert!(model.published);
        let link = Model::gr_view(&model.engine, &model.channels)
            .gr_link()
            .unwrap();
        let word = gr::inst_block_word(link.instance, Aperture::Video);
        model.mock.with(|m| {
            assert_ne!(
                m.plain_regs[&u64::from(gr::PMC_ENABLE)] & gr::PMC_ENABLE_GR,
                0
            );
            m.plain_regs.insert(CURRENT, word);
        });
        word
    }

    pub(super) fn unload(model: &Model) {
        model.mock.with(|m| {
            *m.plain_regs.get_mut(&CURRENT).unwrap() &= 0x7fff_ffff;
        });
    }

    pub(super) fn with_active<T>(
        model: &Model,
        operation: impl FnOnce(&mut active_gr::Active<'_>) -> Result<T, i32>,
    ) -> Result<T, i32> {
        let ClaimSource::Registered { held, .. } = &model.claim else {
            panic!("registered transfer required")
        };
        active_gr::with_active(
            &mut held.borrow_mut(),
            &compute_plan(model.layout, MAIN),
            &Model::gr_view(&model.engine, &model.channels),
            operation,
        )
    }

    pub(super) fn registered(check: impl FnOnce(&Model, u32)) {
        transfer::with_test_probe(|held, layout, pci| {
            let mut tx = Model::registered(held, layout, pci).transaction();
            tx.activate().unwrap();
            let m = tx.backend();
            check(m, bind(m));
            unload(m);
            tx.retire().unwrap();
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn gp104_resident_active_gr_is_tied_to_its_controller_and_current_instance() {
        registered(|m, word| {
            let value = with_active(m, |active| {
                assert_eq!(active.id(), m.layout.binding().id);
                assert_eq!(active.cache().gpu().0, active.id().gpu_id);
                assert!(active.matches_pci(m.mock.pci()));
                assert!(!active.matches_pci(core::ptr::null_mut()));
                // _nv033430rm ignores bit 30.
                m.mock
                    .with(|io| io.plain_regs.insert(CURRENT, word ^ (1 << 30)));
                active.check()?;
                Ok(7)
            });
            assert_eq!(value, Ok(7));
            assert_eq!(with_active(m, |_| Err::<(), _>(-61)), Err(-61));
        });
    }

    #[test]
    fn gp104_resident_active_gr_samples_both_sides_of_the_walk_and_the_operation() {
        for after in 0..4 {
            registered(|m, word| {
                let mut entered = false;
                m.mock.with(|io| {
                    let mut sequence = vec![word; after];
                    sequence.push(word ^ 1);
                    io.read_seq.insert(CURRENT, sequence.into());
                });
                assert_eq!(
                    with_active(m, |_| {
                        entered = true;
                        Ok(())
                    }),
                    Err(-116)
                );
                assert_eq!(entered, after >= 2);
                // Even if the correct address reappears the generation is closed.
                assert!(with_active::<()>(m, |_| panic!()).is_err());
            });
        }
    }

    #[test]
    fn gp104_resident_active_gr_refuses_reset_invalid_target_pri_fault_and_read_error() {
        for fault in 0..6 {
            registered(|m, word| {
                let pmc = u64::from(gr::PMC_ENABLE);
                let before = m.mock.with(|io| {
                    let before = io.plain_regs[&pmc];
                    match fault {
                        0 => *io.plain_regs.get_mut(&pmc).unwrap() &= !gr::PMC_ENABLE_GR,
                        1 => *io.plain_regs.get_mut(&CURRENT).unwrap() = word & 0x7fff_ffff,
                        2 => *io.plain_regs.get_mut(&CURRENT).unwrap() = word | 0x2000_0000,
                        3 => *io.plain_regs.get_mut(&CURRENT).unwrap() = 0xbadf_1100,
                        4 => *io.plain_regs.get_mut(&pmc).unwrap() = u32::MAX,
                        _ => {
                            io.plain_regs.remove(&CURRENT);
                            io.fail_gr_cur_ctx_read = true;
                        }
                    }
                    before
                });
                assert!(with_active::<()>(m, |_| panic!()).is_err());
                m.mock.with(|io| {
                    io.fail_gr_cur_ctx_read = false;
                    io.plain_regs.insert(CURRENT, word);
                    io.plain_regs.insert(pmc, before);
                });
                assert!(with_active::<()>(m, |_| panic!()).is_err());
            });
        }
    }

    #[test]
    fn gp104_resident_active_gr_mapping_loss_inside_client_prevents_success() {
        registered(|m, _| {
            let view = Model::gr_view(&m.engine, &m.channels);
            let va = m
                .layout
                .resident_buffers(&compute_plan(m.layout, MAIN), ATTRIB)
                .unwrap()
                .globals[2]
                .0;
            let root = view.gr_link().unwrap().root;
            let (pt, index, _) = m.engine.unmap_leaf_checked(root, 0, va).unwrap();
            let slot = pt + 8 * index;
            assert_eq!(
                with_active(m, |active| {
                    let pte = m.mock.with(|io| io.vram.insert(slot, 0).unwrap());
                    assert!(active.check().is_err());
                    m.mock.with(|io| io.vram.insert(slot, pte));
                    Ok(())
                }),
                Err(-116)
            );
        });
    }

    #[test]
    fn gp104_resident_active_gr_refuses_stopped_channel_with_current_instance() {
        use activation::Backend;
        transfer::with_test_probe(|held, layout, pci| {
            // Operate on the model directly to exercise a stop between the
            // schedule and the first borrow. Transaction exposes no mutator.
            let mut model = Model::registered(held, layout, pci);
            let plan = compute_plan(layout, MAIN);
            for step in activation::STEPS {
                model.prepare(step, &plan).unwrap();
            }
            bind(&model);
            assert!(model.channels.mark_stopped(CLIENT, CHANNEL));
            assert_eq!(with_active::<()>(&model, |_| panic!()), Err(-116));
            unload(&model);
            for step in activation::UNDO {
                model.undo(step, &plan).unwrap();
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn gp104_resident_active_gr_defers_vram_return_until_observed_unload() {
        transfer::with_test_probe(|held, layout, pci| {
            let mut tx = Model::registered(held, layout, pci).transaction();
            tx.activate().unwrap();
            bind(tx.backend());
            with_active(tx.backend(), |_| Ok(())).unwrap();
            assert!(tx.retire().is_err());
            assert_eq!(tx.pending_cleanup(), Some(Undo::ReleaseReservations));
            assert!(tx.backend().claim.occupied());
            // One invalid word before the drain cannot excuse the same
            // instance reappearing on the other side of it.
            tx.backend().mock.with(|io| {
                io.read_seq.insert(CURRENT, [0].into());
            });
            assert!(tx.retire().is_err());
            assert!(tx.backend().claim.occupied());
            unload(tx.backend());
            tx.retire().unwrap();
            assert!(!tx.backend().claim.occupied());
            Ok(())
        })
        .unwrap();
    }
}
