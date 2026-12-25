// SPDX-License-Identifier: MIT
// Run each attempt under the same retained owner and promoted GR channel.
#[test]
fn gp104_resident_dma_requires_live_gr_independent_echo_and_retirement() {
    use transfer::coherence::tests::{run, Fault::*};
    active_gr_tests::registered(|m, _| {
        active_gr_tests::with_active(m, |active| {
            for (fault, rc) in [
                (NoAdmission, -16),
                (Allocation, -12),
                (ForeignPci, -116),
                (ForeignCache, -116),
                (ForeignGeneration, -116),
                (ChangedClass, -116),
                (LostGrant, -116),
                (NoProducer, -110),
                (ReleaseOnly, -5),
                (NoRelease, -110),
                (StaleRelease, -5),
                (StaleWords, -5),
                (WrongData, -5),
                (Source, -5),
                (Guard, -5),
                (Ambiguous, -110),
                (Undrained, -16),
                (CopyFailed, -61),
                (ChangedAfterCopy, -116),
            ] {
                assert_eq!(run(active, m.mock.pci(), fault), Err(rc), "{fault:?}");
            }
            transfer::coherence::tests::exercise(active, m.mock.pci())
        })
        .unwrap();
    });
}

#[test]
fn gp104_resident_ce_joins_queue_before_returning_prepared_dma() {
    use transfer::coherence::{
        nv_rs_gp104_before_copy,
        tests::producer::{exercise_queue, Break, Peer},
    };
    active_gr_tests::registered(|m, _| {
        let ClaimSource::Registered { held, .. } = &m.claim else {
            panic!()
        };
        let mut peer = active_gr_tests::with_active(m, |active| {
            exercise_queue(active, m.mock.pci());
            Ok(Peer::new(active, m.mock.pci(), Break::None))
        })
        .unwrap();
        let mut copies = 0;
        nv_rs_gp104_before_copy(
            &mut held.borrow_mut(),
            &compute_plan(m.layout, MAIN),
            &Model::gr_view(&m.engine, &m.channels),
            &mut peer,
            &mut || {
                copies += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(copies, 1);
        peer.completed();
    });
}
