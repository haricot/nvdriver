use super::*;
use core::num::NonZeroU64;

#[test]
#[ignore = "requires independent Python PTOP oracle vectors"]
fn independent_ptop_decoder_parity() {
    extern crate std;
    let path = std::env::var_os("NV_RS_GP104_PTOP_VECTORS").expect("run C3B adapter");
    let text = std::fs::read_to_string(path).unwrap();
    let mut counts = [0; 2];
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let name = parts.next().unwrap();
        let v: std::vec::Vec<u32> = parts.map(|p| p.parse().unwrap()).collect();
        let n = v[3] as usize;
        let end = 4 + n + 64;
        let masks = &v[4..4 + n];
        let words: &[u32; 64] = v[4 + n..end].try_into().unwrap();
        let actual = Topology::decode(v[1], v[2], masks, words);
        match v[0] {
            0 => {
                assert_eq!(v.len(), end, "{name}");
                assert!(actual.is_err(), "{name}: unexpectedly accepted");
                counts[1] += 1;
            }
            1 => {
                assert_eq!(v.len(), end + 11, "{name}");
                let t = actual.unwrap_or_else(|e| panic!("{name}: {e:?}"));
                let fields = [
                    u32::from(t.instance),
                    u32::from(t.fault),
                    u32::from(t.reset),
                    u32::from(t.irq),
                    u32::from(t.runlist),
                    u32::from(t.tag),
                    u32::from(t.lanes[0]),
                    u32::from(t.lanes[1]),
                    u32::from(t.lane_count),
                    u32::from(t.fault_base),
                    t.enum_reset_mask(),
                ];
                assert_eq!(fields.as_slice(), &v[end..], "{name}");
                counts[0] += 1;
            }
            _ => panic!("{name}: invalid expected result"),
        }
    }
    assert_eq!(counts, [505, 28]);
    std::println!(
        "GP104_PTOP_RUST_PARITY positive={} negative={}",
        counts[0],
        counts[1]
    );
}

fn capture_id(generation: u64) -> CaptureId {
    CaptureId {
        gpu_id: 1,
        generation: NonZeroU64::new(generation).unwrap(),
    }
}

fn top(reset: u32) -> Result<Topology, Error> {
    let mut words = [0; 64];
    words[0] = 0x8000_0000 | NVDEC_BASE | (31 << 3) | 5;
    words[1] = 0x8000_0000 | (2 << 21) | (reset << 9) | 0x3e;
    words[2] = (16 << 2) | 3;
    Topology::decode(0x1340_00a1, 2, &[4, 4], &words)
}

fn row(desc: u32, fault: u32, mc: u32, reset: u32) -> EngineRecord {
    let mut bytes = [0u8; 100];
    for (i, value) in [
        (0, desc),
        (3, 2),
        (4, fault),
        (6, reset),
        (8, mc),
        (9, 16),
        (12, 1),
        (17, 1),
        (19, 1),
        (20, 2),
    ] {
        bytes[i * 4..i * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    EngineRecord::from_bytes(&bytes).unwrap()
}

fn supplied<T>(value: T) -> Observation<T> {
    Observation::Supplied {
        id: capture_id(1),
        origin: Origin::OwnerAssertion,
        value,
    }
}

fn inputs() -> Inputs {
    let topology = top(7).unwrap();
    let fifo = FifoProjection::correlate(topology, &[row(nvdec_hs_run::NVDEC_ENGINE, 31, 0x42, 7)])
        .unwrap();
    assert_eq!(fifo.mc_index(), 0x42);
    Inputs {
        id: capture_id(1),
        topology: supplied(topology),
        fifo: supplied(fifo),
        capacity: supplied(Capacity::decode(13 | (1 << 9), 0x1132).unwrap()),
        lsfm: supplied(LsfmObservation::new(4, 0, LsfmOwner::HostControlled).unwrap()),
        claims: supplied(OwnerClaims {
            exclusive_driver: Evidence::Confirmed,
            serialized_access: Evidence::Confirmed,
            engine_quiesced: Evidence::Confirmed,
            lsfm_identity: Evidence::Confirmed,
            mc_policy: Evidence::Confirmed,
            capacity_semantics: Evidence::Confirmed,
            recovery_clear: Evidence::Confirmed,
        }),
    }
}

#[test]
fn topology_refuses_malformed_candidates() {
    let data = 0x8000_0000 | NVDEC_BASE | (31 << 3) | 5;
    let header = 0x8000_0000 | (2 << 21) | (7 << 9) | 0x3e;
    let mut words = [0; 64];
    words[0] = data;
    words[1] = header;
    words[2] = 67;
    let boot = 0x1340_00a1;
    assert_eq!(
        Topology::decode(0x1360_00a1, 2, &[4, 4], &words),
        Err(Error::WrongChip)
    );
    assert_eq!(
        Topology::decode(boot, 17, &[4, 4], &words),
        Err(Error::Bounds)
    );
    assert_eq!(
        Topology::decode(boot, 2, &[0, 0], &words),
        Err(Error::Malformed)
    );
    for raw in [u32::MAX, data ^ 0x1000, data | 0x4000_0000, data & !4] {
        let mut bad = words;
        bad[0] = raw;
        assert!(Topology::decode(boot, 2, &[4, 4], &bad).is_err());
    }
    let mut bad = words;
    bad[1] &= !4;
    assert_eq!(
        Topology::decode(boot, 2, &[4, 4], &bad),
        Err(Error::Malformed)
    );
    bad = words;
    bad[2] = 0;
    assert_eq!(
        Topology::decode(boot, 2, &[4, 4], &bad),
        Err(Error::Malformed)
    );
    bad = words;
    bad[3..6].copy_from_slice(&words[..3]);
    assert_eq!(
        Topology::decode(boot, 2, &[4, 4], &bad),
        Err(Error::Ambiguous)
    );
}

#[test]
fn raw_capacity_and_identity_fail_closed() {
    assert_eq!(
        Capacity::decode(12 | (1 << 9), 0),
        Err(Error::InsufficientCapacity)
    );
    assert_eq!(Capacity::decode(13, 0), Err(Error::InsufficientCapacity));
    assert_eq!(Capacity::decode(u32::MAX, 0), Err(Error::InvalidWord));
    assert_eq!(
        Capacity::decode(13 | (1 << 9), 0xbad0_0200),
        Err(Error::InvalidWord)
    );
    assert_eq!(Capacity::decode(13 | (1 << 9), 0).unwrap().pages(), (13, 1));
    assert_eq!(
        LsfmObservation::new(32, 1, LsfmOwner::Unknown),
        Err(Error::InvalidFalconId)
    );
    assert!(original_lsfm_mask_query(1, 32));
}

#[test]
fn fifo_correlates_without_gv100_default() {
    let t = top(7).unwrap();
    let valid = row(nvdec_hs_run::NVDEC_ENGINE, 31, 0x42, 7);
    assert_eq!(t.enum_reset_mask(), 128);
    assert_eq!(
        FifoProjection::correlate(t, &[valid]).unwrap().mc_index(),
        0x42
    );
    assert_eq!(
        FifoProjection::correlate(t, &[valid, valid]),
        Err(Error::Ambiguous)
    );
    let wrong_reset = row(nvdec_hs_run::NVDEC_ENGINE, 31, 0x42, 3);
    assert_eq!(
        FifoProjection::correlate(t, &[wrong_reset]),
        Err(Error::FifoMismatch)
    );
    let duplicate_index = row(0xd334_df00, 0, 0x42, 2);
    assert_eq!(
        FifoProjection::correlate(t, &[valid, duplicate_index]),
        Err(Error::Ambiguous)
    );
    assert_eq!(
        modeled_mc_update(&[valid], 0x42, true, 0),
        Err(Error::UnknownMcPolicy)
    );
    let mut bytes = valid.to_bytes();
    bytes[76..80].copy_from_slice(&2u32.to_le_bytes());
    let wrong_fault = EngineRecord::from_bytes(&bytes).unwrap();
    assert_eq!(
        FifoProjection::correlate(t, &[wrong_fault]),
        Err(Error::FifoMismatch)
    );
}

#[test]
fn no_admission_even_with_all_assertions() {
    let mut i = inputs();
    assert_eq!(review(i), Ok(Blocker::NativeProviderAbsent));
    assert_eq!(
        review_with_provider(i, None),
        Ok(Outcome::Blocked(Blocker::NativeProviderAbsent))
    );
    let proof = LiveProviderProof {
        capture_id: i.id,
        exclusive_pci_lease: true,
        d0_pinned: true,
        retained_console: true,
        runlists_parked: true,
        production_fuse_verified: true,
        signed_firmware_sha256_verified: true,
        quarantine_clear: true,
        conservative_envelope_recorded: true,
    };
    let Outcome::ReadyForScrub(admission) = review_with_provider(i, Some(proof)).unwrap() else {
        panic!("expected ReadyForScrub");
    };
    assert!(!admission.grants_vram_reuse());
    assert!(!admission.hardware_auth_verified());
    assert_eq!(
        review_with_provider(
            i,
            Some(LiveProviderProof {
                quarantine_clear: false,
                ..proof
            })
        ),
        Ok(Outcome::Blocked(Blocker::RecoveryClear))
    );
    assert_eq!(
        review_with_provider(
            i,
            Some(LiveProviderProof {
                runlists_parked: false,
                ..proof
            })
        ),
        Ok(Outcome::Blocked(Blocker::EngineQuiesced))
    );
    assert_eq!(
        review_with_provider(
            i,
            Some(LiveProviderProof {
                capture_id: capture_id(99),
                ..proof
            })
        ),
        Err(Error::ForeignCapture)
    );
    i.capacity = Observation::Refused;
    assert_eq!(review(i), Ok(Blocker::Capacity));
    i = inputs();
    i.topology = Observation::Supplied {
        id: i.id,
        origin: Origin::PhysicalDiagnostic,
        value: top(7).unwrap(),
    };
    assert_eq!(review(i), Ok(Blocker::NonOwnerSource));
    i.topology = Observation::Supplied {
        id: capture_id(2),
        origin: Origin::OwnerAssertion,
        value: top(7).unwrap(),
    };
    assert_eq!(review(i), Err(Error::ForeignCapture));
    i = inputs();
    i.topology = supplied(top(3).unwrap());
    assert_eq!(review(i), Err(Error::FifoMismatch));
    i = inputs();
    i.lsfm = supplied(LsfmObservation::new(4, 0, LsfmOwner::LsfmManaged).unwrap());
    assert_eq!(review(i), Ok(Blocker::Lsfm));
}

#[test]
fn every_owner_claim_is_required() {
    let base = inputs();
    let Observation::Supplied { value: claims, .. } = base.claims else {
        panic!("fixture");
    };
    for evidence in [Evidence::Unknown, Evidence::Refused] {
        for (claim, expected) in [
            (
                OwnerClaims {
                    exclusive_driver: evidence,
                    ..claims
                },
                Blocker::ExclusiveDriver,
            ),
            (
                OwnerClaims {
                    serialized_access: evidence,
                    ..claims
                },
                Blocker::SerializedAccess,
            ),
            (
                OwnerClaims {
                    engine_quiesced: evidence,
                    ..claims
                },
                Blocker::EngineQuiesced,
            ),
            (
                OwnerClaims {
                    lsfm_identity: evidence,
                    ..claims
                },
                Blocker::LsfmIdentity,
            ),
            (
                OwnerClaims {
                    mc_policy: evidence,
                    ..claims
                },
                Blocker::McPolicy,
            ),
            (
                OwnerClaims {
                    capacity_semantics: evidence,
                    ..claims
                },
                Blocker::CapacitySemantics,
            ),
            (
                OwnerClaims {
                    recovery_clear: evidence,
                    ..claims
                },
                Blocker::RecoveryClear,
            ),
        ] {
            assert_eq!(
                review(Inputs {
                    claims: supplied(claim),
                    ..base
                }),
                Ok(expected)
            );
        }
    }
}

#[test]
#[ignore = "requires hash-pinned local body receipt projection"]
fn original_body_parity() {
    extern crate std;
    let path = std::env::var_os("NV_RS_GP104_OWNERSHIP_VECTORS").expect("run receipt adapter");
    let text = std::fs::read_to_string(path).unwrap();
    let mut counts = [0; 4];
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let kind = parts.next().unwrap();
        let values: std::vec::Vec<u32> = parts.map(|p| p.parse().unwrap()).collect();
        match (kind, values.as_slice()) {
            ("D", [raw, instance, status, result]) => {
                assert_eq!(decode_instance(*raw), *instance as u8);
                let actual = decode_data(*raw);
                if *status == 0 {
                    assert_eq!(actual, Ok((*instance as u8, *result as u8)));
                } else {
                    assert_eq!(actual, Err(NvStatus(*status)));
                    assert_eq!(*result, 0xa5a5_a5a5);
                }
                counts[0] += 1;
            }
            ("F", [reset, ty, input, col, status, result]) => {
                let records = [
                    row(0xd334_df00, 0x10, 1, 3),
                    row(nvdec_hs_run::NVDEC_ENGINE, 0x11, 0x41, *reset),
                    row(0x793c_eb00, 0x12, 0x15, 5),
                ];
                let actual = lookup(&records, *ty, *input, *col);
                if *status == 0 {
                    assert_eq!(actual, Ok(*result));
                } else {
                    assert_eq!(actual, Err(NvStatus(*status)));
                    assert_eq!(*result, 0xaabb_ccdd);
                }
                counts[1] += 1;
            }
            ("M", [index, enable, initial, reset, result]) => {
                let records = [
                    row(nvdec_hs_run::NVDEC_ENGINE, 0x11, 0x41, *reset),
                    row(0x793c_eb00, 0x12, 0x15, 5),
                ];
                assert_eq!(
                    modeled_mc_update(&records, *index, *enable != 0, *initial),
                    Ok(*result)
                );
                counts[2] += 1;
            }
            ("L", [mask, identifier, expected]) => {
                assert_eq!(original_lsfm_mask_query(*mask, *identifier), *expected != 0);
                counts[3] += 1;
            }
            _ => panic!("malformed vector: {line}"),
        }
    }
    assert_eq!(counts, [1536, 12, 36, 35]);
}

// The host tests own ordinary initialized storage. The production kernel
// adapter obtains its scratch from the existing zeroed CPU allocator.
fn acquire_topology_fixture<E>(
    read: impl FnMut(u32) -> Result<u32, E>,
    publish: impl FnOnce(TopologyCapture<'_>),
) -> Result<(), CaptureError<E>> {
    let mut scratch = TopologyScratch {
        masks: [0; 16],
        words: [0; 64],
    };
    acquire_topology(&mut scratch, read, publish)
}

fn topology_read_fixture(reg: u32) -> Result<u32, i32> {
    match reg {
        0 => Ok(0x1340_00a1),
        0x200 => Ok(128),
        0x2004 => Ok(2),
        0x2390 | 0x2394 => Ok(4),
        0x22700 => Ok(0x8000_0000 | NVDEC_BASE | (31 << 3) | 5),
        0x22704 => Ok(0x8000_0000 | (2 << 21) | (7 << 9) | 0x3e),
        0x22708 => Ok(67),
        0x2270c..=0x227fc if reg.is_multiple_of(4) => Ok(0),
        _ => Err(-22),
    }
}

#[test]
fn native_topology_acquisition_publishes_only_stable_receipt() {
    let mut published = false;
    assert_eq!(
        acquire_topology_fixture(topology_read_fixture, |capture| {
            assert_eq!(capture.boot0, 0x1340_00a1);
            assert_eq!(capture.cfg, 2);
            assert_eq!(capture.pmc_enable, 128);
            assert_eq!(capture.masks, &[4, 4]);
            assert_eq!(capture.words[2], 67);
            assert_eq!(capture.topology, top(7).unwrap());
            published = true;
        }),
        Ok(())
    );
    assert!(published);
}

#[test]
fn native_topology_acquisition_rejects_wrong_chip_and_bounds() {
    for (reg, value, error) in [
        (0, 0x1360_00a1, Error::WrongChip),
        (0x2004, 0, Error::Bounds),
        (0x2004, 17, Error::Bounds),
        (0x2270c, u32::MAX, Error::InvalidWord),
        (0x2270c, 0xbad0_0200, Error::InvalidWord),
    ] {
        let result = acquire_topology_fixture(
            |offset| {
                if offset == reg {
                    Ok(value)
                } else {
                    topology_read_fixture(offset)
                }
            },
            |_| panic!("invalid capture published"),
        );
        assert_eq!(result, Err(CaptureError::Decode(error)));
    }
}

#[test]
fn native_topology_acquisition_rejects_drift_and_read_failure() {
    for target in [0, 0x200, 0x2004, 0x2390, 0x22700] {
        let mut seen = false;
        let result = acquire_topology_fixture(
            |offset| {
                let value = topology_read_fixture(offset)?;
                if offset == target {
                    if seen {
                        return Ok(value ^ 1);
                    }
                    seen = true;
                }
                Ok::<u32, i32>(value)
            },
            |_| panic!("unstable capture published"),
        );
        assert_eq!(result, Err(CaptureError::Changed));
    }
    let result = acquire_topology_fixture(
        |reg| {
            if reg == 0x22704 {
                Err(-5)
            } else {
                topology_read_fixture(reg)
            }
        },
        |_| panic!("failed capture published"),
    );
    assert_eq!(result, Err(CaptureError::Read(-5)));
}

#[test]
fn native_topology_acquisition_initializes_only_the_bounded_prefix() {
    for count in [1u32, 16] {
        let mut reads = 0;
        let result = acquire_topology_fixture(
            |reg| {
                reads += 1;
                match reg {
                    0x2004 => Ok(count),
                    0x2390..=0x23cc if reg.is_multiple_of(4) => {
                        let lane = (reg - 0x2390) / 4;
                        assert!(lane < count);
                        Ok(if lane == 0 { 4 } else { 0 })
                    }
                    _ => topology_read_fixture(reg),
                }
            },
            |capture| {
                assert_eq!(capture.masks.len(), count as usize);
                assert_eq!(capture.masks[0], 4);
                assert!(capture.masks[1..].iter().all(|&word| word == 0));
                assert_eq!(capture.words[63], 0);
                assert_eq!(capture.topology.enum_reset_mask(), 128);
            },
        );
        assert_eq!(result, Ok(()));
        assert_eq!(reads, 9 + 2 * (count + 64));
    }
}

#[test]
fn native_topology_acquisition_never_publishes_partial_scratch() {
    // Includes failure before the first mask, midway through PTOP and on
    // the very last read of either pass. No incomplete receipt may escape
    // to the callback, and no MMIO read may follow the first failure.
    for target in 1..=141 {
        let mut reads = 0;
        let result = acquire_topology_fixture(
            |reg| {
                reads += 1;
                if reads == target {
                    Err(-5)
                } else {
                    topology_read_fixture(reg)
                }
            },
            |_| panic!("partial capture published"),
        );
        assert_eq!(result, Err(CaptureError::Read(-5)));
        assert_eq!(reads, target);
    }
}

#[test]
fn native_topology_acquisition_preserves_first_invalid_word() {
    for sentinel in [u32::MAX, 0xbad0_0200] {
        for target in 1..=141 {
            let mut reads = 0;
            let result = acquire_topology_fixture(
                |reg| {
                    reads += 1;
                    if reads == target {
                        Ok(sentinel)
                    } else {
                        topology_read_fixture(reg)
                    }
                },
                |_| panic!("invalid capture published"),
            );
            assert_eq!(result, Err(CaptureError::Decode(Error::InvalidWord)));
            assert_eq!(reads, target);
        }
    }
}

#[test]
fn native_topology_acquisition_overwrites_borrowed_storage_only() {
    let mut scratch = TopologyScratch {
        masks: [0xdead_beef; 16],
        words: [0xdead_beef; 64],
    };
    for _ in 0..2 {
        let result = acquire_topology(&mut scratch, topology_read_fixture, |capture| {
            assert_eq!(capture.masks, &[4, 4]);
            assert_eq!(capture.words[2], 67);
            assert_eq!(capture.words[63], 0);
        });
        assert_eq!(result, Ok(()));
        assert_eq!(&scratch.masks[2..], &[0xdead_beef; 14]);
        assert_eq!(scratch.words[63], 0);
        scratch.words[63] = 0xdead_beef;
    }
    let result = acquire_topology(
        &mut scratch,
        |reg| {
            if reg == 0x22704 {
                Err(-5)
            } else {
                topology_read_fixture(reg)
            }
        },
        |_| panic!("incomplete reused scratch published"),
    );
    assert_eq!(result, Err(CaptureError::Read(-5)));
    assert_eq!(&scratch.masks[2..], &[0xdead_beef; 14]);
}

#[test]
fn native_gp104_fifo_record_correlation() {
    use crate::mmu::engine_discovery::{EngineArchitecture, Topology as EngineTopology};

    for base in 0..=255u8 {
        let cfg = (u32::from(base) << 16) | 2;
        let masks = [4u32, 4];

        let mut words = [0u32; 64];

        words[..3].copy_from_slice(&[
            0x80000000 | 0x84000 | (31 << 3) | 5,
            0x80000000 | (2 << 21) | (7 << 9) | 0x3e,
            (16 << 2) | 3,
        ]);

        let topology = Topology::decode(0x1340_00a1, cfg, &masks, &words).unwrap();

        let mut producer = EngineTopology::EMPTY;
        producer.pbdma_count = 2;
        producer.fault_id_base = base;
        producer.runlist_masks[..2].copy_from_slice(&masks);
        producer.device_words = words;

        let mut engines = producer.engines_for(EngineArchitecture::Gp104);

        let engine = engines.next().unwrap().unwrap();

        assert!(engines.next().is_none());
        assert_eq!(engine.descriptor, 0x8f99e100);
        assert_eq!(engine.mc_index, 0x41);
        assert_eq!(engine.mmu_fault_id, 31);
        assert_eq!(engine.pbdmas.ids, [0, 1]);
        assert_eq!(engine.pbdmas.fault_ids, [0, 1]);

        // Serialize the producer's public HardwareEngine
        // representation into the existing record contract.
        let mut bytes = [0u8; 100];

        let fields = [
            engine.descriptor,
            u32::from(engine.fifo_tag),
            engine.rm_type,
            u32::from(engine.runlist),
            u32::from(engine.mmu_fault_id),
            engine.rc_mask,
            u32::from(engine.reset_bit),
            u32::from(engine.interrupt_bit),
            engine.mc_index,
            engine.device_type,
            u32::from(engine.instance),
            0,
            1,
            0,
            0,
            0,
            engine.pbdmas.ids[0],
            engine.pbdmas.ids[1],
            engine.pbdmas.fault_ids[0],
            engine.pbdmas.fault_ids[1],
            u32::from(engine.pbdmas.count),
        ];

        for (i, value) in fields.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }

        bytes[84..].copy_from_slice(&engine.name);

        let record = EngineRecord::from_bytes(&bytes).unwrap();

        let projection = FifoProjection::correlate(topology, &[record]).unwrap();

        assert_eq!(projection.mc_index(), 0x41);

        // A nonzero raw CFG base must not be interpreted
        // as the effective Pascal PBDMA fault base.
        if base != 0 {
            let mut wrong = bytes;

            wrong[72..76].copy_from_slice(&u32::from(base).to_le_bytes());

            wrong[76..80].copy_from_slice(&(u32::from(base) + 1).to_le_bytes());

            let wrong = EngineRecord::from_bytes(&wrong).unwrap();

            assert_eq!(
                FifoProjection::correlate(topology, &[wrong]),
                Err(Error::FifoMismatch)
            );
        }
    }
}
