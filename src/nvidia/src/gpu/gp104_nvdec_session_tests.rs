use super::*;
use crate::mmu::gp10x_reservations::Evidence;
use crate::{
    gpu::{
        gp104_nvdec_ownership::{Capacity, TopologyScratch},
        lsfm_mask as ls,
        timeout::GpuId,
    },
    mmu::{engine_cache::EngineCache, engine_discovery::Topology},
};
use gp104::{
    init, policy,
    session::{self, Phase, Session},
};

#[path = "gp104_nvdec_control_tests.rs"]
mod control;

fn normal() -> init::Inputs {
    init::Inputs {
        mask: 0,
        init: ls::InitInputs {
            acr: Some(ls::Acr::default()),
            sec2_513: Some(false),
            gpu_4de4: false,
        },
        gpu_5308: 0,
        prepared: false,
    }
}

fn signatures() -> Vec<u8> {
    let rows = [
        (0x1148cc0, 2),
        (0x1149e60, 3),
        (0x11475e0, 4),
        (0x114b120, 0),
        (0x1153b20, 7),
    ]
    .map(|(descriptor, id)| {
        let mut data = vec![0; 192];
        data[0] = 15;
        data[32] = 16;
        data[72] = id;
        (descriptor, 0, 0, 192, 0xa, data)
    });
    container(&rows)
}

#[test]
fn nvdec_id_is_prepared_and_its_disable_bit_is_independent_of_pmu() {
    let raw = signatures();
    let pack = Pack::parse(&raw).unwrap();
    let mut io = transport(0x2a);
    for (mask, expected, registered) in [
        (0, 0, true),
        (8, 8, true),
        (16, 16, false),
        (1, u32::MAX, false),
    ] {
        let state = init::replay(&mut io, &pack, init::Inputs { mask, ..normal() }).unwrap();
        assert_eq!(state.identifier, 4);
        assert_eq!(state.mask, expected);
        assert_eq!(state.registered(), registered);
        assert_eq!(state.disabled(), !registered);
    }
    let off = init::replay(
        &mut io,
        &pack,
        init::Inputs {
            mask: u32::MAX,
            ..normal()
        },
    )
    .unwrap();
    assert_eq!(off.identifier, 0);
    assert!(!off.registered());
    assert!(io.trace.iter().all(|e| e.starts_with("r:10ac08:")));
}

#[test]
fn the_ignored_post_start_status_is_separate_from_vpr_readback() {
    for disabled in [false, true] {
        let mut io = transport(0x2a);
        io.inputs
            .insert("lsfm".into(), u32::from(disabled).to_string());
        let scrub = replay(&mut io).unwrap();
        let result = scrub.completion.unwrap();
        assert_eq!(result.status, NvStatus::OK);
        assert_eq!(
            result.after_start,
            Some(if disabled {
                NvStatus::NOT_SUPPORTED
            } else {
                NvStatus::OK
            })
        );
        assert!(scrub.observed_clear());
    }
}

#[test]
#[ignore = "requires GP104 580 InitLocked and Falcon HWCFG vectors plus the LS pack"]
fn original_gp104_init_and_capacity() {
    let dir = std::path::PathBuf::from(std::env::var_os("NV_RS_GP104_NVDEC_INIT").unwrap());
    let raw = std::fs::read(std::env::var_os("NV_RS_GP104_WPR_FIRMWARE").unwrap()).unwrap();
    let pack = Pack::parse(&raw).unwrap();
    let rows = |name| std::fs::read_to_string(dir.join(name)).unwrap();
    let values = |line: &str| {
        line.split_whitespace()
            .map(|s| u32::from_str_radix(s, 16).unwrap())
            .collect::<Vec<_>>()
    };
    let data = rows("ls.tsv");
    assert_eq!(data.lines().count(), 369);
    for (n, line) in data.lines().enumerate() {
        let r = values(line);
        assert_eq!(r.len(), 16);
        let mut io = transport(0x2a);
        io.reads.insert(REG_10AC08, vec![r[6] << 20]);
        let ls = init::Inputs {
            mask: r[0],
            init: ls::InitInputs {
                acr: (r[1] != 0).then_some(ls::Acr {
                    byte_37b: r[2] != 0,
                    byte_392: r[4] != 0,
                    ..Default::default()
                }),
                sec2_513: Some(r[3] != 0),
                gpu_4de4: false,
            },
            gpu_5308: if r[5] == 1 { 1 << 22 } else { 0 },
            prepared: n < 360,
        };
        let state = init::replay(&mut io, &pack, ls).unwrap();
        assert_eq!(
            [
                state.status.0,
                state.mask,
                state.identifier,
                state.disabled() as u32,
                state.client_mask,
                state.managed as u32,
                state.skipped as u32
            ],
            r[7..14],
            "row {n}"
        );
        assert_eq!(io.trace.len() as u32, r[15], "row {n}");
        io.inputs
            .insert("lsfm".into(), (state.disabled() as u32).to_string());
        let mut falcon = Falcon::gp104_nvdec(BOOT0);
        let args = run_inputs(&io);
        assert_eq!(
            falcon_slot_220(&mut io, &mut falcon, &args, true)
                .unwrap()
                .0,
            r[14]
        );
    }
    let data = rows("hw.tsv");
    assert_eq!(data.lines().count(), 518);
    for line in data.lines() {
        let row = values(line);
        let [word, imem, dmem] = row[..] else {
            panic!("bad vector")
        };
        let result = Capacity::decode(word, 0);
        if imem >= 13 && dmem >= 1 && word != u32::MAX && word >> 20 != 0xbad {
            assert_eq!(result.unwrap().pages(), (imem as u16, dmem as u16));
        } else {
            assert!(result.is_err());
        }
    }
}

const PMC_OFF: u32 = 0x4000_2121;
const PMC_ON: u32 = PMC_OFF | 1 << 15;

fn topology() -> Topology {
    let mut t = Topology::EMPTY;
    t.pbdma_count = 4;
    t.runlist_masks[..4].copy_from_slice(&[1, 1, 0x26, 0x58]);
    for (i, (tag, kind, instance)) in [
        (0, 0, 0),
        (7, 19, 0),
        (8, 19, 1),
        (5, 19, 2),
        (1, 16, 0),
        (3, 13, 0),
        (2, 14, 0),
        (4, 14, 1),
        (6, 19, 3),
    ]
    .into_iter()
    .enumerate()
    {
        let list = if tag < 7 { tag } else { 0 };
        let reset = if tag == 1 { 15 } else { tag };
        t.device_words[i * 3..i * 3 + 3].copy_from_slice(&[
            0x8000003e | tag << 26 | list << 21 | reset << 9,
            0x80000003 | kind << 2,
            5 | instance << 26 | if tag == 1 { 0x84010 } else { 0 },
        ]);
    }
    t
}

fn parked(t: &Topology, after: u32) -> Model {
    let mut io = transport(after);
    io.indexed = Some(([LOW, HIGH, 0x3a, 3], 3));
    // Synthetic WPR1 matches the independent ACR response. WPR2
    // overlaps VPR. Echoes 6..15 have no assumed region semantics.
    let mut wpr = core::array::from_fn(|i| i as u32);
    wpr[..6].copy_from_slice(&[0, 1, 0x22, 0x43, 0x001d_3004, 0x01ef_fe05]);
    io.wpr = Some((wpr, 0));
    io.mode_after_halt = Some(after);
    io.inputs.insert("acr130".into(), "0".into());
    io.inputs.insert("auth".into(), "confirmed".into());
    io.event_image = vec![0x51; signature::IMAGE_BYTES];
    let patch = signature::PATCH_LOCATION as usize;
    io.event_image[patch..patch + signature::SIGNATURE_BYTES as usize].fill(0x50);
    for (reg, value) in [
        (ls::JTAG_REGISTER, 0xa),
        (ls::FUSE_BLOCK + ls::FUSE_WORD, 1),
        (0x10e5f8, 0),
        (0x21c04, 0),
        (0x627100, 0x10),
    ] {
        io.reads.insert(reg, vec![value]);
    }
    // Drop the synthetic FIFO and LSFM service replies. The checked
    // session must resolve its own records and mask without consulting them.
    for key in ["ia", "ix", "ba", "bx", "lsfm"] {
        io.inputs.remove(key);
    }
    for (reg, word) in [
        (0, BOOT0),
        (0x100ce0, 0x208),
        (0x2004, 4),
        (0x2630, 127),
        (crate::fifo::preempt::PREEMPT, 0),
        (Capacity::HWCFG, 13 | 1 << 9),
    ] {
        io.reads.insert(reg, vec![word]);
    }
    for (base, words) in [
        (0x2390, &t.runlist_masks[..4]),
        (0x22700, &t.device_words[..]),
    ] {
        for (i, word) in words.iter().enumerate() {
            io.reads.insert(base + i as u32 * 4, vec![*word]);
        }
    }
    for i in 0..4 {
        io.reads.insert(0x3080 + i * 4, vec![0]);
    }
    for i in 0..9 {
        io.reads.insert(0x2640 + i * 8, vec![0]);
    }
    let mut pmc = vec![PMC_OFF; 10];
    pmc.push(PMC_ON);
    io.reads.insert(PMC_ENABLE, pmc);
    io.reads.insert(NVDEC_BASE + CPUCTL, vec![0, 0, 0x10]);
    io
}

fn attempt(
    io: &mut Model,
    t: &Topology,
    manager: init::Inputs,
) -> (Result<gp104::Scrub, session::Error>, session::Progress) {
    attempt_with(io, t, manager, &signatures(), &fixture())
}

fn attempt_with(
    io: &mut Model,
    t: &Topology,
    manager: init::Inputs,
    ls: &[u8],
    image: &[u8],
) -> (Result<gp104::Scrub, session::Error>, session::Progress) {
    let mut cache = EngineCache::<10>::new(GpuId(1)).unwrap();
    let owner = cache.owner();
    cache.construct_gp104(owner, t).unwrap();
    let view = cache.published(owner).unwrap();
    let binding = policy::Binding {
        capture: gp104::ReplayIo::capture_id(io),
        fifo: owner,
        epoch: NonZeroU64::MIN,
    };
    io.binding = Some(binding);
    control::script_events(io, binding);
    if manager.mask != 0 {
        io.inputs
            .insert(ls::KEY_DISABLE_MASK.into(), format!("{:x}", manager.mask));
    }
    if manager.prepared {
        io.inputs.insert("prepared".into(), "1".into());
    }
    let mut inputs = request(run_inputs(io), MemorySystem::default());
    inputs.predicate.gpu_914 = io.inputs.contains_key("g914");
    let recover = io.inputs.contains_key("recover");
    let shutdown = io.inputs.contains_key("shutdown");
    let unload = io.inputs.contains_key("unload");
    let mut scope = Session::new(io, &view, 16).unwrap();
    let mut workspace = Box::new(Workspace::new());
    let mut data = vec![0; signature::IMAGE_BYTES + SCRATCH_TAIL_BYTES];
    let mut scratch = TopologyScratch {
        masks: [0; 16],
        words: [0; 64],
    };
    let mut run = || {
        scope.run(
            &mut scratch,
            &Pack::parse(ls).unwrap(),
            &Pack::parse(image).unwrap(),
            (&mut workspace, &mut data),
            inputs,
        )
    };
    let result = run();
    assert_eq!(run(), Err(session::Error::Consumed));
    if recover {
        let late = scope.recover();
        assert_eq!(late.ok(), scope.progress().recovered_words);
        assert!(scope.recover().is_err());
    }
    if shutdown {
        let returned = if unload {
            scope.unload(&mut scratch)
        } else {
            scope.shutdown(&mut scratch)
        };
        assert_eq!(returned.is_ok(), scope.progress().phase == Phase::Returned);
        assert_eq!(
            returned == Err(session::Error::PmcRetained),
            scope.progress().phase == Phase::PmcRetained
        );
        assert!(scope.shutdown(&mut scratch).is_err());
        assert!(scope.unload(&mut scratch).is_err());
    }
    (result, scope.progress())
}

#[test]
fn checked_replay_binds_parked_fifo_and_restores_the_prior_cursor() {
    let t = topology();
    for after in [0x2a, 0x3a] {
        for cursor in 0..4 {
            let mut io = parked(&t, after);
            io.indexed.as_mut().unwrap().1 = cursor;
            let (scrub, state) = attempt(&mut io, &t, normal());
            let scrub = scrub.unwrap();
            assert_eq!(scrub.observed_clear(), after == 0x2a);
            assert_eq!(state.transition_confirmed, after == 0x2a);
            assert_eq!(state.authentication, Evidence::Confirmed);
            assert_eq!(state.phase, Phase::Halted);
            assert_eq!(state.capacity.unwrap().pages(), (13, 1));
            assert_eq!(state.pending_cursor, None);
            assert_eq!(state.cursor_error, None);
            assert_eq!(state.wpr_error, None);
            assert_eq!(
                state.vpr,
                Some(session::VprReadback {
                    before: [LOW, HIGH, 0x3a, 3],
                    after_halt: [LOW, HIGH, after, 3],
                    after_return: None,
                })
            );
            assert!(state.manager.unwrap().registered());
            assert_eq!(io.indexed.unwrap().1, cursor);
            assert_eq!(
                io.trace.iter().filter(|e| e.starts_with("w:200:")).count(),
                1
            );
            assert!(!io
                .trace
                .iter()
                .any(|e| e.starts_with("w:2630:") || e.starts_with("w:100cd8:")));
        }
    }
}

#[test]
fn incoherent_fifo_or_mask_never_reaches_a_selector_or_engine_write() {
    let t = topology();
    for fault in 0..6 {
        let mut io = parked(&t, 0x2a);
        let mut ls = normal();
        match fault {
            0 => ls.mask = 1,
            1 => ls.mask = 16,
            2 => io.reads.get_mut(&0x2630).unwrap()[0] = 0x7e,
            3 => io.reads.get_mut(&0x22730).unwrap()[0] ^= 1 << 9,
            4 => io.reads.get_mut(&PMC_ENABLE).unwrap()[0] = PMC_ON,
            _ => io.reads.get_mut(&REG_10AC08).unwrap()[0] = 0xbad00001,
        }
        let (res, st) = attempt(&mut io, &t, ls);
        assert!(res.is_err());
        assert!(!st.engine_touched());
        assert!(!io.trace.iter().any(|e| e.starts_with("w:")));
    }
}

#[test]
fn capacity_and_pmc_are_checked_before_transfer() {
    let t = topology();
    for fault in 0..7 {
        let mut io = parked(&t, 0x2a);
        match fault {
            0 => io.reads.get_mut(&PMC_ENABLE).unwrap()[10] = PMC_OFF,
            1 => io.reads.get_mut(&Capacity::HWCFG).unwrap()[0] = 12 | 1 << 9,
            2 => io.reads.get_mut(&Capacity::HWCFG).unwrap()[0] = 13,
            3 => io.reads.get_mut(&Capacity::HWCFG).unwrap()[0] = 0xbad00000,
            4 => io
                .reads
                .get_mut(&(NVDEC_BASE + HWCFG1))
                .unwrap()
                .push(0x3065),
            5 => {
                io.reads.insert(NVDEC_BASE + DMACTL, vec![3]);
                io.checks.push(0x65);
            }
            _ => io
                .reads
                .get_mut(&PMC_ENABLE)
                .unwrap()
                .extend([PMC_ON, PMC_ON ^ 1]),
        }
        let (res, st) = attempt(&mut io, &t, normal());
        assert!(res.is_err(), "{fault}");
        assert_eq!(
            st.phase,
            if fault == 0 {
                Phase::EnablePending
            } else {
                Phase::Enabled
            }
        );
        assert!(st.capacity.is_none());
        assert_eq!(st.lost, matches!(fault, 0 | 6));
        assert_eq!(st.pending_cursor, st.lost.then_some(3));
        assert!(!io
            .trace
            .iter()
            .any(|e| e.starts_with("w:84184:") || e.starts_with("w:841c4:")));
        if fault == 0 {
            assert!(!io.trace.iter().any(|e| e.starts_with("r:84")));
        }
    }
}

#[test]
fn failures_at_each_access_retain_recovery_state_and_balance_sections() {
    let t = topology();
    let mut reference = parked(&t, 0x2a);
    assert!(attempt(&mut reference, &t, normal())
        .0
        .unwrap()
        .observed_clear());
    let position = |prefix: &str| {
        reference
            .trace
            .iter()
            .position(|e| e.starts_with(prefix))
            .unwrap()
    };
    let first = position("r:100cd0:");
    let restore = position("w:100cd0:3");
    let enable = position("w:200:");
    let start = position("w:84100:2");
    let halt = position("r:84100:10");
    let reply = position("authentication");
    let mut cases = 0;
    for (index, event) in reference.trace.iter().enumerate() {
        if !event.starts_with("r:") && !event.starts_with("w:") {
            continue;
        }
        let mut io = parked(&t, 0x2a);
        io.fail_at = Some(index + 1);
        let (res, st) = attempt(&mut io, &t, normal());
        assert!(res.is_err(), "accepted error at {index} {event}");
        assert_eq!(st.engine_touched(), index >= enable, "at {index}");
        let count = |s: &str| io.trace.iter().filter(|e| e.as_str() == s).count();
        assert_eq!(count("gs:1"), count("gs:0"), "at {index}");
        assert_eq!(count("tr") % 2, 0, "at {index}");
        assert_eq!(count("w:84100:2"), usize::from(index >= start));
        assert!(!st.transition_confirmed);
        if event.starts_with("r:100cd4:") {
            assert!(st.lost && st.wpr_error.is_some());
            assert_eq!(
                st.pending_cursor,
                (index > first && index < restore).then_some(3)
            );
            assert!(io.trace[index + 1..]
                .iter()
                .all(|e| !e.starts_with("w:") && !e.starts_with("r:")));
        } else if st.lost && index < restore
            || index == enable
            || (enable - 8..enable).contains(&index)
            || (start - 8..start).contains(&index)
            || (start..=halt + 10).contains(&index)
            || (restore - 10..restore).contains(&index)
        {
            assert_eq!(st.pending_cursor, Some(3), "{index} {event}");
            assert!(
                io.trace[index + 1..].iter().all(|e| !e.starts_with("w:")),
                "{index} {event}"
            );
        } else if (restore..=restore + 8).contains(&index) {
            assert_eq!(st.pending_cursor, Some(3));
            assert!(st.cursor_error.is_some());
        } else if index > reply && event.starts_with("r:100cd0:") {
            // These are read-only checks after the single restoration.
            // On the first failed read even the cursor is unknown.
            let seen = reference.trace[reply..index]
                .iter()
                .any(|e| e.starts_with("r:100cd0:"));
            assert_eq!(st.pending_cursor, seen.then_some(3));
            assert!(st.cursor_error.is_some());
            assert_eq!(count("w:100cd0:3"), 1);
            assert_eq!(io.trace.len(), index + 1);
        } else if index == first {
            assert_eq!(st.pending_cursor, None);
            assert!(st.cursor_error.is_some());
            assert!(!io.trace.iter().any(|e| e.starts_with("w:")));
        } else {
            assert_eq!(st.pending_cursor, None);
            assert_eq!(st.cursor_error, None);
            assert_eq!(io.indexed.unwrap().1, 3, "at {index}");
        }
        cases += 1;
    }
    std::println!("GP104 injected register errors: {cases}");
}

#[test]
fn a_new_generation_never_receives_the_previous_selectors_or_commands() {
    let t = topology();
    for (event, phase) in [
        ("w:200:4000a121", Phase::EnablePending),
        ("w:84100:2", Phase::StartPending),
        ("r:84100:10", Phase::StartPending),
    ] {
        let mut io = parked(&t, 0x2a);
        io.inputs.insert("change_after".into(), event.into());
        let (res, st) = attempt(&mut io, &t, normal());
        assert_eq!(res, Err(session::Error::Foreign));
        assert_eq!(st.phase, phase);
        assert_eq!(st.pending_cursor, Some(3));
        assert!(st.cursor_error.is_some());
        let last = io
            .trace
            .iter()
            .rfind(|e| e.starts_with("r:") || e.starts_with("w:"))
            .unwrap();
        assert_eq!(last, event);
    }
}

#[test]
fn a_missing_halt_keeps_the_engine_pending_even_with_a_frozen_clock() {
    let t = topology();
    for frozen in [false, true] {
        let mut io = parked(&t, 0x2a);
        io.reads.insert(NVDEC_BASE + CPUCTL, vec![0]);
        if !frozen {
            io.checks = vec![0, TIMEOUT.0];
        }
        let (res, st) = attempt(&mut io, &t, normal());
        assert_eq!(st.phase, Phase::StartPending);
        assert_eq!(st.pending_cursor, Some(3));
        assert!(!io.trace.iter().any(|e| e == "w:100cd0:3"));
        if frozen {
            assert!(res.is_err());
            assert_eq!(io.trace.iter().filter(|e| e.starts_with("tc:")).count(), 16);
        } else {
            let scrub = res.unwrap();
            assert!(!scrub.observed_clear());
            let end = scrub.completion.unwrap();
            assert_eq!(end.after_start, Some(NvStatus::OK));
            assert_eq!(end.status, TIMEOUT);
            assert!(end.post_halt.is_none());
        }
    }
}

#[test]
#[ignore = "requires captured Max-Q PTOP, the two GP104 packs and Unicorn vectors"]
fn original_parked_nvdec_sequence_including_timeout_and_both_vpr_outcomes() {
    let dir = |name| std::path::PathBuf::from(std::env::var_os(name).unwrap());
    let vectors = dir("NV_RS_GP104_NVDEC_REPLAY");
    let runtime = std::fs::read(dir("NV_RS_GP104_WPR_FIRMWARE")).unwrap();
    let bundle = std::fs::read(vectors.join("pack.bin")).unwrap();
    // Build the expected production bytes separately from the replay buffer.
    let mut reference = vec![0; signature::IMAGE_BYTES + SCRATCH_TAIL_BYTES];
    let decoded = prepare(
        &Pack::parse(&bundle).unwrap(),
        signature::BUNDLE,
        false,
        &mut Box::new(Workspace::new()),
        &mut reference,
    )
    .unwrap()
    .unwrap();
    let patch = signature::PATCH_LOCATION as usize;
    let len = signature::SIGNATURE_BYTES as usize;
    decoded.image[patch..patch + len].copy_from_slice(&decoded.production_signature[..len]);
    let raw = std::fs::read_to_string(dir("NV_RS_GP104_NVDEC_INIT").join("ptop.tsv")).unwrap();
    let words: Vec<_> = raw
        .split_whitespace()
        .map(|s| u32::from_str_radix(s, 16).unwrap())
        .collect();
    assert_eq!(&words[..2], &[PMC_OFF, 4]);
    let mut t = Topology::EMPTY;
    t.pbdma_count = 4;
    t.runlist_masks[..4].copy_from_slice(&words[2..6]);
    t.device_words.copy_from_slice(&words[6..]);
    let original = std::fs::read_to_string(vectors.join("traces")).unwrap();
    let mut cases = 0;
    for line in original.lines().filter(|s| s.starts_with("R|")) {
        let fields: Vec<_> = line.split('|').collect();
        let trace = fields[7];
        if !trace.contains("w:84100:2") || !trace.contains("ts:3567e0:4") {
            continue;
        }
        let status = NvStatus(u32::from_str_radix(fields[4], 16).unwrap());
        if !trace
            .split_once("ts:3567e0:4")
            .unwrap()
            .1
            .contains("w:100cd0:")
            && status != TIMEOUT
        {
            continue;
        }
        let mut expected = completion(trace, status);
        expected.after_start = Some(NvStatus::OK);
        let mut io = parked(&t, expected.post_halt.map_or(0x3a, |v| v.raw[2]));
        io.event_image = decoded.image.to_vec();
        let registers = parse_map(fields[2]);
        for reg in [
            NVDEC_BASE + CPUCTL,
            NVDEC_BASE + HWCFG1,
            gp104::SIZE,
            gp104::BASE,
        ] {
            if let Some(values) = registers.get(&format!("{reg:x}")) {
                io.reads.insert(reg, hex_list(values));
            }
        }
        io.checks = hex_list(fields[3]);
        let (res, state) = attempt_with(&mut io, &t, normal(), &runtime, &bundle);
        let scrub = res.unwrap();
        assert_eq!(scrub.completion, Some(expected));
        assert_eq!(state.pending_cursor, (status == TIMEOUT).then_some(3));
        assert_eq!(state.transition_confirmed, status == NvStatus::OK);
        assert_eq!(scrub.observed_clear(), status == NvStatus::OK);
        cases |= match status {
            NvStatus::OK => 1,
            VPR_STILL_ENABLED => 2,
            TIMEOUT => 4,
            _ => panic!("unexpected status"),
        };

        // Compare the entire RM sequence after the parked/LSFM checks.
        // FIFO queries are resolved by the cache. Account for each added
        // access explicitly, including the final selector restoration.
        let mut actual = io
            .trace
            .iter()
            .map(String::as_str)
            .skip_while(|e| !e.starts_with("r:10e5f4:"));
        fn guard<'a>(actual: &mut impl Iterator<Item = &'a str>, on: bool) {
            let pmc = if on {
                "r:200:4000a121"
            } else {
                "r:200:40002121"
            };
            for read in [
                pmc,
                "r:2630:7f",
                "r:2638:0",
                "r:2648:0",
                "r:3088:0",
                "r:2638:0",
                "r:2630:7f",
                pmc,
            ] {
                assert_eq!(actual.next(), Some(read));
            }
        }
        fn halted<'a>(actual: &mut impl Iterator<Item = &'a str>) {
            guard(actual, true);
            assert_eq!(actual.next(), Some("r:84100:10"));
            assert_eq!(actual.next(), Some("r:8410c:1"));
        }
        fn wpr<'a>(actual: &mut impl Iterator<Item = &'a str>) {
            for _ in 0..32 {
                assert!(actual.next().unwrap().starts_with("r:100cd4:"));
            }
        }
        let mut started = false;
        for (i, event) in trace.split_whitespace().enumerate() {
            if event.starts_with("fi:") {
                assert!(matches!(event, "fi:0:8f99e100:8:0:41" | "fi:8:41:6:0:f"));
                continue;
            }
            if event == "w:200:4000a121" {
                wpr(&mut actual);
                guard(&mut actual, false);
            }
            if event == "w:84100:2" {
                wpr(&mut actual);
                guard(&mut actual, true);
                started = true;
            }
            assert_eq!(actual.next(), Some(event), "RM event {i} differs");
            match event {
                "r:84100:10" if started => halted(&mut actual),
                "r:10e5f4:0" | "r:10e5fc:206001d3" => {
                    for _ in 0..8 {
                        assert!(actual.next().unwrap().starts_with("r:100cd0:"));
                    }
                }
                "t:2" => guard(&mut actual, true),
                "r:200:4000a121" => {
                    assert_eq!(actual.next(), Some("r:84108:20d"));
                    guard(&mut actual, true);
                }
                _ => {}
            }
        }
        if status != TIMEOUT {
            halted(&mut actual);
            assert_eq!(actual.next(), Some("w:100cd0:3"));
            for _ in 0..8 {
                assert!(actual.next().unwrap().starts_with("r:100cd0:"));
            }
            halted(&mut actual);
            wpr(&mut actual);
            assert_eq!(actual.next(), Some("authentication"));
            halted(&mut actual);
            wpr(&mut actual);
            for _ in 0..8 {
                assert!(actual.next().unwrap().starts_with("r:100cd0:"));
            }
            halted(&mut actual);
        }
        assert!(actual.next().is_none());
    }
    assert_eq!(cases, 7);
}
