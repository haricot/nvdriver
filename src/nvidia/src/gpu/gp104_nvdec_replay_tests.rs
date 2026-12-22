use super::*;
use crate::{gpu::gp104_nvdec_signature as signature, mmu::gp10x_reservations::CaptureId};
use core::num::NonZeroU64;

pub(super) const BOOT0: u32 = 0x1340_00a1;
const LOW: u32 = 0x001d_3000;
const HIGH: u32 = 0x01ef_f001;

impl gp104::ReplayIo for Model {
    fn capture_id(&self) -> CaptureId {
        let changed = self
            .inputs
            .get("change_after")
            .is_some_and(|event| self.trace.contains(event));
        CaptureId {
            gpu_id: 1,
            generation: NonZeroU64::new(1 + u64::from(changed)).unwrap(),
        }
    }
}

pub(super) fn request(inputs: Inputs, memory: MemorySystem) -> gp104::ScrubInputs {
    gp104::ScrubInputs {
        predicate: PredicateInputs {
            nvdec: inputs.nvdec,
            gpu: inputs.gpu,
            max_vpr_index_writes: inputs.max_vpr_index_writes,
            gpu_91f: false,
            ..gp104_inputs()
        },
        objects: gp104::MemoryObjects {
            gpu_1f70_byte_190a: None,
            memory_manager_828: Some(0xa00),
        },
        memory,
        clock: inputs.clock,
        load_flags: inputs.load_flags,
        max_imem_words: inputs.max_imem_words,
    }
}

// Derive the postcondition from the original's actual reads. Ignore both
// the predicate's reads and the mailbox access during reset.
pub(super) fn completion(trace: &str, status: NvStatus) -> Completion {
    let mut result = Completion::unchecked(status);
    let Some((_, wait)) = trace.split_once("ts:3567e0:4") else {
        return result;
    };
    let mut raw = [0; 3];
    let mut next = 0;
    for event in wait.split_whitespace() {
        if let Some(word) = event.strip_prefix("r:100cd0:") {
            let value = u32::from_str_radix(word, 16).unwrap();
            if value & 3 == next {
                raw[next as usize] = value;
                next += 1;
            }
        }
        if let Some(word) = event.strip_prefix("r:84040:") {
            result.mailbox = Some(u32::from_str_radix(word, 16).unwrap());
        }
    }
    assert!(matches!(next, 0 | 3));
    result.post_halt = (next == 3).then(|| vpr_decode::indexed(raw));
    result
}

// Six synthetic uncompressed records. No firmware bytes from the driver.
fn fixture() -> Vec<u8> {
    let record = |tag, bytes: Vec<u8>| {
        (
            0x1000 + tag,
            signature::BUNDLE,
            tag,
            bytes.len() as u32,
            0xa,
            bytes,
        )
    };
    container(&[
        record(0x23, vec![0x51; signature::IMAGE_BYTES]),
        record(
            0x18,
            [0u32, 256, 3328, 256, 1, 256, 3072, 256, 0]
                .map(u32::to_le_bytes)
                .concat(),
        ),
        record(0x31, 3328u32.to_le_bytes().to_vec()),
        record(0x32, 0u32.to_le_bytes().to_vec()),
        record(0xd, vec![0x44; 16]),
        record(0xe, vec![0x50; 16]),
    ])
}

fn transport(after: u32) -> Model {
    let mut pairs = SLOT_220.to_vec();
    pairs.extend([("nvdec", "1"), ("vb", "0"), ("g915", "1"), ("bx", "f")]);
    model(
        &pairs,
        &[
            (gp104::SIZE, &[0]),
            (VPR_INDEX, &[LOW, HIGH, 0x3a, LOW, HIGH, after]),
            (gp104::VPR_FUSE, &[1]),
            (REG_21644, &[1]),
            (REG_10AC08, &[0]),
            (
                PMC_ENABLE,
                &[0x4000_2121, 0x4000_2121, 0x4000_2121, 0x4000_a121],
            ),
            (NVDEC_BASE + HWCFG1, &[0x3064]),
            (NVDEC_BASE + MAILBOX0, &[0, 0xdead]),
            (NVDEC_BASE + DMACTL, &[3, 1]),
            (NVDEC_BASE2 + BASE2_24, &[0x110]),
            (NVDEC_BASE + CPUCTL, &[0x10, 0, 0x10]),
        ],
    )
}

fn replay(io: &mut Model) -> Result<gp104::Scrub, gp104::ReplayError> {
    let bytes = fixture();
    let pack = Pack::parse(&bytes).unwrap();
    let mut workspace = Box::new(Workspace::new());
    let mut scratch = vec![0u8; signature::IMAGE_BYTES + SCRATCH_TAIL_BYTES];
    let mut falcon = Falcon::gp104_nvdec(BOOT0);
    let inputs = request(run_inputs(io), MemorySystem::default());
    gp104::replay_scrub(io, &pack, &mut workspace, &mut scratch, &mut falcon, inputs)
}

#[test]
fn active_before_and_after_halt() {
    let mut io = transport(0x3a);
    let scrub = replay(&mut io).unwrap();
    assert!(!scrub.observed_clear());
    let end = scrub.completion.unwrap();
    assert_eq!(end.status, VPR_STILL_ENABLED);
    assert_eq!(end.post_halt, scrub.decision.initial);
    assert_eq!(end.mailbox, Some(0xdead));
    assert_eq!(
        &io.trace[io.trace.len() - 3..],
        ["r:100cd0:3a", "r:84040:dead", "tr"]
    );
}

#[test]
fn clear_requires_a_second_indexed_read_after_halt() {
    for (pmu, data) in [(0, "w:841c4:50505050"), (1 << 20, "w:841c4:44444444")] {
        let mut io = transport(0x2a);
        io.reads.insert(REG_10AC08, vec![pmu]);
        let scrub = replay(&mut io).unwrap();
        assert!(scrub.observed_clear());
        assert_eq!(scrub.decision.initial.unwrap().raw, [LOW, HIGH, 0x3a]);
        let end = scrub.completion.unwrap();
        assert_eq!(end.post_halt.unwrap().raw, [LOW, HIGH, 0x2a]);
        assert_eq!(end.mailbox, None);
        assert_eq!(end.status, NvStatus::OK);
        let count = |prefix: &str| io.trace.iter().filter(|e| e.starts_with(prefix)).count();
        assert_eq!(count("w:84184:"), 832);
        assert_eq!(count("w:841c4:"), 64);
        assert_eq!(count(data), 4);
        assert_eq!(count("w:100cd8:"), 0);
        assert_eq!(count("r:1180fc:"), 0);
        assert_eq!(
            &io.trace[io.trace.len() - 8..],
            [
                "r:84100:10",
                "w:100cd0:0",
                "r:100cd0:1d3000",
                "w:100cd0:1",
                "r:100cd0:1eff001",
                "w:100cd0:2",
                "r:100cd0:2a",
                "tr"
            ]
        );
    }
}

#[test]
fn gp104_clear_tracks_the_same_valid_words() {
    let mut io = transport(0x2a);
    let clean = replay(&mut io).unwrap();
    assert!(clean.observed_clear());
    // _nv046026rm only tests bit 4. A changed window or any other
    // payload change invalidates the stronger local comparison.
    for (index, word) in [(3, LOW ^ 0x10), (4, HIGH ^ 0x10), (5, 0x6a)] {
        let mut io = transport(0x2a);
        io.reads.get_mut(&VPR_INDEX).unwrap()[index] = word;
        let changed = replay(&mut io).unwrap();
        assert_eq!(changed.completion.unwrap().status, NvStatus::OK);
        assert!(!changed.observed_clear());
    }
    let mut reversed = transport(0x2a);
    reversed.reads.insert(
        VPR_INDEX,
        vec![HIGH - 1, LOW + 1, 0x3a, HIGH - 1, LOW + 1, 0x2a],
    );
    assert!(!replay(&mut reversed).unwrap().observed_clear());
}

#[test]
fn suppression_and_timeout_never_validate_clear() {
    for skip in [false, true] {
        let mut io = transport(0x2a);
        if skip {
            io.inputs.insert("flags".into(), "20".into());
        } else {
            io.checks = vec![0, TIMEOUT.0];
        }
        let scrub = replay(&mut io).unwrap();
        assert!(!scrub.observed_clear());
        assert_eq!(
            scrub.completion,
            Some(Completion {
                after_start: Some(NvStatus::OK),
                ..Completion::unchecked(if skip { NvStatus::OK } else { TIMEOUT })
            })
        );
        assert_eq!(io.reads[&VPR_INDEX], [LOW, HIGH, 0x2a]);
        assert_eq!(io.trace.last().unwrap(), "tr");
    }
}

#[test]
fn no_request_and_no_engine_are_distinct() {
    let mut io = transport(0x2a);
    io.reads.get_mut(&VPR_INDEX).unwrap()[2] = 0x2a;
    let scrub = replay(&mut io).unwrap();
    assert!(!scrub.decision.run && scrub.completion.is_none() && !scrub.observed_clear());
    assert_eq!(io.trace.last().unwrap(), "r:100cd0:2a");

    let mut io = transport(0x2a);
    io.inputs.insert("n50".into(), "1".into());
    let scrub = replay(&mut io).unwrap();
    assert!(scrub.decision.run && scrub.decision.diagnostic_4cf);
    assert!(!scrub.observed_clear());
    assert_eq!(scrub.completion, Some(Completion::unchecked(NO_ENGINE)));
    assert_eq!(io.trace.last().unwrap(), "r:2167c:1");
}

#[test]
fn malformed_or_unconfirmed_selector_does_not_prove_a_transition() {
    for (index, word) in [
        (0, 0xbad0_0000),
        (3, 0xbad0_0000),
        (4, 0xbad0_0001),
        (5, 0xbad0_0002),
    ] {
        let mut io = transport(0x2a);
        io.reads.get_mut(&VPR_INDEX).unwrap()[index] = word;
        let scrub = replay(&mut io).unwrap();
        assert_eq!(scrub.completion.unwrap().status, NvStatus::OK);
        assert!(!scrub.observed_clear());
    }
    for word in [u32::MAX, 0x29] {
        let mut io = transport(word);
        assert_eq!(
            replay(&mut io),
            Err(gp104::ReplayError::Driver(Error::VprIndex))
        );
        assert_eq!(io.trace.iter().filter(|e| *e == "w:100cd0:2").count(), 17);
    }
}

#[test]
fn signature_read_failures_precede_the_falcon_reset() {
    for (reg, word) in [(REG_21644, u32::MAX), (REG_10AC08, 0xbad0_0000)] {
        let mut io = transport(0x2a);
        io.reads.insert(reg, vec![word]);
        assert_eq!(
            replay(&mut io),
            Err(gp104::ReplayError::Selection(
                signature::Error::InvalidWord(word)
            ))
        );
        assert!(!io
            .trace
            .iter()
            .any(|e| e.starts_with("fi:") || e.starts_with("w:200:")));
    }
}

#[test]
fn mismatched_generations_never_prove_a_transition() {
    for event in ["r:21644:1", "r:10ac08:0", "r:100cd0:2a"] {
        let mut io = transport(0x2a);
        io.inputs.insert("change_after".into(), event.into());
        assert_eq!(
            replay(&mut io),
            Err(gp104::ReplayError::Selection(
                signature::Error::ForeignCapture
            ))
        );
    }
}

#[test]
fn cold_linux_mode_keeps_the_opaque_word_and_has_no_sequential_read() {
    let mut io = model(&[], &[]);
    let range = gp104::ColdRange::prepare(0x100, 0x123_4567_89ab_cdef, |query| {
        assert_eq!(query, 0x2167c);
        Ok(1)
    })
    .unwrap();
    assert!(range.console_query);
    range.replay_range(&mut io).unwrap();
    assert_eq!(io.trace, ["w:100cd8:3579bde2", "w:100cd8:468acf13"]);
    io.trace.clear();
    let range = gp104::ColdRange::prepare(1, 0, |_| panic!("unexpected fuse query")).unwrap();
    assert!(range.console_query);
    range.replay_range(&mut io).unwrap();
    assert_eq!(io.trace, ["w:100cd8:2", "w:100cd8:3"]);
    assert!(
        !gp104::ColdRange::prepare(0, 0, |_| Ok(2))
            .unwrap()
            .console_query
    );
    assert_eq!(
        gp104::ColdRange::prepare(0, 0, |_| Err(TIMEOUT)),
        Err(TIMEOUT)
    );
}

#[path = "gp104_nvdec_session_tests.rs"]
mod session_tests;
