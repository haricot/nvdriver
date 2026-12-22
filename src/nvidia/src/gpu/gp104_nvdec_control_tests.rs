use super::*;
use crate::gpu::clock_gating_providers::{Diagnostics, Registry};

impl Registry for Model {
    fn registry_dword(&mut self, key: &'static str) -> Result<Option<u32>, NvStatus> {
        self.trace.push(format!("key:{key}"));
        if self.inputs.get("fail_key").is_some_and(|k| k == key) {
            return Err(NvStatus::INVALID_ARGUMENT);
        }
        Ok(self.inputs.contains_key(key).then(|| self.n(key)))
    }
}

impl Diagnostics for Model {
    fn log(&mut self, module: u32, location: u32) -> Result<(), NvStatus> {
        self.trace.push(format!("log:{module:x}:{location:x}"));
        Ok(())
    }
    fn assert_failed(&mut self, line: u32) -> Result<(), NvStatus> {
        self.trace.push(format!("assert:{line:x}"));
        Ok(())
    }
    fn assert_status(&mut self, status: NvStatus, line: u32) -> Result<(), NvStatus> {
        self.trace.push(format!("status:{:x}:{line:x}", status.0));
        Ok(())
    }
}

fn objects() -> policy::Objects {
    policy::Objects {
        pmu: ls::Pmu {
            word_d8c: 0,
            byte_43c: true,
            instance_first: 2,
        },
        gpu_5308: 0,
        gpu_92b: false,
        vbios: Some(policy::Vbios {
            byte_2cf: false,
            word_2d0: 0,
            byte_2d2: false,
        }),
        acr_384: false,
        prepared: false,
    }
}

// Script the independent source before entering the session. The consumer
// cannot supply a new identity for a previously queued reply.
pub(super) fn script_events(io: &mut Model, mut binding: policy::Binding) {
    use policy::ReplayEvent::*;
    let verdict = |binding, decision| Nvdec0Verdict { binding, decision };
    let Some(case) = io.inputs.get("auth").map(String::as_str) else {
        return;
    };
    match case {
        "epoch" => binding.epoch = NonZeroU64::new(2).unwrap(),
        "capture" => binding.capture.generation = NonZeroU64::new(2).unwrap(),
        "fifo" => binding.fifo = EngineCache::<10>::new(GpuId(1)).unwrap().owner(),
        "confirmed" | "refused" | "unknown-verdict" | "duplicate" | "conflict" | "irq"
        | "mailbox" | "mixed" | "reentry" | "mixed-reentry" | "loop" | "extended" | "open"
        | "no-reread" | "pending" | "bad-reread" | "drained" | "unloaded-reread"
        | "foreign-drained" | "poison-mailbox" | "residual-multibit" => {}
        _ => panic!("unknown authentication input"),
    }
    let positive = || verdict(binding, Evidence::Confirmed);
    let irq = || {
        use gp104::interrupt::{Reread, Service};
        let code = match case {
            "reentry" | "mixed-reentry" => 0x1800,
            "loop" => 10,
            "extended" => 9,
            "open" => 0,
            _ => 0x800,
        };
        let mut event_binding = binding;
        if case == "foreign-drained" {
            event_binding.epoch = NonZeroU64::new(2).unwrap();
        }
        let service = if matches!(case, "irq" | "mixed" | "unloaded-reread") {
            Service::Unloaded
        } else {
            Service::Loaded {
                status: if case == "residual-multibit" {
                    0x60
                } else {
                    0x40
                },
                mask: if case == "residual-multibit" {
                    0x60
                } else {
                    0x40
                },
                mailbox: [
                    code,
                    if case == "poison-mailbox" {
                        0xbad0_0001
                    } else {
                        0
                    },
                ],
            }
        };
        let end = match case {
            "pending" | "bad-reread" | "drained" => Some(Reread {
                status: if case == "bad-reread" { u32::MAX } else { 1 },
                mask: 1,
                destination: u32::from(case == "pending"),
            }),
            "unloaded-reread" => Some(Reread {
                status: 0,
                mask: 0,
                destination: 0,
            }),
            "foreign-drained" | "poison-mailbox" => Some(Reread {
                status: 0,
                mask: 0x40,
                destination: 0x40,
            }),
            "residual-multibit" => Some(Reread {
                status: 0x20,
                mask: 0x60,
                destination: 0x60,
            }),
            _ => None,
        };
        Interrupt {
            binding: event_binding,
            service,
            end,
        }
    };
    io.events = match case {
        "irq" | "reentry" | "loop" | "extended" | "open" | "no-reread" | "pending"
        | "bad-reread" | "drained" | "unloaded-reread" | "foreign-drained" | "poison-mailbox"
        | "residual-multibit" => vec![irq()],
        "mixed" | "mixed-reentry" => vec![positive(), irq()],
        "mailbox" => vec![Mailbox],
        "unknown-verdict" => vec![verdict(binding, Evidence::Unknown)],
        "refused" => vec![verdict(binding, Evidence::Refused)],
        "duplicate" => vec![positive(), positive()],
        "conflict" => vec![positive(), verdict(binding, Evidence::Refused)],
        _ => vec![positive()],
    };
}

impl policy::Control for Model {
    fn nvdec_load(&self, binding: policy::Binding) -> Result<policy::LoadState, NvStatus> {
        assert_eq!(self.binding, Some(binding));
        if let Some((at, state)) = self.load_change
            && self.trace.len() >= at
        {
            return state;
        }
        Ok(policy::LoadState::default())
    }

    fn binding(&self, domain: policy::Domain) -> Result<policy::Binding, NvStatus> {
        let mut binding = self.binding.ok_or(NvStatus::INVALID_LOCK_STATE)?;
        if domain == self.revoke_domain.unwrap_or(policy::Domain::Pci)
            && self
                .inputs
                .get("revoke")
                .is_some_and(|e| self.trace.contains(e))
        {
            binding.epoch = NonZeroU64::new(2).unwrap();
        }
        Ok(binding)
    }

    fn claim(&mut self, binding: policy::Binding) -> Result<policy::Objects, NvStatus> {
        assert_eq!(self.binding, Some(binding));
        if self.inputs.insert("claimed".into(), "1".into()).is_some() {
            return Err(NvStatus::INVALID_LOCK_STATE);
        }
        let mut o = objects();
        o.prepared = self.inputs.contains_key("prepared");
        o.gpu_92b = self.inputs.contains_key("g92b");
        if self.inputs.contains_key("vb_skip") {
            o.vbios = Some(policy::Vbios {
                byte_2cf: true,
                word_2d0: 256,
                byte_2d2: false,
            });
        }
        Ok(o)
    }

    fn acr_input(&mut self, binding: policy::Binding) -> Result<policy::AcrInput, NvStatus> {
        assert_eq!(self.binding, Some(binding));
        self.trace.push("acr-input".into());
        // An ordered synthetic region exercises the opaque image service.
        Ok(self
            .acr_input
            .unwrap_or(policy::AcrInput::Wpr1([0x22, 0x43, 0, 1])))
    }

    fn acr_prepare(&mut self, flags: policy::DisplayFlags) -> Result<NvStatus, NvStatus> {
        self.trace.push(format!("acr:{flags:?}"));
        Ok(NvStatus(self.n("acr130")))
    }

    fn event_sequence(&self) -> u64 {
        if self.events_taken || self.recovery_sampled {
            if let Some((at, value)) = self.stream_change
                && self.trace.len() >= at
            {
                return value;
            }
            return 7 + self.events.len() as u64;
        }
        assert!(matches!(
            self.trace.last().map(String::as_str),
            Some("w:84100:2" | "w:84130:2")
        ));
        match self.inputs.get("stream").map(String::as_str) {
            Some("early") => 8,
            Some("wrap") => u64::MAX,
            _ => 7,
        }
    }

    fn recovery_sequence(&mut self) -> Option<u64> {
        assert!(!core::mem::replace(&mut self.recovery_sampled, true));
        let batch = policy::ReplayBatch {
            sequence: 7 + self.events.len() as u64,
            events: &self.events,
            image: &self.event_image,
        };
        (batch.service_state() == policy::ServiceState::Unloaded).then_some(batch.sequence)
    }

    fn take_events(&mut self) -> Result<policy::ReplayBatch<'_>, NvStatus> {
        if core::mem::replace(&mut self.events_taken, true) {
            return Err(NvStatus::INVALID_LOCK_STATE);
        }
        self.trace.push("authentication".into());
        if self.inputs.contains_key("event-lost") {
            return Err(NvStatus::INVALID_LOCK_STATE);
        }
        if self.inputs.contains_key("event-error") {
            return Err(TIMEOUT);
        }
        Ok(policy::ReplayBatch {
            sequence: match self.inputs.get("stream").map(String::as_str) {
                Some("gap") => 9,
                Some("wrap") => 0,
                Some("older") => 6,
                _ => 7 + self.events.len() as u64,
            },
            events: &self.events,
            image: &self.event_image,
        })
    }
    fn unload_state(&mut self, binding: policy::Binding) -> Result<policy::Unload, NvStatus> {
        assert_eq!(self.binding, Some(binding));
        self.trace.push("unload".into());
        let fault = self.inputs.get("unload").map(String::as_str);
        if matches!(fault, None | Some("missing")) {
            return Err(NvStatus::NOT_SUPPORTED);
        }
        Ok(policy::Unload {
            interface_5d8: fault != Some("5d8"),
            byte_581: fault != Some("581"),
            word_650: if fault == Some("650") { 2 } else { 1 },
            byte_584: fault == Some("584"),
            byte_3a4: fault == Some("3a4"),
            byte_511: u8::from(fault == Some("511")),
            allocation_600: fault == Some("600"),
        })
    }
}

#[test]
fn gp104_load_checks_all_vbios_bits_including_the_high_byte() {
    for gpu_914 in [false, true] {
        let mut obj = objects();
        obj.vbios = None;
        assert_eq!(obj.calls_c68(gpu_914), !gpu_914);
        for bits in 0..8 {
            obj.vbios = Some(policy::Vbios {
                byte_2cf: bits & 1 != 0,
                word_2d0: if bits & 2 != 0 { 256 } else { 0 },
                byte_2d2: bits & 4 != 0,
            });
            assert_eq!(
                obj.calls_c68(gpu_914),
                !gpu_914 || !matches!(bits, 3 | 5 | 7)
            );
        }
    }
}

#[test]
fn policy_errors_and_a_skipped_load_never_reach_the_vpr_port() {
    let t = topology();
    for (key, value) in [
        ("fail_key", "RMDisableAcr"),
        ("RMDisableAcr", "1"),
        (ls::KEY_FEATURE, "1"),
        ("acr130", "56"),
        ("g914", "1"),
        ("vb_skip", "1"),
    ] {
        let mut io = parked(&t, 0x2a);
        io.inputs.insert(key.into(), value.into());
        if key == "vb_skip" {
            io.inputs.insert("g914".into(), "1".into());
            io.inputs.insert("g92b".into(), "1".into());
        }
        let (res, st) = attempt(&mut io, &t, normal());
        assert!(res.is_err(), "{key}");
        if key == "acr130" {
            assert_eq!(res, Err(session::Error::Preparation(NvStatus(0x56))));
            assert_eq!(st.policy.unwrap().preparation, Some(NvStatus(0x56)));
            assert!(st.manager.is_none());
        }
        if key == "vb_skip" {
            assert!(st.manager.unwrap().registered());
        }
        assert!(!st.engine_touched());
        assert!(!io
            .trace
            .iter()
            .any(|e| e.starts_with("w:") || e.starts_with("r:100cd0:")));
    }
}

#[test]
fn no_authentication_can_be_inferred_from_halt_status_or_vpr() {
    for (answer, evidence) in [
        (None, Evidence::Unknown),
        (Some("refused"), Evidence::Refused),
    ] {
        let t = topology();
        let mut io = parked(&t, 0x2a);
        io.inputs.remove("auth");
        if let Some(value) = answer {
            io.inputs.insert("auth".into(), value.into());
        }
        let (result, state) = attempt(&mut io, &t, normal());
        assert_eq!(result, Err(session::Error::Authentication(evidence)));
        assert_eq!(state.phase, Phase::Halted);
        assert_eq!(state.authentication, evidence);
        assert!(!state.transition_confirmed);
        assert_eq!(state.pending_cursor, None);
        assert_eq!(io.indexed.unwrap().0[2], 0x2a);
    }
}

#[test]
fn gp104_verdict_requires_one_reply_for_this_capture_fifo_epoch_and_image() {
    let t = topology();
    for fault in [
        "epoch",
        "capture",
        "fifo",
        "irq",
        "mixed",
        "mailbox",
        "duplicate",
        "conflict",
        "early",
        "older",
        "gap",
        "wrap",
        "event-error",
        "first",
        "signature",
        "last",
        "short",
        "long",
        "empty",
    ] {
        let mut io = with_unload(parked(&t, 0x2a));
        match fault {
            "first" => io.event_image[0] ^= 1,
            "signature" => io.event_image[signature::PATCH_LOCATION as usize] ^= 1,
            "last" => io.event_image[signature::IMAGE_BYTES - 1] ^= 1,
            "short" => io.event_image.truncate(signature::IMAGE_BYTES - 1),
            "long" => io.event_image.push(0),
            "empty" => io.event_image.clear(),
            "early" | "older" | "gap" | "wrap" => {
                io.inputs.insert("stream".into(), fault.into());
            }
            "event-error" => {
                io.inputs.insert(fault.into(), "1".into());
            }
            _ => {
                io.inputs.insert("auth".into(), fault.into());
            }
        }
        let (run, state) = attempt(&mut io, &t, normal());
        assert_eq!(
            run,
            Err(session::Error::Authentication(Evidence::Unknown)),
            "{fault}"
        );
        assert!(io.events_taken && policy::Control::take_events(&mut io).is_err());
        assert_eq!(
            state.interrupt.map(|d| d.boundary),
            (fault == "irq").then_some(gp104::interrupt::Boundary::Unloaded)
        );
        assert_eq!(state.phase, Phase::Returned, "{fault}");
        assert!(!state.transition_confirmed && !state.recovered_transition());
    }
}

#[test]
fn gp104_pending_interrupt_precludes_recovery_and_another_start() {
    use gp104::interrupt::Boundary::*;
    let t = topology();
    for (case, expected) in [
        ("reentry", Some(Reentry)),
        ("mixed-reentry", None),
        ("loop", Some(NonReturning)),
        ("open", Some(DeviceService)),
        ("extended", Some(ExtendedDiagnostic)),
        ("no-reread", Some(Returned)),
        ("pending", Some(Returned)),
        ("bad-reread", Some(Returned)),
        ("drained", Some(Returned)),
    ] {
        let mut io = with_unload(parked(&t, 0x2a));
        io.inputs.insert("auth".into(), case.into());
        io.inputs.insert("recover".into(), "1".into());
        let (run, state) = attempt(&mut io, &t, normal());
        let failure = if case == "drained" {
            session::Error::Foreign
        } else {
            session::Error::Authentication(Evidence::Unknown)
        };
        assert_eq!(run, Err(failure));
        assert_eq!(state.interrupt.map(|d| d.boundary), expected);
        assert!(!state.transition_confirmed && !state.recovered_transition());
        assert_eq!(
            io.trace
                .iter()
                .filter(|s| matches!(s.as_str(), "w:84100:2" | "w:84130:2"))
                .count(),
            1
        );
        if case == "drained" {
            assert!(state.lost && state.load_changed);
            assert_ne!(state.phase, Phase::Returned);
        } else {
            assert_eq!(state.phase, Phase::ServicePending, "{case}");
        }
        assert_eq!(io.trace.last().unwrap(), "authentication");
        assert!(!state.shutdown_attempted && !state.recovery_attempted);
    }
}

#[test]
fn gp104_verdict_and_interrupt_edge_cases_never_promote_or_release_unsafely() {
    use gp104::interrupt::Boundary::*;
    let t = topology();

    let mut unknown = with_unload(parked(&t, 0x2a));
    unknown
        .inputs
        .insert("auth".into(), "unknown-verdict".into());
    let (run, state) = attempt(&mut unknown, &t, normal());
    assert_eq!(run, Err(session::Error::Authentication(Evidence::Unknown)));
    assert_eq!(state.authentication, Evidence::Unknown);
    assert!(!state.transition_confirmed && !state.recovered_transition());
    assert!(state.interrupt.is_none());
    assert_eq!(state.phase, Phase::Returned);

    for (case, expected_boundary) in [
        ("unloaded-reread", Some(Unloaded)),
        ("poison-mailbox", Some(Returned)),
        ("residual-multibit", Some(Returned)),
    ] {
        let mut io = with_unload(parked(&t, 0x2a));
        io.inputs.insert("auth".into(), case.into());
        io.inputs.insert("recover".into(), "1".into());
        let (run, state) = attempt(&mut io, &t, normal());
        assert_eq!(
            run,
            Err(session::Error::Authentication(Evidence::Unknown)),
            "{case}"
        );
        assert_eq!(state.phase, Phase::ServicePending, "{case}");
        assert_eq!(
            state.interrupt.map(|d| d.boundary),
            expected_boundary,
            "{case}"
        );
        assert!(
            !state.transition_confirmed && !state.recovered_transition(),
            "{case}"
        );
        assert!(
            !state.shutdown_attempted && !state.recovery_attempted,
            "{case}"
        );
        assert_eq!(
            io.trace.last().map(String::as_str),
            Some("authentication"),
            "{case}"
        );
    }

    let mut foreign = with_unload(parked(&t, 0x2a));
    foreign
        .inputs
        .insert("auth".into(), "foreign-drained".into());
    foreign.inputs.insert("recover".into(), "1".into());
    let (run, state) = attempt(&mut foreign, &t, normal());
    assert_eq!(run, Err(session::Error::Foreign));
    assert!(state.lost && state.load_changed);
    assert_eq!(state.authentication, Evidence::Unknown);
    assert!(state.interrupt.is_none());
    assert_ne!(state.phase, Phase::Returned);
    assert!(!state.transition_confirmed && !state.recovered_transition());
    assert!(!state.shutdown_attempted && !state.recovery_attempted);
    assert_eq!(
        foreign.trace.last().map(String::as_str),
        Some("authentication")
    );
}

#[test]
fn gp104_observes_nvdec_load_before_and_after_the_service_flag() {
    let t = topology();
    let mut baseline = with_unload(parked(&t, 0x2a));
    assert!(attempt(&mut baseline, &t, normal())
        .1
        .recovered_transition());
    let pos = |text| baseline.trace.iter().position(|v| v == text).unwrap() + 1;
    for at in [
        0,
        pos("w:200:4000a121"),
        pos("w:84100:2"),
        pos("authentication"),
        pos("unload"),
        baseline.trace.len(),
    ] {
        let flags = |objbsp_448, byte_584, allocation_600| {
            Ok(policy::LoadState {
                objbsp_448,
                byte_584,
                allocation_600,
            })
        };
        for state in [
            flags(0, false, true),
            flags(0, true, true),
            flags(1, true, true),
            flags(1, false, true),
            flags(1, false, false),
            Err(NvStatus::INVALID_LOCK_STATE),
        ] {
            // A stable count alone is not evidence of an intervening Load.
            if at == 0 && state == flags(1, false, false) {
                continue;
            }
            let mut io = with_unload(parked(&t, 0x2a));
            io.load_change = Some((at, state));
            let (_, p) = attempt(&mut io, &t, normal());
            assert!(p.load_changed && p.lost, "{at} {state:?}");
            assert_eq!(p.authentication, Evidence::Unknown);
            assert!(!p.transition_confirmed && !p.recovered_transition());
            assert_ne!(p.phase, Phase::Returned);
            assert_eq!(io.trace, baseline.trace[..at]);
        }
    }
}

#[test]
fn gp104_recovery_checks_pending_work_even_without_a_verdict_batch() {
    let t = topology();
    for changed in [false, true] {
        let mut missing = with_unload(parked(&t, 0x2a));
        missing.inputs.insert("event-error".into(), "1".into());
        for mut io in [
            with_unload(late(&t, 0x2a)),
            with_unload(before_handoff(&t)),
            diagnostic(&t),
            missing,
            with_unload(parked(&t, 0x2a)),
        ] {
            let case = if changed { "duplicate" } else { "reentry" };
            io.inputs.insert("auth".into(), case.into());
            io.stream_change = changed.then_some((1, 10));
            let (_, state) = attempt(&mut io, &t, normal());
            assert_ne!(state.phase, Phase::Returned);
            assert_eq!(state.phase == Phase::ServicePending, !changed);
            assert_eq!(state.events_changed, changed);
            assert_eq!(state.authentication, Evidence::Unknown);
            assert!(!state.recovered_transition());
            assert_eq!(state.recovered_words, None);
            assert!(!io.trace.iter().any(|v| v == "unload"));
            assert_eq!(
                io.trace.iter().filter(|v| v.starts_with("w:200:")).count(),
                1
            );
        }
    }
}

#[test]
fn gp104_wpr_remains_bound_across_start_verdict_and_release() {
    let t = topology();
    for first in 0..16 {
        let mut io = with_unload(parked(&t, 0x2a));
        io.wpr.as_mut().unwrap().1 = first;
        let (run, state) = attempt(&mut io, &t, normal());
        assert_eq!(run.is_ok(), first <= 5);
        assert_eq!(state.recovered_transition(), first <= 5);
        assert_eq!(state.wpr_error.is_some(), first > 5);
        if first <= 5 {
            assert_eq!(io.wpr.unwrap().1, first);
        } else {
            assert!(state.lost && !state.engine_touched());
        }
        assert!(!io.trace.iter().any(|e| e.starts_with("w:100cd4:")));
    }
    // Two consistent cycles can still disagree with the independent
    // ACR observation. Reject each of its four mismatched data words.
    for i in 0..4 {
        let mut io = parked(&t, 0x2a);
        io.wpr.as_mut().unwrap().0[i] ^= 0x10;
        let (res, state) = attempt(&mut io, &t, normal());
        assert_eq!(res, Err(session::Error::Readback));
        assert!(state.lost && !state.engine_touched());
        assert!(state.wpr_error.is_some());
        assert!(!io
            .trace
            .iter()
            .any(|s| s.starts_with("acr:") || s.starts_with("w:")));
    }
    let mut baseline = with_unload(parked(&t, 0x2a));
    let (_, state) = attempt(&mut baseline, &t, normal());
    assert!(state.recovered_transition());
    let mut count = 0;
    for (i, event) in baseline.trace.iter().enumerate() {
        let Some(s) = event.strip_prefix("r:100cd4:") else {
            continue;
        };
        let raw = u32::from_str_radix(s, 16).unwrap();
        for sample in [raw ^ 1, raw ^ 0x10, u32::MAX, 0xbad0_0000 | (raw & 15)] {
            let mut io = with_unload(parked(&t, 0x2a));
            io.sample_at = Some((i + 1, sample));
            let (_, state) = attempt(&mut io, &t, normal());
            assert!(state.lost && state.wpr_error.is_some(), "{i} {event}");
            assert_ne!(state.phase, Phase::Returned);
            assert!(!state.recovered_transition());
            assert!(!io.trace[i + 1..].iter().any(|s| s.starts_with("w:")));
        }
        count += 1;
    }
    assert_eq!(count, 7 * 32);
}

#[test]
fn gp104_vpr_observations_do_not_imply_authentication_or_recovery() {
    let t = topology();
    for auth in ["irq", "refused", "confirmed"] {
        for after in [0x2a, 0x3a] {
            for returned in [false, true] {
                let mut io = with_unload(parked(&t, after));
                io.inputs.insert("auth".into(), auth.into());
                if !returned {
                    io.pmc_after_disable = Some(PMC_ON);
                }
                let (_, state) = attempt(&mut io, &t, normal());
                let vpr = state.vpr.unwrap();
                assert_eq!(vpr.before, [LOW, HIGH, 0x3a, 3]);
                assert_eq!(vpr.after_halt, [LOW, HIGH, after, 3]);
                assert_eq!(vpr.after_return, returned.then_some(vpr.after_halt));
                assert_eq!(
                    state.recovered_transition(),
                    returned && auth == "confirmed" && after == 0x2a
                );
            }
        }
    }
}

#[test]
fn gp104_verdict_is_invalidated_by_late_publication_through_return() {
    let t = topology();
    let mut baseline = with_unload(parked(&t, 0x2a));
    let (_, state) = attempt(&mut baseline, &t, normal());
    assert!(state.recovered_transition());
    let pos = |text| baseline.trace.iter().position(|v| v == text).unwrap() + 1;
    let auth = pos("authentication");
    let unload = pos("unload");
    for (at, sequence) in [
        (auth, 7),
        (auth, 9),
        (auth + 1, 0),
        (unload - 1, 10),
        (unload, 9),
        (unload + 1, u64::MAX),
        (baseline.trace.len(), 9),
    ] {
        let mut io = with_unload(parked(&t, 0x2a));
        io.stream_change = Some((at, sequence));
        let (_, state) = attempt(&mut io, &t, normal());
        assert!(state.lost && state.events_changed);
        assert_eq!(state.authentication, Evidence::Unknown);
        assert!(!state.transition_confirmed && !state.recovered_transition());
        assert_ne!(state.phase, Phase::Returned);
        assert_eq!(io.trace, baseline.trace[..at]);
    }
    let mut io = with_unload(parked(&t, 0x2a));
    io.inputs.insert("event-lost".into(), "1".into());
    let (run, state) = attempt(&mut io, &t, normal());
    assert_eq!(run, Err(session::Error::Foreign));
    assert!(state.lost && !state.recovered_transition());
    assert_eq!(io.trace.last().unwrap(), "authentication");
}

#[test]
fn gp104_verdict_rechecks_halt_and_two_vpr_cycles_before_acceptance() {
    let t = topology();
    let mut baseline = parked(&t, 0x2a);
    let (run, state) = attempt(&mut baseline, &t, normal());
    assert!(run.is_ok() && state.transition_confirmed && !state.recovered_transition());
    let first = baseline
        .trace
        .iter()
        .position(|e| e == "authentication")
        .unwrap()
        + 1;
    let checks = &baseline.trace[first..];
    assert_eq!(
        checks.iter().filter(|e| e.starts_with("r:100cd0:")).count(),
        8
    );
    for (i, event) in checks.iter().enumerate() {
        assert!(event.starts_with("r:"));
        let value = u32::from_str_radix(event.rsplit(':').next().unwrap(), 16).unwrap();
        for error in [false, true] {
            let mut io = with_unload(parked(&t, 0x2a));
            let at = first + i + 1;
            if error {
                io.fail_at = Some(at);
            } else {
                let bit = match event.split(':').nth(1).unwrap() {
                    "2648" | "3088" => 0x8000,
                    "8410c" => 2,
                    _ => 0x10,
                };
                io.sample_at = Some((at, value ^ bit));
            }
            let (run, state) = attempt(&mut io, &t, normal());
            assert!(run.is_err(), "{event} {i} {error}");
            assert!(!state.transition_confirmed && !state.recovered_transition());
            assert!(!io.trace.iter().any(|e| e == "unload"));
        }
    }
}

#[test]
fn gp104_start_prefix_has_no_falcon_authentication_verdict() {
    // _nv028764rm selects CPUCTL or its alias. _nv028574rm's LSFM
    // handoff and the wait in _nv028782rm both follow this store.
    let t = topology();
    for (cpu, start) in [(0x10, "w:84100:2"), (0x50, "w:84130:2")] {
        let mut prefix = None;
        for (after, timeout) in [(0x3a, false), (0x2a, false), (0x3a, true)] {
            let mut io = parked(&t, after);
            io.inputs.remove("auth");
            io.reads.insert(NVDEC_BASE + CPUCTL, vec![cpu, 0, 0x10]);
            if timeout {
                io.checks = vec![0, TIMEOUT.0];
            }
            let (run, state) = attempt(&mut io, &t, normal());
            let end = io.trace.iter().position(|v| v == start).unwrap();
            let before = &io.trace[..=end];
            assert!(!before.iter().any(|e| e == "authentication"));
            assert_eq!(
                before,
                prefix.get_or_insert_with(|| before.to_vec()).as_slice()
            );
            assert_eq!(state.authentication, Evidence::Unknown);
            assert!(!state.transition_confirmed);
            if timeout {
                assert_eq!(run.unwrap().completion.unwrap().status, TIMEOUT);
                assert_eq!(state.phase, Phase::StartPending);
                assert!(!io.trace.iter().any(|e| e == "authentication"));
            } else {
                assert_eq!(run, Err(session::Error::Authentication(Evidence::Unknown)));
                assert_eq!(state.phase, Phase::Halted);
                assert_eq!(io.trace.last().unwrap(), "authentication");
            }
        }
    }
}

#[test]
fn gp104_acr_130_projects_the_original_wpr1_branch_without_an_authentication_grant() {
    use policy::{AcrInput::*, AcrPath::*};
    let captured = Wpr1([0x1fff_fe02, 3, 0x0800_0000, 0x0800_0001]);
    assert_eq!(captured.path(), Ok(EmptyEnd));
    assert_eq!(Pmu9a2.path(), Ok(PmuSkip));
    for (lo, hi) in [
        (0x32, 0x13),
        (2, 3),
        (0x22, 0x43),
        (0xffff_ffe2, 0xffff_fff3),
    ] {
        assert_eq!(Wpr1([lo, hi, 0, 1]).path(), Ok(PrepareImage));
    }
    let t = topology();
    for input in [Pmu9a2, captured] {
        let mut io = parked(&t, 0x2a);
        io.inputs.remove("auth");
        io.inputs.remove("acr130");
        io.acr_input = Some(input);
        if let Wpr1([lo, hi, a, b]) = input {
            io.wpr.as_mut().unwrap().0[..4].copy_from_slice(&[a, b, lo, hi]);
        }
        let (result, state) = attempt(&mut io, &t, normal());
        assert_eq!(
            result,
            Err(session::Error::Authentication(Evidence::Unknown))
        );
        assert_eq!(state.policy.unwrap().path, input.path().ok());
        assert_eq!(state.policy.unwrap().preparation, None);
        assert!(!state.transition_confirmed);
        assert!(state.manager.unwrap().registered());
    }
    for input in [
        PrecheckFailed(NvStatus(0x11)),
        PrecheckFailed(NvStatus::OK),
        Wpr1([2, 3, 1, 0]),
        Wpr1([2, 3, 0xbad0_0000, 1]),
    ] {
        let mut io = parked(&t, 0x2a);
        io.acr_input = Some(input);
        let (result, state) = attempt(&mut io, &t, normal());
        assert_eq!(
            result,
            Err(session::Error::Preparation(input.path().unwrap_err()))
        );
        assert!(!state.engine_touched() && state.manager.is_none());
    }
}

#[test]
fn an_identical_fifo_from_a_second_cache_cannot_replace_the_claimed_view() {
    let t = topology();
    let mut io = parked(&t, 0x2a);
    let mut cache = EngineCache::<10>::new(GpuId(1)).unwrap();
    let other = EngineCache::<10>::new(GpuId(1)).unwrap();
    cache.construct_gp104(cache.owner(), &t).unwrap();
    let view = cache.published(cache.owner()).unwrap();
    io.binding = Some(policy::Binding {
        capture: gp104::ReplayIo::capture_id(&io),
        fifo: other.owner(),
        epoch: NonZeroU64::MIN,
    });
    assert!(matches!(
        Session::new(&mut io, &view, 16),
        Err(session::Error::Foreign)
    ));
    assert!(io.trace.is_empty() && !io.inputs.contains_key("claimed"));
}

#[test]
fn all_gp104_owners_are_rechecked_through_preparation_and_unload() {
    use policy::Domain::*;
    let t = topology();
    for domain in [Pci, Fifo, Power, Memory, Lsfm, Acr] {
        for at in ["acr-input", "w:200:4000a121", "authentication", "unload"] {
            let mut io = with_unload(parked(&t, 0x2a));
            io.inputs.insert("revoke".into(), at.into());
            io.revoke_domain = Some(domain);
            let (_, state) = attempt(&mut io, &t, normal());
            assert!(state.lost, "{domain:?} {at}");
            assert!(!state.recovered_transition());
            assert_ne!(state.phase, Phase::Returned);
            let pos = io.trace.iter().position(|event| event == at).unwrap();
            assert!(io.trace[pos + 1..]
                .iter()
                .all(|e| !e.starts_with("w:") && !e.starts_with("r:")));
            if at == "acr-input" {
                assert!(state.manager.is_none() && !state.engine_touched());
            }
        }
    }
}

#[test]
fn a_revoked_lease_is_final_even_when_the_capture_id_does_not_change() {
    let t = topology();
    for stop in [
        "key:RMDisableAcr",
        "r:10e5f8:0",
        "w:200:4000a121",
        "w:84184:51515151",
        "w:84100:2",
        "r:84100:10",
        "authentication",
    ] {
        let mut io = parked(&t, 0x2a);
        io.inputs.insert("revoke".into(), stop.into());
        let (result, state) = attempt(&mut io, &t, normal());
        assert!(
            result.is_err() && state.lost && !state.transition_confirmed,
            "{stop}"
        );
        let at = io.trace.iter().position(|event| event == stop).unwrap();
        assert!(
            io.trace[at + 1..]
                .iter()
                .all(|e| matches!(e.as_str(), "tr" | "gs:0")),
            "{stop}"
        );
        assert_eq!(gp104::ReplayIo::capture_id(&io).generation.get(), 1);
    }
}

#[test]
fn a_second_session_cannot_reuse_the_same_claim() {
    let t = topology();
    let mut io = parked(&t, 0x2a);
    assert!(attempt(&mut io, &t, normal()).1.transition_confirmed);
    let at = io.trace.len();
    let (result, st) = attempt(&mut io, &t, normal());
    assert_eq!(result, Err(session::Error::Foreign));
    assert!(!st.engine_touched());
    assert_eq!(io.trace.len(), at);
}

#[test]
#[ignore = "requires GP104 580 ConstructEngine and PreInitLocked vectors"]
fn original_gp104_control_policy() {
    let dir = std::path::PathBuf::from(std::env::var_os("NV_RS_GP104_NVDEC_INIT").unwrap());
    let rows = std::fs::read_to_string(dir.join("policy.tsv")).unwrap();
    let bytes = signatures();
    let runtime = Pack::parse(&bytes).unwrap();
    let mut count = 0;
    for line in rows.lines() {
        let row: Vec<u32> = line
            .split_whitespace()
            .map(|w| u32::from_str_radix(w, 16).unwrap())
            .collect();
        let mut io = parked(&topology(), 0x2a);
        for (k, v) in [
            (ls::KEY_DISABLE_MASK, row[1]),
            ("RMDisableAcr", row[2]),
            ("acr130", row[3]),
        ] {
            io.inputs.insert(k.into(), format!("{v:x}"));
        }
        for (reg, values) in [
            (0x21434, vec![row[4]]),
            (0x10e5f8, vec![row[5]]),
            (0x21c04, vec![1 - row[7]]),
            (0x627100, vec![row[8], row[9]]),
        ] {
            io.reads.insert(reg, values);
        }
        let mut obj = objects();
        obj.prepared = row[0] != 0;
        obj.acr_384 = row[6] != 0;
        obj.pmu.byte_43c = row[10] != 0;
        obj.pmu.instance_first = row[11];
        obj.gpu_92b = row[13] != 0;
        let pol = policy::prepare(&mut io, obj, row[12] != 0).unwrap();
        let reads: Vec<_> = io
            .trace
            .iter()
            .filter_map(|s| s.strip_prefix("r:"))
            .map(|s| u32::from_str_radix(s.split_once(':').unwrap().0, 16).unwrap())
            .collect();
        assert_eq!(reads, &row[22..], "{line}");
        let call = !pol.acr.byte_37b && !pol.acr.byte_391;
        let status = if call {
            policy::Control::acr_prepare(&mut io, pol.display).unwrap()
        } else {
            NvStatus::OK
        };
        assert_eq!(
            &[
                pol.mask_before_init,
                pol.acr.byte_37b as u32,
                pol.display.byte_383 as u32,
                pol.display.byte_384 as u32,
                call as u32,
                status.0
            ],
            &row[14..20],
            "{line}"
        );
        if status == NvStatus::OK {
            let manager = init::replay(&mut io, &runtime, pol.init(obj)).unwrap();
            assert_eq!(
                (manager.mask, manager.registered()),
                (row[20], row[21] != 0),
                "{line}"
            );
        }
        count += 1;
    }
    assert_eq!(count, 176);
}

fn late(t: &Topology, word: u32) -> Model {
    let mut io = parked(t, word);
    io.inputs.insert("recover".into(), "1".into());
    io.checks = vec![0, TIMEOUT.0];
    io.reads.insert(NVDEC_BASE + CPUCTL, vec![0, 0, 0x10]);
    io
}

#[test]
fn late_halt_restores_only_the_cursor_without_upgrading_the_timeout() {
    let t = topology();
    for index in 0..4 {
        for after in [0x2a, 0x3a] {
            let mut io = late(&t, after);
            io.indexed.as_mut().unwrap().1 = index;
            let (result, state) = attempt(&mut io, &t, normal());
            assert_eq!(result.unwrap().completion.unwrap().status, TIMEOUT);
            assert!(state.recovery_attempted);
            assert_eq!(state.recovered_words, Some([LOW, HIGH, after]));
            assert_eq!(state.phase, Phase::Halted);
            assert_eq!(state.authentication, Evidence::Unknown);
            assert!(!state.transition_confirmed);
            assert_eq!(state.pending_cursor, None);
            assert_eq!(io.indexed.unwrap().1, index);
            let start = io.trace.iter().position(|e| e == "w:84100:2").unwrap();
            let writes: Vec<_> = io.trace[start + 1..]
                .iter()
                .filter(|e| e.starts_with("w:"))
                .cloned()
                .collect();
            assert_eq!(writes, vec![format!("w:100cd0:{index}")]);
        }
    }
}

#[test]
fn recovery_never_writes_to_an_unconfirmed_or_changed_engine() {
    let t = topology();
    for fault in 0..7 {
        let mut io = late(&t, 0x2a);
        let mut gate = vec![PMC_OFF; 10];
        gate.extend([PMC_ON; 7]);
        match fault {
            0 => {
                io.reads.insert(NVDEC_BASE + CPUCTL, vec![0]);
            }
            1 => {
                io.reads.insert(NVDEC_BASE + CPUCTL, vec![0, 0, 0x10, 0]);
            }
            2 => {
                io.reads.insert(NVDEC_BASE + DMACTL, vec![3, 1, 7]);
            }
            3 => {
                gate.push(PMC_OFF);
                io.reads.insert(PMC_ENABLE, gate);
            }
            4 => {
                io.inputs.insert("revoke".into(), "r:84100:10".into());
            }
            5 => {
                io.mode_after_halt = Some(0xbad00002);
            }
            _ => {
                io.inputs.insert("change_after".into(), "r:84100:10".into());
            }
        }
        let (_result, state) = attempt(&mut io, &t, normal());
        assert!(state.recovery_attempted, "fault {fault}");
        assert_eq!(state.recovered_words, None, "fault {fault}");
        assert_eq!(state.pending_cursor, Some(3));
        assert!(!state.transition_confirmed);
        let start = io.trace.iter().position(|e| e == "w:84100:2").unwrap();
        assert!(
            !io.trace[start + 1..].iter().any(|e| e.starts_with("w:")),
            "fault {fault}"
        );
    }
}

#[test]
fn every_failed_recovery_access_prevents_a_recovered_result() {
    let t = topology();
    let mut sample = late(&t, 0x2a);
    assert!(attempt(&mut sample, &t, normal())
        .1
        .recovered_words
        .is_some());
    let first = sample.trace.iter().rposition(|e| e == "tr").unwrap() + 1;
    for index in first..sample.trace.len() {
        let mut io = late(&t, 0x2a);
        io.fail_at = Some(index + 1);
        let (res, st) = attempt(&mut io, &t, normal());
        assert_eq!(res.unwrap().completion.unwrap().status, TIMEOUT);
        assert!(st.recovery_attempted && !st.transition_confirmed);
        assert!(st.recovered_words.is_none(), "{index}");
        assert!(io.trace[index + 1..].iter().all(|e| !e.starts_with("w:")));
    }
    std::println!("GP104 recovery failures: {}", sample.trace.len() - first);
}

#[test]
fn an_unstable_policy_or_unrelated_vpr_change_is_not_a_transition() {
    let t = topology();
    for fault in 0..5 {
        let mut io = parked(&t, 0x2a);
        match fault {
            0 => {
                io.reads.insert(ls::FUSE_BLOCK + ls::FUSE_WORD, vec![1, 3]);
            }
            1 => {
                io.reads.insert(REG_21644, vec![1, 0]);
            }
            2 => {
                io.reads.insert(gp104::VPR_FUSE, vec![0]);
            }
            3 => {
                io.mode_after_halt = Some(0x6a);
            }
            _ => {
                io.indexed.as_mut().unwrap().0[0] = 0x1fff_f000;
            }
        }
        let (res, st) = attempt(&mut io, &t, normal());
        assert!(res.is_err() && !st.transition_confirmed, "{fault}");
        if fault != 3 {
            assert!(!st.engine_touched());
        }
        assert!(!io.trace.iter().any(|e| e == "authentication"));
    }
}

fn with_shutdown(mut io: Model, itfen: u32) -> Model {
    io.reads.insert(NVDEC_BASE + ITFEN, vec![itfen]);
    io.inputs.insert("shutdown".into(), "1".into());
    io
}

// A start-store error precedes +220(after=1). Even if the write took
// effect, there has been no transfer of the simulated owner to LSFM.
fn before_handoff(t: &Topology) -> Model {
    let mut io = parked(t, 0x2a);
    io.inputs.insert("fail-start".into(), "1".into());
    io.inputs.insert("recover".into(), "1".into());
    io.reads.insert(NVDEC_BASE + CPUCTL, vec![0, 0x10]);
    io
}

#[test]
fn shutdown_respects_the_lsfm_handoff_in_both_gp104_disable_branches() {
    let t = topology();
    for managed in [true, false] {
        let setup = || {
            if managed {
                parked(&t, 0x2a)
            } else {
                before_handoff(&t)
            }
        };
        let mut baseline = setup();
        let _ = attempt(&mut baseline, &t, normal());
        for itfen in [0, 1, 2, 3, 4, 0x1234] {
            let mut io = with_shutdown(setup(), itfen);
            let (run, state) = attempt(&mut io, &t, normal());
            assert!(state.shutdown_attempted);
            assert_eq!(state.transition_confirmed, managed);
            assert!(!state.recovered_transition());
            assert_eq!(
                state.phase,
                if managed {
                    Phase::PmcRetained
                } else {
                    Phase::Returned
                }
            );
            if managed {
                assert!(run.unwrap().observed_clear());
            } else {
                assert!(run.is_err());
                assert_eq!(state.authentication, Evidence::Unknown);
            }
            assert!(io.trace.starts_with(&baseline.trace));
            let tail = &io.trace[baseline.trace.len()..];
            let actions = tail
                .iter()
                .filter(|v| !v.starts_with("r:"))
                .cloned()
                .collect::<Vec<_>>();
            let mut expected = Vec::new();
            if itfen & 2 != 0 {
                expected.push(format!("w:84048:{:x}", itfen & !2));
            }
            expected.extend(["t:1", "w:84014:ffffffff"].map(String::from));
            if !managed {
                expected.extend(["w:200:40002121", "t:2"].map(String::from));
                let off = tail.iter().position(|v| v == "w:200:40002121").unwrap();
                assert!(!tail[off..].iter().any(|e| e.starts_with("r:84")));
                assert!(
                    tail[off..]
                        .iter()
                        .filter(|e| *e == "r:200:40002121")
                        .count()
                        >= 3
                );
            }
            expected.extend(["gs:1", "gs:0"].map(String::from));
            assert_eq!(actions, expected);
        }
    }
}

#[test]
fn managed_stop_never_upgrades_a_timeout_or_authentication_failure() {
    let t = topology();
    for after in [0x2a, 0x3a] {
        for timeout in [true, false] {
            let model = if timeout {
                late(&t, after)
            } else {
                parked(&t, after)
            };
            let mut io = with_shutdown(model, 3);
            io.inputs.insert("auth".into(), "refused".into());
            let (run, state) = attempt(&mut io, &t, normal());
            if timeout {
                assert_eq!(run.unwrap().completion.unwrap().status, TIMEOUT);
                assert_eq!(state.authentication, Evidence::Unknown);
            } else {
                assert_eq!(run, Err(session::Error::Authentication(Evidence::Refused)));
            }
            assert!(!state.transition_confirmed);
            assert_eq!(state.phase, Phase::PmcRetained);
            assert!(!io.trace.iter().any(|e| e == "w:200:40002121"));
        }
    }
}

#[test]
fn no_release_after_uncertain_or_revoked_shutdown() {
    let t = topology();
    let setup = || with_shutdown(before_handoff(&t), 3);
    for failure in [
        "stuck",
        "drift",
        "w:84048:1",
        "w:84014:ffffffff",
        "w:200:40002121",
    ] {
        let mut io = setup();
        if failure.starts_with("w:") {
            io.inputs.insert("revoke".into(), failure.into());
        } else {
            io.inputs.insert(failure.into(), "1".into());
        }
        let (_, state) = attempt(&mut io, &t, normal());
        assert_ne!(state.phase, Phase::Returned);
        if state.lost {
            assert_ne!(failure, "drift");
        }
        if failure.starts_with("w:") {
            assert!(state.lost);
            assert_eq!(io.trace.last().unwrap(), failure);
        }
    }
    for managed in [false, true] {
        let fresh = || {
            if managed {
                parked(&t, 0x2a)
            } else {
                before_handoff(&t)
            }
        };
        let mut baseline = fresh();
        let _ = attempt(&mut baseline, &t, normal());
        let mut complete = with_shutdown(fresh(), 3);
        let state = attempt(&mut complete, &t, normal()).1;
        assert_eq!(
            state.phase,
            if managed {
                Phase::PmcRetained
            } else {
                Phase::Returned
            }
        );
        let mut count = 0;
        for (i, event) in complete.trace.iter().enumerate().skip(baseline.trace.len()) {
            if event.starts_with("r:") || event.starts_with("w:") {
                let mut io = with_shutdown(fresh(), 3);
                io.fail_at = Some(i + 1);
                let (_, state) = attempt(&mut io, &t, normal());
                assert!(
                    !matches!(state.phase, Phase::Returned | Phase::PmcRetained),
                    "{event} at {i}"
                );
                assert_eq!(io.trace.len(), i + 1, "{event}");
                count += 1;
            }
        }
        std::println!("NVDEC_SHUTDOWN_FAULTS managed={managed} count={count}");
        assert!(count > 50);
    }
}

fn with_unload(io: Model) -> Model {
    let mut io = with_shutdown(io, 3);
    io.inputs.insert("unload".into(), "gp104".into());
    io
}

// Keep the default synthetic "confirmed" reply armed. None of the
// diagnostic failure paths may ask the authentication provider.
fn diagnostic(t: &Topology) -> Model {
    let mut io = with_unload(parked(t, 0x3a));
    io.inputs.insert("recover".into(), "1".into());
    io.reads.insert(NVDEC_BASE + MAILBOX0, vec![0, u32::MAX]);
    io
}

#[test]
fn post_halt_reconciliation_preserves_the_failure_and_never_restarts() {
    use session::DiagnosticFailure::{Mailbox, Wait};
    let t = topology();
    for (ctl, start) in [(0x10, "w:84100:2"), (0x50, "w:84130:2")] {
        for index in 0..4 {
            let setup = || {
                let mut io = diagnostic(&t);
                io.indexed.as_mut().unwrap().1 = index;
                io.reads.insert(NVDEC_BASE + CPUCTL, vec![ctl, 0, 0x10]);
                io
            };
            let mut reference = setup();
            reference.inputs.remove("recover");
            let (_, blocked) = attempt(&mut reference, &t, normal());
            assert_eq!(blocked.phase, Phase::Halted);
            assert!(!reference.trace.iter().any(|e| e == "unload"));
            let mailbox = reference
                .trace
                .iter()
                .rposition(|e| e == "r:84040:ffffffff")
                .unwrap();
            for failure in [
                Mailbox(NvStatus::INVALID_ARGUMENT),
                Mailbox(NvStatus::INVALID_LOCK_STATE),
                Wait(NvStatus(0x11)),
            ] {
                let mut io = setup();
                match failure {
                    Mailbox(NvStatus::INVALID_ARGUMENT) => io.fail_at = Some(mailbox + 1),
                    Mailbox(_) => (),
                    Wait(status) => io.checks = vec![0, status.0],
                }
                let (run, state) = attempt(&mut io, &t, normal());
                match failure {
                    Mailbox(status) => assert_eq!(
                        run,
                        Err(session::Error::Scrub(gp104::ReplayError::Driver(
                            Error::Provider(status)
                        )))
                    ),
                    Wait(_) => assert_eq!(run, Err(session::Error::Readback)),
                }
                assert_eq!(state.diagnostic_failure, Some(failure));
                assert_eq!(state.phase, Phase::Returned);
                assert_eq!(state.authentication, Evidence::Unknown);
                assert_eq!(state.recovered_words, Some([LOW, HIGH, 0x3a]));
                assert!(state.recovery_attempted && state.shutdown_attempted);
                assert!(!state.transition_confirmed && !state.lost);
                assert_eq!(state.pending_cursor, None);
                assert_eq!(state.cursor_error, None);
                assert_eq!(io.indexed.unwrap().1, index);
                assert!(!io.trace.iter().any(|e| e == "authentication"));
                assert_eq!(
                    io.trace
                        .iter()
                        .filter(|e| matches!(e.as_str(), "w:84100:2" | "w:84130:2"))
                        .count(),
                    1
                );
                assert!(io.trace.iter().any(|e| e == start));
                let exit = io.trace.iter().rposition(|e| e == "tr").unwrap();
                let tail = &io.trace[exit + 1..];
                let writes = tail
                    .iter()
                    .filter(|e| e.starts_with("w:"))
                    .cloned()
                    .collect::<Vec<_>>();
                assert_eq!(
                    writes,
                    [
                        format!("w:100cd0:{index}"),
                        "w:84048:1".into(),
                        "w:84014:ffffffff".into(),
                        "w:200:40002121".into()
                    ]
                );
                let off = tail.iter().position(|e| e == "w:200:40002121").unwrap();
                assert!(!tail[off + 1..].iter().any(|e| e.starts_with("r:84")));
            }
        }
    }
}

#[test]
fn post_halt_recovery_requires_all_samples_and_the_same_owners() {
    use policy::Domain::*;
    let t = topology();
    let mut reference = diagnostic(&t);
    assert_eq!(
        attempt(&mut reference, &t, normal()).1.phase,
        Phase::Returned
    );
    let pos = |text: &str| reference.trace.iter().rposition(|e| e == text).unwrap();
    let diag = pos("r:84040:ffffffff");
    let unload = pos("unload");
    for at in pos("tr")..unload {
        let mut io = diagnostic(&t);
        io.fail_at = Some(at + 1);
        let (run, state) = attempt(&mut io, &t, normal());
        assert!(run.is_err() && !state.transition_confirmed);
        assert_eq!(state.recovered_words, None, "{at}");
        assert!(!io
            .trace
            .iter()
            .any(|e| e == "unload" || e == "authentication"));
        assert!(!io.trace[at + 1..].iter().any(|e| e.starts_with("w:")));
    }
    let vpr = reference.trace[..diag]
        .iter()
        .rposition(|e| e == "r:100cd0:1d3000")
        .unwrap();
    // Neither a transient change before MAILBOX0 nor a faulty selector
    // read may be repaired by later matching cycles.
    for sample in [None, Some(LOW ^ 0x1000)] {
        let mut io = diagnostic(&t);
        if let Some(word) = sample {
            io.sample_at = Some((vpr + 1, word));
        } else {
            io.fail_at = Some(vpr + 1);
        }
        let (_, state) = attempt(&mut io, &t, normal());
        assert!(!state.recovery_attempted && !state.transition_confirmed);
        assert_eq!(state.phase, Phase::Halted);
        assert!(!io.trace.iter().any(|e| e == "unload"));
    }
    for domain in [Pci, Fifo, Power, Memory, Lsfm, Acr] {
        for at in ["r:84040:ffffffff", "w:100cd0:3", "unload", "w:200:40002121"] {
            let mut io = diagnostic(&t);
            io.inputs.insert("revoke".into(), at.into());
            io.revoke_domain = Some(domain);
            let (_, state) = attempt(&mut io, &t, normal());
            assert!(state.lost && !state.transition_confirmed);
            assert_ne!(state.phase, Phase::Returned);
            let cut = io.trace.iter().position(|e| e == at).unwrap();
            assert!(io.trace[cut + 1..].iter().all(|e| e == "tr"));
        }
    }
}

#[test]
fn post_halt_unload_requires_the_original_pmc_and_entire_parked_fifo() {
    let t = topology();
    for bad in [
        PMC_ON,
        PMC_OFF ^ 1,
        PMC_OFF ^ (1 << 30),
        u32::MAX,
        0xbad00001,
    ] {
        let mut io = diagnostic(&t);
        io.pmc_after_disable = Some(bad);
        let (_, state) = attempt(&mut io, &t, normal());
        assert!(state.lost && !state.transition_confirmed);
        assert_eq!(state.phase, Phase::DisablePending);
        assert_eq!(io.trace.last().unwrap(), &format!("r:200:{bad:x}"));
    }
    for (reg, bad) in [
        (0x22700, t.device_words[0] | (15 << 9)), // another engine now shares the NVDEC reset
        (0x22700, t.device_words[0] ^ (1 << 15)), // stable change to a foreign interrupt
        (0x2390, 3),
        (0x3080, 1 << 15),
        (0x2640, 1 << 31),
    ] {
        for before in [true, false] {
            let mut io = diagnostic(&t);
            let good = io.reads[&reg][0];
            let mut replies = vec![good; if before { 2 } else { 4 }];
            replies.push(bad);
            io.reads.insert(reg, replies);
            let (_, state) = attempt(&mut io, &t, normal());
            assert!(state.lost && !state.transition_confirmed, "{reg:x}");
            assert_ne!(state.phase, Phase::Returned);
            assert_eq!(io.trace.iter().any(|e| e == "w:200:40002121"), !before);
        }
    }
    let mut io = diagnostic(&t);
    io.reads
        .insert(0x22700, vec![t.device_words[0] | (15 << 9)]);
    let (_, state) = attempt(&mut io, &t, normal());
    assert!(!state.engine_touched());
}

#[test]
fn gp104_owner_unload_returns_pmc_separately_from_the_run_result() {
    let t = topology();
    for after in [0x2a, 0x3a] {
        for scenario in ["normal", "late", "refused"] {
            let model = if scenario == "late" {
                late(&t, after)
            } else {
                parked(&t, after)
            };
            let mut io = with_unload(model);
            if scenario == "refused" {
                io.inputs.insert("auth".into(), "refused".into());
            }
            let (run, state) = attempt(&mut io, &t, normal());
            assert_eq!(state.phase, Phase::Returned);
            assert_eq!(
                state.recovered_transition(),
                scenario == "normal" && after == 0x2a
            );
            assert_eq!(
                state.transition_confirmed,
                scenario == "normal" && after == 0x2a
            );
            match scenario {
                "late" => assert_eq!(run.unwrap().completion.unwrap().status, TIMEOUT),
                "refused" => {
                    assert_eq!(run, Err(session::Error::Authentication(Evidence::Refused)))
                }
                _ => assert_eq!(run.unwrap().observed_clear(), after == 0x2a),
            }
            let pos = io.trace.iter().position(|v| v == "unload").unwrap();
            let events = io.trace[pos..]
                .iter()
                .filter(|v| !v.starts_with("r:"))
                .map(String::as_str)
                .collect::<Vec<_>>();
            assert_eq!(
                events,
                [
                    "unload",
                    "w:84048:1",
                    "t:1",
                    "w:84014:ffffffff",
                    "w:200:40002121",
                    "t:2",
                    "gs:1",
                    "gs:0"
                ]
            );
            assert_eq!(io.indexed.unwrap(), ([LOW, HIGH, after, 3], 3));
        }
    }
}

#[test]
fn unload_refuses_missing_state_and_incomplete_recovery() {
    let t = topology();
    let setup = || with_unload(parked(&t, 0x2a));
    for fault in [
        "missing", "5d8", "581", "650", "584", "3a4", "511", "600", "revoke",
    ] {
        let mut io = setup();
        if fault == "revoke" {
            io.inputs.insert("revoke".into(), "unload".into());
        } else {
            io.inputs.insert("unload".into(), fault.into());
        }
        let (_, state) = attempt(&mut io, &t, normal());
        assert_eq!(state.phase, Phase::Halted);
        assert!(state.shutdown_attempted);
        assert_eq!(io.trace.last().unwrap(), "unload");
    }
    let mut timeout = with_unload(late(&t, 0x2a));
    timeout.reads.insert(NVDEC_BASE + CPUCTL, vec![0]);
    assert_eq!(
        attempt(&mut timeout, &t, normal()).1.phase,
        Phase::StartPending
    );
    assert!(!timeout.trace.iter().any(|e| e == "unload"));
    let mut good = setup();
    assert_eq!(attempt(&mut good, &t, normal()).1.phase, Phase::Returned);
    let at = good.trace.iter().position(|v| v == "unload").unwrap();
    let mut count = 0;
    for (i, event) in good.trace.iter().enumerate().skip(at) {
        if event.starts_with("r:") || event.starts_with("w:") {
            let mut io = setup();
            io.fail_at = Some(i + 1);
            let (_, state) = attempt(&mut io, &t, normal());
            assert_ne!(state.phase, Phase::Returned);
            assert_eq!(io.trace.len(), i + 1);
            count += 1;
        }
    }
    std::println!("NVDEC_UNLOAD_FAULTS={count}");
    assert!(count > 100);
}
