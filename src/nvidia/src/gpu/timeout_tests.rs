extern crate std;
use super::*;
use std::{vec, vec::Vec};
struct Services {
    now: u64,
    gpu_now: u64,
    thread: NvStatus,
    journal_line: u32,
    states: [GpuState; 2],
    calls: Vec<&'static str>,
    unavailable: Option<&'static str>,
}
impl Services {
    fn new(thread: NvStatus) -> Self {
        Self {
            now: 1000,
            gpu_now: 1000,
            thread,
            journal_line: 0x2a3,
            states: [GpuState {
                attached_915: true,
                reset_917: false,
                reset_918: 0,
                reset_926: false,
                emulation_90e: false,
                timer_present: true,
            }; 2],
            calls: Vec::new(),
            unavailable: None,
        }
    }
    fn call(&mut self, name: &'static str) -> Result<(), NvStatus> {
        self.calls.push(name);
        if self.unavailable == Some(name) {
            Err(NvStatus::NOT_SUPPORTED)
        } else {
            Ok(())
        }
    }
}
impl Io for Services {
    fn monotonic_ns(&mut self) -> Result<u64, NvStatus> {
        self.call("cpu_time")?;
        Ok(self.now)
    }
    fn tick_resolution_ns(&mut self) -> Result<u64, NvStatus> {
        self.call("tick")?;
        Ok(100)
    }
    fn gpu_state(&mut self, gpu: GpuId) -> Result<GpuState, NvStatus> {
        self.call("state")?;
        Ok(self.states[(gpu.0 - 1) as usize])
    }
    fn timer_candidates(&mut self, gpu: GpuId) -> Result<TimerCandidates, NvStatus> {
        self.call("candidates")?;
        Ok(TimerCandidates {
            own: gpu,
            parent: GpuId(2),
            parent_full_power: true,
            parent_resuming: false,
            parent_reset_917: self.states[1].reset_917,
        })
    }
    fn gpu_time_ns(&mut self, _: GpuId) -> Result<u64, NvStatus> {
        self.call("gpu_time")?;
        Ok(self.gpu_now)
    }
    fn gpu_delay_ns(&mut self, _: GpuId, ns: u64) -> Result<(), NvStatus> {
        assert_eq!(ns, 5000);
        self.call("gpu_delay")
    }
    fn os_delay_us(&mut self, us: u32) -> Result<(), NvStatus> {
        assert_eq!(us, 100);
        self.call("os_delay")
    }
    fn yield_cpu(&mut self, _: Option<GpuId>, _: bool) -> Result<(), NvStatus> {
        self.call("yield")
    }
    fn thread_timeout(&mut self, _: Option<GpuId>) -> Result<NvStatus, NvStatus> {
        self.call("thread")?;
        Ok(self.thread)
    }
    fn journal_timeout(&mut self, _: Option<GpuId>, line: u32) -> Result<(), NvStatus> {
        assert_eq!(line, self.journal_line);
        self.call("journal")
    }
    fn log_gpu_deadline(&mut self, _: u64, _: u64) -> Result<(), NvStatus> {
        self.call("gpu_log")
    }
}
fn data() -> Data {
    Data {
        default_us: 17,
        default_flags: OS_TIMER,
        gpu: Some(GpuId(1)),
    }
}
type Vector = (u32, u32, u32, u64, u32, u32, u32, u64, u32);
#[test]
fn original_c_policy_vectors() {
    let cases: &[Vector] = &include!("../../../../tests/oracles/timeout-vectors.rs");
    assert_eq!(cases.len(), 2304);
    for &(us, flags, thread, start, start_flags, gpu, status, after, after_flags) in cases {
        let mut io = Services::new(NvStatus(thread));
        let mut t = Token::start(&mut io, &data(), us, flags).unwrap();
        assert_eq!(
            (
                t.remaining_or_deadline(),
                t.flags(),
                t.timer_gpu().map_or(0, |g| g.0)
            ),
            (start, start_flags, gpu),
            "us={us} flags={flags:#x}"
        );
        io.now = 2000;
        io.gpu_now = 2000;
        assert_eq!(
            t.check(&mut io, &data(), 0x2a3),
            Ok(NvStatus(status)),
            "us={us} flags={flags:#x} thread={thread:#x}"
        );
        assert_eq!((t.remaining_or_deadline(), t.flags()), (after, after_flags));
    }
}
// Original _nv059509rm and _nv059505rm run separately at each line
// observed by --pmu-cycle and --pmu-resident. Synthetic OS services.
#[test]
fn gp104_pmu_default_deadlines_match_binary() {
    use crate::gpu::wpr_blob::tests::sha256;
    use std::{fmt::Write, string::String};

    let mut cycle = String::new();
    let mut resident = String::new();
    for line in [0x56, 0x5b, 0x72, 0xc4, 0x101, 0x16b] {
        let mut vectors = String::new();
        for thread in [0, 0x40, 0x65] {
            for sample in [18099, 18100, 18101] {
                let mut io = Services::new(NvStatus(thread));
                io.journal_line = line;
                let mut token = Token::start(&mut io, &data(), 0, 0).unwrap();
                let deadline = token.remaining_or_deadline();
                let flags = token.flags();
                io.now = sample;
                let status = token.check(&mut io, &data(), line).unwrap().0;
                assert_eq!(token.remaining_or_deadline(), deadline);
                // The original reads the GPU state directly, outside the services.
                io.calls.retain(|call| *call != "state");
                writeln!(
                    vectors,
                    "{line} {thread} {sample} {deadline} {flags} {status} {} {}",
                    token.flags(),
                    io.calls.join(",")
                )
                .unwrap();
            }
        }
        if line != 0x72 {
            cycle.push_str(&vectors);
        }
        if matches!(line, 0x56 | 0x72 | 0x16b) {
            resident.push_str(&vectors);
        }
    }
    assert_eq!(
        sha256(resident.as_bytes()),
        "2fbb2cd98a1c6f3040465dc4f6590a709b4b1e0c2168ad31bf499a318548d9b4"
    );
    assert_eq!(
        sha256(cycle.as_bytes()),
        "5377bbeba4ce6275835c4a8061d9faae0db2ed2b572598ce2cf412113217ea71"
    );
}

#[test]
fn unavailable_thread_service_never_becomes_executed_fallback() {
    let mut io = Services::new(INVALID_STATE);
    let mut t = Token::start(&mut io, &data(), 0, 0).unwrap();
    io.now = 99_000;
    io.calls.clear();
    io.unavailable = Some("thread");
    assert_eq!(
        t.check(&mut io, &data(), 0x2a3),
        Err(NvStatus::NOT_SUPPORTED)
    );
    assert_eq!(t.flags() & (LOCAL_EXPIRED | THREAD_EXPIRED), 0);
    assert_eq!(io.calls, vec!["state", "yield", "thread"]);
    io.calls.clear();
    io.unavailable = None;
    assert_eq!(t.check(&mut io, &data(), 0x2a3), Ok(EXPIRED));
    assert_eq!(
        io.calls,
        vec!["state", "yield", "thread", "cpu_time", "journal"]
    );
    assert_ne!(t.flags() & LOCAL_EXPIRED, 0);
}
#[test]
fn reset_early_exit_has_no_timeout_publication_or_services() {
    for field in 0..3 {
        let mut io = Services::new(NvStatus::OK);
        let mut t = Token::start(&mut io, &data(), 1, OS_TIMER).unwrap();
        match field {
            0 => io.states[0].reset_917 = true,
            1 => io.states[0].reset_918 = 0x100,
            _ => io.states[0].reset_926 = true,
        }
        io.calls.clear();
        assert_eq!(t.check(&mut io, &data(), 0x2a3), Ok(EXPIRED));
        assert_eq!(io.calls, vec!["state"]);
        assert_eq!(t.flags() & (LOCAL_EXPIRED | THREAD_EXPIRED), 0);
    }
}
#[test]
fn shared_thread_deadline_is_not_restarted_or_replaced_by_local_expiry() {
    let mut io = Services::new(NvStatus::OK);
    let mut t = Token::start(&mut io, &data(), 0, 0).unwrap();
    let start = t.remaining_or_deadline();
    io.now = u64::MAX;
    for _ in 0..3 {
        io.calls.clear();
        assert_eq!(t.check(&mut io, &data(), 0x2a3), Ok(NvStatus::OK));
        assert_eq!(t.remaining_or_deadline(), start);
        assert!(!io.calls.contains(&"cpu_time"));
    }
}
#[test]
fn parent_timer_low_reset_byte_and_attachment_checks_are_distinct() {
    let mut io = Services::new(NvStatus::OK);
    let mut t = Token::start(&mut io, &data(), 1, GPU_TIMER | BYPASS_THREAD_STATE).unwrap();
    assert_eq!(t.timer_gpu(), Some(GpuId(2)));
    io.states[1].reset_918 = 0x100;
    assert_eq!(t.check(&mut io, &data(), 0x2a3), Ok(NvStatus::OK));
    io.states[1].reset_918 = 1;
    assert_eq!(t.check(&mut io, &data(), 0x2a3), Ok(EXPIRED));
    io.states[1].reset_918 = 0;
    io.states[1].attached_915 = false;
    assert_eq!(t.check(&mut io, &data(), 0x2a3), Ok(EXPIRED));
}
#[test]
fn timer_parent_selection_and_wrapping_deadline() {
    let mut c = TimerCandidates {
        own: GpuId(1),
        parent: GpuId(2),
        parent_full_power: false,
        parent_resuming: false,
        parent_reset_917: false,
    };
    assert_eq!(c.selected(), GpuId(1));
    c.parent_resuming = true;
    assert_eq!(c.selected(), GpuId(2));
    c.parent_reset_917 = true;
    assert_eq!(c.selected(), GpuId(1));
    let mut io = Services::new(NvStatus::OK);
    io.now = u64::MAX - 999;
    let t = Token::start(&mut io, &data(), 1, OS_TIMER).unwrap();
    assert_eq!(t.remaining_or_deadline(), 100);
    assert_eq!(io.calls, vec!["tick", "cpu_time"]);
}
#[test]
fn bif_session_failed_restart_cannot_reuse_previous_token() {
    let mut io = Services::new(NvStatus::OK);
    let mut session = Session::new(data(), NonZeroU32::new(1024).unwrap());
    assert_eq!(session.check(&mut io, 0x2a3), Err(INVALID_STATE));
    assert_eq!(session.begin(&mut io), Ok(NonZeroU32::new(1024).unwrap()));
    assert_eq!(session.check(&mut io, 0x2a3), Ok(NvStatus::OK));
    io.unavailable = Some("tick");
    assert_eq!(session.begin(&mut io), Err(NvStatus::NOT_SUPPORTED));
    io.unavailable = None;
    assert_eq!(session.check(&mut io, 0x2a3), Err(INVALID_STATE));
}
#[test]
fn explicit_clock_stop_interval_and_flags_keep_thread_fallback_policy() {
    let mut io = Services::new(INVALID_STATE);
    let mut session = Session::new(data(), NonZeroU32::new(64).unwrap());
    assert_eq!(
        session.begin_with(&mut io, 20, 0x82),
        Ok(NonZeroU32::new(64).unwrap())
    );
    assert!(!io.calls.contains(&"tick"));
    for _ in 0..3 {
        assert_eq!(session.check(&mut io, 0x2a3), Ok(NvStatus::OK));
    }
    assert_eq!(session.check(&mut io, 0x2a3), Ok(EXPIRED));
    assert_eq!(io.calls.iter().filter(|&&s| s == "gpu_delay").count(), 4);
    assert_eq!(io.calls.iter().filter(|&&s| s == "journal").count(), 1);
}
