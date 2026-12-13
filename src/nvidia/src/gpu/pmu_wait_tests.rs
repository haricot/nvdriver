use super::*;
use core::cell::RefCell;

extern crate std;
use std::{format, string::String, vec::Vec};

#[derive(Default)]
struct Trace {
    events: Vec<String>,
    serviced: u32,
    clocks: u64,
}

struct ServicesFixture<'a> {
    trace: &'a RefCell<Trace>,
    initialized: bool,
    faulted: bool,
    ready_on: u32,
    admit_unbounded: bool,
}

impl Services for ServicesFixture<'_> {
    fn lifecycle(&mut self) -> Result<Option<Lifecycle>, NvStatus> {
        self.trace.borrow_mut().events.push("ready".into());
        let updated = self.trace.borrow().serviced == self.ready_on && self.ready_on != 0;
        Ok(Some(Lifecycle {
            falcon_initialized: self.initialized || updated,
            command_provider_faulted: self.faulted && !updated,
        }))
    }

    fn emulation_wait_allowed(&mut self) -> Result<bool, NvStatus> {
        Ok(self.admit_unbounded)
    }

    fn service_interrupts(&mut self, sources: &[u8; 4]) -> Result<(), NvStatus> {
        assert_eq!(*sources, [0xe, 2, 1, 7]);
        let mut trace = self.trace.borrow_mut();
        assert!(trace.serviced < 64, "unexpected unbounded fixture wait");
        trace.events.push("service".into());
        trace.serviced += 1;
        Ok(())
    }

    fn report_poll_expiry(&mut self, elapsed_ns: Option<u64>) {
        if let Some(elapsed) = elapsed_ns {
            self.trace
                .borrow_mut()
                .events
                .push(format!("log:{elapsed:x}"));
        }
    }

    fn report_wait_expiry(&mut self, elapsed_ns: u64) {
        self.trace
            .borrow_mut()
            .events
            .push(format!("log:{elapsed_ns:x}"));
    }
}

struct Clock<'a> {
    trace: &'a RefCell<Trace>,
    expires_on: u32,
    beginning: bool,
    source_line: u32,
}

impl timeout::Io for Clock<'_> {
    fn monotonic_ns(&mut self) -> Result<u64, NvStatus> {
        if self.beginning {
            self.beginning = false;
            return Ok(0); // Internal OS clock read inside the real timeoutSet.
        }
        let mut trace = self.trace.borrow_mut();
        trace.clocks += 1;
        trace.events.push("clock".into());
        Ok(trace.clocks * 100)
    }

    fn tick_resolution_ns(&mut self) -> Result<u64, NvStatus> {
        self.trace.borrow_mut().events.push("begin".into());
        self.beginning = true;
        Ok(1_000)
    }

    fn gpu_state(&mut self, _: timeout::GpuId) -> Result<timeout::GpuState, NvStatus> {
        panic!("fixture selects the OS timer");
    }

    fn timer_candidates(
        &mut self,
        _: timeout::GpuId,
    ) -> Result<timeout::TimerCandidates, NvStatus> {
        panic!("fixture selects the OS timer");
    }

    fn gpu_time_ns(&mut self, _: timeout::GpuId) -> Result<u64, NvStatus> {
        panic!("fixture selects the OS timer");
    }

    fn gpu_delay_ns(&mut self, _: timeout::GpuId, _: u64) -> Result<(), NvStatus> {
        panic!("fixture selects the OS timer");
    }

    fn os_delay_us(&mut self, _: u32) -> Result<(), NvStatus> {
        panic!("fixture selects the OS timer");
    }

    fn yield_cpu(&mut self, _: Option<timeout::GpuId>, _: bool) -> Result<(), NvStatus> {
        panic!("fixture suppresses timeoutSet's internal yield");
    }

    fn thread_timeout(&mut self, _: Option<timeout::GpuId>) -> Result<NvStatus, NvStatus> {
        let mut trace = self.trace.borrow_mut();
        trace.events.push("check".into());
        Ok(if trace.serviced == self.expires_on {
            timeout::EXPIRED
        } else {
            NvStatus::OK
        })
    }

    fn journal_timeout(&mut self, _: Option<timeout::GpuId>, line: u32) -> Result<(), NvStatus> {
        assert_eq!(line, self.source_line);
        Ok(())
    }

    fn log_gpu_deadline(&mut self, _: u64, _: u64) -> Result<(), NvStatus> {
        panic!("fixture selects the OS timer");
    }
}

#[test]
#[ignore = "requires the original legacy PMU readiness wait transcript"]
fn compare_original_pmu_wait() {
    let path = std::env::var_os("NV_RS_PMU_WAIT_ORACLE").unwrap();
    let data = std::fs::read_to_string(path).unwrap();
    compare_wait_rows(&data, 48);
}

#[test]
#[ignore = "requires --lifecycle-vectors from GP104 resident Load"]
fn gp104_resident_wait_matches_original() {
    let data = crate::gpu::gp104_pmu::tests::rows(
        "wait ",
        "f47641a381cd6162329089035b6c05a13029b18ef70d66a062a4061b7d59c671",
    );
    assert!(data.starts_with("1 0 0 0 0 2 65;"));
    compare_wait_rows(&data, 49);
}

fn compare_wait_rows(data: &str, expected_rows: usize) {
    let mut count = 0;
    for row in data.lines() {
        let (input, expected) = row.split_once(';').unwrap();
        let fields: Vec<_> = input
            .split_whitespace()
            .map(|word| u32::from_str_radix(word, 16).unwrap())
            .collect();
        let [finite, admission, initialized, faulted, ready_on, expires_on, status] =
            fields.as_slice()
        else {
            panic!("invalid PMU wait line");
        };
        let trace = RefCell::new(Trace::default());
        let mut services = ServicesFixture {
            trace: &trace,
            initialized: *initialized != 0,
            faulted: *faulted != 0,
            ready_on: *ready_on,
            admit_unbounded: *admission != 0,
        };
        let mut clock = Clock {
            trace: &trace,
            expires_on: *expires_on,
            beginning: false,
            source_line: TIMEOUT_LINE,
        };
        let result = wait(
            &mut services,
            &mut clock,
            &timeout::Data {
                gpu: None,
                default_us: 100,
                default_flags: timeout::OS_TIMER | timeout::BYPASS_CPU_YIELD,
            },
            if *finite != 0 {
                Mode::Deadline
            } else {
                Mode::Emulation
            },
        );
        assert_eq!(result.map(|done| done.status().0), Ok(*status), "{row}");
        assert_eq!(trace.borrow().events.join(" "), expected, "{row}");
        count += 1;
    }
    assert_eq!(count, expected_rows);
}

#[test]
#[ignore = "requires the original GV100 PMU command wait transcript"]
fn compare_original_pmu_command_wait() {
    let path = std::env::var_os("NV_RS_PMU_COMMAND_WAIT_ORACLE").unwrap();
    let data = std::fs::read_to_string(path).unwrap();
    for row in data.lines() {
        let (inputs, expected) = row.split_once(';').unwrap();
        let mut fields = inputs
            .split_whitespace()
            .map(|word| u32::from_str_radix(word, 16).unwrap());
        let source_line = fields.next().unwrap();
        let ready_on = fields.next().unwrap();
        let expires_on = fields.next().unwrap();
        let status = NvStatus(fields.next().unwrap());
        let trace = RefCell::new(Trace::default());
        let mut services = ServicesFixture {
            trace: &trace,
            initialized: false,
            faulted: false,
            ready_on,
            admit_unbounded: false,
        };
        let mut clock = Clock {
            trace: &trace,
            expires_on,
            beginning: false,
            source_line,
        };
        let data = timeout::Data {
            gpu: None,
            default_us: 100,
            default_flags: timeout::OS_TIMER | timeout::BYPASS_CPU_YIELD,
        };
        let mut deadline = timeout::Token::start(&mut clock, &data, 0, 0).unwrap();
        trace.borrow_mut().events.clear();
        let result = command(
            &mut services,
            &mut clock,
            &data,
            &mut deadline,
            source_line,
            |_| {
                let mut trace = trace.borrow_mut();
                trace.events.push("predicate".into());
                Ok((trace.serviced >= ready_on).then_some(()))
            },
        );
        assert_eq!(
            result,
            if status == NvStatus::OK {
                Ok(())
            } else {
                Err(pmu_sequence::Error::DeadlineExpired)
            }
        );
        assert_eq!(trace.borrow().events.join(" "), expected, "{row}");
    }
    assert_eq!(data.lines().count(), 18);
}
