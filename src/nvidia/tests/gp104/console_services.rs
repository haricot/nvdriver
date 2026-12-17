//! Run the Linux transaction with the same fake PCI lease as the secure
//! loader. One ordered trace includes MMIO, clock methods and dispatch.
use super::{
    gp104_residency::console::{Bios, Services, Session},
    gp104_residency::supervisor::{Call, Handler, Profile},
    posted_gp104, CaptureId, Loader,
};
use nv_rs_abi::NvStatus;
use nv_rs_core::gpu::gp10x_secure_transport::residency::display::{Failure, Outcome, Supervisor};
use nv_rs_core::gpu::timer::{self, delay};
use std::cell::{Cell, RefCell};

type Event = (&'static str, u32, u32);
thread_local! {
    static TRACE: RefCell<Option<Vec<Event>>> = const { RefCell::new(None) };
}
pub(super) fn log(op: &'static str, x: u32, y: u32) {
    TRACE.with_borrow_mut(|out| {
        if let Some(trace) = out {
            trace.push((op, x, y));
        }
    });
}

struct Owner<'a> {
    id: &'a Cell<CaptureId>,
    control: &'a Control,
    cases: [u32; 7],
    fault: &'static str,
}

impl Services for Owner<'_> {
    fn capture(&self) -> CaptureId {
        self.id.get()
    }
    fn switch(&mut self, code: u32, arg: u32) -> Result<(), NvStatus> {
        log("event", code, arg);
        self.check("switch")
    }
    fn entries(&self) -> Result<Option<u8>, NvStatus> {
        Ok((self.cases[0] != 0).then_some(1))
    }
    fn entry_key(&mut self, index: u8) -> Result<u8, NvStatus> {
        log("index", index.into(), 0);
        self.check("index")?;
        Ok(if self.cases[1] != 0 { 7 } else { 1 })
    }
    fn veto(&mut self, index: u8) -> Result<bool, NvStatus> {
        log("veto", index.into(), 0);
        self.check("veto")?;
        Ok(self.cases[2] != 0)
    }
    fn enabled(&mut self, index: u8) -> Result<bool, NvStatus> {
        log("enabled", index.into(), 0);
        self.check("enabled")?;
        Ok(self.cases[3] != 0)
    }
    fn query(&mut self, key: u32, attr: u32) -> Result<Option<u32>, NvStatus> {
        log("query", key, attr);
        self.check("query")?;
        Ok((self.cases[4] == 0).then_some(self.cases[6]))
    }
    fn minimum(&self) -> u32 {
        self.cases[5]
    }
    fn apply(&mut self, v: u32) -> Result<(), NvStatus> {
        log("apply", v, 0);
        self.check("apply")
    }
    fn send(&mut self, key: u32, d: &[u32; 66]) -> Result<(), NvStatus> {
        for word in d {
            log("word", key, *word);
        }
        self.check("send")
    }
    fn finish(&mut self, arg: u32) -> Result<(), NvStatus> {
        log("finish", arg, 0);
        self.check("finish")
    }
    fn record_scratch(&mut self, status: NvStatus, blocked: bool) {
        log("scratch", status.0, u32::from(blocked));
    }
    fn timer_state(&self) -> Result<delay::GpuState, NvStatus> {
        Ok(delay::GpuState {
            attached_915: self.fault != "detach",
            reset_917: self.fault == "reset",
            reset_918: 0,
            reset_926: false,
            trace_4de0: false,
            simulation_4de2: false,
        })
    }
    fn poll_limit(&self) -> std::num::NonZeroU32 {
        4.try_into().unwrap()
    }
    fn diagnostic(&mut self, _: delay::Diagnostic) {
        panic!("unexpected timer trace")
    }
    fn post_and_verify(
        &mut self,
        io: &mut crate::gpu::GpuRegisters,
        connection: Option<crate::gp104_residency::channel::instance::Connection>,
    ) -> Result<(), NvStatus> {
        // Only this fixture simulates the platform restoring its own state.
        if self.fault == "platform" {
            let Some(crate::gp104_residency::channel::instance::Connection::Installed {
                previous,
                active,
            }) = connection
            else {
                return Err(NvStatus::INVALID_ARGUMENT);
            };
            assert_eq!(io.registers[&0x610010], active);
            log("platform", active, previous);
            io.registers.insert(0x610010, previous);
        }
        self.check("panel")
    }
}
impl Owner<'_> {
    fn check(&self, op: &str) -> Result<(), NvStatus> {
        if self.fault == op {
            Err(NvStatus::STATE_IN_USE)
        } else {
            Ok(())
        }
    }
}
fn loader() -> Loader {
    Loader {
        calls: 0,
        fail_at: None,
        corrupt_method: false,
        malformed: None,
    }
}
fn done() -> Supervisor {
    Supervisor {
        event_two_completed: true,
        ..Supervisor::default()
    }
}

#[test]
fn same_owner_required_across_delivery_and_all_service_failures_are_terminal() {
    for fault in [
        "switch", "index", "veto", "enabled", "query", "apply", "send", "finish", "panel", "",
    ] {
        let mut loader = loader();
        let f = posted_gp104(&mut loader);
        let id = Cell::new(f.owner.id);
        let status = Cell::new(Supervisor::default());
        let services = Owner {
            id: &id,
            control: &Control::default(),
            cases: [1, 1, 0, 1, 0, 0, 7],
            fault,
        };
        let bios = Bios {
            restore_bit: false,
            record_bit: true,
            blocked: false,
            option: true,
            selector: 0,
        };
        let mut guard = f.guard;
        guard.io.registers.insert(0x619e04, 1);
        let lease = guard.gpu;
        let mut txn =
            unsafe { Session::capture(&lease, &mut guard, id.get(), bios, services) }.unwrap();
        assert_eq!(
            unsafe { txn.resume_leaf(&mut guard, status.get()) },
            Err(Failure::Sequence)
        );
        let other = CaptureId {
            generation: 2.try_into().unwrap(),
            ..id.get()
        };
        id.set(other);
        let original = guard.io.clone();
        assert_eq!(
            unsafe { txn.finish_save_leaf(&mut guard) },
            Err(Failure::Foreign)
        );
        assert_eq!(guard.io, original);
        id.set(f.owner.id);
        let failed = Err(Failure::Io(NvStatus::STATE_IN_USE));
        let finish = unsafe { txn.finish_save_leaf(&mut guard) };
        if fault == "switch" {
            assert_eq!(finish, Err(Failure::Io(NvStatus::STATE_IN_USE)));
        } else {
            finish.unwrap();
            assert_eq!(
                unsafe { txn.resume_leaf(&mut guard, status.get()) },
                Ok(Outcome::Waiting)
            );
            assert!(guard.slot.display_return_pending());
            let mut other_loader = super::Loader {
                calls: 0,
                fail_at: None,
                corrupt_method: false,
                malformed: None,
            };
            let mut peer = posted_gp104(&mut other_loader).guard;
            status.set(done());
            let before = peer.io.clone();
            assert_eq!(
                unsafe { txn.resume_leaf(&mut peer, status.get()) },
                Err(Failure::Foreign)
            );
            assert_eq!(peer.io, before);
            id.set(other);
            let before = guard.io.clone();
            assert_eq!(
                unsafe { txn.resume_leaf(&mut guard, status.get()) },
                Err(Failure::Foreign)
            );
            assert_eq!(guard.io, before);
            id.set(f.owner.id);
            let result = unsafe { txn.resume_leaf(&mut guard, status.get()) };
            if fault.is_empty() {
                assert_eq!(result, Ok(Outcome::Returned));
                assert!(!guard.slot.display_return_pending());
                assert_eq!(
                    unsafe { txn.resume_leaf(&mut guard, status.get()) },
                    Err(Failure::Foreign)
                );
                continue;
            }
            assert_eq!(result, failed, "{fault}");
        }
        let before = guard.io.clone();
        assert!(guard.slot.display_return_pending());
        assert_eq!(
            unsafe { txn.resume_leaf(&mut guard, status.get()) },
            Err(Failure::Interrupted)
        );
        assert_eq!(guard.io, before);
    }
}

#[test]
fn blocked_owner_refuses_capture_without_reads() {
    let mut loader = loader();
    let f = posted_gp104(&mut loader);
    let id = Cell::new(f.owner.id);
    let mut guard = f.guard;
    let lease = guard.gpu;
    TRACE.set(Some(Vec::new()));
    for restore in [false, true] {
        let bios = Bios {
            restore_bit: restore,
            record_bit: !restore,
            blocked: true,
            option: true,
            selector: 2,
        };
        let s = Owner {
            id: &id,
            control: &Control::default(),
            cases: [0; 7],
            fault: "",
        };
        assert!(unsafe { Session::capture(&lease, &mut guard, id.get(), bios, s) }.is_err());
    }
    assert!(TRACE.take().unwrap().is_empty());
}

#[test]
#[ignore = "requires records from tools/gp104/emulate_console_services.py"]
fn compare_all_four_vga_phases_with_580() {
    let data =
        std::fs::read_to_string(std::env::var_os("NV_RS_GP104_CONSOLE_ORACLE").unwrap()).unwrap();
    let mut cases = 0;
    let mut refused = 0;
    let mut read_only = 0;
    for case in data.split("START ").skip(1) {
        let mut lines = case.lines();
        let fields: Vec<u32> = lines
            .next()
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(fields.len(), 12);
        assert_eq!(fields[0], cases);
        let mut loader = loader();
        let f = posted_gp104(&mut loader);
        let mut guard = f.guard;
        let lease = guard.gpu;
        let id = Cell::new(f.owner.id);
        let status = Cell::new(done());
        let services = Owner {
            id: &id,
            control: &Control::default(),
            cases: fields[1..8].try_into().unwrap(),
            fault: "",
        };
        let bios = Bios {
            option: fields[8] != 0,
            selector: fields[9].try_into().unwrap(),
            restore_bit: fields[10] != 0,
            record_bit: fields[11] != 0,
            blocked: false,
        };
        let mut expected = vec![];
        let mut phases = vec![];
        for line in lines {
            let mut cols = line.split_whitespace();
            let op = cols.next().unwrap();
            let x: u32 = cols.next().unwrap().parse().unwrap();
            let y: u32 = cols.next().unwrap().parse().unwrap();
            assert!(cols.next().is_none());
            if op == "stage" {
                phases.push((x, y, expected.len()));
                continue;
            }
            if op == "scratch" && x == 0x3f {
                read_only += 1;
            }
            if op == "r" {
                guard.io.registers.entry(x).or_insert(y);
            }
            expected.push((op, x, y));
        }
        guard.io.timer_step = 1280;
        assert_eq!(phases.len(), 4);
        assert_eq!(phases[..2], [(2, 0, 12), (3, 0, 25)]);
        assert_eq!(phases[2], (1, 0, expected.len()));
        TRACE.set(Some(Vec::new()));
        let mut txn =
            unsafe { Session::capture(&lease, &mut guard, id.get(), bios, services) }.unwrap();
        TRACE.with_borrow(|t| assert_eq!(t.as_ref().unwrap().len(), 12));
        unsafe { txn.finish_save_leaf(&mut guard) }.unwrap();
        TRACE.with_borrow(|t| assert_eq!(t.as_ref().unwrap().len(), 25));
        let result = unsafe { txn.resume_leaf(&mut guard, status.get()) };
        let mut actual = TRACE.take().unwrap();
        let code = phases[3].1;
        assert_eq!(phases[3], (0, code, expected.len()));
        if code == 0 {
            assert_eq!(result, Ok(Outcome::Returned));
            // Additional Rust readback is outside the ELF comparison.
            let extra = actual.split_off(expected.len());
            assert_eq!(extra.len(), 12);
            assert!(extra.iter().all(|e| e.0 == "r"));
        } else {
            assert_eq!(code, 0x56);
            assert_eq!(result, Err(Failure::Io(NvStatus(code))));
            assert!(guard.slot.display_return_pending());
            refused += 1;
        }
        assert_eq!(actual, expected, "case {cases}");
        cases += 1;
    }
    assert_eq!((cases, refused, read_only), (320, 64, 64));
}

#[test]
fn head_clock_delay_is_conditional_bounded_and_checked_before_the_next_head() {
    for fault in ["detach", "reset", "stuck", "invalid", "poison", ""] {
        let mut loader = loader();
        let f = posted_gp104(&mut loader);
        let id = Cell::new(f.owner.id);
        let status = Cell::new(done());
        let services = Owner {
            id: &id,
            control: &Control::default(),
            cases: [0; 7],
            fault,
        };
        let bios = Bios {
            restore_bit: true,
            record_bit: false,
            blocked: false,
            option: false,
            selector: 0xff,
        };
        let mut guard = f.guard;
        let lease = guard.gpu;
        let word = if fault == "poison" {
            u32::MAX
        } else {
            0x42000003
        };
        let start = if fault == "invalid" { 1 } else { 0xffff_f800 };
        guard
            .io
            .registers
            .extend([(0x619e04, 1), (0x614140, word), (timer::TIME_LO, start)]);
        guard.io.timer_step = if fault == "stuck" { 0 } else { 1280 };
        let mut txn =
            unsafe { Session::capture(&lease, &mut guard, id.get(), bios, services) }.unwrap();
        unsafe { txn.finish_save_leaf(&mut guard) }.unwrap();
        TRACE.set(Some(Vec::new()));
        let result = unsafe { txn.resume_leaf(&mut guard, status.get()) };
        let trace = TRACE.take().unwrap();
        let i = trace.iter().position(|e| e.1 == 0x614140).unwrap();
        assert_eq!(trace[i], ("r", 0x614140, word));
        let reads = trace.iter().filter(|e| e.1 == timer::TIME_LO).count();
        let (failure, samples) = match fault {
            "detach" => (Failure::Io(NvStatus(0xf)), 0),
            "reset" => (Failure::Io(NvStatus(0x10)), 0),
            "poison" => (Failure::Io(NvStatus::INVALID_ARGUMENT), 0),
            "stuck" => (Failure::Clock(delay::Error::SafetyLimit), 5),
            "invalid" => (
                Failure::Clock(delay::Error::Timer(timer::Error::Unavailable(
                    NvStatus::INVALID_ARGUMENT,
                ))),
                1,
            ),
            _ => {
                assert_eq!(result, Ok(Outcome::Returned));
                assert_eq!(reads, 5);
                assert_eq!(trace[i + 1], ("w", 0x614140, word & !2));
                assert_eq!(trace[i + 7].1, 0x619e14);
                continue;
            }
        };
        assert_eq!(result, Err(failure), "{fault}");
        assert_eq!(reads, samples);
        assert!(trace[i..]
            .iter()
            .all(|e| e.1 == 0x614140 || e.1 == timer::TIME_LO));
        assert!(guard.slot.display_return_pending());
        assert_eq!(
            unsafe { txn.resume_leaf(&mut guard, status.get()) },
            Err(Failure::Interrupted)
        );
    }
}

#[test]
#[ignore = "requires installed GP104 firmware"]
fn shared_lease_orders_console_firmware_retirement_and_late_completion() {
    use super::{
        gp10x_secure, OwnershipReport, ProtectionEvidence, Reservation, ReservationSnapshot,
    };
    let mut loader = loader();
    let f = posted_gp104(&mut loader);
    let id = Cell::new(f.owner.id);
    let control = Control::default();
    control.expire.set(true);
    let services = Owner {
        id: &id,
        control: &control,
        cases: [1, 1, 0, 1, 0, 1, 7],
        fault: "",
    };
    let bios = Bios {
        restore_bit: false,
        record_bit: false,
        blocked: false,
        option: false,
        selector: 0xff,
    };
    let mut guard = f.guard;
    let lease = guard.gpu;
    guard
        .io
        .registers
        .extend([(0x619e04, 1), (0x619e08, 0xaabb0102)]);
    let inputs = unsafe { gp10x_secure::first_open_inputs(&lease) }.unwrap();
    let mut txn =
        unsafe { Session::capture(&lease, &mut guard, id.get(), bios, services) }.unwrap();
    // Only the mock supplies a new, independent inventory and quiescence.
    let acquire = |guard: &mut super::gpu::LockedGpuRegisters, generation: u64| {
        let id = CaptureId {
            generation: generation.try_into().unwrap(),
            ..f.owner.id
        };
        unsafe {
            Reservation::acquire(
                &lease,
                guard,
                OwnershipReport { id, ..f.owner },
                ReservationSnapshot { id, ..f.snapshot },
                ProtectionEvidence {
                    id,
                    ..f.protections
                },
                f.request,
            )
        }
    };
    assert!(matches!(acquire(&mut guard, 2), Err(-16)));
    channel(&mut guard.io);
    unsafe { txn.finish_save(&mut guard) }.unwrap();
    assert!(matches!(acquire(&mut guard, 1), Err(-116)));
    let mut reservation = acquire(&mut guard, 2).ok().unwrap();
    unsafe {
        reservation.prepare(
            inputs,
            gp10x_secure::SignatureModes {
                pmu_debug: false,
                sec2_debug: false,
            },
        )
    }
    .unwrap();
    assert!(reservation.firmware().is_some());
    let before = guard.io.clone();
    assert_eq!(unsafe { txn.resume(&mut guard) }, Err(Failure::Resident));
    assert_eq!(guard.io, before);
    unsafe { reservation.retire(&mut guard) }.unwrap();
    assert!(reservation.firmware().is_none());
    assert_eq!(unsafe { txn.resume(&mut guard) }, Ok(Outcome::Waiting));
    assert_eq!(guard.io.events.len(), 2);
    assert_eq!(guard.io.registers[&0x619e08], 0xaabb0102);
    assert!(matches!(acquire(&mut guard, 3), Err(-16)));
    guard.io.registers.insert(0x614140, 2);
    guard.io.timer_step = 1280;
    assert_eq!(unsafe { txn.resume(&mut guard) }, Ok(Outcome::Returned));
    assert_eq!(guard.io.registers[&0x619e08], 0xaabb0000);
    assert_eq!(guard.io.registers[&0x619e0c], 0x102);
    assert_eq!(guard.io.registers[&0x614140], 0);
    assert_eq!(guard.io.starts, 0);
    assert!(matches!(acquire(&mut guard, 2), Err(-116)));
}

#[derive(Default)]
struct Control {
    deferred: bool,
    extended: bool,
    keep_e600: bool,
    expire: Cell<bool>,
    remaining: Cell<bool>,
    busy: Cell<bool>,
    notifications: RefCell<Vec<u32>>,
    core_checks: RefCell<std::collections::VecDeque<(u32, u32)>>,
    slots: Cell<u32>,
}

fn channel(io: &mut super::gpu::GpuRegisters) {
    io.vga.extend([0x803, 0x802, 0x800]);
    io.registers
        .extend([(0x610490, 0x48070088), (0x610000, 0x987d0280)]);
    io.events.extend([0x101, 0x101, 0x102, 0x102, 0x104, 0x104]);
    io.registers.extend([
        (0x612004, 0x30700f0f),
        (0x6194e8, 0x800),
        (0x660220, 0x901),
        (0x640220, 0x901),
    ]);
}

impl Handler for Owner<'_> {
    fn request_timer(&mut self, id: CaptureId) -> Result<(), NvStatus> {
        assert_eq!(id, self.id.get());
        self.check("request")
    }
    fn request_relax(&mut self) -> Result<(), NvStatus> {
        self.check("yield")
    }
    fn configure_core(&mut self, id: CaptureId, classes: &[u16]) -> Result<(), NvStatus> {
        assert_eq!(id, self.id.get());
        assert_eq!(classes, [0x280]);
        self.check("config")
    }
    fn profile(&self, id: CaptureId) -> Result<Profile, NvStatus> {
        assert_eq!(id, self.id.get());
        self.check("profile")?;
        Ok(Profile {
            extended: self.control.extended,
            deferred: self.control.deferred,
            keep_e600: self.control.keep_e600,
        })
    }
    fn call(&mut self, call: Call) -> Result<(), NvStatus> {
        let (op, x) = match call {
            Call::Lookup => ("lookup", 0),
            Call::Bus(addr) => ("bus", addr),
            Call::PeerBefore => ("sub_b0", 0),
            Call::Apply => ("apply", 0),
            Call::PeerAfter => ("sub_b8", 0),
            Call::PeerEnd => ("sub_278", 0),
            Call::Notify(n) => {
                self.control.notifications.borrow_mut().push(n);
                if n == 36 {
                    self.check("notify36")?;
                }
                return Ok(());
            }
        };
        log(op, x, 0);
        self.check(op)
    }
    fn submit(&mut self, id: CaptureId) -> Result<(), NvStatus> {
        assert_eq!(id, self.id.get());
        self.check("submit")
    }
    fn sample(&mut self, _: u32, _: u32) -> Result<(), NvStatus> {
        self.check("sample")
    }
    fn convert(&mut self) -> Result<(), NvStatus> {
        self.check("convert")
    }
    fn wait_enabled(&self) -> bool {
        self.fault != "disabled"
    }
    fn start_timer(&mut self) -> Result<(), NvStatus> {
        self.check("init")
    }
    fn may_sleep(&self) -> bool {
        self.fault != "atomic"
    }
    fn timer_status(&mut self, site: u32) -> Result<u32, NvStatus> {
        if site == 0xef {
            return Ok(if self.fault == "deadline" { 0x65 } else { 0 });
        }
        if matches!(site, 0x89b | 0x9f6) {
            let (expected, status) = self.control.core_checks.borrow_mut().pop_front().unwrap();
            assert_eq!(site, expected);
            log("tc", site, status);
            return Ok(status);
        }
        assert_eq!(site, 0x13d4);
        self.check("timer")?;
        Ok(if self.control.expire.replace(false) {
            0x65
        } else {
            0
        })
    }
    fn relax(&mut self) -> Result<(), NvStatus> {
        self.check("relax")
    }
    fn dispatch(&self) -> [bool; 3] {
        [false, self.control.busy.get(), false]
    }
    fn outstanding(&self) -> bool {
        self.control.remaining.get()
    }
}

#[path = "supervisor.rs"]
mod supervisor;
