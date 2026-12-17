//! The kernel's LinuxDma and Session run unchanged against an in-process
//! adapter ABI. Device addresses are deliberately unrelated to CPU tokens.
use super::*;
use crate::gp104_residency::channel::{Authority, Page};
use std::{ffi::c_void, num::NonZeroU32};

#[derive(Default)]
struct Mapping {
    addr: u64,
    fault: &'static str,
    calls: Vec<&'static str>,
}

thread_local! { static DMA: RefCell<Mapping> = RefCell::default(); }

fn configure(addr: u64, fault: &'static str) {
    DMA.set(Mapping {
        addr,
        fault,
        calls: Vec::new(),
    });
}

fn step(name: &'static str) -> i32 {
    DMA.with_borrow_mut(|m| {
        m.calls.push(name);
        if m.fault == name {
            -5
        } else {
            0
        }
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_dma_context_create(
    pci: *mut c_void,
    bits: u32,
    out: *mut *mut c_void,
) -> i32 {
    assert!(!pci.is_null());
    assert!(matches!(bits, 32 | 40));
    unsafe { *out = pci };
    step("context")
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_dma_allocate(
    _: *mut c_void,
    size: u64,
    align: u64,
    out: *mut [u64; 5],
) -> i32 {
    assert!(matches!((size, align), (4096, 4096) | (0x17000, 0x10000)));
    let coherent = DMA.with_borrow(|m| m.fault != "coherence");
    unsafe { *out = [1, 0x1234, size, align, coherent.into()] };
    step("allocate")
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_dma_map(_: *mut c_void, b: *const [u64; 5], out: *mut [u64; 3]) -> i32 {
    unsafe { *out = [2, DMA.with_borrow(|m| m.addr), (*b)[2]] };
    step("map")
}
#[unsafe(no_mangle)]
extern "C" fn nv_rs_dma_sync_device(
    _: *mut c_void,
    _: *const c_void,
    _: *const c_void,
    offset: u64,
    size: u64,
) -> i32 {
    assert!(offset == 0 && matches!(size, 4096 | 0x17000 | 0x8000));
    if size == 0x8000 {
        log("table_wmb", 0, 0);
    }
    step("sync")
}
#[unsafe(no_mangle)]
extern "C" fn nv_rs_dma_unmap(_: *mut c_void, _: *const c_void, _: *const c_void) -> i32 {
    step("unmap")
}
#[unsafe(no_mangle)]
extern "C" fn nv_rs_dma_release(_: *mut c_void, _: *const c_void) -> i32 {
    step("release")
}
#[unsafe(no_mangle)]
extern "C" fn nv_rs_dma_context_close(_: *mut c_void) -> i32 {
    step("close")
}
#[unsafe(no_mangle)]
extern "C" fn nv_rs_dma_context_leaked(_: *mut c_void) {
    step("leak");
}

impl Authority for Owner<'_> {
    fn core_client(&self, id: CaptureId) -> Result<NonZeroU32, NvStatus> {
        assert_eq!(id, self.id.get());
        self.check("peer")?;
        Ok(NonZeroU32::new(77).unwrap())
    }
    fn heads(&mut self) -> Result<(), NvStatus> {
        log("heads", 0, 0);
        self.check("heads")
    }
    fn reserve_slots(&mut self, mask: u32) -> Result<(), NvStatus> {
        if self.control.slots.get() != 0 {
            return Err(NvStatus::INVALID_LOCK_STATE);
        }
        self.control.slots.set(mask);
        Ok(())
    }
    fn retire_first_slot(&mut self) -> Result<(), NvStatus> {
        self.control.slots.set(self.control.slots.get() & !1);
        Ok(())
    }
}

#[test]
fn dma_page_rejects_bad_addresses_and_orders_cleanup() {
    let (g, id) = setup();
    for (addr, fault, error, calls) in [
        (0, "", -34, "context allocate map unmap release close"),
        (0x1234, "", -34, "context allocate map unmap release close"),
        (1 << 40, "", -34, "context allocate map unmap release close"),
        (
            4096,
            "coherence",
            -34,
            "context allocate map unmap release close",
        ),
        (4096, "context", -5, "context"),
        (4096, "allocate", -5, "context allocate close"),
        (4096, "map", -5, "context allocate map release close"),
        (
            4096,
            "sync",
            -5,
            "context allocate map sync unmap release close",
        ),
    ] {
        configure(addr, fault);
        assert_eq!(
            unsafe { Page::allocate(&g.gpu, id.get()) }.err(),
            Some(error)
        );
        assert_eq!(DMA.take().calls.join(" "), calls);
    }
    configure(4096, "release");
    let mut page = unsafe { Page::allocate(&g.gpu, id.get()) }.unwrap();
    assert_eq!(page.release(), Err(-5));
    DMA.with_borrow_mut(|m| m.fault = "");
    page.release().unwrap();
    assert_eq!(
        DMA.take().calls.join(" "),
        "context allocate map sync unmap release release close"
    );
}

fn fixture(g: &mut LockedGpuRegisters, ctrl: &Control, failures: u32, accepted: u32) {
    g.io.registers.extend([
        (0, 0x134000a1),
        (0x61000c, 0x280),
        (0x612018, 0x21a04),
        (0x6100b8, 0xb0000307),
        (0x6100b0, 0x80000000),
        (0x619480, 0x1fdc0100),
        (0xe2f0, 0x0caa0540),
        (0xe2f4, 0x0caa0540),
        (0xe600, 0xa060a060),
    ]);
    g.io.d0_mask = Some(accepted);
    let mut checks = ctrl.core_checks.borrow_mut();
    let raw = 0x48070088;
    let active = 0xa0003;
    g.io.core_ctrl.extend([raw; 3]);
    if failures == 3 {
        g.io.core_ctrl.push_back(raw);
        checks.push_back((0x89b, 0x65));
        return;
    }
    checks.extend([(0x89b, 0); 2]);
    g.io.core_ctrl.extend([active; 5]);
    g.io.events.push_front(0x100);
    if failures > 0 {
        g.io.events.push_front(0x100);
    }
    for i in 0..=failures.min(1) {
        g.io.core_ctrl
            .push_back(if i == failures { 0 } else { active });
        checks.push_back((0x9f6, if i == failures { 0 } else { 0x65 }));
    }
}

#[test]
fn foreign_page_peer_and_pending_irq_cannot_advance_or_reissue_free() {
    for fault in ["peer", "generation", "irq", "table", "heads"] {
        let (mut g, id) = setup();
        let control = Control::default();
        fixture(&mut g, &control, 0, 0x7000f);
        let mut session = capture(&mut g, &id, &control, fault);
        let mut key = id.get();
        if fault == "generation" {
            key.generation = 2.try_into().unwrap();
        }
        if fault == "irq" {
            g.io.events.push_front(0x101);
        }
        if fault == "table" {
            control.slots.set(0xfffe);
        }
        configure(4096, "");
        let mut page = unsafe { Page::allocate(&g.gpu, key) }.unwrap();
        TRACE.set(Some(Vec::new()));
        assert!(unsafe { session.finish_save_with_core(&mut g, &mut page) }.is_err());
        let trace = TRACE.take().unwrap();
        if matches!(fault, "generation" | "peer") {
            assert!(trace.is_empty());
            page.release().unwrap();
        } else {
            assert!(acks(&trace).is_empty());
            assert_eq!(page.release(), Err(-16));
            TRACE.set(Some(Vec::new()));
            assert!(unsafe { session.finish_save_with_core(&mut g, &mut page) }.is_err());
            assert_eq!(unsafe { session.resume(&mut g) }, Err(Failure::Interrupted));
            assert!(TRACE.take().unwrap().is_empty());
            unsafe { page.drained(&g.gpu, key) }.unwrap();
        }
    }
}

fn run(push: u64, put: u32, failures: u32, mask: u32) -> Vec<Event> {
    let (mut g, id) = setup();
    let control = Control::default();
    fixture(&mut g, &control, failures, mask);
    configure(push, "");
    let mut page = unsafe {
        if push > u64::from(u32::MAX) {
            Page::wide_fixture(&g.gpu, id.get())
        } else {
            Page::allocate(&g.gpu, id.get())
        }
    }
    .unwrap();
    page.fixture_put = put;
    let mut session = capture(&mut g, &id, &control, "");
    TRACE.set(Some(Vec::new()));
    let result = unsafe { session.finish_save_with_core(&mut g, &mut page) };
    let trace = TRACE.take().unwrap();
    assert_eq!(control.slots.get(), if failures == 3 { 0 } else { 0xfffe });
    assert_eq!(page.release(), Err(-16));
    assert!(control.core_checks.borrow().is_empty());
    assert!(g.io.core_ctrl.is_empty());
    assert!(g.slot.occupied().is_none());
    if failures < 2 {
        assert_eq!(result, Ok(()));
        assert_eq!(unsafe { session.resume(&mut g) }, Ok(Outcome::Returned));
    } else {
        assert_eq!(result, Err(Failure::Wait(0x65)));
        assert_eq!(unsafe { session.resume(&mut g) }, Err(Failure::Interrupted));
    }
    assert_eq!(page.release(), Err(-16));
    let mut other = id.get();
    other.generation = 2.try_into().unwrap();
    assert_eq!(unsafe { page.drained(&g.gpu, other) }, Err(-116));
    unsafe { page.drained(&g.gpu, id.get()) }.unwrap();
    assert_eq!(
        DMA.take().calls.join(" "),
        "context allocate map sync unmap release close"
    );
    let start = trace.iter().position(|v| v.1 == 0x61000c).unwrap();
    trace[start..].to_vec()
}

#[test]
fn empty_page_cycle_recovers_once_and_preserves_return_exclusion() {
    for failures in 0..4 {
        let trace = run(0xfffffff000, 0, failures, 0xf00ff);
        assert!(trace.contains(&("w", 0x611494, 0xfffffff1)));
        assert!(trace.contains(&("w", 0x640000, 0)));
        assert_eq!(
            trace
                .iter()
                .filter(|v| **v == ("w", 0x610490, 0xa4b00))
                .count(),
            usize::from(matches!(failures, 1 | 2))
        );
    }
}

#[test]
#[ignore = "requires a private register trace from 580.178.04"]
fn compare_core_to_580() {
    let path = std::env::var("NV_RS_GP104_CORE_ORACLE").unwrap();
    let input = std::fs::read_to_string(path).unwrap();
    let mut counts = [0; 4];
    let mut operations = 0;
    for line in input.lines() {
        let ["CH", address, put, fail, result, mmio, calls] =
            line.split_whitespace().collect::<Vec<_>>()[..]
        else {
            panic!("bad trace");
        };
        let hex = |s| u32::from_str_radix(s, 16).unwrap();
        let n = hex(fail);
        counts[n as usize] += 1;
        assert_eq!(hex(result), if n < 2 { 0 } else { 0x65 });
        let mask = mmio
            .split(',')
            .find_map(|op| op.strip_prefix("r:6100d0:").map(hex).filter(|v| *v != 0))
            .unwrap_or(0);
        let trace = run(u64::from_str_radix(address, 16).unwrap(), hex(put), n, mask);
        let mut io = Vec::new();
        let mut service = Vec::new();
        for (op, addr, value) in trace {
            let word = format!("{op}:{addr:x}:{value:x}");
            match op {
                "heads" => io.push(op.to_string()),
                "tc" => service.push(word),
                "r" if addr == 0 || addr == 0x100 => service.push(word),
                _ => io.push(word),
            }
        }
        assert_eq!(io.join(","), mmio);
        assert_eq!(
            service,
            calls
                .split(',')
                .filter(|s| s.starts_with("tc:") || s.starts_with("r:"))
                .collect::<Vec<_>>()
        );
        operations += io.len() + service.len();
    }
    assert_eq!(counts, [128, 128, 128, 4]);
    println!("CORE_580={counts:?} OPERATIONS={operations}");
}

#[test]
fn live_probe_width_cannot_be_widened_by_an_evo_descriptor() {
    let (g, id) = setup();
    configure(1 << 32, "");
    assert_eq!(unsafe { Page::allocate(&g.gpu, id.get()) }.err(), Some(-34));
    configure(0xfffff000, "");
    unsafe { Page::allocate(&g.gpu, id.get()) }
        .unwrap()
        .release()
        .unwrap();
    assert_eq!(
        DMA.take().calls.join(" "),
        "context allocate map sync unmap release close"
    );
}

#[path = "notify.rs"]
mod notify;
