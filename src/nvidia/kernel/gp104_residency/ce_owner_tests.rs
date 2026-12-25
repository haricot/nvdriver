// SPDX-License-Identifier: MIT
//! DMA peer for the real coherent queue, scoped to the C mock registration.
use super::*;
use ce_owner::{PascalCe, Route, Scheduled, PUSH, RING};

unsafe extern "C" {
    fn fixture_small_vm_consume(address: u64, index: u32, result: *mut u32) -> i32;
}

fn read(base: u64, offset: u64) -> u32 {
    let mut value = 0;
    // SAFETY: C checks the live DMA address and index and writes one word.
    assert_eq!(
        unsafe { fixture_small_vm_consume(base, (offset / 4) as u32, &mut value) },
        0
    );
    value
}

fn write(base: u64, offset: u64, value: u32) {
    // SAFETY: the isolated mock checks each address and index.
    assert_eq!(
        unsafe { fixture_small_vm_produce(base, (offset / 4) as u32, value) },
        0
    );
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Break {
    None,
    Allocation,
    Install,
    Occupied,
    Rerouted,
    Stalled,
    EarlyGet,
    Retire,
    Stop,
    StopReadback,
    Unaligned,
    Truncated,
    SharedRunlist,
}

pub(crate) struct Peer {
    route: Route,
    base: Option<u64>,
    fault: Break,
    submissions: u32,
    drains: u32,
    stops: u32,
    initial: u32,
    fence: u32,
    tag: u32,
}

impl Peer {
    pub(crate) fn new(active: &Active<'_>, pci: *mut c_void, fault: Break) -> Self {
        let route = Route {
            owner: controller(active, pci, Fault::None).owner,
            ce: 2,
            runlist: if fault == Break::SharedRunlist { 0 } else { 5 },
            pbdma: 2,
            chid: 3,
            tsg: 4,
            instance: 0x210000,
            push_va: match fault {
                Break::Unaligned => 0x1234,
                Break::Truncated => 1 << 40,
                _ => 0xab_1234_5000,
            },
        };
        Self {
            route,
            base: None,
            fault,
            submissions: 0,
            drains: 0,
            stops: 0,
            initial: allocations(),
            fence: counters().0,
            tag: 0,
        }
    }

    fn execute(&mut self, base: u64, put: u32) {
        assert_eq!(put, self.submissions + 1);
        assert!(put <= 2);
        // One publication for the scratch area and one for the command.
        assert!(counters().0 >= self.fence + 2);
        self.fence = counters().0;
        let slot = RING + 8 * u64::from(self.submissions);
        assert_eq!(read(base, slot), 0x1234_5000);
        assert_eq!(read(base, slot + 4), 0x0000_a1ab);
        let source = read(base, PUSH + 7 * 4);
        let scratch = u64::from(source) - SOURCE;
        let packet = Echo::new(self.route.owner.class, scratch).unwrap();
        for (i, &word) in packet.words().iter().enumerate() {
            assert_eq!(read(base, PUSH + 4 * i as u64), word);
        }
        let tag = read(scratch, SOURCE);
        assert_ne!(self.tag, tag);
        self.tag = tag;
        self.submissions = put;
        write(base, 0x88, put);
        assert_eq!(read(scratch, COMPLETION), 0);
        if self.fault == Break::EarlyGet {
            return;
        }
        for (from, to, bytes) in packet.transfers(scratch).unwrap() {
            for i in (0..u64::from(bytes)).step_by(4) {
                write(scratch, to - scratch + i, read(scratch, from - scratch + i));
            }
        }
    }

    pub(crate) fn completed(&self) {
        assert_eq!((self.submissions, self.drains, self.stops), (2, 2, 1));
        assert_eq!(self.base, None);
        assert_eq!(allocations(), self.initial);
    }
}

// SAFETY: test-only peer emulating the only DMA reader/writer. The C
// adapter rejects access to any allocation outside the fixture.
unsafe impl Scheduled for Peer {
    fn observe(&mut self, base: Option<u64>) -> Result<Route, i32> {
        assert_eq!(base, self.base);
        if self.fault == Break::StopReadback && self.stops == 1 {
            self.fault = Break::None;
            return Ok(Route {
                chid: 8,
                ..self.route
            });
        }
        if let Some(base) = base {
            let put = read(base, 0x8c);
            if self.fault == Break::Rerouted && read(base, RING) != 0 {
                assert_eq!(put, 0);
                return Ok(Route {
                    tsg: 6,
                    ..self.route
                });
            }
            if put != self.submissions && self.fault != Break::Stalled {
                self.execute(base, put);
            }
        }
        Ok(self.route)
    }

    fn install(&mut self, route: Route, base: u64) -> Result<(), i32> {
        assert!(route == self.route);
        assert_eq!(allocations(), self.initial + 2);
        assert_eq!(self.base.replace(base), None);
        assert_eq!((read(base, 0x88), read(base, 0x8c)), (0, 0));
        if self.fault == Break::Install {
            return Err(-61);
        }
        if self.fault == Break::Occupied {
            write(base, 0x88, 1);
        }
        Ok(())
    }

    fn retire(&mut self, route: Route, base: u64) -> Result<(), i32> {
        assert!(route == self.route);
        assert_eq!(self.base, Some(base));
        assert_eq!(allocations(), self.initial + 2);
        self.drains += 1;
        if self.fault == Break::Retire && self.drains == 1 {
            return Err(-16);
        }
        Ok(())
    }

    fn stop(&mut self, route: Route, base: u64) -> Result<(), i32> {
        assert!(route == self.route);
        assert_eq!(self.base, Some(base));
        assert_eq!(allocations(), self.initial + 2);
        assert!(self.drains > 0);
        self.stops += 1;
        if self.fault == Break::Stop && self.stops == 1 {
            return Err(-16);
        }
        self.base = None;
        Ok(())
    }
}

pub(crate) fn exercise_queue(active: &mut Active<'_>, pci: *mut c_void) {
    use Break::*;
    for (fault, error) in [
        (Allocation, -12),
        (Install, -61),
        (Occupied, -16),
        (Rerouted, -116),
        (Stalled, -110),
        (EarlyGet, -110),
        (Retire, -16),
        (Stop, -16),
        (StopReadback, -116),
        (Unaligned, -22),
        (Truncated, -22),
        (SharedRunlist, -95),
    ] {
        let mut peer = Peer::new(active, pci, fault);
        let initial = allocations();
        if fault == Allocation {
            // SAFETY: serial fixture, fail the command allocation only.
            unsafe { fixture_fail_nth_dma(2) };
        }
        let mut loan = false;
        let result = (|| {
            let mut ce = PascalCe::reserve(&mut peer)?;
            scoped(active, &mut ce, &mut loan, |gate| {
                let result = gate.with_verified::<()>(|_| panic!("copy after {fault:?}"));
                if matches!(fault, Retire | Stop | StopReadback) {
                    assert!(!gate.closed);
                    assert_eq!(allocations(), initial + 2);
                    assert_eq!(gate.scratch.in_flight(), fault == Retire);
                    // SAFETY: same retained operation scope and outstanding loan.
                    assert!(matches!(
                        unsafe { gate.active.lease.take_gp104_dma() },
                        Err(-16)
                    ));
                    assert_eq!(gate.with_verified::<()>(|_| panic!()), Err(-16));
                }
                gate.close().unwrap();
                result
            })
        })();
        assert_eq!(result, Err(error), "{fault:?}");
        assert_eq!(allocations(), initial);
        assert_eq!(peer.base, Option::None);
        assert_eq!(
            peer.submissions,
            match fault {
                Stop | StopReadback => 2,
                Retire | EarlyGet => 1,
                _ => 0,
            }
        );
        if fault == Stop {
            assert_eq!(peer.stops, 2);
        }
        if fault == StopReadback {
            assert_eq!(peer.stops, 1);
        }
        if fault == Retire {
            assert_eq!(peer.drains, 2);
        }
    }
}
