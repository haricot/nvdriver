// SPDX-License-Identifier: MIT
//! Host-only producer. The C DMA fixture looks up the actual coherent
//! mapping. No memory or release value is returned to the gate by the mock.
use super::super::echo::{COMPLETION, REPLY, SOURCE, WORDS};
use super::*;
use nv_rs_core::mmu::v2_map::PAGE_4K;
use nv_rs_core::{gpu::timeout::GpuId, mmu::engine_cache::EngineCache};

unsafe extern "C" {
    fn fixture_small_vm_produce(address: u64, index: u32, word: u32) -> i32;
    fn fixture_fault_word(index: u32, word: u32, value: *mut u32) -> i32;
    fn fixture_live_dma() -> u32;
    fn fixture_dma_acquires() -> u32;
    fn fixture_dma_releases() -> u32;
    fn fixture_full_barriers() -> u32;
    fn fixture_fail_nth_dma(n: u32);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Fault {
    None,
    NoAdmission,
    Allocation,
    ForeignPci,
    ForeignCache,
    ForeignGeneration,
    ChangedClass,
    LostGrant,
    NoProducer,
    ReleaseOnly,
    NoRelease,
    StaleRelease,
    StaleWords,
    WrongData,
    Source,
    Guard,
    Ambiguous,
    Undrained,
    CopyFailed,
    ChangedAfterCopy,
}

struct Model {
    owner: Binding,
    fault: Fault,
    rounds: u32,
    drains: u32,
    observed: [u32; WORDS],
    barriers: (u32, u32, u32),
    copied: bool,
}

fn counters() -> (u32, u32, u32) {
    // SAFETY: this serial kernel-unit fixture has no concurrent C callers.
    unsafe {
        (
            fixture_full_barriers(),
            fixture_dma_releases(),
            fixture_dma_acquires(),
        )
    }
}

fn allocations() -> u32 {
    // SAFETY: single-threaded mock DMA accounting.
    unsafe { fixture_live_dma() }
}

fn sample(offset: u64) -> u32 {
    let mut word = 0;
    // SAFETY: the C fixture checks that the word belongs to the most
    // recent live allocation. The destination word is writable here.
    let rc =
        unsafe { fixture_fault_word((offset / 32) as u32, (offset % 32 / 4) as u32, &mut word) };
    assert_eq!(rc, 0);
    word
}

// SAFETY: isolated mock PCI registration. This model is its only external
// writer and completes synchronously even when reporting a fault.
unsafe impl Device for Model {
    fn dma_owner(&mut self) -> Result<Binding, i32> {
        let mut b = self.owner;
        match self.fault {
            Fault::NoAdmission => return Err(-16),
            Fault::ForeignPci => b.pci = core::ptr::dangling_mut(),
            Fault::ForeignCache => {
                b.cache = EngineCache::<1>::new(GpuId(b.id.gpu_id)).unwrap().owner()
            }
            Fault::ForeignGeneration => b.id.generation = b.id.generation.checked_add(1).unwrap(),
            Fault::ChangedClass if self.drains == 1 => b.class = Class::PascalA,
            Fault::LostGrant if self.drains == 2 => return Err(-116),
            Fault::ChangedAfterCopy if self.copied => return Err(-116),
            _ => {}
        }
        Ok(b)
    }

    fn submit_echo(
        &mut self,
        owner: Binding,
        echo: &Echo,
        _: &mut Pool,
        _: &mut Active<'_>,
    ) -> Result<(), i32> {
        assert!(owner == self.owner);
        let now = counters();
        assert_eq!(now.0, self.barriers.0 + 1);
        assert!(now.1 > self.barriers.1);
        if self.rounds != 0 {
            assert!(now.2 > self.barriers.2);
        }
        self.rounds += 1;
        assert_eq!(echo.words()[1], owner.class as u32);
        let source = (u64::from(echo.words()[6]) << 32) | u64::from(echo.words()[7]);
        let base = source - SOURCE;
        echo.transfers(base).unwrap();
        let put = |offset, word| {
            // SAFETY: the C fixture checks both the DMA mapping and offset.
            let rc = unsafe { fixture_small_vm_produce(base, (offset / 4) as u32, word) };
            assert_eq!(rc, 0);
        };
        let request: [u32; WORDS] = core::array::from_fn(|i| sample(SOURCE + 4 * i as u64));
        assert_eq!(sample(COMPLETION), 0);
        if self.rounds == 2 {
            assert!(request
                .iter()
                .zip(self.observed)
                .all(|(&new, old)| new != old));
            assert_ne!(request, self.observed.map(|word| !word));
        }
        if self.fault == Fault::NoProducer {
            return Ok(());
        }
        if self.fault != Fault::ReleaseOnly {
            for (i, &word) in request.iter().enumerate() {
                let value = match self.fault {
                    Fault::WrongData if i == 2 => word ^ 1,
                    Fault::StaleWords if self.rounds == 2 => self.observed[i],
                    _ => word,
                };
                put(REPLY + 4 * i as u64, value);
            }
        }
        match self.fault {
            Fault::Source => put(SOURCE + 4, request[1] ^ 1),
            Fault::Guard => put(PAGE_4K - 4, sample(PAGE_4K - 4) ^ 1),
            _ => {}
        }
        if self.fault != Fault::NoRelease {
            let signal = if self.fault == Fault::StaleRelease && self.rounds == 2 {
                self.observed[0]
            } else {
                request[0]
            };
            put(COMPLETION, signal);
        }
        self.observed = request;
        self.barriers = counters();
        if self.fault == Fault::Ambiguous {
            Err(-110)
        } else {
            Ok(())
        }
    }

    fn stop_queue(&mut self, _: Binding, _: &mut Pool) -> Result<(), i32> {
        Ok(())
    }

    fn drain_echo(&mut self, owner: Binding) -> Result<(), i32> {
        assert!(owner == self.owner);
        self.drains += 1;
        if self.fault == Fault::Undrained && self.drains == 1 {
            return Err(-16);
        }
        if self.fault != Fault::Ambiguous {
            assert!(counters().2 > self.barriers.2);
        }
        Ok(())
    }
}

pub(crate) fn simulated(
    active: &Active<'_>,
    pci: *mut c_void,
    fault: Fault,
) -> impl Device + use<> {
    controller(active, pci, fault)
}

fn controller(active: &Active<'_>, pci: *mut c_void, fault: Fault) -> Model {
    Model {
        owner: Binding {
            id: active.id(),
            cache: active.cache(),
            class: Class::PascalB,
            pci,
        },
        fault,
        rounds: 0,
        drains: 0,
        observed: [0; WORDS],
        barriers: counters(),
        copied: false,
    }
}

pub(crate) fn exercise(active: &mut Active<'_>, pci: *mut c_void) -> Result<(), i32> {
    run(active, pci, Fault::None)
}

pub(crate) fn run(active: &mut Active<'_>, pci: *mut c_void, fault: Fault) -> Result<(), i32> {
    let before = allocations();
    let mut model = controller(active, pci, fault);
    let registration = active.lease.try_clone().unwrap();
    if fault == Fault::Allocation {
        // SAFETY: the next allocation belongs to this single test only.
        unsafe { fixture_fail_nth_dma(1) };
    }
    let result = scoped(active, &mut model, &mut false, |gate| {
        assert_eq!(allocations(), before + 1);
        // SAFETY: same retained operation scope. The context is on loan.
        assert!(matches!(
            unsafe { gate.active.lease.take_gp104_dma() },
            Err(-16)
        ));
        let result = gate.with_verified(|device| {
            assert_eq!((device.rounds, device.drains), (2, 2));
            assert_eq!(allocations(), before);
            // SAFETY: the exclusive operation continues through copy.
            assert!(matches!(unsafe { registration.take_gp104_dma() }, Err(-16)));
            device.copied = true;
            if fault == Fault::CopyFailed {
                Err(-61)
            } else {
                Ok(())
            }
        });
        assert_eq!(gate.with_verified::<()>(|_| panic!()), Err(-16));
        if fault == Fault::Undrained {
            assert_eq!(allocations(), before + 1);
            assert_eq!(
                gate.scratch.memory.free(gate.scratch.handle),
                Err(nv_rs_core::dma::Error::Busy)
            );
        }
        gate.close().unwrap();
        result
    });
    assert_eq!(allocations(), before);
    assert_eq!(
        model.copied,
        matches!(
            fault,
            Fault::None | Fault::CopyFailed | Fault::ChangedAfterCopy
        )
    );
    assert_eq!(
        model.drains,
        model.rounds + u32::from(fault == Fault::Undrained)
    );
    result
}

#[path = "ce_owner_tests.rs"]
pub(crate) mod producer;
