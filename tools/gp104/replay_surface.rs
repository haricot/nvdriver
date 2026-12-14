//! Offline only. Two independent paths. Empty arguments exercise an owned,
//! synthetic EVO channel. Captured observations only exercise VRAM refusal.
//! Neither path has a register provider, a GPU handle, or a firmware loader.
use nv_rs_core::{
    gpu::legacy_hal::chip::ChipId,
    mmu::{
        gp10x_geometry::{GeometryRequest, ReservationInventory},
        gp10x_reservations::{
            plan_from_snapshot, CaptureId, Evidence, OwnershipGate, OwnershipReport,
            ReservationError, ReservationSnapshot, Wpr1Observation,
        },
        gp10x_vram::Gp10xCapacity,
    },
};
use std::num::NonZeroU64;

const TIMEOUT: u32 = 0x65;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Channel {
    Base = 2,
    Core = 3,
    Overlay = 4,
}

struct Fixture {
    channel: Channel,
    reads: Vec<u32>,
    checks: Vec<u32>,
    calls: Vec<String>,
    events: Vec<String>,
}

impl Fixture {
    fn read(&mut self, value: u32) -> u32 {
        self.reads.push(value);
        self.calls.push(format!("r{value:x}"));
        value
    }

    fn record(&mut self, value: u32) {
        self.calls.push(format!("w{value:x}"));
    }

    // _nv024052rm / _nv024046rm -> _nv024059rm or _nv024067rm.
    // Core consults the timer even for a match. Base/Overlay return
    // immediately on a match and only examine four state bits.
    fn wait(&mut self, before: bool, polls: &[(u32, u32)]) -> bool {
        let (tag, mask, diagnostic) = match self.channel {
            Channel::Core if before => (0x89b, 0x1c00u32, "8a11110"),
            Channel::Core => (0x9f6, 1, "9fc1000"),
            Channel::Base => (0x87a, if before { 0x38 } else { 1 }, "87c1110"),
            Channel::Overlay => (0x8c6, if before { 0x38 } else { 1 }, "8c81110"),
        };
        self.events.push("ts:0:0".into());
        if self.channel != Channel::Core {
            self.calls.push("+31400".into());
        }
        for &(raw, status) in polls {
            self.calls.push("+1e8".into());
            let core = self.channel == Channel::Core;
            let state = (self.read(raw) >> 16) & if core { 31 } else { 15 };
            if !core && mask & (1 << state) != 0 {
                return true;
            }
            self.checks.push(status);
            self.events.push(format!("tc:{tag:x}:{status:x}"));
            if mask & (1 << state) != 0 {
                return true;
            }
            if status == TIMEOUT {
                self.events.push(format!("e:e126bc6:{diagnostic}"));
                return false;
            }
        }
        panic!("incomplete timer fixture");
    }

    // _nv023176rm, final boolean false. No pending
    // supervisor event, optional child or release of an owned table entry.
    // The service calls at +298/+2e8/+1e8/+d68 are boundary observations.
    fn run(&mut self, seed: u32, before: [&[(u32, u32)]; 2], after: [&[(u32, u32)]; 2]) -> u32 {
        self.calls.push("+298".into());
        let initial = self.read(seed);
        let first = (initial & !0x10)
            | if self.channel == Channel::Base {
                0x1000
            } else {
                0
            };
        self.record(first);
        self.calls.push("+2e8".into());
        let (clear, set) = match self.channel {
            Channel::Core => (0xe010, 0xb00),
            Channel::Base => (0x6010, 0x1f00),
            Channel::Overlay => (0x6010, 0xf00),
        };
        if self.read(first) & 2 != 0 && !self.wait(true, before[0]) {
            let retry = self.read(seed ^ 0x8123_4000);
            self.record((retry & !clear) | set | 0x2000);
            self.calls.push("+2e8".into());
            if !self.wait(true, before[1]) {
                // NVIDIA logs the second pre-wait failure and continues.
                // This return path alone is insufficient proof of a stop.
                self.events.push("e:e126bc6:c971100".into());
            }
        }
        let final_word = self.read(seed.rotate_left(7)) & !0x13;
        self.record(final_word);
        let mut rc = 0;
        if !self.wait(false, after[0]) {
            self.events.push("e:e126bc6:cf41100".into());
            self.record((final_word & !clear) | set | 0x4000);
            self.calls.push("+2e8".into());
            if !self.wait(false, after[1]) {
                self.events.push("e:e126bc6:d0b1100".into());
                rc = TIMEOUT;
            }
        }
        if self.channel == Channel::Core {
            self.calls.push("+d68".into());
        }
        rc
    }
}

fn vectors() {
    fn encode(data: &[u32]) -> String {
        if data.is_empty() {
            return "-".into();
        }
        data.iter()
            .map(|v| format!("{v:x}"))
            .collect::<Vec<_>>()
            .join(",")
    }
    let idle = &[(0, 0)][..];
    for channel in [Channel::Core, Channel::Base, Channel::Overlay] {
        let active = if channel == Channel::Core {
            10 << 16
        } else {
            3 << 16
        };
        let ready = &[(active | 2, 0)][..];
        let busy = &[(0x70011, TIMEOUT)][..];
        for state in 0u32..32 {
            let seed = (0xa5a5_5a59 ^ state.wrapping_mul(0x1084_00a5)) & !2;
            let edge = &[(0x80000010 | (state << 16), TIMEOUT)][..];
            let delayed = &[(5 << 16, 0), (state << 16, 0), (0, 0)][..];
            for (start, before, after) in [
                (seed, [ready, ready], [idle, idle]),
                (seed, [ready, ready], [edge, idle]),
                (seed, [ready, ready], [busy, edge]),
                (seed, [ready, ready], [delayed, busy]),
                (seed | 2, [edge, ready], [idle, idle]),
                (seed | 2, [busy, edge], [idle, idle]),
                (seed | 2, [busy, busy], [busy, edge]),
                (
                    seed | 2,
                    [&[(7 << 16, 0), (active, 0)][..], ready],
                    [edge, idle],
                ),
            ] {
                let mut case = Fixture {
                    channel,
                    reads: vec![],
                    checks: vec![],
                    calls: vec![],
                    events: vec![],
                };
                let rc = case.run(start, before, after);
                println!(
                    "{} {} {} {rc:x} {} {}",
                    channel as u32,
                    encode(&case.reads),
                    encode(&case.checks),
                    case.calls.join(","),
                    case.events.join(",")
                );
            }
        }
    }
}

fn captured(mut values: impl Iterator<Item = u32>) {
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, values.next().unwrap()).unwrap();
    let heads = values.next().unwrap();
    assert!((1..=15).contains(&heads));
    let core = [values.next().unwrap(), values.next().unwrap()];
    let mut moving = 0;
    let mut handles = 0;
    for h in 0..4 {
        if heads & (1 << h) == 0 {
            continue;
        }
        let mut first = None;
        for i in 0..18 {
            let value = values.next().unwrap();
            match i {
                0..=4 | 10 | 11 | 17 => {
                    let line = value & 0xffff;
                    if *first.get_or_insert(line) != line {
                        moving |= 1 << h;
                    }
                }
                6 | 7 | 9 | 13 | 14 | 16 => handles += u32::from(value != 0),
                _ => {}
            }
        }
    }
    assert_eq!(values.next(), None);
    // Isolate the display ownership gate in a counterfactual. Even if
    // every earlier prerequisite succeeded, a stopped or detached display
    // cannot be inferred here. Never import CPU BAR or DMA-relative ranges.
    let id = CaptureId {
        gpu_id: 1,
        generation: NonZeroU64::MIN,
    };
    let evidence = if moving != 0 {
        Evidence::Refused
    } else {
        Evidence::Unknown
    };
    let owner = OwnershipReport {
        id,
        exclusive_driver: Evidence::Confirmed,
        memory_initialized: Evidence::Confirmed,
        prior_engines_quiesced: Evidence::Confirmed,
        display_detached: evidence,
        selectors_restored: Evidence::Unknown,
        inventory_complete: Evidence::Unknown,
    };
    let inventory = ReservationInventory {
        wpr: None,
        vpr: None,
        firmware: None,
        display: None,
        existing_allocations: None,
        other: None,
    };
    let snapshot = ReservationSnapshot {
        id,
        capacity,
        wpr1: Wpr1Observation::Unknown,
        vpr_status: None,
        inventory,
    };
    let request = GeometryRequest {
        alignment: 0x20000,
        internal_bytes: 16 << 20,
        min_user_bytes: 0x20000,
    };
    assert_eq!(
        plan_from_snapshot(owner, capacity, snapshot, request),
        Err(ReservationError::Ownership {
            gate: OwnershipGate::DisplayDetached,
            evidence
        })
    );
    println!("MODELE_VRAM_AFFICHAGE=REFUS MASQUE_MOUVEMENT={moving:x} OCCURRENCES_DMA={handles} ETATS_CORE={},{}",
        core[0] >> 16 & 31, core[1] >> 16 & 31);
}

fn main() {
    let mut args = std::env::args()
        .skip(1)
        .map(|s| u32::from_str_radix(&s, 16).unwrap())
        .peekable();
    if args.peek().is_none() {
        vectors();
    } else {
        captured(args);
    }
}
