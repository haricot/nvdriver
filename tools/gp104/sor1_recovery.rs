//! Offline safety policy, separate from the stock command trace. No device I/O.
//! An expired command may still complete. Do not retry, release allocations,
//! or replay a saved method stream into a live display.
use nv_rs_core::{
    gpu::legacy_hal::chip::ChipId,
    mmu::{
        gp10x_geometry::{GeometryRequest, ReservationInventory},
        gp10x_reservations::{
            plan_from_protection_evidence, CaptureId, Evidence, OwnershipGate, OwnershipReport,
            ProtectionClosureError, ProtectionEvidence, ReservationError, ReservationSnapshot,
            Wpr1Observation, VBIOS_GUARD_BYTES, VGA_GUARD_BYTES,
        },
        gp10x_vram::Gp10xCapacity,
        vram::Range,
    },
};
use std::num::NonZeroU64;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Sample {
    id: CaptureId,
    sor: [u32; 2],
    control: u32,
    vga: u32,
    pending: u32,
    moving: bool,
    power: u32,
    // Both the ordered EVO capture and the 20 VGA recovery inputs.
    context: [u32; 288 + 20],
}

// Zero-based indices in _nv024424rm alone, without the surrounding power
// and VGA reads. SOR1 follows 4 * 62 head words and the 4 SOR0 words.
const SOR1_VIEWS: [usize; 2] = [252, 254];

impl Sample {
    fn coherent(&self) -> bool {
        self.sor == SOR1_VIEWS.map(|i| self.context[i])
            && self
                .context
                .iter()
                .chain([&self.control, &self.power, &self.pending])
                .all(|&v| v != u32::MAX && v >> 20 != 0xbad)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Quarantined,
    ConsoleObserved,
    NeedsIndependentStopProof,
}

fn assess(before: &Sample, failures: u8, pair: &[Sample; 2]) -> Outcome {
    let end = &pair[1];
    // Bits 0..5 describe command waits. Bit 6 is an independent failure
    // to establish a display object in a simulated DCB lookup.
    if failures & 64 != 0
        || pair[0] != *end
        || before.id != end.id
        || before.sor != [0x901; 2]
        || before.control != 0
        || !before.moving
        || before.vga != 0x803
        || before.pending != 0x100
        || end.control & 0x8000_0001 != 0
        || end.power >> 31 != 0
        || end.pending & 0x307 != 0
        || !before.coherent()
        || !end.coherent()
        || before
            .context
            .iter()
            .zip(&end.context)
            .enumerate()
            .any(|(i, (a, b))| !SOR1_VIEWS.contains(&i) && a != b)
    {
        return Outcome::Quarantined;
    }
    // A matched, spontaneously recovered console is still a VRAM consumer.
    if end.moving
        && end.sor == before.sor
        && end.vga == before.vga
        && end.context == before.context
        && end.power == before.power
    {
        return Outcome::ConsoleObserved;
    }
    // Loss of motion is only a negative observation. Even the fully clean
    // case has no ownership token, physical stop certificate or allocation.
    if failures == 0 && !end.moving && end.sor == [0x900; 2] && end.vga == 0x800 {
        return Outcome::NeedsIndependentStopProof;
    }
    Outcome::Quarantined
}

fn denied(outcome: Outcome) {
    // All *other* gates are deliberately satisfied in this counterexample.
    // The real report also lacks runlist ownership and a complete inventory.
    let id = CaptureId {
        gpu_id: 1,
        generation: NonZeroU64::MIN,
    };
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
    let top = capacity.addressable_bytes();
    let guards = [
        Range {
            start: 0,
            end: VGA_GUARD_BYTES,
        },
        Range {
            start: top - VBIOS_GUARD_BYTES,
            end: top,
        },
    ];
    let evidence = match outcome {
        Outcome::NeedsIndependentStopProof => Evidence::Unknown,
        Outcome::Quarantined | Outcome::ConsoleObserved => Evidence::Refused,
    };
    let owner = OwnershipReport {
        id,
        exclusive_driver: Evidence::Confirmed,
        memory_initialized: Evidence::Confirmed,
        prior_engines_quiesced: Evidence::Confirmed,
        display_detached: evidence,
        selectors_restored: Evidence::Confirmed,
        inventory_complete: Evidence::Confirmed,
    };
    let snapshot = ReservationSnapshot {
        id,
        capacity,
        wpr1: Wpr1Observation::DisabledVerified,
        vpr_status: Some(0),
        inventory: ReservationInventory {
            wpr: Some(&[]),
            vpr: Some(&[]),
            firmware: Some(&guards),
            display: Some(&[]),
            existing_allocations: Some(&[]),
            other: Some(&[]),
        },
    };
    let protection = ProtectionEvidence {
        id,
        capacity,
        additional_wpr: Some(&[]),
        vpr: Some(&[]),
    };
    let request = GeometryRequest {
        alignment: 0x20000,
        internal_bytes: 16 << 20,
        min_user_bytes: 0x20000,
    };
    let plan = |o| plan_from_protection_evidence(o, capacity, snapshot, protection, request);
    assert_eq!(
        plan(owner),
        Err(ProtectionClosureError::Reservation(
            ReservationError::Ownership {
                gate: OwnershipGate::DisplayDetached,
                evidence,
            }
        ))
    );
    // Positive control, fictional complete hardware proof only.
    assert!(plan(OwnershipReport {
        display_detached: Evidence::Confirmed,
        ..owner
    })
    .is_ok());
}

fn main() {
    use Outcome::*;
    let args: Vec<u32> = std::env::args()
        .skip(1)
        .map(|s| u32::from_str_radix(&s, 16).unwrap())
        .collect();
    let mut before = Sample {
        id: CaptureId {
            gpu_id: 1,
            generation: NonZeroU64::MIN,
        },
        sor: [0x901; 2],
        control: 0,
        vga: 0x803,
        pending: 0x100,
        moving: true,
        power: 1,
        context: std::array::from_fn(|i| {
            if SOR1_VIEWS.contains(&i) {
                0x901
            } else {
                i as u32
            }
        }),
    };
    // On replay keep every sampled word, including repeated reads.
    // Only the pre-ACK inputs come from the sample. Both late states
    // remain counterfactual and cannot certify a hardware transition.
    let (masks, origin) = match args.len() {
        729 => (&args[..], "MATRICE"),
        319 | 877 => {
            let (masks, frame) = args.split_at(args.len() - 310);
            assert_eq!(frame[0], frame[289]);
            before.power = frame[0];
            before.context[..288].copy_from_slice(&frame[1..289]);
            before.context[288..].copy_from_slice(&frame[290..]);
            (masks, "REJEU")
        }
        _ => panic!("missing timeout masks or context"),
    };
    assert!(before.coherent());
    let busy = before.power >> 31 != 0;
    let stopped = Sample {
        sor: [0x900; 2],
        context: std::array::from_fn(|i| {
            if SOR1_VIEWS.contains(&i) {
                0x900
            } else {
                before.context[i]
            }
        }),
        moving: false,
        pending: 0,
        vga: 0x800,
        ..before
    };
    let resumed = Sample {
        pending: 0,
        ..before
    };
    let mut total = 0;
    let mut late = 0;
    let mut blocked = 0;
    let mut seen = 0_u64;
    let mut unresolved = 0;
    for &arg in masks {
        let failures = u8::try_from(arg).unwrap();
        assert!(failures < 128 && (masks.len() == 567 || failures < 64));
        let waits = failures & 63;
        let missing = failures & 64 != 0;
        seen |= 1_u64 << waits;
        total += 1;
        late += usize::from(waits != 0);
        unresolved += usize::from(missing);
        let mut check = |pair, expected| {
            let actual = assess(&before, failures, &pair);
            assert_eq!(actual, expected);
            denied(actual);
            blocked += 1;
        };
        check(
            [stopped; 2],
            if failures == 0 && !busy {
                NeedsIndependentStopProof
            } else {
                Quarantined
            },
        );
        check(
            [resumed; 2],
            if busy || missing {
                Quarantined
            } else {
                ConsoleObserved
            },
        );
        check([stopped, resumed], Quarantined);
        for bad in [
            Sample {
                control: 0x8000_0000,
                ..stopped
            },
            Sample {
                control: 1,
                ..stopped
            },
            Sample {
                power: 0x8000_0001,
                ..stopped
            },
            Sample {
                sor: [0x901, 0x900],
                ..stopped
            },
            Sample {
                sor: [0, 0],
                ..stopped
            },
            Sample {
                moving: true,
                ..stopped
            },
            Sample {
                vga: 0x802,
                ..stopped
            },
            Sample {
                pending: 0x100,
                ..stopped
            },
            Sample {
                pending: 1,
                ..stopped
            },
            Sample {
                id: CaptureId {
                    generation: NonZeroU64::new(2).unwrap(),
                    ..before.id
                },
                ..resumed
            },
        ] {
            check([bad; 2], Quarantined);
        }
    }
    if masks.len() == 729 {
        assert_eq!((total, late, seen), (729, 665, u64::MAX));
    } else if masks.len() == 567 {
        assert_eq!(before.power, 1);
        assert_eq!((total, late, unresolved), (7 * 81, 7 * 65, 3 * 81));
        assert_eq!(masks.iter().filter(|&&m| m == 64).count(), 3 * 16);
        for mask in 0..64 {
            assert_eq!(seen & (1_u64 << mask) != 0, mask & 6 == 0);
        }
    } else {
        assert_eq!(total, 9);
        assert_eq!(masks[0], 0);
    }
    let mut altered = 0;
    for (sample, failures) in [(resumed, 1), (stopped, 0)] {
        for i in 0..sample.context.len() {
            for value in [sample.context[i] ^ 1, 0xbad0_0001] {
                let mut different = sample;
                different.context[i] = value;
                assert_eq!(assess(&before, failures, &[different; 2]), Quarantined);
                altered += 1;
            }
        }
    }
    println!("REPLI_SOR1=PASS SOURCE={origin} CAS={total} CAS_AVEC_EXPIRATION={late} VRAM_REFUS={blocked} CONTEXTE_ALTERE_REFUSE={altered} ETATS_FINAUX=SIMULES REPRISE_MATERIELLE=NON_TESTEE");
}
