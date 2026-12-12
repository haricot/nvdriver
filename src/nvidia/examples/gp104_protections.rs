//! Decode a single archived "journalctl -k -o cat" stream on stdin.
//! A candidate interval never implies enablement, absence, or free VRAM.
use nv_rs_core::{
    gpu::legacy_hal::chip::ChipId,
    mmu::{
        gp10x_reservations::{require_vpr_ready, Gp104ProtectionCandidates, ProtectionCandidate},
        gp10x_vram::Gp10xCapacity,
    },
};
use std::io::{self, Read};

fn decode(log: &str) -> Option<Gp104ProtectionCandidates> {
    let mut values = Vec::new();
    for line in log.lines() {
        let Some(note) = line.strip_prefix("nvidia_rs 0000:01:00.0: bringup note 4c47") else {
            continue;
        };
        let (key, word) = note.split_once(' ')?;
        if key.len() != 4 || word.len() != 8 {
            return None;
        }
        let key = u16::from_str_radix(key, 16).ok()?;
        if (0x100..=0x122).contains(&key) {
            values.push((key, u32::from_str_radix(word, 16).ok()?));
        }
    }
    let mut words = values.into_iter();
    let mut take = |expected| {
        let (key, value) = words.next()?;
        (key == expected).then_some(value)
    };
    if take(0x100)? != 1 {
        return None;
    }
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, take(0x102)?).ok()?;
    let mut wpr = [0; 8];
    let mut vpr = [0; 3];
    for (key, dest) in (0x110..).zip(&mut wpr).chain((0x120..).zip(&mut vpr)) {
        *dest = take(key)?;
    }
    if take(0x101)? != 0 || take(0x100)? != 2 || words.next().is_some() {
        return None;
    }
    Gp104ProtectionCandidates::from_raw(capacity, wpr, vpr).ok()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut log = String::new();
    io::stdin().read_to_string(&mut log)?;
    let c = decode(&log).ok_or("expected exactly one complete GP104 protection observation")?;
    for (name, candidate) in [
        ("WPR1", c.wpr_bounds[0]),
        ("WPR2", c.wpr_bounds[1]),
        ("VPR", c.vpr_bounds),
    ] {
        match candidate {
            ProtectionCandidate::Bounds(r) => println!(
                "{name}_CANDIDATE=[{:#x},{:#x}) BYTES={}",
                r.start,
                r.end,
                r.end - r.start
            ),
            _ => println!("{name}_CANDIDATE={candidate:?}"),
        }
    }
    println!("VPR_STATUS={:#x}", c.vpr.raw[2]);
    println!("VPR_CHECK={:?}", require_vpr_ready(Some(c.vpr.raw[2])));
    println!("ALLOCATION_AUTHORIZED=false");
    Ok(())
}
