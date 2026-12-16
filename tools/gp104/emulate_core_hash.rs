//! CPU-only EVO 0208 reference for one previously unbound 4 KiB object.
//! The table allocation and memory properties are inputs, not policy.
use std::io::{self, BufRead, Write};

#[path = "../../src/nvidia/src/gpu/evo_context.rs"]
mod evo_context;
use evo_context::{Object, ENTRIES};

fn write_words(memory: &mut [u8], offset: usize, words: &[u32]) {
    for (i, &word) in words.iter().enumerate() {
        let start = offset + 4 * i;
        memory[start..start + 4].copy_from_slice(&word.to_le_bytes());
    }
}

fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let numbers: Vec<u32> = line?
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        let [client, name, ch, unit, bus, kind, write, cache, tag, used, fault]: [u32; 11] =
            numbers.try_into().unwrap();
        assert!(name != 0 && ch < 32 && bus & 4095 == 0);
        assert!(matches!(kind, 1..=3) && write < 2 && cache < 2 && tag < 256);
        assert!(used <= 512 && fault <= 4);
        let record = Object {
            name,
            unit,
            kind: kind as u8,
            tag: tag as u8,
            flag_120: write != 0,
            flag_124: cache != 0,
        }
        .record(client, ch as u8, bus.into())
        .unwrap();
        let first = record.first;
        let mut occupied = [false; ENTRIES];
        for i in 0..used as usize {
            occupied[(first + i) % ENTRIES] = true;
        }
        let mut image = vec![0xa5; 32768];
        let mut remove = None;
        let (status, trace) = if fault == 1 {
            (0x51, "A")
        } else if fault == 2 {
            (0x1a, "AMF")
        } else {
            write_words(&mut image, record.offset as usize, &record.words);
            let free = (0..ENTRIES)
                .map(|i| (first + i) % ENTRIES)
                .find(|&i| !occupied[i]);
            match free {
                None => (0x67, "AMUF"),
                Some(_) if fault == 3 => (0x1a, "AMUPF"),
                Some(i) => {
                    write_words(&mut image, i * 8, &record.entry);
                    remove = Some(i);
                    (0, "AMUPCF")
                }
            }
        };
        // _nv037490rm can return success when the zero write failed. The
        // software mirror can also survive a rejected publication. Neither
        // failure permits an owner to reclaim a real page based on status.
        let stale_mirror = trace == "AMUPF";
        writeln!(out, "{first} {status} {trace} {}", u8::from(stale_mirror))?;
        out.write_all(&image)?;
        if let Some(i) = remove {
            if fault != 4 {
                write_words(&mut image, i * 8, &[0; 2]);
            }
        }
        out.write_all(&image)?;
    }
    Ok(())
}
