//! Compare complete GP104 PRAMIN leaf traces. The kernel wrapper also
//! verifies fresh storage and checks selector writes independently.
use nv_rs_abi::NvStatus;
use nv_rs_core::{
    gpu::display::evo_context::Object,
    mmu::pramin::{Registers, Window},
};
use std::io::{self, BufRead};

struct Replay<'a> {
    stream: std::slice::ChunksExact<'a, u64>,
}

impl Registers for Replay<'_> {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        let op = self.stream.next().unwrap();
        assert_eq!(&op[..2], &[0, u64::from(offset)]);
        Ok(op[2].try_into().unwrap())
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
        assert_eq!(
            self.stream.next().unwrap(),
            &[1, u64::from(offset), u64::from(value)]
        );
        Ok(())
    }
}

fn main() {
    let mut cases = std::collections::BTreeSet::new();
    let mut operations = 0;
    for line in io::stdin().lock().lines() {
        let data: Vec<_> = line
            .unwrap()
            .split_whitespace()
            .map(|w| u64::from_str_radix(w, 16).unwrap())
            .collect();
        let [base, initial, name, bus] = <[u64; 4]>::try_from(&data[..4]).unwrap();
        assert!(cases.insert([base, initial, name, bus]));
        assert!(base > u64::from(u32::MAX) && base & 65535 == 0);
        let mut io = Replay {
            stream: data[4..].chunks_exact(3),
        };
        assert!(io.stream.remainder().is_empty());
        operations += io.stream.len();
        let object = Object {
            name: name.try_into().unwrap(),
            unit: 0x102,
            kind: 1,
            tag: 0,
            flag_120: false,
            flag_124: false,
        };
        let record = object.record(77, 0, bus).unwrap();
        let slot = (record.first * 8) as u64;
        let mut window = Window::new();
        for (off, words) in [
            (u64::from(record.offset), record.words.as_slice()),
            (slot, record.entry.as_slice()),
            (slot, &[0; 2]),
        ] {
            let bytes: Vec<_> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
            window.write(&mut io, base + off, &bytes).unwrap();
            let mut observed = vec![0xcd; bytes.len()];
            window.read(&mut io, base + off, &mut observed).unwrap();
            assert_eq!(observed, bytes);
            assert_eq!(window.base(&mut io).unwrap(), (initial & 0xffffff) << 16);
            assert!(!window.recovery_required());
        }
        assert!(io.stream.next().is_none());
    }
    assert_eq!(cases.len(), 24);
    println!("GP104_EVO_PRAMIN_580=24/24 OPERATIONS={operations} GPU=NON");
}
