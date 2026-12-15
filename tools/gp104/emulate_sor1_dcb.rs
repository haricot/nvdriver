//! Offline oracle counterpart for _nv021805rm and _nv025057rm.
//! The table, display object, optional routing words and resolver response
//! are deliberately synthetic. Inputs from the report are only VGA words.
use std::env;

const DISPLAY_ID: u32 = 0x10;
const RESOLVED_ID: u32 = 0x40;

fn head_mask(value: u32) -> u32 {
    // VGA selector 0x24 (high), then 0x23 (low).
    value & 0xffff
}

fn select(value: u32, table: &[u32; 16], valid: &[u32]) -> u32 {
    let mask = head_mask(value);
    table.iter().enumerate().fold(0, |result, (i, &id)| {
        if mask & (1 << i) != 0 && id != 0 && valid.contains(&id) {
            result | id
        } else {
            result
        }
    })
}

fn main() {
    if env::args().len() == 1 {
        // A permuted ID map, one empty entry, one ID with no object, and
        // one alias. Verify both high and low selectors for all masks.
        let mut table = std::array::from_fn(|i| 1u32 << ((5 * i + 3) % 16));
        table[3] = 0;
        table[11] = table[5];
        let valid = &table[..15];
        for mask in 0..=u16::MAX {
            println!("{:x}", select(0x7812_0000 | u32::from(mask), &table, valid));
        }
        return;
    }
    let words: [u32; 4] = env::args()
        .skip(1)
        .map(|w| u32::from_str_radix(&w, 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    assert_eq!(words.map(head_mask), [1, 0, 0, 0]);
    // Synthetic objects on output index 1. _nv024456rm consults further
    // inputs only for type 2, subtypes 1 and 2. Never supply these as
    // measured values. The last two fixtures differ only in resolver status.
    for (name, entry, kind, subtype, length, data, status) in [
        ("empty", 0, 0, 0, 0, 0, 0),
        ("missing", 2, 0, 0, 0, 0, 0),
        ("plain", DISPLAY_ID, 0, 0, 0, 0, 0),
        ("a", DISPLAY_ID, 2, 1, 0, 0, 0),
        ("b", DISPLAY_ID, 2, 2, 3, 0x1000, 0),
        ("resolved", DISPLAY_ID, 2, 2, 3, 0x1abc, 0),
        ("error", DISPLAY_ID, 2, 2, 3, 0x1abc, 0x65),
    ] {
        let mut table = [0; 16];
        table[0] = entry;
        let mut trace = vec![String::from("lookup")];
        let mut selected = [0u32; 4];
        let mut masks = [0u32; 4];
        let mut request = 0u32;
        for (h, value) in words.iter().enumerate() {
            let reg = 0x619e08 + h * 16;
            for _ in 0..2 {
                trace.push(format!("r:{reg:x}:{value:x}"));
            }
            let id = select(*value, &table, &[DISPLAY_ID]);
            if id == 0 {
                continue;
            }
            // The object's +c8 table contains a synthetic bit index of 3.
            masks[h] = 1 << 3;
            selected[h] = id;
            if kind == 2 {
                let base = 0x61c100 + 0x800 + (subtype - 1) * 0x80;
                trace.push(format!("r:{:x}:{length:x}", base + 4));
                if length != 0 {
                    trace.push(format!("r:{base:x}:{data:x}"));
                    request = data & ((1u64 << (4 * length)) - 1) as u32;
                    if request != 0 && status == 0 {
                        selected[h] = RESOLVED_ID;
                    }
                }
            }
        }
        assert_eq!(&selected[1..], &[0; 3]);
        assert_eq!(&masks[1..], &[0; 3]);
        println!(
            "{name} {entry:x} {kind:x} {subtype:x} {status:x} {request:x} {:x} {:x} {}",
            selected[0],
            masks[0],
            trace.join(",")
        );
    }
}
