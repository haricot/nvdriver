//! _nv023025rm on the 0208 single-Core path, with 4 heads, 4 SOR and 3
//! third-family objects. The bits cleared on teardown are not simply the
//! bits enabled on creation. These are pure comparisons, never MMIO writes.
pub const MASKS: [(usize, u32); 8] = [
    (0x610090, 1),
    (0x6100a0, 1),
    (0x6100c0, 0x41),
    (0x6108c0, 0x41),
    (0x6110c0, 0x41),
    (0x6118c0, 0x41),
    (0x6100b0, 0x307),
    (0x6100d0, 0x7000f),
];

pub fn after(index: usize, initial: u32) -> u32 {
    initial & !MASKS[index].1
}
