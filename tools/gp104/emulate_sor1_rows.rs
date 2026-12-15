//! CPU-only comparison of the head-index stores in _nv049182rm.
//! Each synthetic row names the same prebuilt display object. No ROM input.
//! Stop before any class-specific initialization or allocation.
fn main() {
    for repeat in [false, true] {
        let start = u32::from(repeat);
        for row in start..16 {
            for mask in start..16 {
                // In the repeat group row 0 has already covered head 0.
                // +c4 accumulates the mask, but +c8 and +e8 are rebuilt
                // for ALL eight heads using the most recent row alone.
                if mask == 0 {
                    println!("empty {row:x}");
                    continue;
                }
                let index: [u32; 8] =
                    std::array::from_fn(|h| if mask & (1 << h) != 0 { row } else { 0x7f });
                // Match the x86 shift in _nv025057rm. A shifted sentinel
                // is outside the VGA selector. Never treat it as a valid ID.
                let mapped = 1u32.wrapping_shl(index[0]);
                print!(
                    "row {start:x} {row:x} {mask:x} {:x} {mapped:x}",
                    start | mask
                );
                for i in index {
                    let companion = if i == 0x7f { u32::MAX } else { 1 };
                    print!(" {i:x} {companion:x}");
                }
                println!();
            }
        }
    }
}
