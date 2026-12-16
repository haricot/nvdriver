//! CPU-only comparison model. Exact fixed register order, stdin unused.
mod cycle_words;
use cycle_words::{delta, REGS};

fn main() {
    let words: [u32; 21] = std::env::args()
        .skip(1)
        .map(|s| u32::from_str_radix(&s, 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    println!("{REGS:06x?}");
    for limit in [false, true] {
        println!("{:08x?}", delta(words, limit));
    }
}
