// SPDX-License-Identifier: MIT
//! Host-only replay of physical descriptor insertions. No device handles.
use nv_rs_core::mmu::placement::{gp104_initial_region, Region, RegionTable};

fn main() {
    let mut args = std::env::args().skip(1);
    while let Some(ltc) = args.next() {
        let ltc = u32::from_str_radix(&ltc, 16).unwrap();
        let original = gp104_initial_region(ltc, 0x208).unwrap();
        let mut table = RegionTable::<16>::from_regions(&[original]).unwrap();
        for _ in 0..3 {
            let mut word = || u64::from_str_radix(&args.next().unwrap(), 16).unwrap();
            let base = word();
            let limit = word();
            let index = table
                .insert(Region {
                    base,
                    limit,
                    reserved_bytes: limit + 1 - base,
                    reserved: true,
                    ..original
                })
                .unwrap();
            print!("{index}");
            for r in table.regions() {
                for value in [
                    r.base,
                    r.limit,
                    r.reserved_bytes,
                    u64::from(r.reserved),
                    u64::from(r.performance),
                    u64::from(r.compressed),
                    u64::from(r.iso),
                    u64::from(r.protected),
                    u64::from(r.internal_heap),
                    u64::from(r.lost_on_suspend),
                ] {
                    print!(" {value}");
                }
            }
            println!();
        }
    }
}
