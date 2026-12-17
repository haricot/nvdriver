//! Replay GP104 layout observations against the existing Pascal planner.
//! All console/firmware regions are synthetic. Never emit a hardware grant.
use nv_rs_core::mmu::{
    gp106::{self, DisplayReservation, HeapSizes, HiddenConfig, Inputs},
    gp10x_reservations::VBIOS_GUARD_BYTES,
    placement::{Region, RegionTable},
};
use std::io::{self, BufRead};

fn regions(words: &[u64]) -> Vec<Region> {
    assert_eq!(words.len() % 10, 0);
    words
        .chunks_exact(10)
        .map(|w| Region {
            base: w[0],
            limit: w[1],
            reserved_bytes: w[2],
            reserved: w[3] != 0,
            performance: w[4].try_into().unwrap(),
            compressed: w[5] != 0,
            iso: w[6] != 0,
            protected: w[7] != 0,
            internal_heap: w[8] != 0,
            lost_on_suspend: w[9] != 0,
        })
        .collect()
}

fn main() {
    let mut cases = std::collections::BTreeSet::new();
    let mut overlaps = 0;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let data: Vec<Vec<u64>> = line
            .split(';')
            .map(|s| {
                s.split_whitespace()
                    .map(|w| u64::from_str_radix(w, 16).unwrap())
                    .collect()
            })
            .collect();
        assert_eq!(data.len(), 4);
        let [console, guard, war, entries, attribute, base, offset, word] =
            <[u64; 8]>::try_from(data[0].as_slice()).unwrap();
        assert!(matches!(console, 0 | 0x400000 | 0x4000000));
        assert!(matches!(guard, 0 | 0x100000 | 0x200000));
        assert!(matches!(entries, 0 | 0x1000) && matches!(attribute, 0 | 0x400000));
        assert!(war <= 1 && cases.insert((console, guard, war, entries, attribute)));
        let before = regions(&data[1]);
        let mut table = RegionTable::<16>::from_regions(&before).unwrap();
        let hidden_bytes = gp106::hidden_aperture_bytes::<()>(
            |reg| {
                assert_eq!(reg, 0x2a78);
                Ok(entries as u32)
            },
            HiddenConfig::PHYSICAL,
        )
        .unwrap();
        let layout = gp106::prepare_regions(
            Inputs {
                framebuffer_range: 0x208,
                ltc_count: 8,
                ltc_geometry: 0x401c0002,
                hidden_bytes,
                workaround: war != 0,
                display: Some(DisplayReservation {
                    instance_bytes: 0x8000,
                    heads: 4,
                }),
                memory_extra: None,
                heap: HeapSizes {
                    attribute: attribute as u32,
                    runlists: 0,
                    userd: 0,
                    context: 0,
                    fault: 0,
                },
            },
            &mut table,
        )
        .unwrap();
        let store = layout.comptag.unwrap();
        let actual = [
            layout.usable,
            layout.megabytes,
            u64::from(before[0].performance),
            layout.ranges.hidden_base,
            layout.ranges.hidden_limit,
            layout.levels.directory_bytes / 4096,
            layout.levels.table_count,
            layout.reserved.page_directory,
            layout.reserved.page_tables,
            layout.reserved.size,
            u64::from(store.lines),
            store.request.size,
            store.request.alignment,
            u64::from(store.request.small_pages),
            layout.reserved_base,
            layout.reserved_size,
            layout.usable_after,
            layout.internal_base,
            layout.internal_end,
        ];
        assert_eq!(actual.as_slice(), data[2], "{:?}", data[0]);
        assert_eq!(table.regions(), regions(&data[3]), "{:?}", data[0]);
        let r = layout.display_instance.unwrap();
        assert_eq!(layout.ltc_count, 8);
        assert_eq!(layout.reserved_base, base);
        assert_eq!(r.start, base + offset);
        assert_eq!(r.start & 0xffff, 0);
        assert_eq!(r.end - r.start, 0x8000);
        assert_eq!((r.start >> 8) | 9, word);
        assert!(r.end <= base + layout.reserved.bar1_instance);
        assert!(r.end <= layout.usable - guard);
        assert!(r.start >= layout.internal_end && r.start >= console);
        for region in before.iter().filter(|v| v.reserved || v.protected) {
            assert!(r.end <= region.base || r.start > region.limit);
        }
        let conflict = r.end > layout.usable - VBIOS_GUARD_BYTES;
        assert_eq!(conflict, guard == 0);
        overlaps += usize::from(conflict);
    }
    assert_eq!((cases.len(), overlaps), (72, 24));
    println!("GP104_580_PLACEMENT=72/72 CONFLIT_SANS_GARDE=24/24 HORS_GARDE=48/48 DROIT_VRAM=NON");
}
