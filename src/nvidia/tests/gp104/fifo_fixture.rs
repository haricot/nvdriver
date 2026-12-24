// SPDX-License-Identifier: MIT
// Shared synthetic nine-engine table. GR, CE0 and CE1 use list zero.
fn gp104_fifo_topology() -> Topology {
    let mut topo = Topology::EMPTY;
    topo.pbdma_count = 4;
    topo.runlist_masks[..4].copy_from_slice(&[1, 1, 0x26, 0x58]);
    let engines = [
        (0, 0, 0),
        (7, 19, 0),
        (8, 19, 1),
        (5, 19, 2),
        (1, 16, 0),
        (3, 13, 0),
        (2, 14, 0),
        (4, 14, 1),
        (6, 19, 3),
    ];
    for (i, (tag, kind, instance)) in engines.into_iter().enumerate() {
        // The transfer guard verifies the MC reset bit of every engine.
        let bit = [12, 15, 18, 14, 19, 21, 22, 6, 7][tag as usize];
        let list = if tag < 7 { tag } else { 0 };
        topo.device_words[3 * i..3 * i + 3].copy_from_slice(&[
            0x8000003e | tag << 26 | list << 21 | bit << 9,
            0x80000003 | kind << 2,
            5 | instance << 26 | if tag == 1 { 0x84010 } else { 0 },
        ]);
    }
    topo
}
