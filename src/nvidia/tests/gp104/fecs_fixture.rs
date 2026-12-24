// SPDX-License-Identifier: MIT
// Shared CPU fixture. No bytes from a hardware context are available.
pub fn snap_after_scrub() -> ProtectionSnapshot {
    ProtectionSnapshot {
        vpr_start_word: 0x001d_3000,
        vpr_end_word: 0x01ef_f001,
        vpr_info: 0x0000_002a,
        wpr1: [0x1fff_fe02, 0x0000_0003],
        wpr2: [0x1fff_fe04, 0x0000_0005],
        fwsec_scratch: Some([0x0000_1e00, 0x6860_01d3]),
    }
}

pub fn simulated_fecs_words(base: u64, sparse: bool) -> impl Iterator<Item = (u64, u32)> {
    let count = if sparse { 4 } else { 128 };
    (0..count).map(move |i| (base + 0x20 + i * 4, 0x5a00_0001 + i as u32))
}
