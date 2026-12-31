// SPDX-License-Identifier: MIT
//! Word-by-word GP104 SM61 (`0xc1c0` / QMD 2.1) launch image for `add_sm61`.
//! Zero large stack arrays: every word is generated or verified directly
//! over PRAMIN to respect the kernel module's 1024-byte stack limit and avoid
//! `memcpy`/`memset` libcalls.
//!
//! Layout inside the 10-page `roundtrip::bindings(FIFO_VA)` space
//! (`FIFO_VA = 0x2_0040_0000`):
//! - Ring pages 0..2: `FIFO_VA..FIFO_VA+2*PAGE` (already mapped at `0x1fe22a000`)
//! - Physical `start = 0x1fe214000` (`8 * PAGE` below `instance = 0x1fe21c000`):
//!   - `start + 0*PAGE`: `PUSH_VA    = FIFO_VA + 8*PAGE` (RO)
//!   - `start + 1*PAGE`: `SIGNAL_VA  = FIFO_VA + 7*PAGE` (RW; `+0x00` HOST, `+0x10` QMD)
//!   - `start + 2*PAGE`: `INPUT_VA   = FIFO_VA + 2*PAGE` (RO)
//!   - `start + 3*PAGE`: `OUTPUT_VA  = FIFO_VA + 3*PAGE` (RW)
//!   - `start + 4*PAGE`: `PROGRAM_VA = FIFO_VA + 4*PAGE` (RO)
//!   - `start + 5*PAGE`: `CB0_VA     = FIFO_VA + 5*PAGE` (RO)
//!   - `start + 6*PAGE`: `QMD_VA     = FIFO_VA + 6*PAGE` (RW; SKED writes `HW_ONLY_*`)
//!   - `start + 7*PAGE`: `SPAN_VA    = FIFO_VA + 9*PAGE` (RW; `SET_VALID_SPAN_OVERFLOW_AREA`)
use nv_rs_core::mmu::v2_map::PAGE_4K as PAGE;

pub(crate) const FIFO_VA: u64 = 0x2_0040_0000;
pub(crate) const RING_BYTES: u64 = 1024 * 8;
pub(crate) const INPUT_VA: u64 = FIFO_VA + 2 * PAGE;
pub(crate) const OUTPUT_VA: u64 = FIFO_VA + 3 * PAGE;
pub(crate) const PROGRAM_VA: u64 = FIFO_VA + 4 * PAGE;
pub(crate) const CB0_VA: u64 = FIFO_VA + 5 * PAGE;
pub(crate) const QMD_VA: u64 = FIFO_VA + 6 * PAGE;
pub(crate) const SIGNAL_VA: u64 = FIFO_VA + 7 * PAGE;
pub(crate) const PUSH_VA: u64 = FIFO_VA + 8 * PAGE;
pub(crate) const SPAN_VA: u64 = FIFO_VA + 9 * PAGE;
pub(crate) const QMD_COMPLETION_OFF: u64 = 0x10;
pub(crate) const QMD_COMPLETION_VA: u64 = SIGNAL_VA + QMD_COMPLETION_OFF;

pub(crate) const SM61_PAGES: u64 = 8;
pub(crate) const SM61_THREADS: u32 = 257;
pub(crate) const SM61_LEAD_GUARD: u32 = 64;
pub(crate) const SM61_ACTIVE_END: u32 = SM61_LEAD_GUARD + SM61_THREADS;
pub(crate) const PAGE_WORDS: u32 = (PAGE / 4) as u32;
pub(crate) const SM61_GUARD_WORDS: u32 = PAGE_WORDS - SM61_THREADS;
pub(crate) const SM61_PUSH_WORDS: usize = 186;
pub(crate) const SM61_PUSH_BYTES: u32 = (SM61_PUSH_WORDS * 4) as u32;
pub(crate) const SM61_END_LOW: u32 = (PUSH_VA + SM61_PUSH_BYTES as u64) as u32;
pub(crate) const CB0_BYTES: u32 = 512;

/// `.text.add_sm61` (48 u32 words = 0xc0 bytes) from nvcc 12.9 sm_61 cubin
pub(crate) const ADD_SM61_SASS: [u32; 48] = [
    0xe3e0_07f6,
    0x083f_c400,
    0x0087_0001,
    0x4c98_0780,
    0x0217_0000,
    0xf0c8_0000,
    0x0027_0004,
    0x3848_0000,
    0xfcc0_07e5,
    0x001f_8800,
    0x01e7_0000,
    0x3828_0000,
    0x0527_0402,
    0x4c10_8000,
    0x0537_0003,
    0x4c10_0800,
    0xfcc0_07b1,
    0x001f_9c00,
    0x0007_0202,
    0xeed4_2000,
    0x0507_0404,
    0x4c10_8000,
    0x0517_0005,
    0x4c10_0800,
    0xfe21_07e2,
    0x001f_fc00,
    0x0547_0206,
    0x4c10_0000,
    0x0007_0406,
    0xeedc_2000,
    0x0007_000f,
    0xe300_0000,
    0xfc00_07ff,
    0x001f_8000,
    0xff07_000f,
    0xe240_0fff,
    0x0007_0f00,
    0x50b0_0000,
    0x0007_0f00,
    0x50b0_0000,
    0xfc00_07e0,
    0x001f_8000,
    0x0007_0f00,
    0x50b0_0000,
    0x0007_0f00,
    0x50b0_0000,
    0x0007_0f00,
    0x50b0_0000,
];

#[inline]
pub(crate) fn sm61_delta(token: u32) -> u32 {
    (token.rotate_right(9) ^ 0x8000_0001) | 1
}

/// Non-zero, even, distinct from the odd HOST semaphore token.
#[inline]
pub(crate) fn sm61_qmd_payload(token: u32) -> u32 {
    ((token ^ 0x5a3c_96a4) & 0x7fff_fffe) | 2
}

#[inline]
pub(crate) fn sm61_input(token: u32, idx: u32) -> u32 {
    token.rotate_left(5) ^ idx.wrapping_mul(0x9e37_79b1) ^ 0x243f_6a88
}

#[inline]
pub(crate) fn sm61_guard(token: u32, idx: u32) -> u32 {
    let inp = sm61_input(token, idx);
    let sum = inp.wrapping_add(sm61_delta(token));
    let g = inp.rotate_left(13) ^ 0xa5a5_5a5a;
    g ^ u32::from(g == sum)
}

#[inline]
pub(crate) fn sm61_expected_output(token: u32, idx: u32, complete: bool) -> u32 {
    if complete && idx >= SM61_LEAD_GUARD && idx < SM61_ACTIVE_END {
        sm61_input(token, idx).wrapping_add(sm61_delta(token))
    } else {
        sm61_guard(token, idx)
    }
}

#[inline]
pub(crate) fn sm61_fnv1a_word(mut h: u32, word: u32) -> u32 {
    for b in word.to_le_bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Word `idx` of the 256-byte QMD 2.1 matching `compute::pascal::Launch::write_qmd`.
pub(crate) fn sm61_qmd_word(idx: u32, token: u32) -> u32 {
    match idx {
        4 => 1 << 10,                                       // SEMAPHORE_RELEASE_ENABLE0
        5 => 0xf << 26,                                     // invalidate tex/sampler/data caches
        8 => PROGRAM_VA as u32,                             // PROGRAM_OFFSET
        11 => (1 << 26) | (1 << 16),                        // API no-check, CWD L1_SYSMEMBAR
        12 | 13 | 14 => 1,                                  // CTA raster 1x1x1
        18 => (SM61_THREADS << 16) | 0x21,                  // CTA dim0=257, QMD 2.1
        19 => 0x0001_0001,                                  // CTA dim1=1, dim2=1
        20 => 1,                                            // CB0 valid
        23 => QMD_COMPLETION_VA as u32,                     // RELEASE0_ADDRESS_LOWER
        24 => (1 << 31) | (QMD_COMPLETION_VA >> 32) as u32, // 1-word release, upper
        25 => sm61_qmd_payload(token),                      // RELEASE0_PAYLOAD
        29 => 1 << 27,                                      // BARRIER_COUNT = 1
        30 => 7 << 24,                                      // REGISTER_COUNT = 7
        31 => 0x57 << 24,                                   // SASS_VERSION = 0x57 (GP104 raw)
        32 => CB0_VA as u32,                                // CB0 addr lower
        33 => (CB0_VA >> 32) as u32 | (1 << 18) | ((CB0_BYTES >> 4) << 19),
        _ => 0,
    }
}

/// Word `idx` of the 512-byte CB0 matching `compute::pascal::Launch::write_constants`.
pub(crate) fn sm61_cb0_word(idx: u32, token: u32) -> u32 {
    let out_arg = OUTPUT_VA + u64::from(SM61_LEAD_GUARD) * 4;
    let in_arg = INPUT_VA + u64::from(SM61_LEAD_GUARD) * 4;
    match idx {
        0 => 0x0100_0000,
        1 => 0x0300_0000,
        2 => SM61_THREADS,
        3 | 4 | 5 | 6 | 7 => 1,
        8 => 0x00ff_fde0,
        50 => CB0_VA as u32,
        51 => (CB0_VA >> 32) as u32,
        67 => 4,
        80 => out_arg as u32,
        81 => (out_arg >> 32) as u32,
        82 => in_arg as u32,
        83 => (in_arg >> 32) as u32,
        84 => sm61_delta(token),
        _ => 0,
    }
}

/// Word `idx` of the 186-word (744-byte) `0xc1c0` launch pushbuffer.
/// Verified against `libcuda 580.178.04` (`0x434050`, `0x430280`, `0x431800`,
/// `0x434680`, `0x433f20`) and `open-gpu-doc` `clc1c0.h` / `clc06f.h`.
pub(crate) fn sm61_push_word(idx: u32, token: u32) -> u32 {
    match idx {
        0 => 0x2001_2000, // SET_OBJECT (subchannel 1)
        1 => 0x0000_c1c0, // PASCAL_COMPUTE_B
        2 => 0x2001_2040, // NO_OPERATION
        3 => 0,
        4 => 0x2001_20a8, // SET_SHADER_SHARED_MEMORY_WINDOW_A
        5 => 0,
        6 => 0x2001_20a9, // SET_SHADER_SHARED_MEMORY_WINDOW_B
        7 => 0x0100_0000,
        8 => 0x2001_20c4, // SET_SPA_VERSION
        9 => 0x0000_0507, // GP104 raw ISA 5.7
        10..=137 => {
            // 64x SET_CWD_REF_COUNTER (0x0248): 20 TPCs * 64 warps = 0x500 << 8 | (63..0)
            let k = (idx - 10) / 2;
            if (idx - 10).is_multiple_of(2) {
                0x2001_2092
            } else {
                0x0005_0000 | (63 - k)
            }
        }
        138 => 0x2003_2080, // SET_VALID_SPAN_OVERFLOW_AREA_A/B/C (0x0200..0x0208)
        139 => (SPAN_VA >> 32) as u32,
        140 => SPAN_VA as u32,
        141 => PAGE as u32,
        142 => 0x2001_21e4, // SET_SHADER_LOCAL_MEMORY_A (0x0790)
        143 => 0,
        144 => 0x2001_21e5, // SET_SHADER_LOCAL_MEMORY_B (0x0794)
        145 => 0,
        146 => 0x2001_20b9, // SET_SHADER_LOCAL_MEMORY_NON_THROTTLED_A (0x02e4)
        147 => 0,
        148 => 0x2001_20ba, // SET_SHADER_LOCAL_MEMORY_NON_THROTTLED_B (0x02e8)
        149 => 0,
        150 => 0x2001_20bb, // SET_SHADER_LOCAL_MEMORY_NON_THROTTLED_C (0x02ec)
        151 => 0xff,
        152 => 0x2001_20bc, // SET_SHADER_LOCAL_MEMORY_THROTTLED_A (0x02f0)
        153 => 0,
        154 => 0x2001_20bd, // SET_SHADER_LOCAL_MEMORY_THROTTLED_B (0x02f4)
        155 => 0,
        156 => 0x2001_20be, // SET_SHADER_LOCAL_MEMORY_THROTTLED_C (0x02f8)
        157 => 0xff,
        158 => 0x2001_21ec, // SET_SHADER_LOCAL_MEMORY_WINDOW_A (0x07b0)
        159 => 0,
        160 => 0x2001_21ed, // SET_SHADER_LOCAL_MEMORY_WINDOW_B (0x07b4, matches CB0[0x04])
        161 => 0x0300_0000,
        162 => 0x2001_2087, // INVALIDATE_SHADER_CACHES (0x021c)
        163 => 0x0000_1011, // INSTRUCTION | DATA | CONSTANT
        164 => 0x2001_2582, // SET_PROGRAM_REGION_A (0x1608)
        165 => (PROGRAM_VA >> 32) as u32,
        166 => 0x2001_2583, // SET_PROGRAM_REGION_B (0x160c)
        167 => 0,
        168 => 0x2001_20ad, // SEND_PCAS_A (0x02b4)
        169 => (QMD_VA >> 8) as u32,
        170 => 0x2001_20af, // SEND_SIGNALING_PCAS_B (0x02bc)
        171 => 3,           // INVALIDATE | SCHEDULE
        172 => 0x2001_2044, // NVC1C0_WAIT_FOR_IDLE (0x0110)
        173 => 0,
        174 => 0x2001_001e, // HOST WFI
        175 => 0,
        176 => 0x2004_000a, // HOST MEMBAR_SYS
        177 => 0,
        178 => 0,
        179 => 0,
        180 => 0x2800_0000,
        181 => 0x2004_0004, // HOST SEMAPHORE_RELEASE (4-byte)
        182 => (SIGNAL_VA >> 32) as u32,
        183 => SIGNAL_VA as u32,
        184 => token,
        185 => 0x0110_0002,
        _ => 0,
    }
}

/// Hardware-owned QMD 2.1 words (`clc1c0qmd.h`) that SKED may update during execution:
/// - `0..=3`: `OUTER_PUT/GET`, `INNER_GET/PUT`
/// - `6..=7`: `CTA_RASTER_*_RESUME`
/// - `50..=53`: `HW_ONLY_*` (`SPAN_LIST_HEAD_INDEX`, `SKED_NEXT_QMD_POINTER`, etc.)
#[inline]
pub(crate) fn is_qmd_hw_owned_word(idx: u32) -> bool {
    matches!(idx, 0..=3 | 6..=7 | 50..=53)
}

pub(crate) fn sm61_signal_word(idx: u32, host_signal: u32, qmd_signal: u32) -> u32 {
    match idx {
        0 => host_signal,
        4 => qmd_signal,
        _ => 0,
    }
}

pub(crate) struct Sm61Verify {
    pub(crate) active_matched: u32,
    pub(crate) active_hash: u32,
    pub(crate) guard_matched: u32,
    pub(crate) guard_hash: u32,
    pub(crate) input_hash: u32,
    pub(crate) qmd_payload: u32,
}

#[inline(never)]
pub(crate) fn stage_sm61_pages(
    start: u64,
    token: u32,
    dma_io: bool,
    mut write: impl FnMut(u64, u32) -> Result<(), i32>,
) -> Result<(), i32> {
    let push = start;
    let input = start + 2 * PAGE;
    let output = start + 3 * PAGE;
    let program = start + 4 * PAGE;
    let cb0 = start + 5 * PAGE;
    let qmd = start + 6 * PAGE;
    for idx in 0..SM61_PUSH_WORDS as u32 {
        write(push + u64::from(idx) * 4, sm61_push_word(idx, token))?;
    }
    if !dma_io {
        for idx in 0..PAGE_WORDS {
            let off = u64::from(idx) * 4;
            write(input + off, sm61_input(token, idx))?;
            write(output + off, sm61_guard(token, idx))?;
        }
    }
    for (idx, &w) in ADD_SM61_SASS.iter().enumerate() {
        write(program + idx as u64 * 4, w)?;
    }
    for idx in 0..(CB0_BYTES / 4) {
        write(cb0 + u64::from(idx) * 4, sm61_cb0_word(idx, token))?;
    }
    for idx in 0..64u32 {
        write(qmd + u64::from(idx) * 4, sm61_qmd_word(idx, token))?;
    }
    Ok(())
}

#[inline(never)]
pub(crate) fn verify_sm61_pages(
    start: u64,
    token: u32,
    host_signal: u32,
    complete: bool,
    dma_io: bool,
    mut read: impl FnMut(u64) -> Option<u32>,
) -> Result<Option<Sm61Verify>, i32> {
    let qmd_payload = sm61_qmd_payload(token);
    let qmd_expected = if complete { qmd_payload } else { 0 };
    let push = start;
    let signal = start + PAGE;
    let input = start + 2 * PAGE;
    let output = start + 3 * PAGE;
    let program = start + 4 * PAGE;
    let cb0 = start + 5 * PAGE;
    let qmd = start + 6 * PAGE;
    let span = start + 7 * PAGE;

    for idx in 0..PAGE_WORDS {
        let off = u64::from(idx) * 4;
        if read(push + off) != Some(sm61_push_word(idx, token)) {
            return Err(-116);
        }
        if read(signal + off) != Some(sm61_signal_word(idx, host_signal, qmd_expected)) {
            return Err(-116);
        }
        let prog_exp = ADD_SM61_SASS.get(idx as usize).copied().unwrap_or(0);
        if read(program + off) != Some(prog_exp) {
            return Err(-116);
        }
        let cb0_exp = if idx < CB0_BYTES / 4 {
            sm61_cb0_word(idx, token)
        } else {
            0
        };
        if read(cb0 + off) != Some(cb0_exp) {
            return Err(-116);
        }
        let qmd_got = read(qmd + off).ok_or(-5)?;
        let qmd_exp = if idx < 64 {
            sm61_qmd_word(idx, token)
        } else {
            0
        };
        if (!complete || !is_qmd_hw_owned_word(idx)) && qmd_got != qmd_exp {
            return Err(-116);
        }
        let span_got = read(span + off).ok_or(-5)?;
        if !complete && span_got != 0 {
            return Err(-116);
        }
    }

    if dma_io {
        // In DMA mode VRAM slots 2 and 3 must stay strictly zero (no VRAM fallback).
        for idx in 0..PAGE_WORDS {
            let off = u64::from(idx) * 4;
            if read(input + off) != Some(0) || read(output + off) != Some(0) {
                return Err(-116);
            }
        }
        return Ok(None);
    }

    let mut input_hash = 0x811c_9dc5u32;
    let mut active_hash = 0x811c_9dc5u32;
    let mut guard_hash = 0x811c_9dc5u32;
    let mut active_matched = 0u32;
    let mut guard_matched = 0u32;
    for idx in 0..PAGE_WORDS {
        let off = u64::from(idx) * 4;
        let got_in = read(input + off).ok_or(-5)?;
        if got_in != sm61_input(token, idx) {
            return Err(-116);
        }
        input_hash = sm61_fnv1a_word(input_hash, got_in);

        let got_out = read(output + off).ok_or(-5)?;
        if got_out != sm61_expected_output(token, idx, complete) {
            return Err(-116);
        }
        if idx >= SM61_LEAD_GUARD && idx < SM61_ACTIVE_END {
            active_matched += 1;
            active_hash = sm61_fnv1a_word(active_hash, got_out);
        } else {
            guard_matched += 1;
            guard_hash = sm61_fnv1a_word(guard_hash, got_out);
        }
    }
    Ok(complete.then_some(Sm61Verify {
        active_matched,
        active_hash,
        guard_matched,
        guard_hash,
        input_hash,
        qmd_payload,
    }))
}

#[inline(never)]
pub(crate) fn stage_sm61_host_pages(
    token: u32,
    mut write_chunk: impl FnMut(u32, u32, &[u32]) -> Result<(), i32>,
) -> Result<(), i32> {
    // Keep the scratch buffer small enough for inline kernel stores.
    const CHUNK: usize = 8;
    let mut buf = [0u32; CHUNK];
    for start in (0..PAGE_WORDS).step_by(CHUNK) {
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = sm61_input(token, start + i as u32);
        }
        write_chunk(1, start, &buf)?;
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = sm61_guard(token, start + i as u32);
        }
        write_chunk(2, start, &buf)?;
    }
    Ok(())
}

#[inline(never)]
pub(crate) fn verify_sm61_host_pages(
    token: u32,
    complete: bool,
    mut read_chunk: impl FnMut(u32, u32, &mut [u32]) -> Result<(), i32>,
) -> Result<Option<Sm61Verify>, i32> {
    const CHUNK: usize = 8;
    let mut buf = [0u32; CHUNK];
    // Slot 0: sysmem flush page must stay all zero before and after DMA.
    for start in (0..PAGE_WORDS).step_by(CHUNK) {
        read_chunk(0, start, &mut buf)?;
        for &w in &buf {
            if w != 0 {
                return Err(-116);
            }
        }
    }
    let mut input_hash = 0x811c_9dc5u32;
    for start in (0..PAGE_WORDS).step_by(CHUNK) {
        read_chunk(1, start, &mut buf)?;
        for (i, &got) in buf.iter().enumerate() {
            let idx = start + i as u32;
            if got != sm61_input(token, idx) {
                return Err(-116);
            }
            input_hash = sm61_fnv1a_word(input_hash, got);
        }
    }
    let mut active_hash = 0x811c_9dc5u32;
    let mut guard_hash = 0x811c_9dc5u32;
    let mut active_matched = 0u32;
    let mut guard_matched = 0u32;
    for start in (0..PAGE_WORDS).step_by(CHUNK) {
        read_chunk(2, start, &mut buf)?;
        for (i, &got) in buf.iter().enumerate() {
            let idx = start + i as u32;
            if got != sm61_expected_output(token, idx, complete) {
                return Err(-116);
            }
            if idx >= SM61_LEAD_GUARD && idx < SM61_ACTIVE_END {
                active_matched += 1;
                active_hash = sm61_fnv1a_word(active_hash, got);
            } else {
                guard_matched += 1;
                guard_hash = sm61_fnv1a_word(guard_hash, got);
            }
        }
    }
    Ok(complete.then_some(Sm61Verify {
        active_matched,
        active_hash,
        guard_matched,
        guard_hash,
        input_hash,
        qmd_payload: sm61_qmd_payload(token),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_rs_core::compute::pascal::{self, Bindings};

    #[test]
    fn sm61_qmd_and_cb0_match_pascal_rs_bit_for_bit() {
        let token = 0x7477_e19fu32;
        let payload = sm61_qmd_payload(token);
        assert_eq!(payload % 2, 0);
        assert_ne!(payload, 0);
        assert_ne!(payload, token);
        let sequence = (payload - 2) / 4;
        let b = Bindings {
            fifo: FIFO_VA,
            input: INPUT_VA,
            output: OUTPUT_VA,
            program: PROGRAM_VA,
            constants: CB0_VA,
            qmd: QMD_VA,
            completion: SIGNAL_VA,
            push: PUSH_VA,
        };
        let launch = b.launch(SM61_THREADS, sequence, sm61_delta(token)).unwrap();
        let mut qmd = [0u8; pascal::QMD_BYTES];
        launch.write_qmd(&mut qmd);
        for i in 0..64u32 {
            let mut expected =
                u32::from_le_bytes(qmd[i as usize * 4..i as usize * 4 + 4].try_into().unwrap());
            // QMD RELEASE0 intentionally targets SIGNAL_VA + QMD_COMPLETION_OFF (+0x10)
            // so the GPU QMD release and the HOST semaphore release (+0x00) never collide.
            if i == 23 {
                expected += QMD_COMPLETION_OFF as u32;
            }
            assert_eq!(sm61_qmd_word(i, token), expected, "qmd word {i}");
        }
        // CB0 prefix [0..0x140) and constant size match Launch::write_constants.
        // Our kernel intentionally offsets input/output by SM61_LEAD_GUARD words.
        let mut cb0 = [0u8; pascal::CB0_BYTES];
        launch.write_constants(&mut cb0);
        for i in 0..80u32 {
            let expected =
                u32::from_le_bytes(cb0[i as usize * 4..i as usize * 4 + 4].try_into().unwrap());
            assert_eq!(sm61_cb0_word(i, token), expected, "cb0 prefix word {i}");
        }
        assert_eq!(sm61_cb0_word(80, token), (OUTPUT_VA + 0x100) as u32);
        assert_eq!(sm61_cb0_word(81, token), ((OUTPUT_VA + 0x100) >> 32) as u32);
        assert_eq!(sm61_cb0_word(82, token), (INPUT_VA + 0x100) as u32);
        assert_eq!(sm61_cb0_word(83, token), ((INPUT_VA + 0x100) >> 32) as u32);
        assert_eq!(sm61_cb0_word(84, token), sm61_delta(token));
        for i in 85..128u32 {
            assert_eq!(sm61_cb0_word(i, token), 0);
        }
    }

    #[test]
    fn sm61_push_method_headers_and_guard_invariants() {
        let token = 0x1357_9bdfu32;
        assert_eq!(sm61_push_word(1, token), 0xc1c0);
        assert_eq!(sm61_push_word(9, token), 0x0507);
        assert_eq!(sm61_push_word(10, token), 0x2001_2092);
        assert_eq!(sm61_push_word(11, token), 0x0005_003f);
        assert_eq!(sm61_push_word(136, token), 0x2001_2092);
        assert_eq!(sm61_push_word(137, token), 0x0005_0000);
        assert_eq!(sm61_push_word(138, token), 0x2003_2080);
        assert_eq!(sm61_push_word(139, token), (SPAN_VA >> 32) as u32);
        assert_eq!(sm61_push_word(140, token), SPAN_VA as u32);
        assert_eq!(sm61_push_word(141, token), PAGE as u32);
        assert_eq!(sm61_push_word(142, token), 0x2001_21e4);
        assert_eq!(sm61_push_word(144, token), 0x2001_21e5);
        assert_eq!(sm61_push_word(146, token), 0x2001_20b9);
        assert_eq!(sm61_push_word(150, token), 0x2001_20bb);
        assert_eq!(sm61_push_word(151, token), 0xff);
        assert_eq!(sm61_push_word(152, token), 0x2001_20bc);
        assert_eq!(sm61_push_word(156, token), 0x2001_20be);
        assert_eq!(sm61_push_word(157, token), 0xff);
        assert_eq!(sm61_push_word(158, token), 0x2001_21ec);
        assert_eq!(sm61_push_word(160, token), 0x2001_21ed);
        assert_eq!(sm61_push_word(161, token), 0x0300_0000);
        assert_eq!(sm61_push_word(162, token), 0x2001_2087);
        assert_eq!(sm61_push_word(163, token), 0x0000_1011);
        assert_eq!(sm61_push_word(164, token), 0x2001_2582);
        assert_eq!(sm61_push_word(165, token), 2);
        assert_eq!(sm61_push_word(168, token), 0x2001_20ad);
        assert_eq!(sm61_push_word(169, token), (QMD_VA >> 8) as u32);
        assert_eq!(sm61_push_word(170, token), 0x2001_20af);
        assert_eq!(sm61_push_word(171, token), 3);
        assert_eq!(sm61_push_word(172, token), 0x2001_2044);
        assert_eq!(sm61_push_word(184, token), token);
        assert_eq!(sm61_push_word(185, token), 0x0110_0002);
        assert_eq!(SM61_END_LOW, 0x0040_82e8);
        assert_eq!(SM61_GUARD_WORDS, 767);
        for idx in 0..PAGE_WORDS {
            let inp = sm61_input(token, idx);
            let sum = inp.wrapping_add(sm61_delta(token));
            let guard = sm61_guard(token, idx);
            assert_ne!(guard, sum, "guard collided at {idx}");
        }
        assert!(is_qmd_hw_owned_word(0) && is_qmd_hw_owned_word(3));
        assert!(is_qmd_hw_owned_word(6) && is_qmd_hw_owned_word(7));
        assert!(is_qmd_hw_owned_word(50) && is_qmd_hw_owned_word(53));
        for w in [4u32, 5, 8, 11, 18, 23, 24, 25, 31, 32, 33, 49, 54, 64] {
            assert!(!is_qmd_hw_owned_word(w), "qmd word {w} must be immutable");
        }
    }
}
