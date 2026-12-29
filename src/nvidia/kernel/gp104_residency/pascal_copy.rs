// SPDX-License-Identifier: MIT
//! Fixed GP10x CE operations. A packet carries no permission to submit it.
//! [D/E] 580.178.04 nvidia-uvm.ko, tools/gp104/pascal_ce_580.py.

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Class {
    PascalA = 0xc0b5,
    PascalB = 0xc1b5,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Aperture {
    Local = 0,
    Coherent = 1,
}

const OP: usize = 19;
const PACKET: usize = 2 + OP * 2;

/// uvm_hal_maxwell_ce_memcopy, default flags, one non-pipelined transfer.
/// The Pascal HAL overrides offset_in_out and membar_sys. Reject truncation
/// of either endpoint, including a transfer straddling the 49-bit limit.
fn encode(
    out: &mut [u32],
    (src, from): (u64, Aperture),
    (dst, to): (u64, Aperture),
    bytes: u32,
) -> Result<(), i32> {
    let n = u64::from(bytes);
    if out.len() != OP
        || n == 0
        || src > (1 << 49) - n
        || dst > (1 << 49) - n
        || (from == to && src.abs_diff(dst) < n)
    {
        return Err(-22);
    }
    out[0] = 0x2002_8098; // SET_SRC_PHYS_MODE, SET_DST_PHYS_MODE
    out[1] = from as u32;
    out[2] = to as u32;
    out[3] = 0x2004_8100; // OFFSET_IN_UPPER .. OFFSET_OUT_LOWER
    out[4] = (src >> 32) as u32;
    out[5] = src as u32;
    out[6] = (dst >> 32) as u32;
    out[7] = dst as u32;
    out[8] = 0x2001_8106; // LINE_LENGTH_IN
    out[9] = bytes;
    out[10] = 0x2001_80c0; // LAUNCH_DMA, pitch, physical src and dst
    out[11] = 0x3182;
    // maxwell_membar_after_transfer orders each transfer separately. A
    // standalone LAUNCH_DMA.FLUSH_ENABLE cannot replace the WFI and MEMBAR.
    out[12] = 0x2001_001e;
    out[13] = 0;
    out[14] = 0x2004_000a;
    out[15] = 0;
    out[16] = 0;
    out[17] = 0;
    out[18] = 0x2800_0000;
    Ok(())
}

/// uvm_hal_maxwell_ce_memcopy_v_to_v, default flags, one non-pipelined
/// virtual-to-virtual transfer followed by Maxwell WFI and Pascal MEMBAR_SYS.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn encode_v_to_v(
    out: &mut [u32; 16],
    src_va: u64,
    dst_va: u64,
    bytes: u32,
) -> Result<(), i32> {
    let n = u64::from(bytes);
    if n == 0 || src_va > (1 << 49) - n || dst_va > (1 << 49) - n || src_va.abs_diff(dst_va) < n {
        return Err(-22);
    }
    out[0] = 0x2004_8100; // OFFSET_IN_UPPER .. OFFSET_OUT_LOWER (subchannel 4)
    out[1] = (src_va >> 32) as u32;
    out[2] = src_va as u32;
    out[3] = (dst_va >> 32) as u32;
    out[4] = dst_va as u32;
    out[5] = 0x2001_8106; // LINE_LENGTH_IN
    out[6] = bytes;
    out[7] = 0x2001_80c0; // LAUNCH_DMA: NON_PIPELINED | SRC_PITCH | DST_PITCH | SRC_VIRTUAL | DST_VIRTUAL
    out[8] = 0x0000_0182;
    out[9] = 0x2001_001e; // HOST WFI
    out[10] = 0;
    out[11] = 0x2004_000a; // PASCAL HOST MEMBAR_SYS
    out[12] = 0;
    out[13] = 0;
    out[14] = 0;
    out[15] = 0x2800_0000;
    Ok(())
}

pub(crate) const CE_COPY_WORDS: usize = 39;

/// Build a complete GP104 GRCE pushbuffer: SET_OBJECT on subchannel 4,
/// two independent virtual-to-virtual copies (each followed by WFI + MEMBAR_SYS),
/// and one host semaphore release. Writes in-place to avoid aggregate memcpy.
#[inline(never)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn encode_vram_copy_pair(
    out: &mut [u32; CE_COPY_WORDS],
    class: Class,
    first: (u64, u64),
    second: (u64, u64),
    bytes: u32,
    signal_va: u64,
    token: u32,
) -> Result<(), i32> {
    if signal_va > (1 << 49) - 4 || !signal_va.is_multiple_of(4) {
        return Err(-22);
    }
    let c0: &mut [u32; 16] = (&mut out[2..18]).try_into().map_err(|_| -22)?;
    encode_v_to_v(c0, first.0, first.1, bytes)?;
    let c1: &mut [u32; 16] = (&mut out[18..34]).try_into().map_err(|_| -22)?;
    encode_v_to_v(c1, second.0, second.1, bytes)?;
    out[0] = 0x2001_8000; // SET_OBJECT on subchannel 4 (NVA06F_SUBCHANNEL_COPY_ENGINE)
    out[1] = class as u32;
    out[34] = 0x2004_0004; // HOST SEMAPHORE_RELEASE (4-byte, matches execute.rs)
    out[35] = (signal_va >> 32) as u32;
    out[36] = signal_va as u32;
    out[37] = token;
    out[38] = 0x0110_0002;
    Ok(())
}

/// Only the coherent page owner builds this packet. Never publish a CPU
/// constant as completion. The second DMA reads the reply after MEMBAR_SYS.
pub(crate) struct Echo([u32; PACKET]);

impl Echo {
    #[inline(always)]
    pub(super) fn new(class: Class, base: u64) -> Result<Self, i32> {
        use super::echo::{COMPLETION, REPLY, SOURCE, WORDS};
        use nv_rs_core::mmu::v2_map::PAGE_4K;
        use Aperture::Coherent;
        if !base.is_multiple_of(PAGE_4K) || base > (1 << 49) - PAGE_4K {
            return Err(-22);
        }
        let mut words = [0; PACKET];
        words[0] = 0x2001_0000; // uvm_hal_maxwell_ce_init
        words[1] = class as u32;
        let reply = (base + REPLY, Coherent);
        encode(
            &mut words[2..2 + OP],
            (base + SOURCE, Coherent),
            reply,
            (WORDS * 4) as u32,
        )?;
        encode(
            &mut words[2 + OP..],
            reply,
            (base + COMPLETION, Coherent),
            4,
        )?;
        Ok(Self(words))
    }

    pub(crate) fn words(&self) -> &[u32; PACKET] {
        &self.0
    }

    // Only the EDU guest and the host fault injector translate these two
    // operations. Reject a packet outside the one pinned page before DMA.
    #[cfg(any(test, nv_rs_edu_guest))]
    pub(super) fn transfers(&self, base: u64) -> Result<[(u64, u64, u32); 2], i32> {
        use super::echo::{COMPLETION, REPLY, SOURCE, WORDS};
        let decode = |start: usize| {
            let at = |i| (u64::from(self.0[start + i]) << 32) | u64::from(self.0[start + i + 1]);
            (at(4), at(6), self.0[start + 9])
        };
        let copies = [decode(2), decode(2 + OP)];
        if copies
            != [
                (base + SOURCE, base + REPLY, (WORDS * 4) as u32),
                (base + REPLY, base + COMPLETION, 4),
            ]
        {
            return Err(-22);
        }
        Ok(copies)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Aperture::{Coherent as Sys, Local as Fb};

    #[test]
    fn gp104_ce_bounds_and_order() {
        let mut words = [0; OP];
        let last = (1_u64 << 49) - 4;
        for (src, dst, size) in [
            (0, 0, 4),
            (0, 2, 4),
            (0, 8, 0),
            (last, 0, 5),
            (0, last, 5),
            (u64::MAX, 0, 4),
        ] {
            assert!(encode(&mut words, (src, Sys), (dst, Sys), size).is_err());
            assert_eq!(words, [0; OP]);
        }
        encode(&mut words, (last, Fb), (last, Sys), 4).unwrap();
        assert_eq!(words[4], 0x1ffff);
        assert!(Echo::new(Class::PascalA, 4).is_err());
        assert!(Echo::new(Class::PascalB, 1 << 49).is_err());
        let mut echo = Echo::new(Class::PascalB, 0x1000).unwrap();
        assert!(echo.transfers(0x1000).is_ok());
        echo.0[2 + OP + 7] ^= 0x1000;
        assert!(echo.transfers(0x1000).is_err());
    }

    #[test]
    fn gp104_ce_580_packets() {
        // The Laboratory also runs this suite on firmware-only hosts.
        // Keep all ten reference vectors active there. If a freshly generated
        // oracle is supplied, require it to match the fixture byte for byte.
        let reference = include_str!("../../tests/gp104/pascal_ce_580.txt");
        if let Some(path) = std::env::var_os("NV_RS_GP104_CE_ORACLE") {
            assert_eq!(std::fs::read_to_string(path).unwrap(), reference);
        }
        let mut lines = reference.lines();
        for class in [Class::PascalA, Class::PascalB] {
            let echo = Echo::new(class, 0x1234_5678_0000).unwrap();
            for (i, (src, dst, size)) in [
                ((0x1234_5678_0040, Sys), (0x1234_5678_0800, Sys), 24),
                ((0x1234_5678_0800, Sys), (0x1234_5678_0f80, Sys), 4),
                ((0x1_0000_0040, Sys), (0x1_f001_0000, Fb), 24),
                ((0x1_f001_0000, Fb), (0x1_0000_0800, Sys), 24),
                ((0x1_f001_0000, Fb), (0x1_f002_0000, Fb), 4096),
            ]
            .into_iter()
            .enumerate()
            {
                let expected: std::vec::Vec<_> = lines
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .map(|w| u32::from_str_radix(w, 16).unwrap())
                    .collect();
                let mut actual = [0; OP];
                encode(&mut actual, src, dst, size).unwrap();
                assert_eq!(&expected[..2], &echo.words()[..2]);
                assert_eq!(&expected[2..], &actual);
                if i < 2 {
                    assert_eq!(&expected[2..], &echo.words()[2 + i * OP..2 + (i + 1) * OP]);
                }
            }
        }
        assert!(lines.next().is_none());
    }

    #[test]
    fn gp104_ce_v_to_v_pair_matches_uvm_oracle() {
        let mut copy0 = [0u32; 16];
        encode_v_to_v(&mut copy0, 0x2_0040_4000, 0x2_0040_5000, 4096).unwrap();
        assert_eq!(
            copy0,
            [
                0x2004_8100,
                0x0000_0002,
                0x0040_4000,
                0x0000_0002,
                0x0040_5000,
                0x2001_8106,
                0x0000_1000,
                0x2001_80c0,
                0x0000_0182,
                0x2001_001e,
                0x0000_0000,
                0x2004_000a,
                0x0000_0000,
                0x0000_0000,
                0x0000_0000,
                0x2800_0000,
            ]
        );
        let mut copy1 = [0u32; 16];
        encode_v_to_v(&mut copy1, 0x2_0040_6000, 0x2_0040_7000, 4096).unwrap();
        assert_eq!(
            copy1,
            [
                0x2004_8100,
                0x0000_0002,
                0x0040_6000,
                0x0000_0002,
                0x0040_7000,
                0x2001_8106,
                0x0000_1000,
                0x2001_80c0,
                0x0000_0182,
                0x2001_001e,
                0x0000_0000,
                0x2004_000a,
                0x0000_0000,
                0x0000_0000,
                0x0000_0000,
                0x2800_0000,
            ]
        );
        // Bounds and overlap checks.
        let last = (1_u64 << 49) - 4;
        for (src, dst, size) in [
            (0x2000, 0x2000, 4096),
            (0x2000, 0x2ff0, 4096),
            (0x2000, 0x3000, 0),
            (last, 0x4000, 5),
            (0x4000, last, 5),
        ] {
            let mut tmp = [0u32; 16];
            assert!(encode_v_to_v(&mut tmp, src, dst, size).is_err());
            assert_eq!(tmp, [0u32; 16]);
        }
        let mut pair = [0u32; CE_COPY_WORDS];
        encode_vram_copy_pair(
            &mut pair,
            Class::PascalA,
            (0x2_0040_4000, 0x2_0040_5000),
            (0x2_0040_6000, 0x2_0040_7000),
            4096,
            0x2_0040_3000,
            0x1234_5679,
        )
        .unwrap();
        assert_eq!(pair[..2], [0x2001_8000, 0x0000_c0b5]);
        assert_eq!(&pair[2..18], &copy0);
        assert_eq!(&pair[18..34], &copy1);
        assert_eq!(
            pair[34..],
            [
                0x2004_0004,
                0x0000_0002,
                0x0040_3000,
                0x1234_5679,
                0x0110_0002
            ]
        );
        let mut bad = [0u32; CE_COPY_WORDS];
        assert!(encode_vram_copy_pair(
            &mut bad,
            Class::PascalA,
            (0x2_0040_4000, 0x2_0040_5000),
            (0x2_0040_6000, 0x2_0040_7000),
            4096,
            0x2_0040_3002,
            0x1234_5679,
        )
        .is_err());
    }
}
