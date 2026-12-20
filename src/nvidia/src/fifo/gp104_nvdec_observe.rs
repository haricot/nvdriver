//! Read-only additions to the private GP104 scheduling window.
//! check_parked has validated the NVDEC PTOP chain (instance 0, 0x84000)
//! and disabled_mask has matched tag 1 -> 0x8f99e100 -> MC 0x41 -> bit 15.
//! Never address the gated NVDEC Falcon, including HWCFG and DMACTL.
use super::{compare_word, expect, identity, read, Io, PREEMPT, SCHEDULING_DISABLE};
use crate::{
    gpu::{
        display::REG_FUSE_STATUS_OPT_DISPLAY,
        lsfm_mask::{FUSE_BLOCK, FUSE_WORD, JTAG_REGISTER},
        nvdec_hs_run::gp104::{RangeRegisters, SIZE, VPR_FUSE},
    },
    mmu::gp10x_probe::vpr_decode,
};

#[derive(Default)]
pub(super) struct Inputs {
    // Slots d0..d9 and e0..e9. An omitted word has no note. Its controlling
    // word must match before the second pass can take the same branch.
    pub(super) raw: [u32; 10],
    vpr_active: bool,
}

fn guard(io: &mut impl Io) -> Result<(), i32> {
    identity(io)?;
    expect(io, PREEMPT, 0)?;
    expect(io, SCHEDULING_DISABLE, 127)?;
    Ok(())
}

impl Inputs {
    #[inline(never)]
    fn sample(
        &mut self,
        io: &mut impl Io,
        repeat: bool,
        slot: usize,
        reg: u32,
    ) -> Result<u32, i32> {
        io.owned()?;
        let word = read(io, reg).inspect_err(|_| io.note(0xf2, reg))?;
        let base = if repeat { 0xe0 } else { 0xd0 };
        io.note(base + slot as u32, word);
        if repeat {
            compare_word(io, reg, word, self.raw[slot])?;
        } else {
            self.raw[slot] = word;
        }
        Ok(word)
    }

    #[inline(never)]
    pub(super) fn before(&mut self, io: &mut impl Io, repeat: bool) -> Result<(), i32> {
        guard(io)?;
        // _nv030951rm and _nv028946rm via _nv029004rm. JTAG bit 3
        // selects a diagnostic, never permission to start a Falcon.
        let jtag = self.sample(io, repeat, 0, JTAG_REGISTER)?;
        self.sample(io, repeat, 1, FUSE_BLOCK + FUSE_WORD)?;
        self.sample(io, repeat, 2, 0x10_e5f8)?; // _nv016734rm
        let again = self.sample(io, repeat, 3, JTAG_REGISTER)?;
        compare_word(io, JTAG_REGISTER, again, jtag)?;
        if self.sample(io, repeat, 4, REG_FUSE_STATUS_OPT_DISPLAY)? & 1 == 0 {
            // _nv016737rm and _nv028552rm issue distinct display reads.
            self.sample(io, repeat, 5, 0x62_7100)?;
            self.sample(io, repeat, 6, 0x62_7100)?;
        }
        // _nv045505rm. SIZE[15:0] alone decides whether BASE is read.
        RangeRegisters::read(|reg| self.sample(io, repeat, if reg == SIZE { 7 } else { 8 }, reg))?;
        guard(io)
    }

    #[inline(never)]
    pub(super) fn after(
        &mut self,
        io: &mut impl Io,
        repeat: bool,
        words: &[u32; 11],
    ) -> Result<(), i32> {
        guard(io)?;
        // _nv045404rm uses the direct fuse aperture on the active path.
        // Refuse inverted active bounds locally, without assuming GPU+914.
        let vpr = vpr_decode::indexed([words[8], words[9], words[10]]);
        self.vpr_active = vpr.flag;
        if vpr.flag {
            if vpr.start > vpr.last_inclusive {
                return Err(-71);
            }
            self.sample(io, repeat, 9, VPR_FUSE)?;
        }
        guard(io)
    }

    // Only the observed predicates. ACR+384 is sticky, and 0x4c0 is
    // diagnostic. Neither the object's old state nor LSFM policy is known.
    pub(super) fn flags(&self) -> u32 {
        let w = &self.raw;
        let display = w[4] & 1 == 0;
        let set_384 = display && (w[5] & 0x40 != 0 || w[6] & 0x10 == 0);
        (w[1] & 1)
            | u32::from(w[2] & 0xf0_0000 != 0) << 1
            | u32::from(display) << 2
            | u32::from(set_384) << 3
            | u32::from(w[7] & 0xffff != 0) << 4
            | u32::from(self.vpr_active) << 5
            | u32::from(self.vpr_active && w[9] & 1 == 0) << 6
    }
}
