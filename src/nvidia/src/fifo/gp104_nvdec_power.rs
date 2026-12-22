//! Private GP104 capability measurement. The PCI probe holds the only host
//! BAR0 lease, before RM publication, with DMA drained and scheduling parked.
//! Only the OBJMC gate changes. No Falcon reset helper, memory transfer,
//! mailbox, interrupt, CPUCTL or firmware write is allowed in this mode.
use super::{
    cursors::Readback, expect, fifo, read, unchanged, Cursors, Io, Topology, TopologyScratch,
    PREEMPT, SCHEDULING_DISABLE,
};
use crate::gpu::{
    gp104_nvdec_ownership::{self as owner, Capacity, NVDEC_BASE},
    gp104_nvdec_signature::{IMAGE_SELECTOR, PMU_SELECTOR},
    nvdec_hs_run::{CPUCTL, HWCFG1, PMC_ENABLE},
};

pub const OFF: u32 = 0x4000_2121;
pub const ON: u32 = OFF | (1 << 15);

// Read-only NVDEC0 diagnostic registers sampled twice while powered and halted.
const STATE_REGS: [(u32, u32); 9] = [
    (NVDEC_BASE + 0x008, 0x9c), // IRQSTAT
    (NVDEC_BASE + 0x018, 0x9d), // IRQMASK
    (NVDEC_BASE + 0x01c, 0x9e), // IRQDEST
    (NVDEC_BASE + 0x048, 0x9f), // ITFEN
    (NVDEC_BASE + 0x040, 0xac), // MAILBOX0
    (NVDEC_BASE + 0x044, 0xad), // MAILBOX1
    (NVDEC_BASE + 0x240, 0xae), // SCTL
    (NVDEC_BASE + 0x294, 0xaf), // READY_STATE (_nv028554rm)
    (NVDEC_BASE + 0x624, 0xce), // BASE2_24 (_nv028445rm)
];

// A failed store may already have reached the device. Keep the debt in
// devres until both posted readbacks and the final ownership check pass.
// A lost lease must never be reacquired by this transaction.
#[derive(Default)]
pub(super) struct Power {
    pub(super) pending: bool,
    pub(super) lost: bool,
}

impl Power {
    #[inline(never)]
    fn guard(&mut self, io: &mut impl Io, baseline: &[u32; 12]) -> Result<(), i32> {
        if self.lost {
            return Err(-116);
        }
        self.lost = true;
        io.owned()?;
        expect(io, 0, 0x1340_00a1)?;
        expect(io, 0xa00, 0x134a_1000)?;
        // Reset, idle and DMA state must remain unchanged on both sides
        // of the gate. These observations grant no PMU or SEC2 ownership.
        for (i, reg) in [0x10a3c0, 0x10a3c4, 0x10a100, 0x10a10c, 0x10a04c]
            .into_iter()
            .enumerate()
        {
            expect(io, reg, baseline[i + 1])?;
        }
        expect(io, 0x87100, baseline[10])?;
        expect(io, 0x8710c, baseline[11])?;
        if io.nvdec_qualify() {
            expect(io, IMAGE_SELECTOR, baseline[8])?;
            expect(io, PMU_SELECTOR, baseline[7])?;
        }
        for list in 0..7 {
            expect(io, 0x2284 + list * 8, 0)?;
        }
        // NVDEC tag 1, PBDMA 2 on the checked Max-Q PTOP profile.
        if read(io, 0x2648)? & 0x8000_e000 != 0 || read(io, 0x3088)? & 0x8000 != 0 {
            return Err(-16);
        }
        expect(io, PREEMPT, 0)?;
        expect(io, SCHEDULING_DISABLE, 127)?;
        io.owned()?;
        self.lost = false;
        Ok(())
    }

    fn gate(&mut self, io: &mut impl Io, baseline: &[u32; 12]) -> Result<u32, i32> {
        self.guard(io, baseline)?;
        let word = read(io, PMC_ENABLE).inspect_err(|_| self.lost = true)?;
        if !matches!(word, OFF | ON) {
            self.lost = true;
            return Err(-116);
        }
        if io.nvdec_qualify() {
            self.lost = true;
            if !owner::parked_route(word, |reg| read(io, reg))? {
                return Err(-116);
            }
            io.owned()?;
            self.lost = false;
        }
        Ok(word)
    }

    fn powered(&mut self, io: &mut impl Io, baseline: &[u32; 12]) -> Result<(), i32> {
        if self.gate(io, baseline)? != ON {
            return Err(-116);
        }
        Ok(())
    }

    #[inline(never)]
    fn measure(&mut self, io: &mut impl Io, baseline: &[u32; 12]) -> Result<Capacity, i32> {
        io.note(0x66, ON);
        // _nv028484rm reads HWCFG1 twice. The count sources of
        // _nv028423rm and _nv028421rm are separate reads of HWCFG.
        // Do not continue into their memory dump or into Falcon+1a0.
        let mut words = [0; 4];
        for i in 0..words.len() {
            // Once ON was observed, an unexpected OFF means the gate
            // changed without our store. Never claim it as a recovery.
            self.powered(io, baseline)
                .inspect_err(|_| self.lost = true)?;
            io.owned().inspect_err(|_| self.lost = true)?;
            let reg = if i < 2 {
                NVDEC_BASE + HWCFG1
            } else {
                Capacity::HWCFG
            };
            words[i] = read(io, reg).inspect_err(|_| io.note(0x73, reg))?;
            io.note(0x67 + i as u32, words[i]);
            if i & 1 != 0 && words[i] != words[i - 1] {
                return Err(-116);
            }
        }
        Capacity::decode(words[2], words[0]).map_err(|_| -71)
    }

    #[inline(never)]
    fn sample_state(&mut self, io: &mut impl Io, baseline: &[u32; 12]) -> Result<(), i32> {
        for &(reg, note) in &STATE_REGS {
            self.powered(io, baseline)
                .inspect_err(|_| self.lost = true)?;
            io.owned().inspect_err(|_| self.lost = true)?;
            let first = read(io, reg).inspect_err(|_| io.note(0x73, reg))?;
            self.powered(io, baseline)
                .inspect_err(|_| self.lost = true)?;
            io.owned().inspect_err(|_| self.lost = true)?;
            let second = read(io, reg).inspect_err(|_| io.note(0x73, reg))?;
            if second != first {
                // Unstable diagnostic word must fail the sample without blocking restore().
                io.note(0x73, reg);
                return Err(-116);
            }
            io.note(note, first);
        }
        Ok(())
    }

    #[inline(never)]
    fn confirm_stop(&mut self, io: &mut impl Io, baseline: &[u32; 12]) -> Result<(), i32> {
        // The entire aperture becomes inaccessible once the PMC bit drops.
        // Qualify both full samples under the original lease before that
        // store. A failed sample must not authorize even a cleanup write.
        let mut first = [0; 2];
        for base in [0x78, 0x7a] {
            let mut pair = [0; 2];
            let stopped = owner::stopped(|reg| {
                self.powered(io, baseline)?;
                io.owned()?;
                let word = read(io, reg)?;
                let slot = usize::from(reg != NVDEC_BASE + CPUCTL);
                pair[slot] = word;
                io.note(base + slot as u32, word);
                Ok::<_, i32>(word)
            })?;
            if !stopped || (base != 0x78 && pair != first) {
                return Err(-16);
            }
            first = pair;
        }
        self.powered(io, baseline)
    }

    #[inline(never)]
    fn restore(
        &mut self,
        io: &mut impl Io,
        baseline: &[u32; 12],
        confirmed: bool,
    ) -> Result<(), i32> {
        // OBJMC+150 -> +158 (_nv043618rm, PTOP column 6) -> +190 ->
        // _nv041568rm. Never overwrite another engine's changed PMC bit.
        let current = self.gate(io, baseline)?;
        io.note(0x6b, current);
        let write = if current == ON {
            if io.nvdec_qualify() {
                self.confirm_stop(io, baseline)
                    .inspect_err(|_| self.lost = true)?;
            }
            io.switch_nvdec(false)
        } else if confirmed {
            self.lost = true;
            return Err(-116);
        } else {
            // The first store failed or was ignored. Do not retry it.
            Ok(())
        };
        for code in [0x6c, 0x6d] {
            let word = self.gate(io, baseline)?;
            io.note(code, word);
            if word != OFF {
                return Err(-116);
            }
        }
        self.pending = false;
        write
    }

    #[inline(never)]
    pub(super) fn run(
        &mut self,
        io: &mut impl Io,
        baseline: &[u32; 12],
        scratch: &mut TopologyScratch,
        topology: &Topology,
        saved: &Cursors,
    ) -> Result<Option<Readback>, i32> {
        if self.pending || self.lost || !io.nvdec_capacity() || !io.nvdec_observe() {
            return Err(-16);
        }
        if self.gate(io, baseline)? != OFF {
            self.lost = true;
            return Err(-116);
        }
        io.note(0x65, OFF);
        self.pending = true;
        let activation = io
            .switch_nvdec(true)
            .and_then(|_| self.powered(io, baseline));
        let confirmed = activation.is_ok();
        let result = activation.and_then(|_| {
            let cap = self.measure(io, baseline)?;
            if io.nvdec_qualify() {
                self.sample_state(io, baseline)?;
            }
            Ok(cap)
        });
        let restore = self.restore(io, baseline, confirmed);
        io.note(0x6e, result.as_ref().err().copied().unwrap_or(0) as u32);
        io.note(0x6f, restore.as_ref().err().copied().unwrap_or(0) as u32);
        // Even a failed capability read may have changed engine state.
        // Qualify release independently from the diagnostic result.
        if self.pending || self.lost {
            return Err(restore.err().unwrap_or(-116));
        }
        self.lost = true;
        fifo::check_parked(scratch, |reg| read(io, reg))?;
        if !unchanged(scratch, topology) {
            return Err(-116);
        }
        super::empty(io, 127, 0x74)?;
        let mut parked = None;
        if io.nvdec_qualify() {
            // Compare all 16 WPR and 4 VPR words twice while still parked.
            // No selector store, and no tolerance for a changed VPR flag:
            // this provider never uploaded or started the image.
            saved.verify(io, None)?;
            parked = Some(saved.readback(io, None)?);
            self.lost = false;
            if self.gate(io, baseline)? != OFF {
                self.lost = true;
                return Err(-116);
            }
            io.note(0x7c, OFF);
        }
        self.lost = false;
        restore?;
        let (imem, dmem) = result?.pages();
        io.note(0x75, u32::from(imem) | (u32::from(dmem) << 16));
        Ok(parked)
    }
}
