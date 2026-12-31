// SPDX-License-Identifier: MIT
//! Diagnostic for one terminal private channel operation. The caller
//! emits the failing step only on error, before the original 0x63f note.
//! No logging, retries or second MMIO reads on the transition path.
use super::{slot, Failure, LiveEngine, NvStatus};

// Stable 0x643 payloads decoded by tools/gp104/report.py.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Step {
    GrBefore = 1,
    Owner = 2,
    SaveGr = 3,
    Buffers = 4,
    Allocator = 5,
    CheckEntry = 6,
    Parked = 7,
    Routes = 8,
    Group = 9,
    Ring = 10,
    Mapping = 11,
    Channel = 12,
    Promotion = 13,
    CheckPrepared = 14,
    ImageBefore = 15,
    InitialList = 16,
    VacantBefore = 17,
    BindCcsr = 18,
    BoundCcsr = 19,
    LoadPrepare = 20,
    LoadSubmit = 21,
    LoadEvent = 22,
    LoadVerify = 23,
    Preempt = 24,
    AfterPreempt = 25,
    UnloadPrepare = 26,
    UnloadSubmit = 27,
    UnloadEvent = 28,
    UnloadVerify = 29,
    IdlePbdma = 30,
    UnbindCcsr = 31,
    VacantAfter = 32,
    RoutesAfter = 33,
    CheckAndDrain = 34,
    ImageAfter = 35,
    CheckWithdrawal = 36,
    EraseList = 37,
    EraseTables = 38,
    CheckFinal = 39,
    AllocatorFinal = 40,
    Generation = 41,
    EraseGr = 42,
    GrAfter = 43,
    ExecAllocation = 44,
    ExecPrepare = 45,
    ExecPut = 46,
    ExecEnable = 47,
    ExecWait = 48,
    ExecSuspend = 49,
    ExecReadback = 50,
    ExecErase = 51,
    ExecConfig = 52,
    EngineCheck = 53,
    EngineEnable = 54,
    EngineInterrupt = 55,
    EngineIdle = 56,
    EngineStop = 57,
    EngineStopped = 58,
}

// The initial TARGET == 0 check precedes scheduling. These five samples
// track the backing image only. Never infer the contents of a live PBDMA
// register or permit retirement from the value of an observation.
#[derive(Default)]
pub(super) struct Target {
    words: [u32; 5],
    count: u8,
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum TargetPoint {
    Suspended,
    Preempted,
    Evicted,
    BeforeDrain,
    Drained,
}

impl Target {
    // Command::prepare pinned this instance two pages above the private
    // push allocation. The worker holds its exclusive ticket throughout,
    // including after INST is unbound. Never follow a new CCSR pointer.
    #[inline(never)]
    pub(super) fn observe(
        &mut self,
        e: &LiveEngine,
        start: u64,
        pages: u64,
        point: TargetPoint,
    ) -> Result<(), i32> {
        let instance = start.checked_add(pages * super::PAGE).ok_or(-116)?;
        if instance != 0x1_fe21_c000
            || start != e.vram_cursor
            || start < e.vram_floor
            || e.pt_quiescence_unconfirmed()
            || self.count != point as u8
        {
            return Err(-116);
        }
        let value = e
            .pramin_read32_checked(instance + 0xac)
            .filter(|&word| word != u32::MAX)
            .ok_or(-5)?;
        self.words[point as usize] = value;
        self.count += 1;
        Ok(())
    }
}

pub(super) enum ModeStats {
    Ce([u32; 12]),
    Sm61([u32; 16]),
    Sm61Dma([u32; 20]),
    MmuFault([u32; 6]),
}

pub(crate) struct Probe {
    pub step: Step,
    pub sample: Option<(u32, u32)>,
    pub rm: Option<u32>,
    pub(crate) execute: bool,
    #[cfg(test)]
    pub(crate) resident_end: bool,
    #[cfg(test)]
    pub(crate) ce_copy: bool,
    #[cfg(test)]
    pub(crate) sm61_compute: bool,
    #[cfg(test)]
    pub(crate) sm61_dma: bool,
    pub(super) engines: super::shared_engines::Window,
    pub(super) userd: super::userd_observation::Observation,
    pub(super) fifo: super::fifo_observation::Observation,
    pub(crate) execution: Option<[u32; 12]>,
    pub(super) mode_stats: Option<ModeStats>,
    pub(super) sm61_diag: Option<u32>,
    pub(crate) dma_flush_after_ack: Option<u32>,
    // Some only after the owner has checked the fixed prefix bounds.
    pub(crate) context_steps: Option<u8>,
    pub(super) progress: Option<[u32; 4]>,
    pub(crate) image: Option<Failure>,
    pub(super) target: Target,
}

impl Probe {
    pub(crate) fn new() -> Self {
        Self {
            step: Step::GrBefore,
            sample: None,
            rm: None,
            execute: false,
            #[cfg(test)]
            resident_end: false,
            #[cfg(test)]
            ce_copy: false,
            #[cfg(test)]
            sm61_compute: false,
            #[cfg(test)]
            sm61_dma: false,
            engines: Default::default(),
            userd: super::userd_observation::Observation::new(),
            fifo: Default::default(),
            execution: None,
            mode_stats: None,
            sm61_diag: None,
            dma_flush_after_ack: None,
            context_steps: None,
            progress: None,
            image: None,
            target: Target::default(),
        }
    }

    pub(super) fn resident_end_enabled(&self) -> bool {
        #[cfg(test)]
        let enabled = self.resident_end;
        #[cfg(not(test))]
        let enabled = {
            unsafe extern "C" {
                fn nv_rs_gp104_rm_resident_end() -> bool;
            }
            // SAFETY: immutable module parameters, no pointers or hardware access.
            unsafe { nv_rs_gp104_rm_resident_end() }
        };
        self.execute && enabled
    }

    pub(crate) fn ce_copy_enabled(&self) -> bool {
        #[cfg(test)]
        let enabled = self.ce_copy && !self.sm61_compute && !self.sm61_dma;
        #[cfg(not(test))]
        let enabled = {
            unsafe extern "C" {
                fn nv_rs_gp104_rm_ce_copy() -> bool;
            }
            // SAFETY: immutable module parameters, no pointers or hardware access.
            unsafe { nv_rs_gp104_rm_ce_copy() }
        };
        self.resident_end_enabled() && enabled
    }

    pub(crate) fn sm61_dma_enabled(&self) -> bool {
        #[cfg(test)]
        let enabled = self.sm61_dma && !self.ce_copy && !self.sm61_compute;
        #[cfg(not(test))]
        let enabled = {
            unsafe extern "C" {
                fn nv_rs_gp104_rm_sm61_dma() -> bool;
            }
            // SAFETY: immutable module parameters, no pointers or hardware access.
            unsafe { nv_rs_gp104_rm_sm61_dma() }
        };
        self.resident_end_enabled() && enabled
    }

    pub(crate) fn sm61_compute_enabled(&self) -> bool {
        #[cfg(test)]
        let enabled = (self.sm61_compute ^ self.sm61_dma) && !self.ce_copy;
        #[cfg(not(test))]
        let enabled = {
            unsafe extern "C" {
                fn nv_rs_gp104_rm_sm61_compute() -> bool;
                fn nv_rs_gp104_rm_sm61_dma() -> bool;
            }
            // SAFETY: immutable module parameters, no pointers or hardware access.
            unsafe { nv_rs_gp104_rm_sm61_compute() || nv_rs_gp104_rm_sm61_dma() }
        };
        self.resident_end_enabled() && enabled
    }

    pub(super) fn exec_pages(&self) -> u64 {
        if self.sm61_compute_enabled() {
            crate::gp104_residency::compute::pascal_sm61::SM61_PAGES
        } else if self.ce_copy_enabled() {
            6
        } else {
            2
        }
    }

    pub(super) fn exec_end_low(&self) -> u32 {
        if self.sm61_compute_enabled() {
            crate::gp104_residency::compute::pascal_sm61::SM61_END_LOW
        } else if self.ce_copy_enabled() {
            super::execute::CE_COPY_END_LOW
        } else {
            super::execute::END_LOW
        }
    }

    // Only the terminal error path records a sample. A missing read must
    // never turn into a synthetic zero or a value from a previous check.
    pub(super) fn matches(
        &mut self,
        e: &LiveEngine,
        reg: u32,
        accept: impl FnOnce(u32) -> bool,
    ) -> bool {
        let Some(value) = e.read_pri_register(reg) else {
            return false;
        };
        if accept(value) {
            return true;
        }
        self.sample = Some((reg, value));
        false
    }

    pub(super) fn stale(&mut self, status: NvStatus) -> i32 {
        self.rm = Some(status.0);
        -116
    }

    pub(super) fn checked(&mut self, status: NvStatus) -> Result<(), i32> {
        slot::checked(status).inspect_err(|_| self.rm = Some(status.0))
    }

    pub(super) fn ce_copy_stats_mut(&mut self) -> Option<&mut [u32; 12]> {
        match &mut self.mode_stats {
            Some(ModeStats::Ce(stats)) => Some(stats),
            _ => None,
        }
    }

    pub(super) fn sm61_stats_mut(&mut self) -> Option<&mut [u32; 16]> {
        match &mut self.mode_stats {
            Some(ModeStats::Sm61(stats)) => Some(stats),
            Some(ModeStats::Sm61Dma(stats)) => (&mut stats[..16]).try_into().ok(),
            _ => None,
        }
    }

    pub(super) fn sm61_dma_tail_mut(&mut self) -> Option<&mut [u32; 4]> {
        match &mut self.mode_stats {
            Some(ModeStats::Sm61Dma(stats)) => (&mut stats[16..20]).try_into().ok(),
            _ => None,
        }
    }

    pub(crate) fn report_fifo(&self, mut note: impl FnMut(u16, u32)) {
        self.fifo.report(&mut note);
        self.engines.report(&mut note);
        self.userd.report(&mut note);
        // Only publish complete records after Command::finish. A partial
        // series has no implicit zeroes and never replaces an earlier error.
        if self.execution.as_ref().is_some_and(|proof| proof[11] != 0) {
            if usize::from(self.target.count) == self.target.words.len() {
                for (index, &word) in self.target.words.iter().enumerate() {
                    note(0x733 + index as u16, word);
                }
            }
            match &self.mode_stats {
                Some(ModeStats::Ce(stats)) => {
                    for (index, &word) in stats.iter().enumerate() {
                        note(0x740 + index as u16, word);
                    }
                }
                Some(ModeStats::Sm61(stats)) => {
                    for (index, &word) in stats.iter().enumerate() {
                        note(0x750 + index as u16, word);
                    }
                }
                Some(ModeStats::Sm61Dma(stats)) => {
                    for (index, &word) in stats[..16].iter().enumerate() {
                        note(0x750 + index as u16, word);
                    }
                    for (index, &word) in stats[16..20].iter().enumerate() {
                        note(0x76a + index as u16, word);
                    }
                    if let Some(word) = self.dma_flush_after_ack {
                        note(0x76e, word);
                        if let Some(steps) = self.context_steps {
                            use nv_rs_core::fifo::load::gp104::window::InitialArena;
                            note(0x76f, (InitialArena::ContextPrefix.span().start >> 12) as u32);
                            note(0x770, (InitialArena::ReserveCompute.span().start >> 12) as u32);
                            note(0x771, u32::from(steps));
                        }
                    }
                }
                Some(ModeStats::MmuFault(_)) | None => {}
            }
        } else {
            self.engines.report_ce_init(&mut note);
            if let Some(word) = self.sm61_diag {
                note(0x760, word);
            }
            if let Some(ModeStats::MmuFault(fault)) = &self.mode_stats {
                for (index, &word) in fault.iter().enumerate() {
                    note(0x764 + index as u16, word);
                }
            }
        }
    }

    // Keep diagnostic temporaries out of the frame holding the probe.
    #[inline(never)]
    pub(crate) fn report(&self, mut note: impl FnMut(u16, u32)) {
        note(0x643, self.step as u32);
        if let Some(f) = self
            .image
            .filter(|_| self.step == Step::ImageAfter && self.execute)
        {
            note(0x647, f.area as u32);
            note(0x648, f.kind as u32);
            note(0x649, f.offset);
            note(0x64a, f.address as u32);
            note(0x64b, (f.address >> 32) as u32);
            note(0x64c, f.expected as u32);
            note(0x64d, (f.expected >> 32) as u32);
            note(0x64e, f.observed as u32);
            note(0x64f, (f.observed >> 32) as u32);
        } else if let Some((reg, value)) = self.sample {
            note(0x644, reg);
            note(0x645, value);
        } else if let Some(status) = self.rm {
            note(0x646, status);
        } else if let Some(progress) = self.progress {
            for (i, word) in progress.into_iter().enumerate() {
                note(0x660 + i as u16, word);
            }
        }
        // A late GR failure follows the already emitted channel proof.
        if self.step != Step::GrAfter {
            self.report_fifo(note);
        }
    }
}
