// SPDX-License-Identifier: MIT
//! Coherent Linux DMA page shared by the GR gate and the isolated EDU test.
//! Neither a page nor a packet grants permission to run an engine.
#[cfg(nv_rs_edu_guest)]
use super::super::channel::{cleanup, coherent, PROBE_DMA_BITS};
use super::{
    super::channel::errno,
    pascal_copy::{Class, Echo},
};
use crate::dma::LinuxDma;
#[cfg(nv_rs_edu_guest)]
use core::ffi::c_void;
use nv_rs_core::{
    dma::{Handle, Manager, Pin, PinKind},
    le::idx,
    mmu::v2_map::PAGE_4K,
};

// Private scratch arrangement only. Leave guards on both sides of each
// range and give the completion word its own cache line.
pub(super) const SOURCE: u64 = 64;
pub(super) const REPLY: u64 = PAGE_4K / 2;
pub(super) const COMPLETION: u64 = PAGE_4K - 128;
pub(super) const WORDS: usize = 6;
const CHUNK: usize = 64;

pub(super) struct Pattern([u32; WORDS]);

impl Pattern {
    fn new(gpu: u32, generation: u64, token: u64, second: bool) -> Self {
        // Preserve the full allocation token and generation in the first
        // round. The second mixes different inputs per lane, with a distinct
        // nonzero release tag. The same DMA page is deliberately reused.
        let (lo, hi) = (token as u32, (token >> 32) as u32);
        let (a, b) = (generation as u32, (generation >> 32) as u32);
        let first = [(lo & !3) | 1, lo, hi, gpu, a, b];
        if !second {
            return Self(first);
        }
        let mut next = [
            ((a.rotate_left(11) ^ hi ^ 0x94d0_49bc) & !3) | 2,
            b.rotate_right(9) ^ gpu ^ 0x27d4_eb2f,
            lo.rotate_left(5) ^ a ^ 0x1656_67b1,
            hi.rotate_left(19) ^ b ^ 0x85eb_ca77,
            gpu.rotate_right(7) ^ lo ^ 0xc2b2_ae3d,
            a.rotate_left(23) ^ hi ^ 0x9e37_79b9,
        ];
        for i in 1..WORDS {
            next[i] ^= u32::from(next[i] == first[i]);
        }
        Self(next)
    }

    fn expected_word(&self, offset: u64, complete: bool) -> u32 {
        if offset == COMPLETION {
            return if complete { self.0[0] } else { 0 };
        }
        for start in [SOURCE, REPLY] {
            if let Some(delta) = offset.checked_sub(start) {
                if let Some(&word) = self.0.get((delta / 4) as usize) {
                    return if start == REPLY && !complete {
                        !word
                    } else {
                        word
                    };
                }
            }
        }
        self.0[0] ^ offset as u32
    }
}

pub(super) struct Scratch<'a, const N: usize> {
    pub(super) memory: &'a mut Manager<LinuxDma, N>,
    pub(super) handle: Handle,
    pub(super) base: u64,
    pub(super) flight: Option<Pin>,
}

impl<const N: usize> Scratch<'_, N> {
    // CPU copies are possible only while the Manager has no mapping/work
    // pins. Every other byte is a guard, including the rest of the final line.
    #[inline(never)]
    fn page(&mut self, pattern: &Pattern, complete: bool) -> Result<(), i32> {
        let mut bytes = [0; CHUNK];
        for start in (0..PAGE_4K).step_by(CHUNK) {
            if complete {
                self.memory
                    .read_cpu(self.handle, start, &mut bytes)
                    .map_err(errno)?;
            }
            for at in (0..CHUNK).step_by(4) {
                let word = pattern.expected_word(start + at as u64, complete);
                if !complete {
                    idx::put_u32(&mut bytes, at, word);
                } else if idx::u32(&bytes, at) != word {
                    return Err(-5);
                }
            }
            if !complete {
                self.memory
                    .write_cpu(self.handle, start, &bytes)
                    .map_err(errno)?;
            }
        }
        Ok(())
    }

    #[inline(never)]
    pub(super) fn stage_echo(
        &mut self,
        gpu: u32,
        generation: u64,
        second: bool,
    ) -> Result<Pattern, i32> {
        let info = self.memory.info(self.handle).map_err(errno)?;
        let pattern = Pattern::new(gpu, generation, info.backing.token, second);
        self.page(&pattern, false)?;
        self.memory
            .flush_system_memory(self.handle)
            .map_err(errno)?;
        self.memory
            .sync_for_device(self.handle, 0, PAGE_4K)
            .map_err(errno)?;
        Ok(pattern)
    }

    fn observe_echo(&mut self, expected: u32) -> Result<(), i32> {
        // Synchronize even the release cache line for No-Snoop. Seeing the
        // signal only permits a later acquire and a full data comparison.
        // GET can precede CE execution. Only zero is a pending value.
        for _ in 0..256 {
            self.memory
                .sync_for_cpu(self.handle, COMPLETION, 4)
                .map_err(errno)?;
            let info = self.memory.info(self.handle).map_err(errno)?;
            let mapping = info.mapping.ok_or(-5)?;
            // SAFETY: this dedicated, aligned coherent word is held in-flight
            // and the sole device writer releases it after the echo payload.
            let raw = unsafe {
                self.memory
                    .backend()
                    .read_shared_word(&info.backing, &mapping, COMPLETION)
            }
            .map_err(|e| e.0)?;
            match u32::from_le(raw) {
                0 => core::hint::spin_loop(),
                word if word == expected => return Ok(()),
                _ => return Err(-5),
            }
        }
        Err(-110)
    }

    pub(super) fn in_flight(&self) -> bool {
        self.flight.is_some()
    }

    pub(super) fn retire_echo(
        &mut self,
        drain: impl FnOnce() -> Result<(), i32>,
    ) -> Result<(), i32> {
        if self.in_flight() {
            drain()?;
            if let Some(pin) = self.flight.take() {
                if let Err(failure) = self.memory.unpin(pin) {
                    self.flight = Some(failure.pin);
                    return Err(errno(failure.error));
                }
            }
        }
        Ok(())
    }

    #[inline(never)]
    pub(super) fn exchange<D: ?Sized>(
        &mut self,
        class: Class,
        device: &mut D,
        pattern: &Pattern,
        submit: impl FnOnce(&mut D, &Echo, &mut Manager<LinuxDma, N>) -> Result<(), i32>,
        drain: impl FnOnce(&mut D) -> Result<(), i32>,
    ) -> Result<(), i32> {
        if self.in_flight() {
            return Err(-16);
        }
        let echo = Echo::new(class, self.base)?;
        // Keep the pin across ambiguous submission and drain failures.
        self.flight = Some(
            self.memory
                .pin(self.handle, PinKind::InFlight)
                .map_err(errno)?,
        );
        let observed =
            submit(device, &echo, self.memory).and_then(|()| self.observe_echo(pattern.0[0]));
        self.retire_echo(|| drain(device))?;
        observed?;
        self.memory
            .sync_for_cpu(self.handle, 0, PAGE_4K)
            .map_err(errno)?;
        self.page(pattern, true)
    }
}

// Only EDU owns a standalone context. GP104 must return the probe loan.
#[cfg(nv_rs_edu_guest)]
impl Scratch<'_, 1> {
    pub(super) fn close(&mut self) -> Result<(), i32> {
        if self.in_flight() {
            return Err(-16);
        }
        cleanup(self.memory)
    }
}

/// # Safety
/// Caller owns the only EDU producer, the armed IRQ and a live PCI reference.
/// Each copy returns only after both DMA legs have become idle and both IRQs
/// have been consumed. EDU has no GR, engine class or NVIDIA register lease.
#[cfg(nv_rs_edu_guest)]
#[inline(never)]
pub(crate) unsafe fn check_edu(
    pci: *mut c_void,
    mut copy: impl FnMut(u64, u64, u32),
) -> Result<i32, i32> {
    // SAFETY: the C probe keeps the EDU lease through close.
    let (mut memory, handle, base) =
        unsafe { coherent(pci, PROBE_DMA_BITS, PAGE_4K, PAGE_4K, PAGE_4K - 1) }?;
    let mut scratch = Scratch {
        memory: &mut memory,
        handle,
        base,
        flight: None,
    };
    let result = (|| {
        let mut verified = 0;
        for second in [false, true] {
            let pattern = scratch.stage_echo(0xed, base, second)?;
            scratch.exchange(
                Class::PascalA,
                &mut copy,
                &pattern,
                |copy, packet, _| {
                    for (src, dst, bytes) in packet.transfers(base)? {
                        copy(src, dst, bytes);
                    }
                    Ok(())
                },
                // vm_gp104_irq_copy has already joined both directions.
                |_| Ok(()),
            )?;
            verified += (WORDS * 4) as i32;
        }
        Ok(verified)
    })();
    scratch.close()?;
    result
}
