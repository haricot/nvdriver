// SPDX-License-Identifier: MIT
//! Stock divergence SD-34. One cross-aperture diagnostic on the closing GP104 worker.
//! This is a global L2 operation. Only the opted-in, isolated laboratory
//! path may reach it. It cannot certify completion or advance GP_GET.
use super::LiveEngine;
use nv_rs_core::gpu::legacy_hal::mmu_v2_pascal::Bar1VramSpan as Span;

const LTC_COUNT: u32 = 8;
const CLEAN: u32 = 0x2a4;
const INVALIDATE: u32 = 0x2a0;
pub(super) const LIMIT_NS: u64 = 50_000_000;

#[derive(Default)]
pub(super) struct Diagnostic {
    poll: u16, // The entire command is limited to 50,000 polls.
    phase: u8,
    controllers: u8,
}

fn budget(start: u64) -> Result<(), i32> {
    if crate::clock::LinuxClock.monotonic_ns().wrapping_sub(start) >= LIMIT_NS {
        return Err(-110);
    }
    Ok(())
}

// Reconstruct the binding, never follow an address read from a live GPU.
// The allocation ends with one instance page immediately below USERD.
// Check the root, limit, all four levels, the unused big-page half of
// the dual directory and the complete 64-bit PTE for channel zero.
#[inline(never)]
pub(super) fn translation(e: &LiveEngine, userd: u64) -> Result<(), i32> {
    let binding = e.live_pascal_userd().ok_or(-116)?;
    if userd != 0x1_fec4_0000 || binding.data != userd || binding.bytes != Span::VA {
        return Err(-116);
    }
    let instance = userd - Span::PAGE;
    let table = instance - Span::TABLE_BYTES;
    if binding.programmed_block != (1 << 31) | (instance >> 12) as u32
        || binding.programmed_userd != (1 << 28) | (Span::VA >> 12) as u32
    {
        return Err(-116);
    }
    let layout = Span::new(table, userd, binding.bytes).ok_or(-116)?;
    let check = |address, expected: u64| {
        let low = e.pramin_read32_checked(address).ok_or(-5)?;
        let high = e.pramin_read32_checked(address + 4).ok_or(-5)?;
        if u64::from(low) | (u64::from(high) << 32) != expected {
            return Err(-116);
        }
        Ok(())
    };
    // Same V2 64 KiB video root as bind_pascal_userd_bar1.
    use nv_rs_core::mmu::ramin;
    let root = ramin::encode_pdb(
        Some(ramin::RootDescriptor {
            dma_address: table,
            aperture: ramin::Aperture::Video,
            volatile: false,
        }),
        ramin::Target::Base,
        false,
        ramin::BaseFeatures {
            version2: true,
            big_page_64k: true,
        },
    )
    .map_err(|_| -116)?;
    check(
        instance + u64::from(root.low.offset),
        u64::from(root.low.value) | (u64::from(root.high.value) << 32),
    )?;
    check(instance + 0x208, Span::VA + binding.bytes - 1)?;
    let dirs = layout.directories();
    check(table + dirs[3].0 - 8, 0)?;
    for (offset, word) in dirs {
        check(table + offset, word)?;
    }
    let (offset, word) = layout.pte(0).ok_or(-116)?;
    check(table + offset, word)
}

fn wait(e: &LiveEngine, start: u64, register: u32, mask: u32) -> Result<(), i32> {
    for _ in 0..10_000 {
        let status = e.read_pri_register(register).ok_or(-5)?;
        budget(start)?;
        if status & mask == 0 {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(-110)
}

// _nv045001rm, _nv045002rm, _nv045418rm. Completion is per LTC,
// never a read of the broadcast aperture. The first fault stops the
// sequence. No INVALIDATE may follow an incomplete CLEAN.
#[inline(never)]
fn broadcast(e: &LiveEngine, start: u64, offset: u32, word: u32) -> Result<(), i32> {
    budget(start)?;
    e.write_pascal_register(u64::from(0x17_e000 + offset), word)?;
    for i in 0..LTC_COUNT {
        let address = 0x14_0000 + i * 0x2000 + offset;
        wait(e, start, address, 1)?;
    }
    Ok(())
}

impl Diagnostic {
    pub(super) fn attempted(&self) -> bool {
        self.phase != 0
    }

    pub(super) fn words(&self) -> [u32; 3] {
        [self.poll.into(), self.phase.into(), self.controllers.into()]
    }

    // _nv039656rm cross-aperture verification, GP104 KMS+27b=1:
    // sysmembar, then 20800a6c ALL | CLEAN | WAIT_FB_PULL. _nv058239rm
    // dispatches MS+e78 to _nv045418rm. No LPWR service is installed in
    // this cold owner. No change to the USERD mapping or its cache policy.
    #[inline(never)]
    pub(super) fn synchronize(
        &mut self,
        e: &LiveEngine,
        userd: u64,
        poll: u32,
        start: u64,
        mut guard: impl FnMut() -> Result<(), i32>,
    ) -> Result<(), i32> {
        if self.attempted() || !(2..=50_000).contains(&poll) {
            return Err(-116);
        }
        self.poll = poll as u16;
        self.phase = 1;
        translation(e, userd)?;
        guard()?;
        budget(start)?;
        self.phase = 2;
        let flush = super::super::BUS_FLUSH_REG;
        e.write_pascal_register(flush, 1)?;
        wait(e, start, flush as u32, 3)?;
        self.phase = 3;
        let count = e
            .read_pri_register(nv_rs_core::mmu::placement::LTC_COUNT)
            .ok_or(-5)?
            & 0x1f;
        if count != LTC_COUNT {
            return Err(-116);
        }
        self.controllers = count as u8;
        self.phase = 4;
        broadcast(e, start, CLEAN, 0x7001_0301)?;
        guard()?;
        self.phase = 5;
        broadcast(e, start, INVALIDATE, 0x7000_0301)?;
        self.phase = 6;
        translation(e, userd)?;
        guard()?;
        budget(start)?;
        self.phase = 7;
        Ok(())
    }
}
