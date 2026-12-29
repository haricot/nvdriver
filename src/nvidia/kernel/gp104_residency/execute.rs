// SPDX-License-Identifier: MIT
//! A single host-class release on the private Pascal channel. No external
//! command, VA, mapping, channel or scheduling bit is accepted.
use super::{
    clear, pfifo_probe::TargetPoint, view, Channels, Engine, List, LiveEngine, Probe,
    RunlistChannel, Step, FIFO_VA, PAGE, RING_BYTES, SCHED_DISABLE_REG,
};
use nv_rs_core::{
    channels::{GpEntry, HostFormat},
    fifo::USERD_BYTES,
    gpu::gp104_compute::GrReadback,
    mmu::{v2_map::encode_v2_pte, vram::Range},
};

const PUSH: u64 = FIFO_VA + RING_BYTES;
pub(super) const END_LOW: u32 = (PUSH + 48) as u32;
pub(super) const CE_COPY_END_LOW: u32 =
    (PUSH + 4 * crate::gp104_residency::compute::pascal_copy::CE_COPY_WORDS as u64) as u32;
const SIGNAL: u64 = PUSH + PAGE;
const SRC0_VA: u64 = PUSH + 2 * PAGE;
const DST0_VA: u64 = PUSH + 3 * PAGE;
const SRC1_VA: u64 = PUSH + 4 * PAGE;
const DST1_VA: u64 = PUSH + 5 * PAGE;
const PARKED: u32 = 0x7f;
const RUNNING: u32 = PARKED & !1;
const PAGE_WORDS: usize = (PAGE / 4) as usize;

// Deterministic per-token patterns and distinct guards for the two 4 KiB
// VRAM-to-VRAM copies. Computed word-by-word to avoid large stack buffers.
pub(super) fn pattern_a(token: u32, idx: u32) -> u32 {
    token.rotate_left(7) ^ idx.wrapping_mul(0x9e37_79b1) ^ 0x51a7_3c9d
}
pub(super) fn sentinel_a(token: u32, idx: u32) -> u32 {
    let pat = pattern_a(token, idx);
    let s = pat.rotate_left(13) ^ 0xa5a5_5a5a;
    s ^ u32::from(s == pat)
}
pub(super) fn pattern_b(token: u32, idx: u32) -> u32 {
    let a = pattern_a(token, idx);
    let b = token.rotate_right(5) ^ idx.wrapping_mul(0x85eb_ca6b) ^ 0xc2b2_ae35;
    b ^ u32::from(b == a)
}
pub(super) fn sentinel_b(token: u32, idx: u32) -> u32 {
    let pat = pattern_b(token, idx);
    let s = pat.rotate_right(11) ^ 0x3c3c_c3c3;
    s ^ u32::from(s == pat)
}
fn fnv1a_word(mut h: u32, word: u32) -> u32 {
    for b in word.to_le_bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

#[inline(never)]
fn stage_ce_data(e: &LiveEngine, start: u64, token: u32) -> Result<(), i32> {
    let src0 = start + 2 * PAGE;
    let dst0 = start + 3 * PAGE;
    let src1 = start + 4 * PAGE;
    let dst1 = start + 5 * PAGE;
    for idx in 0..PAGE_WORDS as u32 {
        let off = u64::from(idx) * 4;
        e.pramin_write32_checked(src0 + off, pattern_a(token, idx))
            .map_err(|_| -5)?;
        e.pramin_write32_checked(dst0 + off, sentinel_a(token, idx))
            .map_err(|_| -5)?;
        e.pramin_write32_checked(src1 + off, pattern_b(token, idx))
            .map_err(|_| -5)?;
        e.pramin_write32_checked(dst1 + off, sentinel_b(token, idx))
            .map_err(|_| -5)?;
    }
    Ok(())
}

#[inline(never)]
fn check_ce_page(
    e: &LiveEngine,
    base: u64,
    token: u32,
    word: fn(u32, u32) -> u32,
) -> Result<(u32, u32), i32> {
    let mut matched = 0u32;
    let mut hash = 0x811c_9dc5u32;
    for idx in 0..PAGE_WORDS as u32 {
        let got = e
            .pramin_read32_checked(base + u64::from(idx) * 4)
            .ok_or(-5)?;
        if got != word(token, idx) {
            return Err(-116);
        }
        matched += 1;
        hash = fnv1a_word(hash, got);
    }
    Ok((matched, hash))
}

// 580.178.04 uvm_hal_maxwell_host_semaphore_release with clear push flags.
// uvm_hal_wfi_membar dispatches host +18 and +20 to Maxwell WFI and
// Pascal MEMBAR_SYS. RELEASE_SIZE_4BYTE, explicit WFI already emitted.
// The entry itself uses libcuda's C06F USER writer (0x433f20), never
// the privileged UVM GPFIFO encoder.
fn packet(token: u32) -> [u32; 12] {
    [
        0x2001_001e,
        0,
        0x2004_000a,
        0,
        0,
        0,
        0x2800_0000,
        0x2004_0004,
        (SIGNAL >> 32) as u32,
        SIGNAL as u32,
        token,
        0x0110_0002,
    ]
}
fn descriptor(bytes: u32) -> Result<u64, i32> {
    GpEntry::encode(HostFormat::PascalUser, PUSH, bytes, false)
        .map(|d| d.0)
        .map_err(|_| -22)
}

pub(super) struct Command {
    pub(super) start: u64,
    userd: u64,
    token: u32,
    pub(super) pages: u64,
    pub(super) end_low: u32,
    ce_copy: bool,
}
impl Command {
    // Extend the leaf already covering the GPFIFO. No new table may
    // appear below the instance in the descending heap.
    #[inline(never)]
    pub(super) fn prepare(
        e: &mut LiveEngine,
        table: &Channels,
        m: RunlistChannel,
        ring: u64,
        p: &mut Probe,
    ) -> Result<Self, i32> {
        p.step = Step::ExecAllocation;
        if m.channel != 0
            || m.tsg != 0
            || m.instance_address != e.vram_cursor
            || e.live_pascal_userd().ok_or(-116)?.data != m.userd_address
            || m.instance_address != 0x1_fe21_c000
            || ring != 0x1_fe22_a000
            || !e.tracked_channels.is_empty()
            || !e.tracked_tsgs.is_empty()
        {
            return Err(-116);
        }
        let ce_copy = p.ce_copy_enabled();
        let pages = p.exec_pages();
        let end_low = p.exec_end_low();
        let start = e.alloc_vram(pages * PAGE, PAGE).ok_or(-28)?;
        if start + pages * PAGE != m.instance_address {
            return Err(-116);
        }
        clear(e, start, m.instance_address, None)?;
        let cmd = Self {
            start,
            userd: m.userd_address,
            token: (crate::clock::LinuxClock.monotonic_ns() as u32 & 0x7fff_ffff) | 1,
            pages,
            end_low,
            ce_copy,
        };
        for (va, pa, ro) in [(PUSH, start, true), (SIGNAL, start + PAGE, false)] {
            e.map_rm_default_vram_with_flags(va, pa, PAGE, 0, ro, false, false)
                .map_err(|_| -5)?;
        }
        if ce_copy {
            for (va, pa, ro) in [
                (SRC0_VA, start + 2 * PAGE, true),
                (DST0_VA, start + 3 * PAGE, false),
                (SRC1_VA, start + 4 * PAGE, true),
                (DST1_VA, start + 5 * PAGE, false),
            ] {
                e.map_rm_default_vram_with_flags(va, pa, PAGE, 0, ro, false, false)
                    .map_err(|_| -5)?;
            }
        }
        p.step = Step::ExecPrepare;
        cmd.mappings(e, table, ring)?;
        if ce_copy {
            use crate::gp104_residency::compute::pascal_copy::{
                encode_vram_copy_pair, Class, CE_COPY_WORDS,
            };
            let mut words = [0u32; CE_COPY_WORDS];
            encode_vram_copy_pair(
                &mut words,
                Class::PascalA,
                (SRC0_VA, DST0_VA),
                (SRC1_VA, DST1_VA),
                PAGE as u32,
                SIGNAL,
                cmd.token,
            )?;
            for (i, &w) in words.iter().enumerate() {
                e.pramin_write32_checked(start + 4 * i as u64, w)
                    .map_err(|_| -5)?;
            }
            stage_ce_data(e, start, cmd.token)?;
        } else {
            for (i, w) in packet(cmd.token).into_iter().enumerate() {
                e.pramin_write32_checked(start + 4 * i as u64, w)
                    .map_err(|_| -5)?;
            }
        }
        e.pramin_write64_checked(ring, descriptor(cmd.packet_bytes())?)
            .map_err(|_| -5)?;
        e.flush_bus_checked().map_err(|_| -5)?;
        let _ = cmd.image(e, ring, 0, false)?;
        Ok(cmd)
    }

    fn packet_bytes(&self) -> u32 {
        if self.ce_copy {
            4 * crate::gp104_residency::compute::pascal_copy::CE_COPY_WORDS as u32
        } else {
            48
        }
    }

    fn mappings(&self, e: &LiveEngine, table: &Channels, ring: u64) -> Result<(), i32> {
        let v = view(e, table);
        let link = v.gr_link().ok_or(-116)?;
        if e.vram_cursor != self.start
            || self.start < e.vram_floor
            || link.instance != self.start + self.pages * PAGE
            || link.root + PAGE != ring
            || link.gpfifo != FIFO_VA
            || e.pt_quiescence_unconfirmed()
            || e.live_pascal_userd().ok_or(-116)?.data != self.userd
        {
            return Err(-116);
        }
        let tables = Range {
            start: link.instance + PAGE,
            end: ring,
        };
        for (va, pa, ro) in [
            (FIFO_VA, ring, false),
            (FIFO_VA + PAGE, ring + PAGE, false),
            (PUSH, self.start, true),
            (SIGNAL, self.start + PAGE, false),
        ] {
            if v.gr_pte(link.root, tables, va) != Some(encode_v2_pte(pa, 0, 0, ro, false)) {
                return Err(-116);
            }
        }
        if self.ce_copy {
            for (va, pa, ro) in [
                (SRC0_VA, self.start + 2 * PAGE, true),
                (DST0_VA, self.start + 3 * PAGE, false),
                (SRC1_VA, self.start + 4 * PAGE, true),
                (DST1_VA, self.start + 5 * PAGE, false),
            ] {
                if v.gr_pte(link.root, tables, va) != Some(encode_v2_pte(pa, 0, 0, ro, false)) {
                    return Err(-116);
                }
            }
        }
        Ok(())
    }
    #[inline(never)]
    fn image(
        &self,
        e: &LiveEngine,
        ring: u64,
        result: u32,
        complete: bool,
    ) -> Result<Option<[u32; 4]>, i32> {
        let entry = descriptor(self.packet_bytes())?;
        for (base, size, data) in [
            (ring, RING_BYTES, &[entry as u32, (entry >> 32) as u32][..]),
            (self.start + PAGE, PAGE, &[result][..]),
        ] {
            for off in (0..size).step_by(4) {
                if e.pramin_read32_checked(base + off)
                    != Some(data.get(off as usize / 4).copied().unwrap_or(0))
                {
                    return Err(-116);
                }
            }
        }
        if self.ce_copy {
            use crate::gp104_residency::compute::pascal_copy::{
                encode_vram_copy_pair, Class, CE_COPY_WORDS,
            };
            let mut words = [0u32; CE_COPY_WORDS];
            encode_vram_copy_pair(
                &mut words,
                Class::PascalA,
                (SRC0_VA, DST0_VA),
                (SRC1_VA, DST1_VA),
                PAGE as u32,
                SIGNAL,
                self.token,
            )?;
            for off in (0..PAGE).step_by(4) {
                let expected = words.get(off as usize / 4).copied().unwrap_or(0);
                if e.pramin_read32_checked(self.start + off) != Some(expected) {
                    return Err(-116);
                }
            }
            check_ce_page(e, self.start + 2 * PAGE, self.token, pattern_a)?;
            let (m0, h0) = check_ce_page(
                e,
                self.start + 3 * PAGE,
                self.token,
                if complete { pattern_a } else { sentinel_a },
            )?;
            check_ce_page(e, self.start + 4 * PAGE, self.token, pattern_b)?;
            let (m1, h1) = check_ce_page(
                e,
                self.start + 5 * PAGE,
                self.token,
                if complete { pattern_b } else { sentinel_b },
            )?;
            return Ok(complete.then_some([m0, h0, m1, h1]));
        }
        let words = packet(self.token);
        for off in (0..PAGE).step_by(4) {
            if e.pramin_read32_checked(self.start + off)
                != Some(words.get(off as usize / 4).copied().unwrap_or(0))
            {
                return Err(-116);
            }
        }
        Ok(None)
    }

    fn sample(&self, e: &LiveEngine, p: &mut Probe, start: Option<u64>) -> Result<[u32; 3], i32> {
        p.progress = None;
        // _nv027839rm compares the VRAM USERD GP_GET and GP_PUT pair.
        let get = e.pramin_read32_checked(self.userd + 0x88).ok_or(-5)?;
        if let (1, Some(t)) = (get, start) {
            p.userd.pramin(t);
        }
        let put = e.pramin_read32_checked(self.userd + 0x8c).ok_or(-5)?;
        let signal = e.pramin_read32_checked(self.start + PAGE).ok_or(-5)?;
        if let (true, Some(t)) = (signal == self.token, start) {
            p.userd.signal(t);
        }
        p.progress = Some([get, put, signal, self.token]);
        Ok([get, put, signal])
    }
    #[cfg(not(test))]
    fn put(&self, e: &LiveEngine) -> Result<(), i32> {
        unsafe extern "C" {
            fn nv_rs_pci_gp104_private_put(pci: *mut core::ffi::c_void) -> i32;
        }
        // SAFETY: pinned by the worker through retirement. C independently
        // verifies the ticket and restricts the store to channel zero.
        match unsafe { nv_rs_pci_gp104_private_put(e.pci) } {
            0 => Ok(()),
            rc => Err(rc),
        }
    }
    #[cfg(test)]
    fn put(&self, e: &LiveEngine) -> Result<(), i32> {
        super::super::tests::mock_private_put(e.pci, self.userd)
    }

    fn running(
        &self,
        e: &LiveEngine,
        loaded: List,
        engines: &mut super::shared_engines::Window,
        step: &mut Step,
    ) -> Result<u32, i32> {
        let mask = e.read_pri_register(SCHED_DISABLE_REG as u32).ok_or(-5)?;
        if mask != RUNNING
            || List::read(e)? != loaded
            || e.read_pri_register(super::EVENTS) != Some(0)
            || e.read_pri_register(super::gr::PMC_ENABLE) != Some(super::shared_engines::ACTIVE)
        {
            return Err(-116);
        }
        if e.read_pri_register(0x2100).ok_or(-5)? != 0 {
            // An unmasked PBDMA interrupt can precede the first poll.
            // Retain its source without acknowledging the summary.
            if !engines.poll(e, true)? {
                *step = Step::EngineInterrupt;
            }
            return Err(-116);
        }
        Ok(mask)
    }
    #[inline(never)]
    fn wait(&self, e: &LiveEngine, loaded: List, p: &mut Probe) -> Result<[u32; 3], i32> {
        let start = crate::clock::LinuxClock.monotonic_ns();
        let mask = self.running(e, loaded, &mut p.engines, &mut p.step)?;
        p.step = Step::ExecWait;
        let (mut advanced, mut released) = (false, false);
        let resident_end = p.resident_end_enabled();
        let mut witness = None;
        for poll in 1..=50_000u32 {
            self.running(e, loaded, &mut p.engines, &mut p.step)?;
            let [get, put, signal] = self.sample(e, p, Some(start))?;
            if put != 1
                || get > 1
                || ((advanced || p.userd.advanced()) && get != 1)
                || (signal != 0 && signal != self.token)
                || (released && signal == 0)
            {
                return Err(-116);
            }
            // At most sixteen periodic comparisons plus one for each
            // first witness. Even on a transition require the regular
            // triplet and a stable final bracket before retirement.
            let compare = poll.is_power_of_two()
                || (!advanced && get == 1)
                || (!released && signal == self.token);
            // Require two complete, successive BAR1 observations of the
            // exact end of this packet, each with a matching VRAM signal.
            let previous = released && p.userd.leading(self.end_low);
            advanced = get == 1;
            released = signal == self.token;
            p.fifo.poll(e)?;
            let clean = p.engines.poll(e, false)?;
            // Only a fresh, complete sample can release the wait. In
            // particular, a pending Get/Put pair cannot pass between polls.
            let complete = clean
                && compare
                && p.userd.compare(
                    e,
                    self.userd,
                    start,
                    poll,
                    [get, put],
                    self.pages,
                    self.end_low,
                )?;
            let elapsed = crate::clock::LinuxClock.monotonic_ns().wrapping_sub(start);
            p.fifo.elapsed(elapsed);
            if !clean {
                p.step = Step::EngineInterrupt;
                return Err(-116);
            }
            if elapsed >= super::visibility::LIMIT_NS {
                break;
            }
            // After L2 the leading BAR1 pair must stay at the packet end.
            // If GP_GET now agrees, require the entire bracket on that poll.
            if compare
                && p.userd.l2.attempted()
                && (!p.userd.at_end(self.end_low) || (advanced && p.userd.advanced() && !complete))
            {
                return Err(-116);
            }
            if compare
                && previous
                && released
                && p.userd.leading(self.end_low)
                && !p.userd.l2.attempted()
            {
                if !p.execute || !p.engines.active {
                    return Err(-116);
                }
                // SD-34. This is diagnostic work inside the original
                // deadline. Never count the triggering sample as success.
                let result = p.userd.l2.synchronize(e, self.userd, poll, start, || {
                    self.running(e, loaded, &mut p.engines, &mut p.step)?;
                    p.engines.live(e)
                });
                p.fifo
                    .elapsed(crate::clock::LinuxClock.monotonic_ns().wrapping_sub(start));
                result?;
                continue;
            }
            // SD-34 opt-in. The resident route may end the active wait
            // only on the second post-L2 observation. A late match or
            // any failure cannot be retried on a later periodic poll.
            if resident_end
                && p.userd.l2.attempted()
                && matches!(poll, 4 | 8)
                && released
                && !advanced
                && !p.userd.advanced()
            {
                let (id, ns) = p.userd.candidate(poll, self.end_low)?;
                if !p.fifo.resident(false, &id)
                    || e.pramin_read32_checked(self.start + PAGE).ok_or(-5)? != self.token
                {
                    return Err(-116);
                }
                self.running(e, loaded, &mut p.engines, &mut p.step)?;
                p.engines.live(e)?;
                let checked = crate::clock::LinuxClock.monotonic_ns().wrapping_sub(start);
                p.fifo.elapsed(checked);
                if checked >= super::visibility::LIMIT_NS {
                    break;
                }
                if poll == 4 {
                    witness = Some((id, ns));
                } else {
                    let (first, first_ns) = witness.ok_or(-116)?;
                    if !super::pbdma_observation::same_identity(&first, &id) || first_ns > ns {
                        return Err(-116);
                    }
                    p.userd.resident.first_ns = first_ns;
                    p.userd.resident.token = self.token;
                    return Ok([mask, get, signal]);
                }
            }
            if advanced && released && complete {
                self.running(e, loaded, &mut p.engines, &mut p.step)?;
                return Ok([mask, get, signal]);
            }
            core::hint::spin_loop();
        }
        // A transport or L2 timeout can also return -110. Only a
        // normally exhausted poll loop allows one final diagnostic.
        p.userd.wait_expired = true;
        Err(-110)
    }

    #[inline(never)]
    fn parked_window(&self, e: &LiveEngine, loaded: List, p: &Probe) -> Result<(), i32> {
        if !p.execute
            || !p.engines.active
            || !p.fifo.clean(true)
            || e.read_pri_register(SCHED_DISABLE_REG as u32) != Some(PARKED)
            || List::read(e)? != loaded
            || e.read_pri_register(super::EVENTS) != Some(0)
            || e.read_pri_register(0x2100) != Some(0)
            || e.read_pri_register(super::gr::PMC_ENABLE) != Some(super::shared_engines::ACTIVE)
            || e.live_pascal_userd().ok_or(-116)?.data != self.userd
        {
            return Err(-116);
        }
        super::shared_engines::quiet(e)
    }

    // One bounded, read-only revalidation with all lists parked. A
    // semaphore alone cannot show that the descriptor and payload still
    // match. Preserve the active sample and its original deadline.
    #[inline(never)]
    fn suspended(
        &self,
        e: &LiveEngine,
        loaded: List,
        p: &mut Probe,
        table: &Channels,
        ring: u64,
    ) -> Result<(), i32> {
        if p.userd.retirement.parked != 0 {
            return Err(-116);
        }
        self.parked_window(e, loaded, p)?;
        let r = &mut p.userd.retirement;
        r.token = self.token;
        r.parked = 1;
        let signal = self.start + PAGE;
        let first = e.pramin_read32_checked(signal).ok_or(-5)?;
        p.userd.retirement.first = first;
        p.userd.retirement.parked = 2;
        if first != self.token {
            return Err(-116);
        }
        self.mappings(e, table, ring)?;
        let _ = self.image(e, ring, self.token, true)?;
        p.userd.retirement.parked = 3;
        let second = e.pramin_read32_checked(signal).ok_or(-5)?;
        p.userd.retirement.second = second;
        p.userd.retirement.parked = 4;
        if second != self.token {
            return Err(-116);
        }
        self.parked_window(e, loaded, p)?;
        p.userd.suspended(e, self.userd, self.pages, self.end_low)?;
        if p.userd.resident.token != 0
            && (p.userd.resident.token != self.token
                || !p.fifo.resident(true, &p.userd.resident_id(self.end_low)?))
        {
            return Err(-116);
        }
        // An expired wait never authorizes preemption, even if all reads
        // now agree. Stop immediately on any failed read or guard.
        if p.userd.wait_expired {
            return Err(-110);
        }
        if p.userd.resident.token != 0 {
            p.target
                .observe(e, self.start, self.pages, TargetPoint::Suspended)?;
        }
        self.parked_window(e, loaded, p)?;
        Ok(())
    }

    #[inline(never)]
    pub(super) fn issue(
        &self,
        e: &LiveEngine,
        loaded: List,
        p: &mut Probe,
        table: &Channels,
        ring: u64,
    ) -> Result<(), i32> {
        super::parked(e, p)?;
        p.step = Step::ExecPut;
        if loaded.entries != 2
            || List::read(e)? != loaded
            || self.userd != e.live_pascal_userd().ok_or(-116)?.data
        {
            return Err(-116);
        }
        let initial = self.sample(e, p, None)?;
        if initial != [0; 3] {
            return Err(-116);
        }
        p.fifo.before(e)?;
        p.step = Step::EngineInterrupt;
        p.engines.before(e)?;
        if !p.fifo.clean(false) {
            return Err(-116);
        }
        p.step = Step::ExecPut;
        self.put(e)?;
        e.flush_pascal_bar1()?;
        let posted = self.sample(e, p, None)?;
        if posted != [0, 1, 0] {
            return Err(-116);
        }
        p.step = Step::ExecEnable;
        let disabled = e.read_pri_register(SCHED_DISABLE_REG as u32).ok_or(-5)?;
        if disabled != PARKED
            || List::read(e)? != loaded
            || e.read_pri_register(0x2100) != Some(0)
            || e.read_pri_register(super::gr::PMC_ENABLE) != Some(super::shared_engines::ACTIVE)
        {
            return Err(-116);
        }
        p.engines.live(e)?;
        // _nv028277rm. Only list zero can run. From the first attempted
        // enable, no exit (including a posted-write failure) can skip the
        // re-park attempt. An uncertain result pins the entire generation.
        let result = e
            .write_pascal_register(SCHED_DISABLE_REG, disabled & !1)
            .and_then(|_| self.wait(e, loaded, p));
        let phase = p.step;
        p.step = Step::ExecSuspend;
        e.write_pascal_register(SCHED_DISABLE_REG, disabled)?;
        let mask = e.read_pri_register(SCHED_DISABLE_REG as u32).ok_or(-5)?;
        if mask != PARKED {
            return Err(-116);
        }
        // The schedule mask has already been restored and read back.
        // Never add further reads after a transport or consistency fault.
        if result.is_ok() {
            p.fifo.after(e)?;
            p.step = Step::EngineInterrupt;
            p.engines.after(e)?;
            if !p.fifo.clean(true) {
                return Err(-116);
            }
        } else if phase == Step::EngineInterrupt || (phase == Step::ExecWait && result == Err(-110))
        {
            // Preserve the first failure if a post-suspend read fails.
            // Neither case permits preemption, reset or release.
            p.step = phase;
            if p.fifo.after(e).is_ok()
                && p.engines.after(e).is_ok()
                && phase == Step::ExecWait
                && p.userd.wait_expired
            {
                // A late match or any diagnostic fault leaves the original
                // timeout intact. result? below still prevents preemption.
                let _ = self.suspended(e, loaded, p, table, ring);
            }
        }
        p.step = phase;
        let [active, get, signal] = result?;
        p.step = Step::ExecSuspend;
        self.suspended(e, loaded, p, table, ring)?;
        // Preserve the actual PRAMIN value, including zero on the
        // resident route. Only a post-drain one can authorize erasure.
        if get != u32::from(p.userd.resident.token == 0)
            || self.sample(e, p, None)? != [get, 1, self.token]
        {
            return Err(-116);
        }
        p.userd.retirement.eligible = true;
        p.progress = None;
        p.execution = Some([
            (self.start >> 12) as u32,
            ((self.start + PAGE) >> 12) as u32,
            initial[0],
            initial[1],
            initial[2],
            self.token,
            posted[1],
            active,
            get,
            signal,
            mask,
            0,
        ]);
        Ok(())
    }

    // Called with the instance still bound, both lanes idle and an
    // empty runlist. A partial writeback cannot be attributed safely.
    #[inline(never)]
    pub(super) fn evicted(&self, e: &LiveEngine, p: &mut Probe) -> Result<(), i32> {
        if p.userd.resident.token != self.token || !p.userd.retirement.eligible {
            return Err(-116);
        }
        let saved = super::pbdma_observation::saved(e, self.userd, self.pages)?;
        p.userd.resident.evicted = Some(saved);
        if saved != [0; 3] && saved != [1, self.end_low, self.end_low] {
            return Err(-116);
        }
        p.target
            .observe(e, self.start, self.pages, TargetPoint::Evicted)
    }

    // Called only after preemption, two idle PBDMAs, unbind, the full
    // parked observation and the independent PCI drain.
    #[inline(never)]
    pub(super) fn finish(
        &self,
        e: &mut LiveEngine,
        table: &Channels,
        ring: u64,
        p: &mut Probe,
    ) -> Result<(), i32> {
        p.step = Step::ExecReadback;
        p.userd.retirement.drained = 1;
        self.mappings(e, table, ring)?;
        if p.userd.resident.token != 0 {
            if p.userd.resident.token != self.token || p.userd.resident.evicted.is_none() {
                return Err(-116);
            }
            p.userd.resident.drained =
                Some(super::pbdma_observation::saved(e, self.userd, self.pages)?);
            p.target
                .observe(e, self.start, self.pages, TargetPoint::Drained)?;
        }
        p.userd.withdrawn(e, self.userd, self.end_low)?;
        let retired = self.sample(e, p, None)?;
        p.userd.retirement.signal = retired[2];
        p.userd.retirement.drained = 3;
        if retired != [1, 1, self.token]
            || (p.userd.resident.token != 0
                && p.userd.resident.drained != Some([1, self.end_low, self.end_low]))
        {
            return Err(-116);
        }
        let ce_data = self.image(e, ring, self.token, true)?;
        if let Some([m0, h0, m1, h1]) = ce_data {
            let stats = p.ce_copy_stats.as_mut().ok_or(-116)?;
            stats[4] = m0;
            stats[5] = h0;
            stats[6] = m1;
            stats[7] = h1;
        }
        p.userd.retirement.drained = 4;
        p.progress = None;
        p.step = Step::ExecErase;
        if e.userd_clear(e.gpu_id, self.userd, USERD_BYTES as u32) != super::status::OK {
            return Err(-5);
        }
        clear(e, self.start, self.start + self.pages * PAGE, None)?;
        clear(e, ring, ring + RING_BYTES, None)?;
        p.execution.as_mut().ok_or(-116)?[11] = retired[2];
        Ok(())
    }
}
