// SPDX-License-Identifier: MIT
//! SD-34. Keep one FECS binding across the control client's lifetime.
//! The caller owns the PCI generation, parked FIFO and entire Max-Q grant.
//! No scheduler, group copy or bus mastering is authorized by this binding.
use super::*;
use crate::{gpu::gp104_compute::Layout, rmapi::gp10x_layout::USER_GRANULE};

// _nv039556rm selects VID in 64 KiB units. The lock excludes other
// selectors. Confirm each change before the first aperture access, then
// return the exact original selector even on failure. MAIN is opaque data.
struct Window<'a, I> {
    io: &'a mut I,
    upper: u32,
}

impl<I: AcrIo> RegisterIo for Window<'_, I> {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        self.io.read32(offset)
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
        if offset != BAR0_WINDOW_REG {
            return self.io.write32(offset, value);
        }
        let raw = self.upper | value;
        if value > 0xff_ffff || is_pri_error(raw) {
            return Err(crate::rmapi::status::INVALID_STATE);
        }
        self.io.write32(offset, raw)?;
        if self.io.read32(offset)? != raw {
            return Err(crate::rmapi::status::INVALID_STATE);
        }
        Ok(())
    }
}

impl<I: AcrIo> AcrIo for Window<'_, I> {
    fn delay_us(&mut self, us: u32) {
        self.io.delay_us(us);
    }
    fn sleep_ms(&mut self, ms: u32) {
        self.io.sleep_ms(ms);
    }
    fn monotonic_ns(&mut self) -> u64 {
        self.io.monotonic_ns()
    }
}

fn scoped<I: AcrIo, T>(
    io: &mut I,
    op: impl FnOnce(&mut Window<'_, I>) -> Result<T, i32>,
) -> Result<T, i32> {
    let saved = PriBus(io).read32(BAR0_WINDOW_REG).map_err(|_| -5)?;
    crate::mmu::pramin::Window::new()
        .observe_window(saved)
        .map_err(|_| -116)?;
    let result = op(&mut Window {
        io,
        upper: saved & 0xfc00_0000,
    });
    if !restore_bar0_window(io, saved) {
        return Err(-116);
    }
    result
}

impl Firmware {
    // Reconstruct from the immutable, generation-bound discovery at both
    // endpoints. Never re-use the old standalone trial's scratch addresses.
    #[inline(never)]
    fn resident_layout(&self, held: &Layout, claim: &Claim) -> Result<GoldenScratchLayout, i32> {
        let discovery = self.discovery()?;
        let initial = discovery.allocations();
        let attrib = self.live_attrib_bytes().ok_or(-22)?;
        if !held.matches_claim(claim) || initial.projection() != held.binding().projection {
            return Err(-116);
        }
        let buffers = held.control_buffers(discovery, attrib).ok_or(-116)?;
        let bytes = initial.main_context_word();
        let floor = held.grant_range().start + USER_GRANULE;
        let ceiling = buffers.group.1.start;
        // The entire first granule, future group and method buffers, and
        // all allocations above MAIN remain untouched. Only admit the
        // geometry of C5Ec1m3H, before the first write.
        let l = GoldenScratchLayout::place_below(
            floor,
            ceiling,
            bytes,
            attrib,
            Some((initial.main_context(), &buffers)),
        )
        .map_err(|_| -22)?;
        if bytes != 0xeb100
            || attrib != 0x40f800
            || ceiling != 0x1_fe22_c000
            || l.ctx_phys != 0x1_fe74_d000
            || l.attrib_phys != 0x1_fe31_a000
            || l.inst_phys != 0x1_fe22_1000
        {
            return Err(-116);
        }
        Ok(l)
    }

    /// The caller holds continuous power and the operation guard. Live GR
    /// blocks firmware shutdown until retirement, including on an error.
    #[inline(never)]
    pub fn bind_gr(
        &mut self,
        io: &mut impl AcrIo,
        held: &Layout,
        claim: &Claim,
        files: GoldenFirmwareSet<'_>,
    ) -> Result<[u32; 4], i32> {
        // Borrow the full table description in place (no kernel memcpy).
        let geometry = self.resident_layout(held, claim);
        let l = geometry.as_ref().map_err(|&rc| rc)?;
        self.enter(Phase::Live)?;
        let topo = self.topology.as_ref().ok_or(-116)?;
        let (pascal, counts, _) = topo.pascal_topology().map_err(|_| -22)?;
        validate_golden_fw(&files).map_err(|_| -22)?;
        let regions = golden_regions(files, topo, counts);
        gr_golden::validate_regions_gp10x(&regions, &pascal).map_err(|_| -22)?;
        let current = scoped(io, |io| {
            l.bind(io, self.report.fecs_context_bytes, &regions, &pascal)
        })?;
        self.phase = Phase::Resident;
        Ok([
            (l.ctx_phys >> 12) as u32,
            (l.attrib_phys >> 12) as u32,
            (l.inst_phys >> 12) as u32,
            current,
        ])
    }

    /// Called only after withdrawal from RM and before any memory release.
    /// No second save, rebind or implicit teardown is possible on failure.
    #[inline(never)]
    pub fn retire_gr(
        &mut self,
        io: &mut impl AcrIo,
        held: &Layout,
        claim: &Claim,
    ) -> Result<[u32; 5], i32> {
        // Borrow the full table description in place (no kernel memcpy).
        let geometry = self.resident_layout(held, claim);
        let l = geometry.as_ref().map_err(|&rc| rc)?;
        self.enter(Phase::Resident)?;
        let result = scoped(io, |io| l.retire(io, self.report.fecs_context_bytes))?;
        self.phase = Phase::Retired;
        Ok(result)
    }
}

impl GoldenScratchLayout {
    fn bound(&self, io: &mut impl AcrIo) -> Result<u32, i32> {
        let cur = io.read32(gr_golden::GR_CUR_CTX).map_err(|_| -5)?;
        if !gr_golden::bound_video_instance(cur, self.inst_phys) {
            return Err(-116);
        }
        Ok(cur)
    }

    fn verify_instance(&self, io: &mut impl AcrIo) -> Result<(), i32> {
        self.check_mappings(io).map_err(|_| -116)?;
        if PraminCursor::new(io).read32(self.inst_phys + 0xac) != Ok(0x3_0000) {
            return Err(-116);
        }
        Ok(())
    }

    fn guarded<'a, I: AcrIo>(&self, io: &'a mut I) -> GrGoldenIo<'a, I> {
        GrGoldenIo {
            io,
            guarded_inst: Some(self.inst_phys),
            failed: false,
        }
    }

    #[inline(never)]
    fn bind(
        &self,
        io: &mut impl AcrIo,
        bytes: u32,
        regions: &GoldenRegions<'_>,
        pascal: &PascalTopology,
    ) -> Result<u32, i32> {
        if !gr_is_retired(io) {
            return Err(-116);
        }
        PraminCursor::new(io)
            .zero_range(self.attrib_phys, self.attrib_alloc)
            .map_err(|_| -5)?;
        golden_setup_v2_and_instance(io, self).map_err(|_| -5)?;
        flush_fb_and_invalidate_tlb_root(io, self.pde3).map_err(|_| -5)?;
        self.sample_main(io, bytes, true).map_err(|_| -116)?;
        self.verify_instance(io)?;
        if !gr_is_retired(io) {
            return Err(-116);
        }
        // Same FECS primitives as the bounded Golden sequence. Unlike that
        // trial there is no recovery rebind on a failed ownership check.
        let mut gr = self.guarded(io);
        if gr_golden::wait_gr_idle(&mut gr) != NvStatus::OK
            || gr.failed
            || gr_golden::ctxsw_reset(&mut gr) != NvStatus::OK
            || gr.failed
            || !gr_is_retired(gr.io)
            || gr_golden::fecs_bind(&mut gr, self.inst_phys) != NvStatus::OK
            || gr.failed
        {
            return Err(-5);
        }
        self.bound(gr.io)?;
        if gr_golden::replay_init_lists_gp10x(&mut gr, regions, pascal, &self.global_cbs())
            != NvStatus::OK
            || gr.failed
            || gr_golden::wait_gr_idle(&mut gr) != NvStatus::OK
            || gr.failed
        {
            return Err(-5);
        }
        self.verify_instance(io)?;
        self.bound(io)
    }

    #[inline(never)]
    fn retire(&self, io: &mut impl AcrIo, bytes: u32) -> Result<[u32; 5], i32> {
        self.bound(io)?;
        self.verify_instance(io)?;
        let mut gr = self.guarded(io);
        if gr_golden::wait_gr_idle(&mut gr) != NvStatus::OK || gr.failed {
            return Err(-5);
        }
        let current = self.bound(gr.io)?;
        // _nv013582rm (09), then _nv033702rm (03,01, clear VALID).
        if gr_golden::fecs_golden_save(&mut gr, self.inst_phys) != NvStatus::OK || gr.failed {
            return Err(-5);
        }
        let Ok(GoldenObservation::Saved { nonzero, checksum }) =
            self.sample_main(gr.io, bytes, false)
        else {
            return Err(-116);
        };
        self.verify_instance(gr.io)?;
        let after = gr.io.read32(gr_golden::GR_CUR_CTX).map_err(|_| -5)?;
        if !gr_golden::context_retired(after)
            && !gr_golden::bound_video_instance(after, self.inst_phys)
        {
            return Err(-116);
        }
        if gr_golden::fecs_unload_ctx(&mut gr, self.inst_phys) != NvStatus::OK
            || gr.failed
            || gr_golden::wait_gr_idle(&mut gr) != NvStatus::OK
            || gr.failed
        {
            return Err(-5);
        }
        let retired = io.read32(gr_golden::GR_CUR_CTX).map_err(|_| -5)?;
        if !gr_golden::context_retired(retired) {
            return Err(-116);
        }
        self.verify_instance(io)?;
        self.clear_retired(io)?;
        Ok([current, nonzero, checksum, retired, 0])
    }

    #[inline(never)]
    fn clear_retired(&self, io: &mut impl AcrIo) -> Result<(), i32> {
        if !gr_is_retired(io) {
            return Err(-116);
        }
        // Exactly two contiguous spans. Leave the gap for group/method
        // buffers intact. Verify every cleared word before retiring the loan.
        let end = self.pte_attrib[0] + 0x1000;
        let spans = [
            (self.inst_phys, end),
            (self.attrib_phys, self.ctx_phys + self.ctx_alloc),
        ];
        let mut pr = PraminCursor::new(io);
        for (start, end) in spans {
            pr.zero_range(start, end - start).map_err(|_| -5)?;
        }
        flush_fb_and_invalidate_tlb_root(io, self.pde3).map_err(|_| -5)?;
        let mut pr = PraminCursor::new(io);
        for (mut start, end) in spans {
            while start < end {
                if pr.read32(start) != Ok(0) {
                    return Err(-116);
                }
                start += 4;
            }
        }
        if !gr_is_retired(io) {
            return Err(-116);
        }
        Ok(())
    }
}
