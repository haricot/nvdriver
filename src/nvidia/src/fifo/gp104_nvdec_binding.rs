//! Keep the exact published FIFO cache borrowed until the last ownership
//! check, including the error paths. No list or LSFM ownership grant.
use super::{gp10x_probe, Io, ScrubIo};
use crate::mmu::engine_cache::Published;

pub(super) struct Bound<'a, I> {
    io: &'a mut I,
    cache: &'a Published<'a>,
    qualify: bool,
    lost: bool,
}

impl<'a, I: Io> Bound<'a, I> {
    pub(super) fn new(io: &'a mut I, cache: &'a Published<'a>, qualify: bool) -> Result<Self, i32> {
        let mut this = Self {
            io,
            cache,
            qualify,
            lost: false,
        };
        if qualify {
            this.io.bind_fifo(cache.owner())?;
            this.owned()?;
            this.note(0x7f, 1);
        }
        this.check()?;
        Ok(this)
    }

    fn check(&mut self) -> Result<(), i32> {
        if self.lost
            || self.io.nvdec_qualify() != self.qualify
            || self.qualify
                && (self.io.fifo_owner() != Some(self.cache.owner())
                    || !self.io.nvdec_capacity()
                    || !self.io.nvdec_observe())
        {
            self.lost = true;
            return Err(-116);
        }
        Ok(())
    }

    fn access<T>(&mut self, op: impl FnOnce(&mut I) -> Result<T, i32>) -> Result<T, i32> {
        self.check()?;
        let result = op(self.io);
        self.check()?;
        result
    }
}

impl<I: Io> gp10x_probe::Io for Bound<'_, I> {
    type Error = i32;

    fn read32(&mut self, reg: u32) -> Result<u32, i32> {
        self.access(|io| io.read32(reg))
    }

    fn write32(&mut self, reg: u32, value: u32) -> Result<(), i32> {
        self.access(|io| io.write32(reg, value))
    }
}

impl<I: Io> Io for Bound<'_, I> {
    fn nvdec_observe(&self) -> bool {
        self.io.nvdec_observe()
    }
    fn nvdec_capacity(&self) -> bool {
        self.io.nvdec_capacity()
    }
    fn nvdec_qualify(&self) -> bool {
        self.qualify
    }
    fn fifo_owner(&self) -> Option<crate::mmu::engine_cache::Owner> {
        self.io
            .fifo_owner()
            .filter(|o| !self.lost && self.qualify && *o == self.cache.owner())
    }
    fn lsfm_records(&self) -> Option<&[u8]> {
        self.fifo_owner()?;
        self.io.lsfm_records()
    }
    fn switch_nvdec(&mut self, enable: bool) -> Result<(), i32> {
        self.access(|io| io.switch_nvdec(enable))
    }
    fn owned(&mut self) -> Result<(), i32> {
        self.access(I::owned)
            .inspect_err(|_| self.lost = self.qualify || self.lost)
    }
    fn note(&mut self, index: u32, value: u32) {
        self.io.note(index, value);
    }
    fn scrub_note(&mut self, index: u32, value: u32) {
        self.io.scrub_note(index, value);
    }
}

impl<I: ScrubIo> ScrubIo for Bound<'_, I> {
    fn delay_us(&mut self, microseconds: u32) {
        self.io.delay_us(microseconds);
    }
    fn sleep_ms(&mut self, milliseconds: u32) {
        self.io.sleep_ms(milliseconds);
    }
    fn monotonic_ns(&mut self) -> u64 {
        self.io.monotonic_ns()
    }
    fn scrub_read32(&mut self, reg: u32) -> Result<u32, i32> {
        self.access(|io| io.scrub_read32(reg))
    }
    fn scrub_write32(&mut self, reg: u32, value: u32) -> Result<(), i32> {
        self.access(|io| io.scrub_write32(reg, value))
    }
}
