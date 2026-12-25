// SPDX-License-Identifier: MIT
//! Single producer for one dedicated, privileged Pascal CE channel.
//! Keep USERD, the GP ring and the push in separate coherent pages. Their
//! arrangement is private to this owner. RAMFC and GP entries address
//! distinct GPU virtual pages. USERD uses a coherent DMA address.
use super::{errno, prepare, Active, Binding, Device, Echo, Pool, PAGE_4K};
use nv_rs_core::{
    dma::{Handle, Pin, PinKind},
    gpu::{
        gv100_ce_scrub::encode_gpfifo_entry,
        legacy_hal::fifo::{USERD_GP_GET_OFFSET, USERD_GP_PUT_OFFSET},
        uvm_push::next_put,
    },
};

const GET: u64 = USERD_GP_GET_OFFSET as u64;
const PUT: u64 = USERD_GP_PUT_OFFSET as u64;
pub(crate) const RING: u64 = PAGE_4K;
pub(crate) const PUSH: u64 = 2 * PAGE_4K;
pub(crate) const BYTES: u64 = 3 * PAGE_4K;
pub(crate) const ENTRIES: u32 = (PAGE_4K / 8) as u32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Route {
    pub owner: Binding,
    pub ce: u8,
    pub runlist: u8,
    pub pbdma: u8,
    pub chid: u32,
    pub tsg: u32,
    pub instance: u64,
    pub ring_va: u64,
    pub push_va: u64,
}

impl Route {
    pub(crate) fn validate(self) -> Result<(), i32> {
        // Restrict selection to the two non-GR routes in the Max-Q capture.
        // The observed topology alone cannot authorize either channel.
        if !matches!((self.ce, self.runlist, self.pbdma), (2, 5, 2) | (3, 6, 3)) {
            return Err(-95);
        }
        use nv_rs_core::uvm::interface_dispatch::{
            UVM_HW_PDE0_WINDOW_BASE as LO, UVM_HW_PDE0_WINDOW_END as HI,
        };
        if self.chid >= 4096
            || self.tsg >= 4096
            || self.instance == 0
            || self.instance >= 1 << 40
            || !self.instance.is_multiple_of(PAGE_4K)
            || !(LO..HI).contains(&self.ring_va)
            || !self.ring_va.is_multiple_of(PAGE_4K)
            || self.push_va != self.ring_va + PAGE_4K
            || self.push_va >= HI
            || self.push_va >> 21 != self.ring_va >> 21
        {
            return Err(-22);
        }
        Ok(())
    }
}

/// # Safety
/// The scheduler holds the PCI operation guard, module, GR, FIFO and DMA
/// grants until the caller returns or quarantines the registration.
/// Observe the actual powered device, bus master, PTOP route, CE class,
/// privileged RAMIN, channel and TSG each time. With a base, also verify
/// that the exact queue is scheduled and mapped with no other producer.
/// None requires an exclusive reservation with no mapped queue.
///
/// install binds a fresh zero-index queue at the supplied coherent DMA
/// address. USERD starts at zero. Map RING and PUSH to consecutive GPU
/// pages in one 4 KiB leaf table. Reject aliases. Never write the
/// reply, completion, PUT, ring or push from the adapter. An error may
/// leave a partially installed channel. All waits must be bounded.
///
/// retire must independently join CE execution and all accesses to the
/// scratch page even after an ambiguous failure. stop must also remove
/// the channel from scheduling, prove idle and retire the queue translations.
/// Both check the exact route and allocation even after failed installation.
/// If these proofs fail keep every exclusion until explicit recovery.
pub(crate) unsafe trait Scheduled {
    fn observe(&mut self, base: Option<u64>) -> Result<Route, i32>;
    fn install(&mut self, route: Route, base: u64) -> Result<(), i32>;
    fn retire(&mut self, route: Route, base: u64) -> Result<(), i32>;
    fn stop(&mut self, route: Route, base: u64) -> Result<(), i32>;
}

struct Queue {
    handle: Handle,
    pin: Pin,
    base: u64,
    put: u32,
    stopped: bool,
}

impl Queue {
    fn load(&self, memory: &mut Pool, offset: u64) -> Result<u32, i32> {
        memory.sync_for_cpu(self.handle, offset, 4).map_err(errno)?;
        let info = memory.info(self.handle).map_err(errno)?;
        let mapping = info.mapping.ok_or(-5)?;
        // SAFETY: pinned, aligned USERD word. GET has one device writer.
        let raw = unsafe {
            memory
                .backend()
                .read_shared_word(&info.backing, &mapping, offset)
        }
        .map_err(|e| e.0)?;
        Ok(u32::from_le(raw))
    }

    fn store(&self, memory: &Pool, offset: u64, words: &[u32]) -> Result<(), i32> {
        let info = memory.info(self.handle).map_err(errno)?;
        let mapping = info.mapping.ok_or(-5)?;
        for (i, word) in words.iter().enumerate() {
            // SAFETY: pinned queue with one CPU producer, no reuse until
            // retirement, and an independent publication barrier before PUT.
            unsafe {
                memory.backend().write_shared_word(
                    &info.backing,
                    &mapping,
                    offset + 4 * i as u64,
                    word.to_le(),
                )
            }
            .map_err(|e| e.0)?;
        }
        Ok(())
    }

    #[inline(never)]
    fn stage(&self, memory: &mut Pool, route: Route, echo: &Echo) -> Result<u32, i32> {
        if self.put >= ENTRIES
            || self.load(memory, GET)? != self.put
            || self.load(memory, PUT)? != self.put
        {
            return Err(-16);
        }
        let next = next_put(self.put, ENTRIES).ok_or(-22)?;
        let words = echo.words();
        if words[1] != route.owner.class as u32 {
            return Err(-116);
        }
        // 580.178.04 uvm_hal_maxwell_host_set_gpfifo_entry, PROCEED,
        // privileged, high 8 address bits and the length in dwords.
        let entry = encode_gpfifo_entry(route.push_va, words.len() as u32);
        self.store(memory, PUSH, words)?;
        let slot = RING + 8 * u64::from(self.put);
        self.store(memory, slot, &entry)?;
        let info = memory.info(self.handle).map_err(errno)?;
        memory
            .backend()
            .flush_backing(&info.backing)
            .map_err(|e| e.0)?;
        memory
            .sync_for_device(self.handle, PUSH, core::mem::size_of_val(words) as u64)
            .map_err(errno)?;
        memory
            .sync_for_device(self.handle, slot, 8)
            .map_err(errno)?;
        Ok(next)
    }
}

pub(super) struct PascalCe<'a> {
    scheduler: &'a mut dyn Scheduled,
    route: Route,
    queue: Option<Queue>,
}

impl<'a> PascalCe<'a> {
    #[inline(never)]
    pub(super) fn with_queue<T>(
        scheduler: &'a mut dyn Scheduled,
        run: impl FnOnce(&mut Self) -> Result<T, i32>,
    ) -> Result<T, i32> {
        let route = scheduler.observe(None)?;
        route.validate()?;
        run(&mut Self {
            scheduler,
            route,
            queue: None,
        })
    }

    fn check(&mut self, owner: Binding) -> Result<(), i32> {
        if owner != self.route.owner
            || self
                .scheduler
                .observe(self.queue.as_ref().map(|q| q.base))?
                != self.route
        {
            return Err(-116);
        }
        Ok(())
    }
}

// SAFETY: Scheduled supplies exclusive channel and retirement proofs.
// Only the two fixed physical echo packets can be published here.
unsafe impl Device for PascalCe<'_> {
    fn dma_owner(&mut self) -> Result<Binding, i32> {
        self.check(self.route.owner)?;
        Ok(self.route.owner)
    }

    #[inline(never)]
    fn submit_echo(
        &mut self,
        owner: Binding,
        echo: &Echo,
        memory: &mut Pool,
        active: &mut Active<'_>,
    ) -> Result<(), i32> {
        self.check(owner)?;
        if self.queue.is_none() {
            let (handle, base) = prepare(memory, BYTES, PAGE_4K).map_err(errno)?;
            // This fixed packet reads SOURCE from the one scratch page.
            let source = (u64::from(echo.words()[6]) << 32) | u64::from(echo.words()[7]);
            let scratch = source.checked_sub(super::super::echo::SOURCE).ok_or(-22)?;
            if base < scratch + PAGE_4K && scratch < base + BYTES {
                return Err(-22);
            }
            let pin = memory.pin(handle, PinKind::GpuMapping).map_err(errno)?;
            // Record the pin before the first potentially visible change.
            self.queue = Some(Queue {
                handle,
                pin,
                base,
                put: 0,
                stopped: false,
            });
            self.scheduler.install(self.route, base)?;
            self.check(owner)?;
        }
        let next = self
            .queue
            .as_ref()
            .ok_or(-5)?
            .stage(memory, self.route, echo)?;
        owner.verify_gr(active)?;
        self.check(owner)?;
        let queue = self.queue.as_mut().ok_or(-5)?;
        // uvm_hal_maxwell_host_write_gpu_put. Even a failed store or sync
        // may have launched the packet. Never retry a submission.
        queue.store(memory, PUT, &[next])?;
        memory
            .sync_for_device(queue.handle, PUT, 4)
            .map_err(errno)?;
        queue.put = next;
        // A bounded local observation budget. GET proves consumption only.
        // The release word, all bytes and independent retirement follow.
        for _ in 0..256 {
            if self.scheduler.observe(Some(queue.base))? != self.route {
                return Err(-116);
            }
            if queue.load(memory, GET)? == next {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(-110)
    }

    fn drain_echo(&mut self, owner: Binding) -> Result<(), i32> {
        if owner != self.route.owner {
            return Err(-116);
        }
        if let Some(q) = &self.queue {
            self.scheduler.retire(self.route, q.base)?;
        }
        Ok(())
    }

    fn stop_queue(&mut self, owner: Binding, memory: &mut Pool) -> Result<(), i32> {
        if owner != self.route.owner {
            return Err(-116);
        }
        if let Some(q) = &mut self.queue {
            if !q.stopped {
                self.scheduler.stop(self.route, q.base)?;
                q.stopped = true;
            }
            // A failed observation allows only a new observation, never
            // another withdrawal of an already removed channel.
            if self.scheduler.observe(None)? != self.route {
                return Err(-116);
            }
        }
        if let Some(mut q) = self.queue.take() {
            if let Err(failure) = memory.unpin(q.pin) {
                q.pin = failure.pin;
                self.queue = Some(q);
                return Err(errno(failure.error));
            }
        }
        Ok(())
    }
}
