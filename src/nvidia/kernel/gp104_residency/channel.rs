//! GP104 EVO 0208 single-Core lifecycle, selected 0280, four heads,
//! one GPU at physical index zero, no peers and an initially empty table.
//! The default cycle stays empty. An explicit, separately owned reply
//! context is required for the one-shot notification path. No scanout
//! stop or firmware grant follows from either.
#[path = "instance.rs"]
pub(crate) mod instance;
#[path = "notify.rs"]
pub(crate) mod notify;
use super::supervisor::{change, expect, read, restore_clocks, Handler};
use crate::{dma::LinuxDma, gpu::GpuLease};
use core::num::NonZeroU32;
use nv_rs_abi::NvStatus;
use nv_rs_core::{
    dma::{Constraints, Error, Handle, Manager},
    gpu::{
        gp10x_secure_transport::residency::display::Failure, registers::RegisterIo, timer::delay,
    },
    mmu::gp10x_reservations::CaptureId,
};

const CTRL: u32 = 0x610490;
const TIMEOUT: u32 = 0x65;
const BYTES: u64 = 4096;
const MASKS: [(u32, u32, u32); 8] = [
    (0x610090, 1, 1),
    (0x6100a0, 1, 1),
    (0x6100c0, 0x40, 0x41),
    (0x6108c0, 0x40, 0x41),
    (0x6110c0, 0x40, 0x41),
    (0x6118c0, 0x40, 0x41),
    (0x6100b0, 0x307, 0x307),
    (0x6100d0, 0xf00ff, 0x7000f),
];

/// These are ownership checks, not conclusions from observing CTRL. Hold
/// exclusion, the IRQ source, power and the single method reference from
/// before VGA capture until return. No callbacks may re-enter this lock.
pub(crate) trait Authority: Handler {
    /// Fresh 987d allocation, class 0280, no peers, no other IRQ consumers.
    fn core_client(&self, id: CaptureId) -> Result<NonZeroU32, NvStatus>;
    fn heads(&mut self) -> Result<(), NvStatus>;
    /// Reserve all entries before the first write. The matching destructor
    /// releases only the first entry. Never claim an empty table on reuse.
    fn reserve_slots(&mut self, mask: u32) -> Result<(), NvStatus>;
    fn retire_first_slot(&mut self) -> Result<(), NvStatus>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Fresh,
    Exposed,
    Drained,
    Released,
}

/// Owned coherent system memory. Dropping an exposed mapping without
/// explicit retirement retains the Linux context (and PCI reference).
/// No destructor can infer drain from a timeout, CTRL or an IRQ.
#[must_use]
pub(crate) struct Page {
    gpu: GpuLease,
    id: CaptureId,
    memory: Manager<LinuxDma, 1>,
    handle: Handle,
    word: u32,
    state: State,
    #[cfg(test)]
    pub(crate) fixture_put: u32,
}

pub(super) fn errno(e: Error) -> i32 {
    match e {
        Error::Backend(e) => e.0,
        Error::AddressWidth | Error::InvalidMapping => -34,
        _ => -5,
    }
}

pub(super) fn prepare<const N: usize>(
    memory: &mut Manager<LinuxDma, N>,
    bytes: u64,
    align: u64,
) -> Result<(Handle, u64), Error> {
    let h = memory.allocate(bytes, align).map_err(|e| e.error)?;
    let info = memory.info(h)?;
    let addr = info.mapping.ok_or(Error::NotMapped)?.address;
    if !info.usable || !info.backing.coherent || addr == 0 {
        return Err(Error::InvalidMapping);
    }
    // dma_adapter.c zeroes the entire allocation. Publish no commands.
    memory.sync_for_device(h, 0, bytes)?;
    Ok((h, addr))
}

fn page_word(addr: u64) -> u32 {
    // _nv022648rm +25c, descriptor aperture 2. Manager verified the
    // alignment and the inclusive end of the actual DMA mapping.
    (((addr >> 12) as u32) << 4) | 1
}

// The device owner holds a 32-bit context throughout the probe.
// nv_rs_pci_dma_acquire refuses a different width while it is live.
// EVO's 40-bit address encoding does not negotiate a wider PCI mask.
pub(super) const PROBE_DMA_BITS: u8 = 32;

/// # Safety
/// Caller owns and serializes the live PCI lease. Only a host fixture
/// may emulate a distinct, already negotiated, wider mask.
unsafe fn allocate_memory(
    pci: *mut core::ffi::c_void,
    width: u8,
) -> Result<(Manager<LinuxDma, 1>, Handle, u32), i32> {
    let (memory, h, addr) = unsafe { coherent(pci, width, BYTES, BYTES, BYTES - 1) }?;
    Ok((memory, h, page_word(addr)))
}

#[inline(always)]
pub(super) fn manager<const N: usize>(
    backend: LinuxDma,
    width: u8,
    bytes: u64,
    boundary: u64,
) -> Result<Manager<LinuxDma, N>, (Error, LinuxDma)> {
    Manager::new_retaining(
        backend,
        Constraints {
            dma_bits: width,
            max_segment_bytes: bytes,
            segment_boundary_mask: boundary,
        },
    )
}

pub(super) unsafe fn coherent(
    pci: *mut core::ffi::c_void,
    width: u8,
    bytes: u64,
    align: u64,
    boundary: u64,
) -> Result<(Manager<LinuxDma, 1>, Handle, u64), i32> {
    if width != PROBE_DMA_BITS && !(cfg!(test) && width == 40) {
        return Err(-22);
    }
    let backend = unsafe { LinuxDma::from_owned_pci(pci, width.into()) }.map_err(|e| e.0)?;
    let mut memory = match manager(backend, width, bytes, boundary) {
        Ok(m) => m,
        Err((error, mut backend)) => {
            backend.close_in_place().map_err(|e| e.0)?;
            return Err(errno(error));
        }
    };
    let (handle, addr) = match prepare(&mut memory, bytes, align) {
        Ok(word) => word,
        Err(error) => {
            cleanup(&mut memory)?;
            return Err(errno(error));
        }
    };
    Ok((memory, handle, addr))
}

/// Exercise two real coherent Linux mappings under an existing PCI lease.
/// The EDU guest gets no addresses. Values below are CPU test patterns.
///
/// # Safety
/// Requires a live, exclusively held guest PCI device and a DMA owner.
pub(crate) unsafe fn check_unpublished_pair(pci: *mut core::ffi::c_void) -> Result<(), i32> {
    let (mut queue, q, first) = unsafe { allocate_memory(pci, PROBE_DMA_BITS) }?;
    let result = (|| {
        let (mut reply, r, second) = unsafe { allocate_memory(pci, PROBE_DMA_BITS) }?;
        let verified = (|| {
            if first == second
                || [first, second]
                    .iter()
                    .any(|w| w & 15 != 1 || w >> 24 != 0 || *w == 1)
            {
                return Err(-34);
            }
            let qi = queue.info(q).map_err(errno)?;
            let ri = reply.info(r).map_err(errno)?;
            let qm = qi.mapping.ok_or(-5)?;
            let rm = ri.mapping.ok_or(-5)?;
            // Each allocation is still private. Test the same single-word
            // and barrier operations used by the direct transport.
            unsafe {
                queue
                    .backend()
                    .write_shared_word(&qi.backing, &qm, 0, 0x13572468)
                    .map_err(|e| e.0)?;
                reply
                    .backend()
                    .write_shared_word(&ri.backing, &rm, 0, 0x24681357)
                    .map_err(|e| e.0)?;
            }
            queue.sync_for_device(q, 0, BYTES).map_err(errno)?;
            reply.sync_for_device(r, 0, BYTES).map_err(errno)?;
            let pair = unsafe {
                (
                    queue
                        .backend()
                        .read_shared_word(&qi.backing, &qm, 0)
                        .map_err(|e| e.0)?,
                    reply
                        .backend()
                        .read_shared_word(&ri.backing, &rm, 0)
                        .map_err(|e| e.0)?,
                )
            };
            reply.sync_for_cpu(r, 0, 4).map_err(errno)?;
            if pair != (0x13572468, 0x24681357) {
                return Err(-5);
            }
            Ok(())
        })();
        cleanup(&mut reply)?;
        verified
    })();
    cleanup(&mut queue)?;
    result
}

pub(super) fn cleanup(memory: &mut Manager<LinuxDma, 1>) -> Result<(), i32> {
    memory.release_all().map_err(errno)?;
    memory
        .backend_mut_if_empty()
        .map_err(errno)?
        .close_in_place()
        .map_err(|e| e.0)
}

impl Page {
    /// # Safety
    /// Call in sleepable context before VGA capture, with runtime power,
    /// negotiated DMA mask and removal excluded for the same PCI owner.
    pub(crate) unsafe fn allocate(lease: &GpuLease, id: CaptureId) -> Result<Self, i32> {
        unsafe { Self::at_width(lease, id, PROBE_DMA_BITS) }
    }

    #[cfg(test)]
    pub(crate) unsafe fn wide_fixture(lease: &GpuLease, id: CaptureId) -> Result<Self, i32> {
        unsafe { Self::at_width(lease, id, 40) }
    }

    unsafe fn at_width(lease: &GpuLease, id: CaptureId, width: u8) -> Result<Self, i32> {
        let pci = lease.pci_identity()?;
        if pci.is_virtfn
            || pci.gpu_id() != id.gpu_id
            || lease.identity()? != (0x13, 4)
            || lease.device()? != 0x1be0
        {
            return Err(-19);
        }
        let gpu = lease.try_clone()?;
        let (memory, handle, word) = unsafe { allocate_memory(gpu.pci_token(), width) }?;
        Ok(Self {
            gpu,
            id,
            memory,
            handle,
            word,
            state: State::Fresh,
            #[cfg(test)]
            fixture_put: 0,
        })
    }

    pub(super) fn check(&self, lease: &GpuLease, id: CaptureId) -> Result<(), Failure> {
        if id != self.id || !self.gpu.same_owner(lease) {
            return Err(Failure::Foreign);
        }
        if self.state != State::Fresh {
            return Err(Failure::Sequence);
        }
        Ok(())
    }

    /// Safe cancellation only before the address could have reached EVO,
    /// or after external quiescence. Cleanup errors leave the owner retryable.
    pub(crate) fn release(&mut self) -> Result<(), i32> {
        match self.state {
            State::Released => return Err(-19),
            State::Exposed => return Err(-16),
            _ => {}
        }
        self.state = State::Drained;
        cleanup(&mut self.memory)?;
        self.state = State::Released;
        Ok(())
    }

    /// # Safety
    /// The caller has stopped all fetches, excluded new submissions,
    /// confirmed DMA drain and removed all references to this page on
    /// this probe. A successful close alone never establishes this.
    pub(crate) unsafe fn drained(&mut self, lease: &GpuLease, id: CaptureId) -> Result<(), i32> {
        if self.state != State::Exposed || id != self.id || !self.gpu.same_owner(lease) {
            return Err(-116);
        }
        self.state = State::Drained;
        self.release()
    }

    /// _nv040067rm -> _nv022648rm, followed by _nv040147rm.
    /// The callback runs under the same owner before any teardown.
    pub(super) fn cycle<I: RegisterIo, A: Authority>(
        &mut self,
        io: &mut I,
        owner: &mut A,
        client: NonZeroU32,
        saved: u32,
        limit: NonZeroU32,
        submit: impl FnOnce(&mut Self, &mut I, &mut A),
    ) -> Result<(), Failure> {
        if self.state != State::Fresh || owner.core_client(self.id)? != client {
            return Err(Failure::Foreign);
        }
        #[cfg(not(test))]
        let put = 0;
        #[cfg(test)]
        let put = self.fixture_put;
        if put & !0xffc != 0 || saved & !0x07000000 != 0 {
            return Err(Failure::Sequence);
        }
        expect(io, 0x61000c, 0x280)?;
        expect(io, 0x61000c, 0x280)?;
        expect(io, CTRL, 0x48070088)?;
        // A failed posted write may have reached the device.
        self.state = State::Exposed;
        io.write32(0x611494, self.word)?;
        change(io, 0x611700, 1, 0, false)?;
        io.write32(0x611498, 1 << 16)?;
        io.write32(0x61149c, client.get() & 0x3fff)?;
        let ctrl = read(io, CTRL)?;
        if ctrl != 0x48070088 {
            return Err(Failure::Readback);
        }
        io.write32(CTRL, ctrl | 0x10)?;
        change(io, 0x640000, 0xffc, put, false)?;
        io.write32(CTRL, 0x01000013)?;
        if !wait(io, owner, limit, true)? {
            return Err(Failure::Wait(TIMEOUT));
        }
        idle(io)?;
        change(io, 0x6100b8, 0, 7, false)?;
        for (reg, set, _) in MASKS {
            change(io, reg, 0, set, false)?;
        }
        io.write32(0x627010, 0x50)?;
        owner.heads()?;
        expect(io, 0x612018, 0x21a04)?;
        owner.reserve_slots(0xffff)?;
        for h in 0..4 {
            for sor in 0..4 {
                let entry = 0x610340 + 8 * (4 * h + sor);
                io.write32(entry + 4, (sor << 21) | (h << 13) | 10)?;
                io.write32(entry, 0xc0000080)?;
            }
        }
        if owner.core_client(self.id)? != client {
            return Err(Failure::Foreign);
        }
        submit(self, io, owner);
        if owner.core_client(self.id)? != client {
            return Err(Failure::Foreign);
        }
        close(io, owner, saved, limit)
    }
}

// Direct _nv024662rm, KDISP software flags zero. Refuse an unexpected
// interrupt rather than consume its ACK as part of this transaction.
fn idle(io: &mut impl RegisterIo) -> Result<(), Failure> {
    expect(io, 0, 0x134000a1)?;
    expect(io, 0x100, 0)
}
fn service(io: &mut impl RegisterIo) -> Result<(), Failure> {
    idle(io)?;
    expect(io, 0x6100ac, 0x100)?;
    idle(io)
}

// _nv024059rm tests the deadline even on a match. The matching state
// takes precedence. An independent safety bound must never trigger writes.
fn wait(
    io: &mut impl RegisterIo,
    owner: &mut impl Handler,
    limit: NonZeroU32,
    active: bool,
) -> Result<bool, Failure> {
    owner.start_timer()?;
    let (site, mask) = if active {
        (0x89b, 0x1c00u32)
    } else {
        (0x9f6, 1)
    };
    for _ in 0..limit.get() {
        expect(io, 0x6194e8, 0x800)?;
        let state = (read(io, CTRL)? >> 16) & 31;
        let status = owner.timer_status(site)?;
        if mask & (1 << state) != 0 {
            return Ok(true);
        }
        if status == TIMEOUT {
            return Ok(false);
        }
    }
    Err(Failure::Clock(delay::Error::SafetyLimit))
}

// _nv023176rm, final flag false. At most one correction per wait.
// Preserve the pre-wait failure even if stock continues its cleanup.
fn close(
    io: &mut impl RegisterIo,
    owner: &mut impl Authority,
    saved: u32,
    limit: NonZeroU32,
) -> Result<(), Failure> {
    for (reg, _, clear) in MASKS {
        change(io, reg, clear, 0, false)?;
    }
    change(io, CTRL, 0x10, 0, false)?;
    service(io)?;
    let mut before = true;
    if read(io, CTRL)? & 2 != 0 && !wait(io, owner, limit, true)? {
        change(io, CTRL, 0xe010, 0x2b00, false)?;
        service(io)?;
        before = wait(io, owner, limit, true)?;
    }
    let cleared = read(io, CTRL)? & !0x13;
    io.write32(CTRL, cleared)?;
    let mut stopped = wait(io, owner, limit, false)?;
    if !stopped {
        io.write32(CTRL, (cleared & !0xe010) | 0x4b00)?;
        service(io)?;
        stopped = wait(io, owner, limit, false)?;
    }
    for (reg, mask) in [(0x619498, 0x8000), (0x619480, 0x4000)] {
        let byte = read(io, reg)? & 0xff00 & !mask;
        change(io, reg, 0xff00, byte, false)?;
    }
    restore_clocks(io, saved, false)?;
    owner.heads()?;
    expect(io, 0x612018, 0x21a04)?;
    io.write32(0x610340, 0)?;
    io.write32(0x610344, 0)?;
    owner.retire_first_slot()?;
    if !before || !stopped {
        return Err(Failure::Wait(TIMEOUT));
    }
    Ok(())
}
