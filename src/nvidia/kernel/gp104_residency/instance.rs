//! EVO 0208, single fresh system or video instance. The PCI owner supplies the
//! placement and the allocated RM object. No policy selection at probe.
use super::{
    cleanup, coherent, errno, expect,
    notify::{ContextOwner, Request, Slot},
    read, Failure, GpuLease, Handle, LinuxDma, Manager, NvStatus, Page, RegisterIo, State, BYTES,
    PROBE_DMA_BITS,
};
#[path = "video.rs"]
pub(crate) mod video;
use crate::gpu::{GpuRegisters, LockedGpuRegisters};
use nv_rs_core::gpu::display::evo_context::{Object, Record};
use nv_rs_core::gpu::gp10x_secure_transport::residency::display::VideoClaim;

const BASE: u32 = 0x610010;
const PARENT: u64 = 0x17000;
const ALIGN: u64 = 0x10000;
const TABLE: u64 = 0x8000;
const RASTER: u32 = 0x616340;

// _nv044065rm -> _nv037486rm -> _nv057604rm -> _nv025112rm.
// Direct placement bits from GPU+5300, never inferred from the old BASE.
fn target(flags: u32) -> Result<u32, i32> {
    match (flags >> 14) & 3 {
        1 => Ok(11),
        2 => Ok(10),
        _ => Err(-95), // video branches require a separate reservation
    }
}

// A slice equality comparison can import memcmp through a kernel GOT
// relocation. Compare all six words using integer operations only.
pub(super) fn differs(a: [u32; 6], b: [u32; 6]) -> bool {
    a.into_iter().zip(b).fold(0, |diff, (x, y)| diff | (x ^ y)) != 0
}

pub(crate) struct Storage {
    memory: Manager<LinuxDma, 1>,
    handle: Handle,
    word: u32,
    touched: bool,
}

impl Storage {
    unsafe fn allocate(
        pci: *mut core::ffi::c_void,
        queue: u64,
        reply: u64,
        flags: u32,
    ) -> Result<Self, i32> {
        let low = target(flags)?;
        let (mut memory, handle, base) =
            unsafe { coherent(pci, PROBE_DMA_BITS, PARENT, ALIGN, u64::from(u32::MAX)) }?;
        // Manager has checked the inclusive end and alignment. No padding
        // is borrowed by another allocation, even outside the 32 KiB view.
        if [queue, reply]
            .iter()
            .any(|&a| a < base + PARENT && a + BYTES > base)
        {
            cleanup(&mut memory)?;
            return Err(-34);
        }
        Ok(Self {
            memory,
            handle,
            touched: false,
            word: ((base >> 16) as u32) << 8 | low,
        })
    }
}

impl<I> Words<I> for Storage {
    fn word(&self) -> u32 {
        self.word
    }
    fn touched(&mut self) -> &mut bool {
        &mut self.touched
    }
    fn load<const N: usize>(&mut self, _: &mut I, offset: u64) -> Result<[u32; N], i32> {
        let i = self.memory.info(self.handle).map_err(errno)?;
        let m = i.mapping.ok_or(-5)?;
        let mut words = [0; N];
        self.memory
            .sync_for_cpu(self.handle, 0, TABLE)
            .map_err(errno)?;
        for (n, v) in words.iter_mut().enumerate() {
            *v = u32::from_le(
                unsafe {
                    self.memory
                        .backend()
                        .read_shared_word(&i.backing, &m, offset + 4 * n as u64)
                }
                .map_err(|e| e.0)?,
            );
        }
        Ok(words)
    }

    fn store(&mut self, _: &mut I, offset: u64, words: &[u32]) -> Result<(), i32> {
        let i = self.memory.info(self.handle).map_err(errno)?;
        let m = i.mapping.ok_or(-5)?;
        for (n, word) in words.iter().enumerate() {
            unsafe {
                self.memory.backend().write_shared_word(
                    &i.backing,
                    &m,
                    offset + 4 * n as u64,
                    word.to_le(),
                )
            }
            .map_err(|e| e.0)?;
        }
        self.memory
            .sync_for_device(self.handle, 0, TABLE)
            .map_err(errno)?;
        Ok(())
    }
}

trait Words<I> {
    fn word(&self) -> u32;
    fn touched(&mut self) -> &mut bool;
    fn video(&self) -> Option<&VideoClaim> {
        None
    }
    fn fresh(&mut self, _io: &mut I) -> Result<(), i32> {
        Ok(())
    }
    fn load<const N: usize>(&mut self, io: &mut I, offset: u64) -> Result<[u32; N], i32>;
    fn store(&mut self, io: &mut I, offset: u64, words: &[u32]) -> Result<(), i32>;

    // _nv037460rm publishes the object before the hash entry. Refuse
    // partial descriptors before publishing a name, even on coherent DMA.
    fn publish(&mut self, io: &mut I, record: &Record) -> Result<(), i32> {
        let offset = u64::from(record.offset);
        let slot = (record.first * 8) as u64;
        if self.load::<2>(io, slot)? != [0; 2] || differs(self.load(io, offset)?, [0; 6]) {
            return Err(-16);
        }
        self.store(io, offset, &record.words)?;
        if differs(self.load(io, offset)?, record.words) || self.load::<2>(io, slot)? != [0; 2] {
            return Err(-5);
        }
        *self.touched() = true;
        self.store(io, slot, &record.entry)
    }

    fn clear(&mut self, io: &mut I, record: &Record) -> Result<(), i32> {
        let slot = (record.first * 8) as u64;
        let seen = self.load::<2>(io, slot)?;
        if !*self.touched() {
            // A late occupant, even with the same name, is never ours.
            return if seen == [0; 2] { Ok(()) } else { Err(-16) };
        }
        // This instance is single-use. Only the exact entry, untouched
        // pair or prefix of our failed two-word store can belong to us.
        if seen != record.entry && seen != [record.entry[0], 0] && seen != [0; 2] {
            return Err(-16);
        }
        self.store(io, slot, &[0; 2])?;
        if self.load::<2>(io, slot)? != [0; 2] {
            return Err(-5);
        }
        Ok(())
    }
}

// Additional refusal conditions from the local Liens v2 and EVO captures.
// These are passive checks, not a reconstruction of a BIOS modeset.
pub(crate) fn panel(io: &mut impl RegisterIo, base: u32) -> Result<(), Failure> {
    expect(io, BASE, base)?;
    let first = read(io, RASTER)?;
    for (n, v) in [0x800, 0x800, 0x800, 0x732, 0x800, 0x800, 0x800]
        .into_iter()
        .enumerate()
    {
        expect(io, 0x612308 + 128 * n as u32, v)?;
    }
    for bank in [0x660200, 0x640200] {
        for n in 0..4 {
            expect(io, bank + n * 32, if n == 1 { 0x901 } else { 0 })?;
        }
    }
    expect(io, 0x61c804, 1)?;
    if read(io, RASTER)? == first {
        return Err(Failure::Readback);
    }
    expect(io, BASE, base)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Connection {
    Installed {
        previous: u32,
        active: u32,
    },
    #[cfg(test)]
    Fixture,
}

impl Connection {
    pub(crate) fn check(self, io: &mut impl RegisterIo) -> Result<(), Failure> {
        match self {
            Self::Installed { active, .. } => expect(io, BASE, active),
            #[cfg(test)]
            Self::Fixture => Ok(()),
        }
    }

    pub(crate) fn retained(self, io: &mut impl RegisterIo) -> Result<(), Failure> {
        match self {
            Self::Installed { active, .. } => panel(io, active),
            #[cfg(test)]
            Self::Fixture => Err(Failure::Foreign),
        }
    }

    pub(crate) fn returned(self, io: &mut impl RegisterIo) -> Result<(), Failure> {
        match self {
            Self::Installed { previous, .. } => panel(io, previous),
            #[cfg(test)]
            Self::Fixture => Ok(()),
        }
    }
}

/// Linux retains the exclusive memory grant on any
/// uncertain publication, including a failed MMIO readback.
#[must_use]
pub(crate) struct Instance<T = Storage> {
    gpu: GpuLease,
    storage: T,
    request: Request,
    object: Object,
    record: Record,
    state: State,
    previous: Option<u32>,
    connected: bool,
    owned: bool,
    retired: bool,
}

impl Instance {
    /// # Safety
    /// Retain the same PCI owner, both pages, exclusive fresh RM object,
    /// direct system placement and verified cache attributes throughout.
    /// No peer, fallback translation, existing table or retained mapping.
    pub(crate) unsafe fn allocate(
        page: &Page,
        reply: &Page,
        client: core::num::NonZeroU32,
        object: Object,
        flags: u32,
    ) -> Result<Self, i32> {
        let request = page.request(reply, client).map_err(|_| -116)?;
        if object.kind != 1 || object.unit != 0x102 {
            return Err(-95);
        }
        let record = object
            .record(client.get(), 0, request.response)
            .ok_or(-22)?;
        let gpu = page.gpu.try_clone()?;
        let storage =
            unsafe { Storage::allocate(gpu.pci_token(), request.queue, request.response, flags)? };
        Ok(Self {
            gpu,
            storage,
            request,
            object,
            record,
            state: State::Fresh,
            previous: None,
            connected: false,
            owned: false,
            retired: false,
        })
    }

    pub(crate) fn release(&mut self) -> Result<(), i32> {
        match self.state {
            State::Released => return Err(-19),
            State::Exposed => return Err(-16),
            _ => {}
        }
        self.state = State::Drained;
        cleanup(&mut self.storage.memory)?;
        self.state = State::Released;
        Ok(())
    }

    /// # Safety
    /// Same exclusion as install. The caller has independently confirmed
    /// final display return, removed all references, invalidated cached
    /// translations and drained DMA. Neither readback nor close proves it.
    pub(crate) unsafe fn drained(
        &mut self,
        guard: &mut LockedGpuRegisters,
        id: super::CaptureId,
    ) -> Result<(), i32> {
        if self.state != State::Exposed
            || self.owned
            || self.request.id != id
            || !guard.matches_gpu(&self.gpu)
        {
            return Err(-116);
        }
        let (slot, io) = guard.gp104_residency_io();
        if slot.display_held() || slot.occupied().is_some() {
            return Err(-16);
        }
        panel(io, self.previous.ok_or(-116)?).map_err(|_| -16)?;
        self.state = State::Drained;
        self.release()
    }
}

fn failed(_: i32) -> NvStatus {
    NvStatus::INVALID_LOCK_STATE
}

// All access is restricted to the original two page addresses, client,
// generation and device. Binding reads the actual bytes after each write.
unsafe impl<T: Words<GpuRegisters>> ContextOwner for Instance<T> {
    fn video(&self) -> Option<&VideoClaim> {
        self.storage.video()
    }

    /// # Safety
    /// Only at the display owner's instance installation boundary. Requires
    /// independent exclusion of fetches and all other writers, a verified
    /// address domain and a separately qualified console return path.
    /// expected is the live owner's saved word, never an archived value.
    /// This is deliberately not called by probe or by a lab parameter.
    unsafe fn install(
        &mut self,
        gpu: &GpuLease,
        io: &mut GpuRegisters,
        expected: u32,
    ) -> Result<Connection, Failure> {
        if self.state != State::Fresh
            || !gpu.same_owner(&self.gpu)
            || expected == self.storage.word()
        {
            return Err(Failure::Foreign);
        }
        panel(io, expected)?;
        self.storage.fresh(io).map_err(|_| Failure::Readback)?;
        self.previous = Some(expected);
        self.state = State::Exposed;
        io.write32(BASE, self.storage.word())?;
        expect(io, BASE, self.storage.word())?;
        self.connected = true;
        Ok(Connection::Installed {
            previous: expected,
            active: self.storage.word(),
        })
    }

    fn plan_reply(&self, request: Request) -> Result<Object, NvStatus> {
        if request != self.request
            || self.owned
            || self.retired
            || !(self.state == State::Fresh || self.state == State::Exposed && self.connected)
        {
            return Err(NvStatus::STATE_IN_USE);
        }
        Ok(self.object)
    }

    fn slot(&mut self, io: &mut crate::gpu::GpuRegisters, index: usize) -> Result<Slot, NvStatus> {
        if index != self.record.first || !matches!(self.state, State::Fresh | State::Exposed) {
            return Err(NvStatus::INVALID_ARGUMENT);
        }
        Ok(Slot {
            owner: self.owned.then_some((self.request, self.object.name)),
            words: self.storage.load(io, (index * 8) as u64).map_err(failed)?,
        })
    }

    fn descriptor(
        &mut self,
        io: &mut crate::gpu::GpuRegisters,
        offset: u32,
    ) -> Result<[u32; 6], NvStatus> {
        if !self.owned || offset != self.record.offset || self.state != State::Exposed {
            return Err(NvStatus::INVALID_ARGUMENT);
        }
        self.storage.load(io, u64::from(offset)).map_err(failed)
    }

    fn bind_reply(
        &mut self,
        io: &mut crate::gpu::GpuRegisters,
        request: Request,
        record: &Record,
    ) -> Result<(), NvStatus> {
        self.plan_reply(request)?;
        if self.state != State::Exposed
            || !self.connected
            || record.first != self.record.first
            || record.offset != self.record.offset
            || record.entry != self.record.entry
            || differs(record.words, self.record.words)
        {
            return Err(NvStatus::INVALID_ARGUMENT);
        }
        self.owned = true;
        self.storage.publish(io, record).map_err(failed)
    }

    fn retire(
        &mut self,
        io: &mut crate::gpu::GpuRegisters,
        request: Request,
    ) -> Result<(), NvStatus> {
        if self.request != request || !self.owned || self.state != State::Exposed {
            return Err(NvStatus::INVALID_LOCK_STATE);
        }
        self.storage.clear(io, &self.record).map_err(failed)?;
        self.owned = false;
        self.retired = true;
        Ok(())
    }
}

// Guest-only EDU DMA loopback. There is no NVIDIA MMIO or reply here.
// The callback must synchronously complete each copy and consume its IRQ
// before returning. A wedged virtual device terminates the guest.
#[inline(never)]
pub(crate) unsafe fn check_edu(
    pci: *mut core::ffi::c_void,
    mut copy: impl FnMut(u64, u64, u32),
) -> Result<(), i32> {
    // Keep each retained Manager in its own bounded kernel frame.
    #[inline(never)]
    unsafe fn with_page(
        pci: *mut core::ffi::c_void,
        f: impl FnOnce(&mut Manager<LinuxDma, 1>, Handle, u64) -> Result<(), i32>,
    ) -> Result<(), i32> {
        let (mut memory, handle, address) =
            unsafe { coherent(pci, PROBE_DMA_BITS, BYTES, BYTES, BYTES - 1) }?;
        let verified = f(&mut memory, handle, address);
        cleanup(&mut memory)?;
        verified
    }

    #[inline(never)]
    unsafe fn with_table(
        pci: *mut core::ffi::c_void,
        src: u64,
        dst: u64,
        placement: u32,
        verify: impl FnMut(u64, &[u32]) -> Result<(), i32>,
    ) -> Result<(), i32> {
        let mut storage = unsafe { Storage::allocate(pci, src, dst, placement << 14) }?;
        let verified = storage.echo(dst, placement, verify);
        cleanup(&mut storage.memory)?;
        verified
    }

    let run = |queue: &mut Manager<LinuxDma, 1>, q, src| {
        let check = |reply: &mut Manager<LinuxDma, 1>, r, dst| {
            if src == dst {
                return Err(-34);
            }
            let qi = queue.info(q).map_err(errno)?;
            let qm = qi.mapping.ok_or(-5)?;
            let ri = reply.info(r).map_err(errno)?;
            let rm = ri.mapping.ok_or(-5)?;
            for placement in [1, 2] {
                let pattern = 0x13572460 | placement;
                unsafe {
                    queue
                        .backend()
                        .write_shared_word(&qi.backing, &qm, 0, pattern)
                        .map_err(|e| e.0)?;
                    reply
                        .backend()
                        .write_shared_word(&ri.backing, &rm, 0, !pattern)
                        .map_err(|e| e.0)?;
                }
                queue.sync_for_device(q, 0, BYTES).map_err(errno)?;
                reply.sync_for_device(r, 0, BYTES).map_err(errno)?;
                let verify = |address, expected: &[u32]| {
                    copy(address, src + 8, core::mem::size_of_val(expected) as u32);
                    queue.sync_for_cpu(q, 8, 24).map_err(errno)?;
                    for (n, &word) in expected.iter().enumerate() {
                        let observed = unsafe {
                            queue
                                .backend()
                                .read_shared_word(&qi.backing, &qm, 8 + n as u64 * 4)
                        }
                        .map_err(|e| e.0)?;
                        if observed != word {
                            return Err(-5);
                        }
                    }
                    queue.sync_for_device(q, 8, 24).map_err(errno)
                };
                unsafe { with_table(pci, src, dst, placement, verify)? };
                copy(src, dst, 4);
                reply.sync_for_cpu(r, 0, 4).map_err(errno)?;
                let seen = unsafe { reply.backend().read_shared_word(&ri.backing, &rm, 0) }
                    .map_err(|e| e.0)?;
                if seen != pattern {
                    return Err(-5);
                }
            }
            Ok(())
        };
        unsafe { with_page(pci, check) }
    };
    unsafe { with_page(pci, run) }
}

impl Storage {
    #[inline(never)]
    fn echo(
        &mut self,
        reply: u64,
        placement: u32,
        mut verify: impl FnMut(u64, &[u32]) -> Result<(), i32>,
    ) -> Result<(), i32> {
        let object = Object {
            name: 0x211,
            unit: 0x102,
            kind: 1,
            tag: 0,
            flag_120: false,
            flag_124: false,
        };
        let r = object.record(77, 0, reply).ok_or(-22)?;
        if self.word & 255 != 12 - placement
            || r.first != 93
            || r.offset != 0x1020
            || u64::from(r.words[1]) << 8 != reply
        {
            return Err(-5);
        }
        let base = self
            .memory
            .info(self.handle)
            .map_err(errno)?
            .mapping
            .ok_or(-5)?
            .address;
        // Never feed an unverified address from a descriptor to a DMA engine.
        if (u64::from(self.word) >> 8) << 16 != base {
            return Err(-34);
        }
        let slot = (r.first * 8) as u64;
        self.publish(&mut (), &r)?;
        if self.load::<2>(&mut (), slot)? != r.entry
            || differs(self.load(&mut (), u64::from(r.offset))?, r.words)
        {
            return Err(-5);
        }
        self.memory
            .sync_for_device(self.handle, 0, TABLE)
            .map_err(errno)?;
        verify(base + slot, &r.entry)?;
        verify(base + u64::from(r.offset), &r.words)?;
        self.clear(&mut (), &r)?;
        self.memory
            .sync_for_device(self.handle, 0, TABLE)
            .map_err(errno)?;
        verify(base + slot, &[0; 2])
    }
}
