//! GP104 direct system-memory case of 580.178.04 _nv003154kms.
//! Caller must provide the real EVO object owner. No bind via a guessed
//! handle, an RM success status alone, or a page's DMA address.
use super::{read, Authority, Failure, Page, RegisterIo, State, BYTES};
use core::num::NonZeroU32;
use nv_rs_abi::NvStatus;
use nv_rs_core::{
    dma::Info,
    gpu::display::{
        core_987d::{self, Completion, Transport},
        display_channels::evo_user_area,
    },
    mmu::gp10x_reservations::CaptureId,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pub id: CaptureId,
    pub client: NonZeroU32,
    pub queue: u64,
    pub response: u64,
}

impl Request {
    /// _nv000750kms -> _nv003170kms -> _nv002680kms. Object-relative,
    /// inclusive limit. Never encode a DMA bus address as an RM name.
    pub(crate) fn context(self, object: NonZeroU32, reply: bool) -> [u32; 8] {
        [
            0,
            if reply { 0x20100000 } else { 0x20000000 },
            object.get(),
            0,
            0,
            0,
            4095,
            0,
        ]
    }
}

/// # Safety
/// Sleepable, single direct 987d owner, subdevice zero. Retain power and
/// serialize all users. bind_reply must verify both 4 KiB mappings, the
/// exclusive channel, and the reply object's actual display hash entry
/// (_nv002681kms, control 0x20102, parameter = channel handle). No other
/// writer can signal slot 0. No delayed work from a previous generation.
/// retire must also handle a partially failed bind and must not report
/// success before unbinding, invalidation and independent DMA drain.
/// Never free exposed memory on failure. There is no default implementation.
pub(crate) unsafe trait ContextOwner: Authority {
    fn bind_reply(&mut self, request: Request) -> Result<NonZeroU32, NvStatus>;
    fn retire(&mut self, request: Request) -> Result<(), NvStatus>;
    fn clock_profile(&self) -> u32;
    fn time_usec(&mut self) -> Result<u64, NvStatus>;
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    Dma(i32),
    Owner(NvStatus),
    Access(Failure),
    Invalid,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub(crate) struct Report {
    pub notification: Result<Completion, Fault>,
    pub restoration:
        Result<nv_rs_core::gpu::gp10x_secure_transport::residency::display::Outcome, Failure>,
}

impl Page {
    fn record(&self) -> Result<Info, Fault> {
        self.memory
            .info(self.handle)
            .map_err(|e| Fault::Dma(super::errno(e)))
    }

    fn set(&self, index: usize, value: u32) -> Result<(), Fault> {
        let i = self.record()?;
        let mapping = i.mapping.ok_or(Fault::Invalid)?;
        // Only a private prefix, an unpublished suffix of a single-use
        // ring or the unarmed reply word. The caller retains both leases.
        unsafe {
            self.memory.backend().write_shared_word(
                &i.backing,
                &mapping,
                (index * 4) as u64,
                value.to_le(),
            )
        }
        .map_err(|e| Fault::Dma(e.0))
    }

    fn flush(&mut self) -> Result<(), Fault> {
        self.memory
            .sync_for_device(self.handle, 0, BYTES)
            .map_err(|e| Fault::Dma(super::errno(e)))
    }

    pub(crate) fn request(&self, reply: &Page, client: NonZeroU32) -> Result<Request, Failure> {
        self.check(&self.gpu, self.id)?;
        reply.check(&self.gpu, self.id)?;
        #[cfg(test)]
        if self.fixture_put != 0 || reply.fixture_put != 0 {
            return Err(Failure::Sequence);
        }
        let address = |p: &Page| -> Result<u64, Failure> {
            let info = p.memory.info(p.handle).map_err(|_| Failure::Sequence)?;
            let mapping = info.mapping.ok_or(Failure::Sequence)?;
            if !info.usable
                || !info.backing.coherent
                || mapping.bytes != BYTES
                || mapping.address > u64::from(u32::MAX)
            {
                return Err(Failure::Sequence);
            }
            Ok(mapping.address)
        };
        let queue = address(self)?;
        let response = address(reply)?;
        if queue == response {
            return Err(Failure::Foreign);
        }
        Ok(Request {
            id: self.id,
            client,
            queue,
            response,
        })
    }

    pub(crate) fn prepare_prefix(&mut self) -> Result<(), Failure> {
        if self.state != State::Fresh {
            return Err(Failure::Sequence);
        }
        for (index, word) in core_987d::initial_words().into_iter().enumerate() {
            self.set(index, word).map_err(|_| Failure::Readback)?;
        }
        self.flush().map_err(|_| Failure::Readback)
    }

    pub(crate) fn submit(
        &mut self,
        reply: &mut Page,
        request: Request,
        io: &mut impl RegisterIo,
        owner: &mut impl ContextOwner,
        limit: NonZeroU32,
    ) -> Result<Completion, Fault> {
        // Even a failed bind may already have exposed the reply object.
        reply.state = State::Exposed;
        let handle = owner.bind_reply(request).map_err(Fault::Owner)?;
        let profile = owner.clock_profile();
        let mut transport = Direct {
            page: self,
            reply,
            io,
            owner,
            request,
            cursor: 8,
        };
        core_987d::first(&mut transport, handle.get(), profile, limit)
    }
}

struct Direct<'a, I, A> {
    page: &'a mut Page,
    reply: &'a mut Page,
    io: &'a mut I,
    owner: &'a mut A,
    request: Request,
    cursor: usize,
}

impl<I: RegisterIo, A: ContextOwner> Direct<'_, I, A> {
    fn check(&self) -> Result<(), Fault> {
        if self
            .owner
            .core_client(self.request.id)
            .map_err(Fault::Owner)?
            != self.request.client
        {
            return Err(Fault::Access(Failure::Foreign));
        }
        Ok(())
    }
}

impl<I: RegisterIo, A: ContextOwner> Transport for Direct<'_, I, A> {
    type Error = Fault;

    fn clear_slot(&mut self) -> Result<(), Fault> {
        self.check()?;
        self.reply.set(0, 0)?;
        self.reply.flush()?;
        // Never accept a stale completion from a previous user of this page.
        if self.read_slot()? != 0 {
            return Err(Fault::Invalid);
        }
        Ok(())
    }

    fn publish(&mut self, words: &[u32], put: u32) -> Result<(), Fault> {
        self.check()?;
        let end = self.cursor.checked_add(words.len()).ok_or(Fault::Invalid)?;
        if !matches!((self.cursor, put), (8, 56) | (14, 72))
            || end >= core_987d::INITIAL_FREE
            || end * 4 != put as usize
        {
            return Err(Fault::Invalid);
        }
        for (n, &word) in words.iter().enumerate() {
            self.page.set(self.cursor + n, word)?;
        }
        self.page.flush()?;
        self.io
            .write32(evo_user_area(0).offset, put)
            .map_err(Fault::Owner)?;
        self.cursor = end;
        Ok(())
    }

    fn read_slot(&mut self) -> Result<u32, Fault> {
        self.check()?;
        let i = self.reply.record()?;
        let m = i.mapping.ok_or(Fault::Invalid)?;
        // READ_ONCE then dma_rmb before using a completion.
        let word = u32::from_le(
            unsafe {
                self.reply
                    .memory
                    .backend()
                    .read_shared_word(&i.backing, &m, 0)
            }
            .map_err(|e| Fault::Dma(e.0))?,
        );
        self.reply
            .memory
            .sync_for_cpu(self.reply.handle, 0, 4)
            .map_err(|e| Fault::Dma(super::errno(e)))?;
        if word == u32::MAX || word >> 20 == 0xbad {
            return Err(Fault::Invalid);
        }
        Ok(word)
    }
    fn usec(&mut self) -> Result<u64, Fault> {
        self.owner.time_usec().map_err(Fault::Owner)
    }
    fn read_get(&mut self) -> Result<u32, Fault> {
        self.check()?;
        read(self.io, evo_user_area(0).offset + 4).map_err(Fault::Access)
    }
    fn yield_now(&mut self) -> Result<(), Fault> {
        self.owner.relax().map_err(Fault::Owner)
    }
}
