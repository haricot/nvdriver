// SPDX-License-Identifier: MIT
//! GP104 SEC2 command transport after the signed ACR loader has started SEC2.
//! Register and queue formats follow Linux v6.8 Nouveau nvkm/engine/sec2/gp102.c,
//! nvkm/falcon/{cmdq,msgq,gp102}.c, and include/nvfw/sec2.h.

use super::gp104_acr::{
    bootstrap_command, check_bootstrap_reply, BootstrapReplyError, GraphicsFalcon,
};
use super::{gr_golden::is_pri_error, registers::RegisterIo};
use nv_rs_abi::NvStatus;

const EMEM_BASE: u32 = 0x100_0000;
pub const SEC2_BASE: u32 = 0x87000;
const CMD_HEAD: u32 = SEC2_BASE + 0xa00;
const CMD_TAIL: u32 = SEC2_BASE + 0xa04;
const MSG_HEAD: u32 = SEC2_BASE + 0xa30;
const MSG_TAIL: u32 = SEC2_BASE + 0xa34;
const EMEM_CONTROL: u32 = SEC2_BASE + 0xac0;
const EMEM_DATA: u32 = SEC2_BASE + 0xac4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Io(NvStatus),
    Malformed,
    Timeout,
    Rejected(BootstrapReplyError),
}

impl From<NvStatus> for Error {
    fn from(status: NvStatus) -> Self {
        Self::Io(status)
    }
}

#[derive(Clone, Copy)]
struct Ring {
    start: u32,
    end: u32,
}

impl Ring {
    fn from_descriptor(entry: &[u8]) -> Result<Self, Error> {
        let start = u32::from_le_bytes(entry[..4].try_into().map_err(|_| Error::Malformed)?);
        let size = u32::from(u16::from_le_bytes([entry[4], entry[5]]));
        let end = start.checked_add(size).ok_or(Error::Malformed)?;
        if entry[6] != 0
            || start < EMEM_BASE
            || end > EMEM_BASE + 0x1_0000
            || size < 36
            || (start | size) & 3 != 0
        {
            return Err(Error::Malformed);
        }
        Ok(Self { start, end })
    }

    fn contains(self, position: u32) -> bool {
        position >= self.start && position < self.end && position & 3 == 0
    }
}

fn read_emem(io: &mut impl RegisterIo, address: u32, bytes: &mut [u8]) -> Result<(), Error> {
    io.write32(EMEM_CONTROL, (1 << 25) | (address - EMEM_BASE))?;
    for part in bytes.as_chunks_mut::<4>().0 {
        part.copy_from_slice(&io.read32(EMEM_DATA)?.to_le_bytes());
    }
    Ok(())
}

fn write_emem(io: &mut impl RegisterIo, address: u32, bytes: &[u8]) -> Result<(), Error> {
    io.write32(EMEM_CONTROL, (1 << 24) | (address - EMEM_BASE))?;
    for part in bytes.as_chunks::<4>().0 {
        io.write32(EMEM_DATA, u32::from_le_bytes(*part))?;
    }
    Ok(())
}

pub struct Queues {
    command: Ring,
    message: Ring,
}

impl Queues {
    pub fn initialize(
        io: &mut impl RegisterIo,
        polls: usize,
        mut wait: impl FnMut(),
    ) -> Result<Self, Error> {
        Self::initialize_io(io, polls, |_| wait())
    }

    pub fn initialize_io<I: RegisterIo>(
        io: &mut I,
        polls: usize,
        mut wait: impl FnMut(&mut I),
    ) -> Result<Self, Error> {
        for _ in 0..polls {
            let head = io.read32(MSG_HEAD)?;
            let tail = io.read32(MSG_TAIL)?;
            if is_pri_error(head) || is_pri_error(tail) {
                return Err(Error::Malformed);
            }
            if head == tail {
                wait(io);
                continue;
            }
            if tail < EMEM_BASE
                || tail & 3 != 0
                || head != tail.checked_add(32).ok_or(Error::Malformed)?
                || head > EMEM_BASE + 0x1_0000
            {
                return Err(Error::Malformed);
            }
            let mut init = [0u8; 32];
            read_emem(io, tail, &mut init)?;
            if init[0] != 1 || init[1] != 32 || init[4] != 0 || init[5] != 2 {
                return Err(Error::Malformed);
            }
            let first = Ring::from_descriptor(&init[8..16])?;
            let second = Ring::from_descriptor(&init[16..24])?;
            let (command, message) = match (init[15], init[23]) {
                (0, 1) => (first, second),
                (1, 0) => (second, first),
                _ => return Err(Error::Malformed),
            };
            if (command.start < message.end && message.start < command.end)
                || !message.contains(tail)
                || !message.contains(head)
            {
                return Err(Error::Malformed);
            }
            io.write32(MSG_TAIL, head)?;
            return Ok(Self { command, message });
        }
        Err(Error::Timeout)
    }

    pub const fn command_bounds(&self) -> (u32, u32) {
        (self.command.start, self.command.end - self.command.start)
    }

    pub const fn message_bounds(&self) -> (u32, u32) {
        (self.message.start, self.message.end - self.message.start)
    }

    pub fn bootstrap_falcon(
        &self,
        io: &mut impl RegisterIo,
        falcon: GraphicsFalcon,
        sequence: u8,
        polls: usize,
        mut wait: impl FnMut(),
    ) -> Result<(), Error> {
        self.bootstrap_falcon_io(io, falcon, sequence, polls, |_| wait())
    }

    pub fn bootstrap_falcon_io<I: RegisterIo>(
        &self,
        io: &mut I,
        falcon: GraphicsFalcon,
        sequence: u8,
        polls: usize,
        mut wait: impl FnMut(&mut I),
    ) -> Result<(), Error> {
        self.send_bytes_io(io, &bootstrap_command(falcon, sequence), polls, &mut wait)?;
        self.receive_io(io, falcon, sequence, polls, &mut wait)
    }

    /// Send the 4-byte Nouveau `NV_SEC2_UNIT_UNLOAD` command (`unit_id=6, size=4,
    /// ctrl_flags=3, seq_id=sequence`) to request a clean SEC2 LS shutdown.
    pub fn send_unload(
        &self,
        io: &mut impl RegisterIo,
        sequence: u8,
        polls: usize,
        mut wait: impl FnMut(),
    ) -> Result<(), Error> {
        self.send_unload_io(io, sequence, polls, |_| wait())
    }

    pub fn send_unload_io<I: RegisterIo>(
        &self,
        io: &mut I,
        sequence: u8,
        polls: usize,
        wait: impl FnMut(&mut I),
    ) -> Result<(), Error> {
        self.send_bytes_io(io, &[6, 4, 3, sequence], polls, wait)
    }

    fn send_bytes_io<I: RegisterIo>(
        &self,
        io: &mut I,
        command: &[u8],
        polls: usize,
        mut wait: impl FnMut(&mut I),
    ) -> Result<(), Error> {
        if command.is_empty() || !command.len().is_multiple_of(4) || command.len() > 256 {
            return Err(Error::Malformed);
        }
        for _ in 0..polls {
            let head = io.read32(CMD_HEAD)?;
            let tail = io.read32(CMD_TAIL)?;
            if !self.command.contains(head) || !self.command.contains(tail) {
                return Err(Error::Malformed);
            }
            let bytes = command.len() as u32;
            let address = if head < tail && tail - head > bytes
                || head >= tail && self.command.end - head >= bytes + 4
            {
                head
            } else if head >= tail && tail - self.command.start > bytes {
                write_emem(io, head, &[0, 4, 0, 0])?;
                self.command.start
            } else {
                wait(io);
                continue;
            };
            write_emem(io, address, command)?;
            io.write32(CMD_HEAD, address + bytes)?;
            return Ok(());
        }
        Err(Error::Timeout)
    }

    fn receive_io<I: RegisterIo>(
        &self,
        io: &mut I,
        falcon: GraphicsFalcon,
        sequence: u8,
        polls: usize,
        mut wait: impl FnMut(&mut I),
    ) -> Result<(), Error> {
        for _ in 0..polls {
            let head = io.read32(MSG_HEAD)?;
            let tail = io.read32(MSG_TAIL)?;
            if !self.message.contains(head) || !self.message.contains(tail) {
                return Err(Error::Malformed);
            }
            let position = if head < tail {
                self.message.start
            } else {
                tail
            };
            if head == position {
                wait(io);
                continue;
            }
            let mut reply = [0u8; 16];
            if head - position < reply.len() as u32 {
                return Err(Error::Malformed);
            }
            read_emem(io, position, &mut reply)?;
            check_bootstrap_reply(&reply, falcon, sequence).map_err(Error::Rejected)?;
            io.write32(MSG_TAIL, position + reply.len() as u32)?;
            return Ok(());
        }
        Err(Error::Timeout)
    }
}

/// Requires exclusive access to SEC2 after ACR has installed the GP104 WPR.
/// `wait` is supplied by the hardware owner. After an error the owner must
/// stop the firmware before attempting to use the queues again.
pub fn bootstrap_graphics(
    io: &mut impl RegisterIo,
    polls: usize,
    mut wait: impl FnMut(),
) -> Result<(), Error> {
    let queues = Queues::initialize(io, polls, &mut wait)?;
    for (sequence, falcon) in [GraphicsFalcon::Fecs, GraphicsFalcon::Gpccs]
        .into_iter()
        .enumerate()
    {
        let sequence = sequence as u8;
        queues.bootstrap_falcon(io, falcon, sequence, polls, &mut wait)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Sec2 {
        memory: [u8; 256],
        position: usize,
        command_head: u32,
        message_head: u32,
        message_tail: u32,
        started: u8,
    }

    impl Sec2 {
        fn new() -> Self {
            let mut memory = [0; 256];
            let init = &mut memory[0x80..0xa0];
            init[..8].copy_from_slice(&[1, 32, 0, 0, 0, 2, 0, 0]);
            init[8..16].copy_from_slice(&[0, 0, 0, 1, 0x80, 0, 0, 0]);
            init[16..24].copy_from_slice(&[0x80, 0, 0, 1, 0x80, 0, 0, 1]);
            Self {
                memory,
                position: 0,
                command_head: EMEM_BASE,
                message_head: EMEM_BASE + 0xa0,
                message_tail: EMEM_BASE + 0x80,
                started: 0,
            }
        }
    }

    impl RegisterIo for Sec2 {
        fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
            Ok(match offset {
                CMD_HEAD | CMD_TAIL => self.command_head,
                MSG_HEAD => self.message_head,
                MSG_TAIL => self.message_tail,
                EMEM_DATA => {
                    let value = u32::from_le_bytes(
                        self.memory[self.position..self.position + 4]
                            .try_into()
                            .unwrap(),
                    );
                    self.position += 4;
                    value
                }
                _ => return Err(NvStatus::INVALID_ARGUMENT),
            })
        }

        fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
            match offset {
                MSG_TAIL => self.message_tail = value,
                EMEM_CONTROL => self.position = (value & 0xffff) as usize,
                EMEM_DATA => {
                    self.memory[self.position..self.position + 4]
                        .copy_from_slice(&value.to_le_bytes());
                    self.position += 4;
                }
                CMD_HEAD => {
                    let start = (self.command_head - EMEM_BASE) as usize;
                    let id = 2 + self.started;
                    assert_eq!(
                        &self.memory[start..start + 16],
                        &[8, 16, 3, self.started, 0, 0, 0, 0, 0, 0, 0, 0, id, 0, 0, 0]
                    );
                    let message = (self.message_head - EMEM_BASE) as usize;
                    self.memory[message..message + 16].copy_from_slice(&[
                        8,
                        16,
                        0,
                        self.started,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        id,
                        0,
                        0,
                        0,
                    ]);
                    self.started += 1;
                    self.message_head += 16;
                    self.command_head = value;
                }
                _ => return Err(NvStatus::INVALID_ARGUMENT),
            }
            Ok(())
        }
    }

    #[test]
    fn p4_sec2_bootstraps_fecs_then_gpccs() {
        let mut controller = Sec2::new();
        assert_eq!(bootstrap_graphics(&mut controller, 10, || {}), Ok(()));
        assert_eq!(controller.started, 2);
        assert_eq!(controller.message_tail, controller.message_head);

        let mut controller = Sec2::new();
        controller.memory[0x85] = 3;
        assert_eq!(
            bootstrap_graphics(&mut controller, 10, || {}),
            Err(Error::Malformed)
        );
        assert_eq!(controller.started, 0);
        assert_eq!(controller.message_tail, EMEM_BASE + 0x80);

        let mut controller = Sec2::new();
        controller.message_head = controller.message_tail;
        assert_eq!(
            bootstrap_graphics(&mut controller, 2, || {}),
            Err(Error::Timeout)
        );

        for invalid in [u32::MAX, 0xbad0_0000] {
            controller.message_head = invalid;
            controller.message_tail = invalid;
            assert_eq!(
                bootstrap_graphics(&mut controller, 2, || panic!("invalid cursor was polled")),
                Err(Error::Malformed)
            );
        }

        let mut too_small = Sec2::new();
        too_small.memory[0x8c] = 32;
        assert_eq!(
            bootstrap_graphics(&mut too_small, 10, || {}),
            Err(Error::Malformed)
        );
        assert_eq!(too_small.started, 0);

        let mut minimal = Sec2::new();
        minimal.memory[0x8c] = 36;
        assert_eq!(bootstrap_graphics(&mut minimal, 10, || {}), Ok(()));
        assert_eq!(minimal.started, 2);
    }

    #[test]
    fn p4_sec2_queues_bounds_and_unload() {
        struct UnloadSec2 {
            inner: Sec2,
            unload_cmd: Option<[u8; 4]>,
            last_advance: u32,
        }
        impl RegisterIo for UnloadSec2 {
            fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
                self.inner.read32(offset)
            }
            fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
                if offset == CMD_HEAD && value == self.inner.command_head + 4 {
                    let start = (self.inner.command_head - EMEM_BASE) as usize;
                    let mut cmd = [0u8; 4];
                    cmd.copy_from_slice(&self.inner.memory[start..start + 4]);
                    self.unload_cmd = Some(cmd);
                    self.last_advance = value - self.inner.command_head;
                    self.inner.command_head = value;
                    return Ok(());
                }
                self.inner.write32(offset, value)
            }
        }

        let mut sim = UnloadSec2 {
            inner: Sec2::new(),
            unload_cmd: None,
            last_advance: 0,
        };
        let queues = Queues::initialize(&mut sim, 10, || {}).unwrap();
        assert_eq!(queues.command_bounds(), (EMEM_BASE, 0x80));
        assert_eq!(queues.message_bounds(), (EMEM_BASE + 0x80, 0x80));
        queues
            .bootstrap_falcon(&mut sim, GraphicsFalcon::Fecs, 0, 10, || {})
            .unwrap();
        queues
            .bootstrap_falcon(&mut sim, GraphicsFalcon::Gpccs, 1, 10, || {})
            .unwrap();
        assert_eq!(sim.inner.started, 2);
        queues.send_unload(&mut sim, 2, 10, || {}).unwrap();
        assert_eq!(sim.unload_cmd, Some([6, 4, 3, 2]));
        assert_eq!(sim.last_advance, 4);
    }
}
