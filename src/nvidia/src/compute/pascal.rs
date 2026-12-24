// SPDX-License-Identifier: MIT
//! Offline C1C0 / QMD 2.1 launch image for the single-block add_sm61 cubin.
//! The property case, writers and release fragment in libcuda 580.178.04 are
//! exercised by tools/gp104/pascal_oracle.py with synthetic launch state.
//! Encoding carries no rights to a channel, to VRAM, or to publish USERD.
use crate::{
    channels::{method_header, EncodeError, GpEntry, HostFormat, MethodMode},
    le::idx,
    rmapi::channel::CLASS_COMPUTE_PASCAL_B,
};

pub const ENTRIES: u32 = 1024;
pub const QMD_BYTES: usize = 256;
pub const CB0_BYTES: usize = 512;
pub const PUSH_BYTES: usize = 40;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bindings {
    pub fifo: u64,
    pub program: u64,
    pub constants: u64,
    pub input: u64,
    pub output: u64,
    pub qmd: u64,
    pub completion: u64,
    pub push: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Address,
    Aliased,
    Width,
    Sequence,
    Encoding(EncodeError),
}

#[derive(Debug)]
pub struct Launch {
    pages: Bindings,
    threads: u32,
    delta: u32,
    payload: u32,
    entry: GpEntry,
}

impl Bindings {
    /// This fixture dedicates two pages to the ring and a separate page to
    /// each allocation. The consumer must also check their physical backing.
    pub fn launch(self, threads: u32, sequence: u32, delta: u32) -> Result<Launch, Error> {
        if !(1..=1024).contains(&threads) {
            return Err(Error::Width);
        }
        // 0x43fb30. Refuse recycling a payload during one residency.
        if sequence == 0 || sequence > u32::MAX / 4 {
            return Err(Error::Sequence);
        }
        let pages = [
            self.fifo,
            self.fifo.checked_add(4096).ok_or(Error::Address)?,
            self.program,
            self.constants,
            self.input,
            self.output,
            self.qmd,
            self.completion,
            self.push,
        ];
        for (i, &page) in pages.iter().enumerate() {
            if page == 0 || page & 4095 != 0 || page >= 1 << 49 {
                return Err(Error::Address);
            }
            if pages[..i].contains(&page) {
                return Err(Error::Aliased);
            }
        }
        if self.qmd >= 1 << 40 || self.completion >= 1 << 40 {
            return Err(Error::Address);
        }
        let entry = GpEntry::encode(HostFormat::PascalUser, self.push, PUSH_BYTES as u32, false)
            .map_err(Error::Encoding)?;
        Ok(Launch {
            pages: self,
            threads,
            delta,
            payload: sequence * 4 + 2,
            entry,
        })
    }
}

impl Launch {
    pub const fn entry(&self) -> GpEntry {
        self.entry
    }

    pub const fn payload(&self) -> u32 {
        self.payload
    }

    /// 0x440690 plus the one-word release at 0x43f6fa. PROGRAM_OFFSET is
    /// relative to the 4 GiB region selected in the pushbuffer.
    pub fn write_qmd(&self, dst: &mut [u8; QMD_BYTES]) {
        let b = &self.pages;
        idx::zero(dst);
        let mut word = |n: usize, value| idx::put_u32(dst, n * 4, value);
        word(4, 1 << 10); // enable release 0
        word(5, 0xf << 26); // texture header, sampler, texture data, shader data
        word(8, b.program as u32);
        word(11, (1 << 26) | (1 << 16)); // API no-check, CWD L1_SYSMEMBAR
        word(12, 1);
        word(13, 1);
        word(14, 1);
        word(18, (self.threads << 16) | 0x21);
        word(19, 0x0001_0001);
        word(20, 1); // CB0 valid
        word(23, b.completion as u32);
        word(24, (1 << 31) | (b.completion >> 32) as u32);
        word(25, self.payload);
        word(29, 1 << 27); // barrier count
        word(30, 7 << 24); // EIATTR_REGCOUNT

        // 0x221d50 reports SM 6.1 and raw 5.7. 0x440bea packs the raw
        // pair at device+0xc58 into SASS_VERSION.
        word(31, 0x57 << 24);
        word(32, b.constants as u32);
        word(
            33,
            (b.constants >> 32) as u32 | (1 << 18) | ((CB0_BYTES as u32 >> 4) << 19),
        );
    }

    /// 0x436750, with zero synthetic per-context inputs. The shader never
    /// dereferences the initial stack pointer. The ABI parameters follow the
    /// 0x140-byte header and the 0x154-byte section rounds up to 0x200.
    pub fn write_constants(&self, dst: &mut [u8; CB0_BYTES]) {
        idx::zero(dst);
        idx::put_u32(dst, 0, 0x0100_0000);
        idx::put_u32(dst, 4, 0x0300_0000);
        idx::put_u32(dst, 8, self.threads);
        for offset in [12, 16, 20, 24, 28] {
            idx::put_u32(dst, offset, 1);
        }
        idx::put_u32(dst, 0x20, 0x00ff_fde0);
        idx::put_u64(dst, 0xc8, self.pages.constants);
        idx::put_u32(dst, 0x10c, 4);
        idx::put_u64(dst, 0x140, self.pages.output);
        idx::put_u64(dst, 0x148, self.pages.input);
        idx::put_u32(dst, 0x150, self.delta);
    }

    /// Compose SET_OBJECT, SET_PROGRAM_REGION_A/B and signaling PCAS from
    /// separate 580 writers on subchannel 1. No channel doorbell is rung.
    pub fn write_push(&self, dst: &mut [u8; PUSH_BYTES]) -> Result<(), Error> {
        let methods = [
            (0, CLASS_COMPUTE_PASCAL_B),
            (0x1608, (self.pages.program >> 32) as u32),
            (0x160c, 0),
            (0x02b4, (self.pages.qmd >> 8) as u32),
            (0x02bc, 3),
        ];
        for (i, (method, value)) in methods.into_iter().enumerate() {
            let header =
                method_header(MethodMode::Increment, method, 1, 1).map_err(Error::Encoding)?;
            idx::put_u32(dst, i * 8, header);
            idx::put_u32(dst, i * 8 + 4, value);
        }
        Ok(())
    }
}

/// A serialized, single-channel fixture. The FIFO owner creates this state
/// when it binds its runlists. Failures after reservation leave the slot
/// busy until verified completion or retirement of that entire owner.
#[derive(Default)]
pub struct LaunchQueue {
    last: core::cell::Cell<Option<Issued>>,
}

#[derive(Clone, Copy)]
struct Issued {
    pages: Bindings,
    threads: u32,
    delta: u32,
    next: u32,
    payload: u32,
    state: PacketState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PacketState {
    Reserved,
    Published,
    Complete,
}

impl LaunchQueue {
    pub fn packet_idle(&self) -> bool {
        self.last
            .get()
            .is_none_or(|last| last.state == PacketState::Complete)
    }

    /// Keep a failed reservation until owner retirement. Even a matching
    /// signal and GET cannot retire work that never reached publication.
    /// The provider stages the packet, performs its memory-domain flush,
    /// verifies the bytes and returns a fresh (GET, PUT, release) sample
    /// under the same lease. Only the publish callback may advance PUT.
    pub fn issue_slot<E>(
        &self,
        launch: &Launch,
        get: u32,
        put: u32,
        signal: u32,
        stage_and_verify: impl FnOnce(u32) -> Result<(u32, u32, u32), E>,
        publish: impl FnOnce(u32) -> Result<(), E>,
    ) -> Result<Option<u32>, E> {
        if get != put || put >= ENTRIES {
            return Ok(None);
        }
        let previous = match self.last.get() {
            None => 0,
            Some(last)
                if last.state == PacketState::Complete
                    && last.next == put
                    && last.pages == launch.pages =>
            {
                last.payload
            }
            _ => return Ok(None),
        };
        let expected = if previous == 0 {
            Some(6)
        } else {
            previous.checked_add(4)
        };
        if signal != previous || Some(launch.payload) != expected {
            return Ok(None);
        }
        let mut packet = Issued {
            pages: launch.pages,
            threads: launch.threads,
            delta: launch.delta,
            next: (put + 1) % ENTRIES,
            payload: launch.payload,
            state: PacketState::Reserved,
        };
        self.last.set(Some(packet));
        if stage_and_verify(put)? != (get, put, signal) {
            return Ok(None);
        }
        publish(packet.next)?;
        packet.state = PacketState::Published;
        self.last.set(Some(packet));
        Ok(Some(put))
    }

    /// The release is consumed once and belongs to the same ring and pages.
    pub fn observe_release(&self, launch: &Launch, get: u32, put: u32, signal: u32) -> bool {
        let Some(mut last) = self.last.get() else {
            return false;
        };
        if last.state != PacketState::Published
            || last.pages != launch.pages
            || last.threads != launch.threads
            || last.delta != launch.delta
            || get != last.next
            || put != last.next
            || signal != last.payload
            || launch.payload != last.payload
        {
            return false;
        }
        last.state = PacketState::Complete;
        self.last.set(Some(last));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PAGES: Bindings = Bindings {
        fifo: 0x1000,
        input: 0x3000,
        output: 0x4000,
        program: 0x1_ffff_0123_4000,
        constants: 0x1_abcd_1234_5000,
        qmd: 0xff_ffff_f000,
        completion: 0xfd_ffff_f000,
        push: 0xfe_ffff_f000,
    };

    #[test]
    fn pascal_publication_fails_closed_before_completion() {
        let launch = PAGES.launch(32, 1, 41).unwrap();
        for case in 0..6 {
            let queue = LaunchQueue::default();
            let mut writes = 0;
            let issued = queue.issue_slot(
                &launch,
                0,
                0,
                0,
                |slot| {
                    assert_eq!(slot, 0);
                    assert!(!queue.packet_idle());
                    assert!(!queue.observe_release(&launch, 1, 1, 6));
                    match case {
                        0 => Err(()),
                        1 => Ok((1, 0, 0)),
                        2 => Ok((0, 1, 0)),
                        3 => Ok((0, 0, 6)),
                        _ => Ok((0, 0, 0)),
                    }
                },
                |next| {
                    assert_eq!(next, 1);
                    assert!(!queue.observe_release(&launch, 1, 1, 6));
                    writes += 1;
                    if case == 4 {
                        Err(())
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(issued == Ok(Some(0)), case == 5);
            assert_eq!(writes, u32::from(case >= 4));
            assert_eq!(queue.observe_release(&launch, 1, 1, 6), case == 5);
            assert_eq!(queue.packet_idle(), case == 5);
            assert_eq!(
                queue.issue_slot::<()>(&launch, 0, 0, 0, |_| unreachable!(), |_| unreachable!()),
                Ok(None)
            );
        }
    }

    #[test]
    fn pascal_address_splits_and_release() {
        let launch = PAGES.launch(1024, u32::MAX / 4, 0).unwrap();
        let mut qmd = [0xff; QMD_BYTES];
        let mut push = [0xff; PUSH_BYTES];
        launch.write_qmd(&mut qmd);
        launch.write_push(&mut push).unwrap();
        assert_eq!(idx::u32(&qmd, 32), 0x0123_4000);
        assert_eq!(idx::u32(&qmd, 72), 0x0400_0021);
        assert_eq!(idx::u32(&qmd, 96), 0x8000_00fd);
        assert_eq!(idx::u32(&qmd, 100), 0xffff_fffe);
        assert_eq!(idx::u32(&qmd, 124), 0x5700_0000);
        assert_eq!(idx::u32(&qmd, 132), 0x0105_abcd);
        assert_eq!(idx::u32(&qmd, 252), 0);
        assert_eq!(idx::u32(&push, 12), 0x1ffff);
        assert_eq!(idx::u32(&push, 28), 0xffff_fff0);
        assert_eq!(launch.entry().0, 0x2afe_ffff_f000);
    }

    #[test]
    fn pascal_refuses_truncation_and_ring_aliases() {
        for pages in [
            Bindings {
                constants: 1 << 49,
                ..PAGES
            },
            Bindings {
                qmd: 1 << 40,
                ..PAGES
            },
            Bindings {
                completion: 1 << 40,
                ..PAGES
            },
            Bindings {
                push: 1 << 40,
                ..PAGES
            },
            Bindings {
                program: 0,
                ..PAGES
            },
            Bindings {
                input: 0x3050,
                ..PAGES
            },
            Bindings {
                output: PAGES.input,
                ..PAGES
            },
            Bindings {
                program: PAGES.fifo + 4096,
                ..PAGES
            },
            Bindings {
                fifo: u64::MAX,
                ..PAGES
            },
        ] {
            assert!(pages.launch(32, 1, 0).is_err());
        }
        for (threads, seq) in [(0, 1), (1025, 1), (1, 0), (1, 1 << 30)] {
            assert!(PAGES.launch(threads, seq, 0).is_err());
        }
    }
}
