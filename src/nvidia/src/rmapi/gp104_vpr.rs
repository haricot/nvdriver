//! GP104 MemorySystem queries for subdevice controls 0x20800160/16b.
//! The live engine owns the cache and the indexed port across requests.
//! Neither result establishes memory ownership or a free VRAM interval.
use super::{ctrl_ext2::CMD_GPU_0160, ctrl_ext5::CMD_GPU_016B, status};
use crate::{
    gpu::{legacy_hal::chip::ChipId, nvdec_hs_run::gp104::RangeRegisters},
    mmu::gp10x_probe::{Io, Probe, VPR_INDEX},
};
use nv_rs_abi::NvStatus;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Query {
    Cached,
    Indexed,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Range {
    pub start: u64,
    pub last_inclusive: u64,
    pub active: bool,
}

/// _nv057849rm and _nv057850rm. Validate before calling the provider and
/// commit only on success. Mode zero preserves the entire second dword.
#[inline(never)]
pub(super) fn control(
    cmd: u32,
    params: &mut [u8],
    query: impl FnOnce(Query) -> Result<Range, NvStatus>,
) -> NvStatus {
    let (offset, method) = match cmd {
        CMD_GPU_0160 if params.len() == 16 => (0, Query::Cached),
        CMD_GPU_016B if params.len() == 24 => {
            let mode = u32::from_le_bytes(params[..4].try_into().unwrap());
            match mode {
                0 => (8, Query::Cached),
                1 => (8, Query::Indexed),
                _ => return status::NOT_SUPPORTED,
            }
        }
        CMD_GPU_0160 | CMD_GPU_016B => return status::INVALID_PARAM_STRUCT,
        _ => return status::NOT_SUPPORTED,
    };
    let range = match query(method) {
        Ok(range) => range,
        Err(rc) => return rc,
    };
    if method == Query::Indexed {
        params[4] = u8::from(range.active);
    }
    params[offset..offset + 8].copy_from_slice(&range.start.to_le_bytes());
    params[offset + 8..offset + 16].copy_from_slice(&range.last_inclusive.to_le_bytes());
    status::OK
}

/// Only a live, exclusively owned GP104 publication can supply this state.
/// The caller serializes the whole query with teardown and other selectors.
pub struct State {
    cached: RangeRegisters,
    probe: Probe,
    uncertain: bool,
}

fn checked(value: u32) -> Result<u32, NvStatus> {
    if value == u32::MAX || value >> 20 == 0xbad {
        return Err(status::INVALID_STATE);
    }
    Ok(value)
}

impl State {
    /// _nv045505rm under the GPU's publication guard. A zero size skips
    /// the base read and caches two zero bounds, distinct from no provider.
    pub fn capture(mut read: impl FnMut(u32) -> Result<u32, NvStatus>) -> Result<Self, NvStatus> {
        let cached = RangeRegisters::read(|reg| checked(read(reg)?))?;
        Ok(Self {
            cached,
            probe: Probe::new(),
            uncertain: false,
        })
    }

    pub fn query(
        &mut self,
        method: Query,
        io: &mut impl Io<Error = NvStatus>,
    ) -> Result<Range, NvStatus> {
        if self.uncertain || self.probe.recovery_required() {
            return Err(status::INVALID_STATE);
        }
        if method == Query::Cached {
            // _nv045155rm copies +8be8 and +8bf0 without exposing +8be0.
            let cached = self.cached.decode();
            return Ok(Range {
                start: cached.start,
                last_inclusive: cached.end,
                active: false,
            });
        }
        // _nv044833rm selects 0/1/2. Keep the driver's full inclusive
        // bounds even for inactive/reversed pairs. The local cursor checks
        // also cover the first passive read, which may itself advance.
        self.uncertain = true;
        let mut port = Port { io, saved: None };
        let data = self
            .probe
            .model_gp104_vpr_indexed(ChipId::Gp104, &mut port)
            .map_err(|_| status::INVALID_STATE)?;
        self.uncertain = false;
        Ok(Range {
            start: data.start,
            last_inclusive: data.last_inclusive,
            active: data.flag,
        })
    }
}

// Save and verify complete cycles. A bare read after restoring a moving
// selector would consume the saved index. Never write the VPR range port.
struct Port<'a, I> {
    io: &'a mut I,
    saved: Option<[u32; 4]>,
}

impl<I: Io<Error = NvStatus>> Io for Port<'_, I> {
    type Error = NvStatus;

    fn read_cursor(&mut self, reg: u32) -> Result<u32, NvStatus> {
        if reg != VPR_INDEX {
            return Err(status::INVALID_STATE);
        }
        let mut words = [0; 4];
        for i in 0..8 {
            let word = checked(self.io.read32(reg)?)?;
            let n = i & 3;
            if i < 4 {
                words[n] = word;
            }
            if word != words[n] || word & 3 != ((words[0] & 3) + n as u32) & 3 {
                return Err(status::INVALID_STATE);
            }
        }
        if self
            .saved
            .replace(words)
            .is_some_and(|before| before != words)
        {
            return Err(status::INVALID_STATE);
        }
        Ok(words[0])
    }

    fn read32(&mut self, reg: u32) -> Result<u32, NvStatus> {
        let words = self.saved.as_ref().ok_or(status::INVALID_STATE)?;
        let word = checked(self.io.read32(reg)?)?;
        let i = (word.wrapping_sub(words[0]) & 3) as usize;
        if words[i] != word {
            return Err(status::INVALID_STATE);
        }
        Ok(word)
    }

    fn write32(&mut self, reg: u32, value: u32) -> Result<(), NvStatus> {
        let words = self.saved.as_ref().ok_or(status::INVALID_STATE)?;
        if reg != VPR_INDEX || (value > 2 && value != words[0] & 3) {
            return Err(status::INVALID_STATE);
        }
        self.io.write32(reg, value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpu::nvdec_hs_run::gp104::{BASE, SIZE};
    use crate::rmapi::{ctrl_ext2, ctrl_ext5};

    struct Sim {
        words: [u32; 4],
        cursor: usize,
        step: usize,
        fail: usize,
        drift: usize,
        writes: [u32; 4],
        count: usize,
    }

    impl Sim {
        fn new(cursor: usize) -> Self {
            Self {
                words: [0x1d3000, 0x1eff001, 0x3a, 3],
                cursor,
                step: 0,
                fail: 0,
                drift: 0,
                writes: [99; 4],
                count: 0,
            }
        }
        fn check(&mut self, reg: u32) -> Result<(), NvStatus> {
            assert_eq!(reg, VPR_INDEX);
            self.step += 1;
            if self.step == self.fail {
                Err(status::INVALID_STATE)
            } else {
                Ok(())
            }
        }
    }

    impl Io for Sim {
        type Error = NvStatus;
        fn read32(&mut self, reg: u32) -> Result<u32, NvStatus> {
            let word = self.words[self.cursor];
            self.cursor = (self.cursor + 1) % 4;
            self.check(reg)?;
            Ok(if self.step == self.drift {
                word ^ 0x1000
            } else {
                word
            })
        }
        fn write32(&mut self, reg: u32, value: u32) -> Result<(), NvStatus> {
            self.writes[self.count] = value;
            self.count += 1;
            self.cursor = value as usize;
            self.check(reg)
        }
    }

    fn capture(size: u32) -> State {
        let mut i = 0;
        let s = State::capture(|reg| {
            i += 1;
            if i == 1 {
                assert_eq!(reg, SIZE);
                Ok(size)
            } else {
                assert_eq!(reg, BASE);
                Ok(0x206001d3)
            }
        })
        .unwrap();
        assert_eq!(i, 1 + usize::from(size & 65535 != 0));
        s
    }

    #[test]
    fn original_580_commands_return_both_ranges_and_preserve_padding() {
        for cursor in 0..4 {
            let mut s = capture(0x1e00);
            let mut io = Sim::new(cursor);
            let mut short = [0xa5; 16];
            assert_eq!(
                control(CMD_GPU_0160, &mut short, |q| s.query(q, &mut io)),
                status::OK
            );
            assert_eq!(
                short,
                [0, 0, 0x30, 0x1d, 0, 0, 0, 0, 0xff, 0xff, 0x2f, 0xfd, 1, 0, 0, 0]
            );
            let mut buf = [0xa5; 24];
            buf[..4].copy_from_slice(&0u32.to_le_bytes());
            assert_eq!(
                control(CMD_GPU_016B, &mut buf, |q| s.query(q, &mut io)),
                status::OK
            );
            assert_eq!(&buf[4..8], &[0xa5; 4]);
            assert_eq!(&buf[8..], &short);
            assert_eq!(io.step, 0);
            buf[0] = 1;
            assert_eq!(
                control(CMD_GPU_016B, &mut buf, |q| s.query(q, &mut io)),
                status::OK
            );
            assert_eq!(
                buf,
                [
                    1, 0, 0, 0, 1, 0xa5, 0xa5, 0xa5, 0, 0, 0x30, 0x1d, 0, 0, 0, 0, 0xff, 0xff,
                    0xff, 0xef, 1, 0, 0, 0
                ]
            );
            assert_eq!(io.cursor, cursor);
            assert_eq!(io.writes, [0, 1, 2, cursor as u32]);
            assert_eq!(io.step, 23);
            assert_eq!(
                s.query(Query::Cached, &mut io).unwrap().last_inclusive,
                0x1fd2fffff
            );
            assert_eq!(io.step, 23);
        }
    }

    #[test]
    fn no_cross_device_or_zero_size_fallback() {
        let mut unconfigured = capture(0x10000);
        let mut full = capture(0x1e00);
        let mut io = Sim::new(1);
        let a = unconfigured.query(Query::Cached, &mut io).unwrap();
        assert_eq!((a.start, a.last_inclusive), (0, 0));
        assert_eq!(
            full.query(Query::Cached, &mut io).unwrap().start,
            0x1d300000
        );
        io.words = [0x1ffff000, 1, 0x2a, 3];
        let b = unconfigured.query(Query::Indexed, &mut io).unwrap();
        assert!(!b.active && b.start > b.last_inclusive);
        assert!(State::capture(|_| Ok(u32::MAX)).is_err());
        assert!(State::capture(|r| Ok(if r == SIZE { 1 } else { 0xbad00001 })).is_err());
    }

    #[test]
    fn unknown_or_malformed_requests_do_not_touch_the_port() {
        for (cmd, sz) in [(CMD_GPU_0160, 16), (CMD_GPU_016B, 24)] {
            let mut buf = [0xa5; 25];
            for n in 0..=25 {
                if n != sz {
                    assert_eq!(
                        control(cmd, &mut buf[..n], |_| panic!()),
                        status::INVALID_PARAM_STRUCT
                    );
                }
            }
            assert_eq!(buf, [0xa5; 25]);
        }
        for mode in [2u32, u32::MAX] {
            let mut buf = [0xa5; 24];
            buf[..4].copy_from_slice(&mode.to_le_bytes());
            let before = buf;
            assert_eq!(
                control(CMD_GPU_016B, &mut buf, |_| panic!()),
                status::NOT_SUPPORTED
            );
            assert_eq!(buf, before);
        }
        let mut generic = [0xa5; 16];
        assert_eq!(
            ctrl_ext2::dispatch(CMD_GPU_0160, &mut generic),
            Some(status::OK)
        );
        assert_eq!(generic, [0; 16]);
        assert_eq!(
            ctrl_ext5::dispatch(CMD_GPU_016B, &mut [1; 24]),
            Some(status::NOT_SUPPORTED)
        );
    }

    #[test]
    fn failures_do_not_commit_partial_output_or_retry_a_poisoned_port() {
        for step in 1..=23 {
            let mut io = Sim::new(3);
            io.fail = step;
            let mut s = capture(0x1e00);
            let mut buf = [0xa5; 24];
            buf[..4].copy_from_slice(&1u32.to_le_bytes());
            let before = buf;
            assert_eq!(
                control(CMD_GPU_016B, &mut buf, |q| s.query(q, &mut io)),
                status::INVALID_STATE
            );
            assert_eq!(buf, before);
            let accesses = io.step;
            assert!(s.query(Query::Indexed, &mut io).is_err());
            assert_eq!(io.step, accesses);
            if (9..=15).contains(&step) {
                assert_eq!(io.cursor, 3);
            }
        }
        for drift in [3, 6, 10, 12, 14, 16, 20, 23] {
            let mut s = capture(0x1e00);
            let mut io = Sim::new(3);
            io.drift = drift;
            assert!(s.query(Query::Indexed, &mut io).is_err());
        }
    }
}
