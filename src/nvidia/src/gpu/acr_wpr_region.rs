//! GP104/GP106/GV100 selected OBJACR function at +150, _nv016745rm(gpu, acr, region, start, end,
//! third, fourth): reads the bounds and two access nibbles of region 1 or 2
//! through the indexed register 0x100cd4. The region count comes from the
//! function at OBJACR+148, the constant body _nv016916rm.
//!
//! The first-open trace of the original driver shows it for region 1.
use crate::gpu::registers::RegisterIo;
use nv_rs_abi::NvStatus;

/// The index is written to the low nibble; the data reads back above it.
pub const INDEXED_REGISTER: u32 = 0x10_0cd4;
/// _nv016916rm.
pub const REGIONS: u32 = 2;
/// Arguments of the diagnostic made for a region outside 1 to `REGIONS`.
pub const LOG_MODULE: u32 = 0x0e5f_295a;
pub const LOG_LOCATION: u32 = 0x0283_1000;

/// The four values the original stores through its pointer arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    /// Data of index `2 * region` times 0x1000, or zero when `end` is lower.
    pub start: u64,
    /// Data of index `2 * region + 1` times 0x1000, plus 0x1ffff unless it is
    /// below the start read.
    pub end: u64,
    /// The region's nibble of index 0.
    pub third: u32,
    /// The region's nibble of index 1.
    pub fourth: u32,
}

pub trait Services: RegisterIo {
    /// _nv031156rm(gpu, 0, 0). A non-zero executed status is returned as is.
    fn nv031156(&mut self) -> Result<NvStatus, NvStatus>;
    /// _nv047869rm(module, location, region).
    fn log_region(&mut self, module: u32, location: u32, region: u32) -> Result<(), NvStatus>;
}

fn data<S: Services>(services: &mut S, index: u32) -> Result<u32, NvStatus> {
    services.write32(INDEXED_REGISTER, index)?;
    Ok(services.read32(INDEXED_REGISTER)? >> 4)
}

/// The inner error is the executed original status: the status of
/// _nv031156rm, or `INVALID_ARGUMENT` for a region outside 1 to `REGIONS`.
/// Nothing is stored on those paths. The caller's four pointers are assumed
/// present; the original logs and returns `INVALID_ARGUMENT` when one is null.
pub fn read_region<S: Services>(
    services: &mut S,
    region: u32,
) -> Result<Result<Region, NvStatus>, NvStatus> {
    let status = services.nv031156()?;
    if status != NvStatus::OK {
        return Ok(Err(status));
    }
    if region == 0 || region > REGIONS {
        services.log_region(LOG_MODULE, LOG_LOCATION, region)?;
        return Ok(Err(NvStatus::INVALID_ARGUMENT));
    }
    Ok(Ok(read_region_data(region, |index| data(services, index))?))
}

/// Ordered inclusive bounds from selector-stripped RM WPR data.
/// No enable-state, capacity, transport or ownership assertion.
/// Reversed bounds remain distinct from an absent region.
pub(crate) const fn ordered_bounds_from_data(lo: u32, hi: u32) -> Option<(u64, u64)> {
    let start = (lo as u64) << 12;
    let last_base = (hi as u64) << 12;

    if last_base < start {
        None
    } else {
        Some((start, last_base + 0x1_ffff))
    }
}

/// Shared original data-read order and decoding. The caller must establish
/// the region number (1 or 2), and any required original access precondition.
/// The callback returns register data with the selector nibble removed.
/// This does not perform the original _nv031156rm precheck by itself.
pub(crate) fn read_region_data<E>(
    region: u32,
    mut data: impl FnMut(u32) -> Result<u32, E>,
) -> Result<Region, E> {
    debug_assert!((1..=REGIONS).contains(&region));
    let lo = data(region * 2)?;
    let hi = data(region * 2 + 1)?;

    // Preserve the original output even for reversed bounds.
    let (start, end) = ordered_bounds_from_data(lo, hi).unwrap_or((0, u64::from(hi) << 12));
    let shift = region * 4 - 4;
    let third = data(0)? >> shift & 0xf;
    let fourth = data(1)? >> shift & 0xf;
    Ok(Region {
        start,
        end,
        third,
        fourth,
    })
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{format, string::String, vec::Vec};

    const FILL: u64 = 0x7777_7777_7777_7777;

    struct Model {
        reads: Vec<u32>,
        trace: Vec<String>,
        check: u32,
    }
    impl RegisterIo for Model {
        fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
            let value = self.reads.remove(0);
            self.trace.push(format!("r:{offset:x}:{value:x}"));
            Ok(value)
        }
        fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
            self.trace.push(format!("w:{offset:x}:{value:x}"));
            Ok(())
        }
    }
    impl Services for Model {
        fn nv031156(&mut self) -> Result<NvStatus, NvStatus> {
            self.trace.push(format!("nv031156:{:x}", self.check));
            Ok(NvStatus(self.check))
        }
        fn log_region(&mut self, module: u32, location: u32, region: u32) -> Result<(), NvStatus> {
            self.trace
                .push(format!("log:{module:x}:{location:x}:{region:x}"));
            Ok(())
        }
    }

    #[test]
    fn first_open_reproduces_the_physical_register_sequence() {
        // Lines 37714 to 37721 of the V100 transcript of the original driver.
        let mut model = Model {
            reads: [0x00ff_fe02, 0x3, 0x0800_0000, 0x0800_0001].into(),
            trace: Vec::new(),
            check: 0,
        };
        assert_eq!(
            read_region(&mut model, 1),
            Ok(Ok(Region {
                start: 0,
                end: 0,
                third: 0,
                fourth: 0
            }))
        );
        assert_eq!(
            model.trace[1..],
            [
                "w:100cd4:2",
                "r:100cd4:fffe02",
                "w:100cd4:3",
                "r:100cd4:3",
                "w:100cd4:0",
                "r:100cd4:8000000",
                "w:100cd4:1",
                "r:100cd4:8000001"
            ]
        );
    }

    #[test]
    fn shared_wpr_decoder_preserves_consumer_semantics() {
        use crate::gpu::legacy_hal::pre_gsp_boot;

        let mut cases = 0usize;

        for region in [1u32, 2] {
            for low in 0..16u32 {
                for high in 0..16u32 {
                    let lo = 0x1230 | low;
                    let hi = 0x1230 | high;
                    let mut trace = Vec::new();

                    let decoded = read_region_data(region, |index| {
                        trace.push(index);
                        Ok::<u32, ()>(match index {
                            i if i == region * 2 => lo,
                            i if i == region * 2 + 1 => hi,
                            0 => 0xa5,
                            1 => 0x5a,
                            _ => unreachable!(),
                        })
                    })
                    .unwrap();

                    let expected_start = u64::from(lo) * 4096;
                    let expected_last = u64::from(hi) * 4096;

                    assert_eq!(trace, [region * 2, region * 2 + 1, 0, 1]);

                    assert_eq!(decoded.third, (0xa5 >> (region * 4 - 4)) & 0xf);
                    assert_eq!(decoded.fourth, (0x5a >> (region * 4 - 4)) & 0xf);

                    let legacy = pre_gsp_boot::decode_wpr_bounds((lo << 4) | 2, (hi << 4) | 3);

                    if hi >= lo {
                        assert_eq!(decoded.start, expected_start);
                        assert_eq!(decoded.end, expected_last + 131071);
                        assert_eq!(legacy, Some((decoded.start, decoded.end)));
                    } else {
                        assert_eq!(decoded.start, 0);
                        assert_eq!(decoded.end, expected_last);
                        assert_eq!(legacy, None);
                    }

                    cases += 1;
                }
            }
        }

        assert_eq!(ordered_bounds_from_data(0, 0), Some((0, 0x1ffff)));
        assert_eq!(pre_gsp_boot::decode_wpr_bounds(2, 3), None);
        assert_eq!(pre_gsp_boot::decode_wpr_bounds(0x1234, 0x1235), None);
        assert_eq!(ordered_bounds_from_data(1, 0), None);

        assert_eq!(
            ordered_bounds_from_data(0x0fff_ffff, 0x0fff_ffff),
            Some((0xff_ffff_f000, 0x100_0001_efff))
        );

        assert_eq!(cases, 512);

        std::println!("NVDRIVER_NVSYNC1C1D_WPR_PARITY=PASS cases={cases}");
    }

    #[test]
    fn region_bounds_and_nibbles() {
        let mut model = Model {
            reads: [0x0001_2342, 0x0001_2353, 0xa50, 0x5a1].into(),
            trace: Vec::new(),
            check: 0,
        };
        assert_eq!(
            read_region(&mut model, 2),
            Ok(Ok(Region {
                start: 0x0123_4000,
                end: 0x0125_4fff,
                third: 0xa,
                fourth: 0x5
            }))
        );
        let mut model = Model {
            reads: Vec::new(),
            trace: Vec::new(),
            check: 0,
        };
        assert_eq!(
            read_region(&mut model, 3),
            Ok(Err(NvStatus::INVALID_ARGUMENT))
        );
        assert_eq!(model.trace, ["nv031156:0", "log:e5f295a:2831000:3"]);
    }

    #[test]
    #[ignore = "requires the hash-pinned original OBJACR +150 oracle"]
    fn compare_original_acr_wpr_region() {
        let path =
            std::env::var_os("NV_RS_ACR_WPR_REGION_ORACLE").expect("generate the oracle first");
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path);
        let fixture = std::fs::read_to_string(path).unwrap();
        let hex = |word: &str| u64::from_str_radix(word, 16).unwrap();
        let (mut count, mut read) = (0, 0);
        for line in fixture.lines() {
            let fields: Vec<&str> = line.split(';').collect();
            let [inputs, reads, status, outputs, expected] = fields.as_slice() else {
                panic!("malformed OBJACR oracle");
            };
            let words: Vec<u64> = inputs.split_whitespace().map(hex).collect();
            let [region, check] = words.as_slice() else {
                panic!("malformed OBJACR oracle");
            };
            let mut model = Model {
                reads: reads.split_whitespace().map(|w| hex(w) as u32).collect(),
                trace: Vec::new(),
                check: *check as u32,
            };
            // The oracle's outputs start from a fill pattern; the last two
            // are dword stores into it.
            let (actual_status, actual) = match read_region(&mut model, *region as u32).unwrap() {
                Ok(found) => {
                    read += 1;
                    let high = FILL & !0xffff_ffff;
                    (
                        0,
                        [
                            found.start,
                            found.end,
                            high | u64::from(found.third),
                            high | u64::from(found.fourth),
                        ],
                    )
                }
                Err(status) => (status.0, [FILL; 4]),
            };
            assert_eq!(u64::from(actual_status), hex(status), "{line}");
            let stored: Vec<u64> = outputs.split_whitespace().map(hex).collect();
            assert_eq!(actual.as_slice(), stored, "{line}");
            assert!(model.reads.is_empty(), "{line}");
            assert_eq!(model.trace.join(" "), *expected, "{line}");
            if *region == 1 && *check == 0 {
                use crate::gpu::legacy_hal::{pre_gsp_boot, MmioOp};
                let encoded: Vec<String> = pre_gsp_boot::encode_wpr_query_mmio()
                    .iter()
                    .map(|op| match op {
                        MmioOp::Write32 { reg, val } => format!("w:{reg:x}:{val:x}"),
                        MmioOp::Read32 { reg } => format!("r:{reg:x}"),
                        other => panic!("unexpected WPR operation: {other:?}"),
                    })
                    .collect();
                let native: Vec<String> = expected
                    .split_whitespace()
                    .skip(1)
                    .take(4)
                    .map(|word| {
                        if word.starts_with("r:") {
                            word.rsplit_once(':').unwrap().0.into()
                        } else {
                            word.into()
                        }
                    })
                    .collect();
                assert_eq!(encoded, native, "{line}");
            }
            count += 1;
        }
        assert_eq!((count, read), (4081, 4051));
    }
}
