use super::*;
use core::num::NonZeroU64;
use ownership::{Inputs, Observation, Origin};

fn id(generation: u64) -> CaptureId {
    CaptureId {
        gpu_id: 1,
        generation: NonZeroU64::new(generation).unwrap(),
    }
}

fn sample(offset: u32, result: Result<u32, NvStatus>) -> Sample {
    Sample {
        id: id(1),
        origin: Origin::Synthetic,
        offset,
        result,
    }
}

fn select(image: u32, pmu: u32) -> Result<Selection, Error> {
    Selection::from_samples(
        sample(IMAGE_SELECTOR, Ok(image)),
        sample(PMU_SELECTOR, Ok(pmu)),
    )
}

fn prepared<'a>(
    image: &'a mut [u8],
    prod: &'a [u8],
    debug: &'a [u8],
) -> nvdec_hs_run::Prepared<'a> {
    nvdec_hs_run::Prepared {
        image,
        layout: nvdec_hs_run::Layout([0, 256, 3328, 256, 1, 256, 3072, 256, 0]),
        patch_location: PATCH_LOCATION,
        patch_index: 0,
        debug_signature: debug,
        production_signature: prod,
        signature_bytes: SIGNATURE_BYTES,
        signature_count: 1,
        versions: [0; 3],
    }
}

#[test]
fn separate_selectors_and_refusals() {
    for image in [0, 1] {
        for pmu in [0, 1 << 20] {
            let s = select(image, pmu).unwrap();
            assert_eq!(s.image_slot(), image == 0);
            assert_eq!(s.signature() == Signature::Debug, pmu != 0);
            assert_eq!(s.exact_image_tags(), (0x23, 0x18));
        }
    }
    for raw in [u32::MAX, 0xbad0_0200] {
        assert_eq!(select(raw, 0), Err(Error::InvalidWord(raw)));
        assert_eq!(select(0, raw), Err(Error::InvalidWord(raw)));
    }
    let image = sample(IMAGE_SELECTOR, Ok(0));
    let pmu = sample(PMU_SELECTOR, Ok(0));
    assert_eq!(
        Selection::from_samples(image, sample(0x84d00, Ok(0))),
        Err(Error::WrongOffset)
    );
    assert_eq!(
        Selection::from_samples(image, sample(PMU_SELECTOR, Err(NvStatus(0x3d)))),
        Err(Error::Transport(NvStatus(0x3d)))
    );
    assert!(select(0x3d, 0x3d).is_ok());
    assert_eq!(
        Selection::from_samples(image, Sample { id: id(2), ..pmu }),
        Err(Error::ForeignCapture)
    );
    assert_eq!(
        Selection::from_samples(
            image,
            Sample {
                origin: Origin::PhysicalDiagnostic,
                ..pmu
            }
        ),
        Err(Error::MixedOrigin)
    );
}

#[test]
fn patch_is_bounded_and_no_partial_write_on_bad_metadata() {
    let prod = [0x11; 16];
    let debug = [0x22; 16];
    let mut image = [0xa5; IMAGE_BYTES];
    let s = select(1, 1 << 20).unwrap();
    let mut p = prepared(&mut image, &prod, &debug);
    p.patch_index = 1;
    assert_eq!(s.patch_offline(p), Err(Error::Layout));
    assert!(image.iter().all(|&b| b == 0xa5));
    let result = s
        .patch_offline(prepared(&mut image, &prod, &debug))
        .unwrap();
    assert_eq!(result.words, 4);
    assert!(!result.version_above_maximum);
    assert_eq!(&image[3328..3344], &debug);
    assert!(image[..3328]
        .iter()
        .chain(&image[3344..])
        .all(|&b| b == 0xa5));
}

#[test]
fn ownership_stays_blocked() {
    let s = select(0, 0).unwrap();
    let i = Inputs {
        id: id(1),
        topology: Observation::Unknown,
        fifo: Observation::Unknown,
        capacity: Observation::Unknown,
        lsfm: Observation::Unknown,
        claims: Observation::Unknown,
    };
    assert_eq!(s.review(i), Ok(ownership::Blocker::Topology));
    assert_eq!(
        s.review(Inputs { id: id(2), ..i }),
        Err(Error::ForeignCapture)
    );
}

#[test]
#[ignore = "requires locally executed original RM selector/placement vectors"]
fn original_signature_parity() {
    extern crate std;
    let path = std::env::var_os("NV_RS_GP104_SIGNATURE_VECTORS").expect("run receipt adapter");
    let vectors = std::fs::read_to_string(path).unwrap();
    let mut counts = [0; 3];
    for line in vectors.lines() {
        let mut fields = line.split_whitespace();
        let kind = fields.next().unwrap();
        let raw: u32 = fields.next().unwrap().parse().unwrap();
        let expected: u32 = fields.next().unwrap().parse().unwrap();
        let invalid = raw == u32::MAX || raw >> 20 == 0xbad;
        match kind {
            "I" => {
                let actual = select(raw, 0);
                if invalid {
                    assert_eq!(actual, Err(Error::InvalidWord(raw)));
                } else {
                    assert_eq!(u32::from(actual.unwrap().image_slot()), expected);
                }
                counts[0] += 1;
            }
            "S" => {
                let actual = select(0, raw);
                if invalid {
                    assert_eq!(actual, Err(Error::InvalidWord(raw)));
                } else {
                    assert_eq!(
                        u32::from(actual.unwrap().signature() == Signature::Debug),
                        expected
                    );
                }
                counts[1] += 1;
            }
            "P" => {
                let mut image = [0xa5; IMAGE_BYTES];
                let prod = core::array::from_fn::<_, 16, _>(|i| 0x10 + i as u8);
                let debug = core::array::from_fn::<_, 16, _>(|i| 0x90 + i as u8);
                let s = select(expected, raw).unwrap();
                let result = s
                    .patch_offline(prepared(&mut image, &prod, &debug))
                    .unwrap();
                assert_eq!(result.words, 4);
                let bytes: std::vec::Vec<u8> = fields.map(|v| v.parse().unwrap()).collect();
                assert_eq!(bytes.len(), 16);
                assert_eq!(&image[3328..3344], bytes.as_slice());
                assert!(image[..3328]
                    .iter()
                    .chain(&image[3344..])
                    .all(|&b| b == 0xa5));
                counts[2] += 1;
                continue;
            }
            _ => panic!("unknown vector kind"),
        }
        assert!(fields.next().is_none());
    }
    assert_eq!(counts, [260, 36, 68]);
}
