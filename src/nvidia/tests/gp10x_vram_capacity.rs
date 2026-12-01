use nv_rs_abi::NvStatus;
use nv_rs_core::{
    gpu::legacy_hal::chip::ChipId,
    mmu::gp10x_vram::{CapacityError, Gp10xCapacity, LOCAL_MEMORY_RANGE},
};

const GIB: u64 = 1 << 30;
const MIB: u64 = 1 << 20;
const ECC: u32 = 1 << 30;
const SUPPORTED: [ChipId; 5] = [
    ChipId::Gp102,
    ChipId::Gp104,
    ChipId::Gp106,
    ChipId::Gp107,
    ChipId::Gp108,
];

#[test]
fn representative_capacity_vectors() {
    // Synthetic field encodings; not register captures or a SKU matrix.
    let vectors = [
        (0x048, 1),
        (0x088, 2),
        (0x0c8, 3),
        (0x108, 4),
        (0x148, 5),
        (0x188, 6),
        (0x208, 8),
        (0x2c8, 11),
        (0x308, 12),
        (0x209, 16),
        (0x309, 24),
        (0x20a, 32),
    ];
    for chip in SUPPORTED {
        for (raw, gib) in vectors {
            let capacity = Gp10xCapacity::from_register(chip, raw).unwrap();
            assert_eq!(capacity.chip(), chip);
            assert_eq!(capacity.raw(), raw);
            assert_eq!(capacity.reported_bytes(), gib * GIB);
            assert_eq!(capacity.addressable_bytes(), gib * GIB);
            assert!(!capacity.ecc_bit_set());
        }
    }
}

#[test]
fn ecc_distinguishes_reported_and_addressable_capacity() {
    for chip in SUPPORTED {
        let c = Gp10xCapacity::from_register(chip, ECC | 0x208).unwrap();
        assert_eq!(c.reported_bytes(), 8 * GIB);
        assert_eq!(c.addressable_bytes(), 7680 * MIB);
        assert!(c.ecc_bit_set());
        // Qualification limits apply before the ECC adjustment.
        let min = Gp10xCapacity::from_register(chip, ECC | 0x048).unwrap();
        assert_eq!(min.addressable_bytes(), 960 * MIB);
    }
}

#[test]
fn rejects_bus_sentinels_before_decoding() {
    for chip in SUPPORTED {
        assert_eq!(
            Gp10xCapacity::from_register(chip, u32::MAX),
            Err(CapacityError::FallenOffBus)
        );
        for raw in [0xbad0_0208, 0xbadf_1201] {
            assert_eq!(
                Gp10xCapacity::from_register(chip, raw),
                Err(CapacityError::PriRejected(raw))
            );
        }
        for raw in [0, ECC, 0x8000_0000, 0x0f] {
            assert_eq!(
                Gp10xCapacity::from_register(chip, raw),
                Err(CapacityError::EmptyRange)
            );
        }
    }
}

#[test]
fn qualification_envelope_is_not_a_fallback() {
    for (raw, bytes) in [(0x3f4, 1008 * MIB), (0x21a, 33 * GIB)] {
        assert_eq!(
            Gp10xCapacity::from_register(ChipId::Gp104, raw),
            Err(CapacityError::OutsideQualificationRange {
                reported_bytes: bytes
            })
        );
    }
    // Legal alternate field encoding and unrelated high bits do not change size.
    let c = Gp10xCapacity::from_register(ChipId::Gp104, 0x8555_54ca).unwrap();
    assert_eq!(c.reported_bytes(), 12 * GIB);
}

#[test]
fn unsupported_chip_never_invokes_reader() {
    for chip in [
        ChipId::Gp100,
        ChipId::Gm107,
        ChipId::Gm108,
        ChipId::Gm200,
        ChipId::Gm204,
        ChipId::Gm206,
    ] {
        assert_eq!(
            Gp10xCapacity::read(chip, |_| panic!("unexpected register read")),
            Err(CapacityError::UnsupportedChip(chip))
        );
        assert_eq!(
            Gp10xCapacity::from_register(chip, 0x208),
            Err(CapacityError::UnsupportedChip(chip))
        );
    }
}

#[test]
fn reader_is_single_read_and_preserves_errors() {
    let mut reads = 0;
    let c = Gp10xCapacity::read(ChipId::Gp104, |offset| {
        assert_eq!(offset, LOCAL_MEMORY_RANGE);
        assert_eq!(offset, 0x100ce0);
        reads += 1;
        Ok(0x208)
    })
    .unwrap();
    assert_eq!(reads, 1);
    assert_eq!(c.addressable_bytes(), 8 * GIB);
    let error = NvStatus(0x40);
    assert_eq!(
        Gp10xCapacity::read(ChipId::Gp106, |_| Err(error)),
        Err(CapacityError::Register(error))
    );
    assert_eq!(
        Gp10xCapacity::read(ChipId::Gp106, |_| Ok(0xbad0_0208)),
        Err(CapacityError::PriRejected(0xbad0_0208))
    );
}

#[test]
fn admission_is_independent_for_each_report() {
    let a = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
    let b = Gp10xCapacity::from_register(ChipId::Gp104, 0x108).unwrap();
    let c = Gp10xCapacity::from_register(ChipId::Gp102, 0x309).unwrap();
    assert_eq!(a.reported_bytes(), 8 * GIB);
    assert_eq!(b.reported_bytes(), 4 * GIB);
    assert_eq!(c.reported_bytes(), 24 * GIB);
    assert_ne!(a, b);
    assert_ne!(b, c);
}
