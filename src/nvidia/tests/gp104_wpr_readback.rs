use nv_rs_core::{
    gpu::{
        acr_wpr_region::Region,
        gp10x_secure_transport::{verify_wpr_readback, Placement, WprReadbackError},
        legacy_hal::chip::ChipId,
    },
    mmu::{gp10x_probe::Gp104WprObservations, gp10x_vram::Gp10xCapacity},
};

fn fixture() -> (Placement, Gp10xWpr) {
    let placement = Placement {
        shadow: 0x1_ff00_0000,
        protected: 0x1_ff04_0000,
        code: 0x1_ff08_0000,
        instance: 0x1_ff09_0000,
        end: 0x1_ff09_6000,
    };
    (
        placement,
        Gp10xWpr {
            capacity: Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap(),
            raw_reads: [0; 8],
            regions: [
                Region {
                    start: placement.protected,
                    end: placement.code - 1,
                    third: 15,
                    fourth: 12,
                },
                Region {
                    start: 0,
                    end: 0,
                    third: 0,
                    fourth: 0,
                },
            ],
        },
    )
}

type Gp10xWpr = Gp104WprObservations;

#[test]
fn accepts_full_width_inclusive_bounds() {
    let (placement, snapshot) = fixture();
    let receipt = verify_wpr_readback(placement, snapshot.capacity, snapshot).unwrap();
    assert_eq!(receipt.bounds(), (placement.protected, placement.code - 1));
    assert_ne!(receipt.bounds().0 >> 32, 0);
}

#[test]
fn rejects_stale_capacity_and_invalid_placement() {
    let (mut placement, snapshot) = fixture();
    let foreign = Gp10xCapacity::from_register(ChipId::Gp106, 0x208).unwrap();
    assert_eq!(
        verify_wpr_readback(placement, foreign, snapshot),
        Err(WprReadbackError::CapacityChanged)
    );
    placement.code = 0;
    assert_eq!(
        verify_wpr_readback(placement, snapshot.capacity, snapshot),
        Err(WprReadbackError::InvalidPlacement)
    );
}

#[test]
fn rejects_each_wrong_bound_and_write_mask() {
    use WprReadbackError::*;
    let (placement, snapshot) = fixture();
    let mut cases = [
        (snapshot, Wpr1Start),
        (snapshot, Wpr1End),
        (snapshot, Wpr1WriteMask),
        (snapshot, UnexpectedWpr2),
    ];
    cases[0].0.regions[0].start += 0x20000;
    cases[1].0.regions[0].end += 1;
    cases[2].0.regions[0].fourth = 0;
    cases[3].0.regions[1].end = 0x1ffff;
    for (observed, error) in cases {
        assert_eq!(
            verify_wpr_readback(placement, snapshot.capacity, observed),
            Err(error)
        );
    }
}

#[test]
fn sec2_needs_same_resident_instance_and_two_successful_scrubs() {
    use nv_rs_abi::NvStatus;
    use nv_rs_core::gpu::{
        gp106_sec2_control::{ResetStatus, TIMEOUT},
        gp10x_secure_transport::{Sec2Preparation, Sec2PreparationError::*},
    };
    let (placement, _) = fixture();
    let mut result = Sec2Preparation {
        published_instance: placement.instance,
        reset: ResetStatus {
            interface_scrub: Some(NvStatus::OK),
            engine_scrub: Some(NvStatus::OK),
        },
    };
    assert_eq!(result.check(placement), Ok(()));
    result.published_instance += 4096;
    assert_eq!(result.check(placement), Err(WrongInstance));
    result.published_instance = placement.instance;
    result.reset.interface_scrub = Some(TIMEOUT);
    assert_eq!(result.check(placement), Err(ResetTimedOut));
    result.reset.interface_scrub = Some(NvStatus::OK);
    for failure in [None, Some(NvStatus::INVALID_ARGUMENT)] {
        result.reset.engine_scrub = failure;
        assert_eq!(result.check(placement), Err(IncompleteReset));
    }
}
