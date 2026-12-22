//! Offline checks for GP104. Use a reserved upper range and an existing
//! geometry projection. Neither a hardware allocation nor a firmware launch.
use super::super::Firmware;
use super::*;
use crate::{
    gpu::{acr_load, gp104_pmu, gp10x_secure_transport as transport, legacy_hal::chip::ChipId},
    mmu::{
        gp10x_geometry::{GeometryRequest, Gp10xGeometry, ReservationInventory},
        gp10x_vram::Gp10xCapacity,
        vram::Range,
    },
    rmapi::gp10x_layout::Projection,
};

fn projection(end: u64) -> Projection {
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, 0x208).unwrap();
    let top = [Range {
        start: end,
        end: capacity.addressable_bytes(),
    }];
    let geometry = Gp10xGeometry::plan(
        capacity,
        ReservationInventory {
            wpr: Some(&[]),
            vpr: Some(&[]),
            firmware: Some(&top),
            display: Some(&[]),
            existing_allocations: Some(&[]),
            other: Some(&[]),
        },
        GeometryRequest {
            alignment: 4096,
            internal_bytes: 8 << 20,
            min_user_bytes: 0x20000,
        },
    )
    .unwrap();
    Projection::new(geometry).unwrap()
}

fn inputs(select: u32) -> Inputs {
    Inputs {
        region_base: 0, // A placeholder to catch use instead of the primary grant.
        nvdec_select_word: Some(select),
        pmu_debug_word: 0,
        pmu_hwcfg: 0x400e_0100,
        sec2_hwcfg: 0x2042_0100,
    }
}

fn read(key: &str) -> Vec<u8> {
    std::fs::read(std::env::var_os(key).unwrap()).unwrap()
}

#[test]
#[ignore = "requires --gp104-out and the GP104 resident and runtime containers"]
fn gp104_wpr_registered_images() {
    let vectors = read("NV_RS_GP104_WPR_VECTORS");
    assert_eq!(
        sha256(&vectors),
        "84237bc49e791ae7f4d26d1c19e8f719afa77a449e4328f062ca68ac2484cdd5"
    );
    let runtime = read("NV_RS_GP104_WPR_FIRMWARE");
    let pack = Pack::parse(&runtime).unwrap();
    let single = read("NV_RS_GP104_PMU_PACK");
    let mut pmu_storage = vec![0; gp104_pmu::SCRATCH_BYTES];
    let mut workspace = Box::new(Workspace::new());
    let resident = gp104_pmu::prepare(
        &Pack::parse(&single).unwrap(),
        &mut pmu_storage,
        &mut workspace,
    )
    .unwrap();
    let mut checked = 0;
    for line in core::str::from_utf8(&vectors).unwrap().lines() {
        let (values, digest) = line.rsplit_once(' ').unwrap();
        let fields: Vec<_> = values
            .split_whitespace()
            .map(|n| u64::from_str_radix(n, 16).unwrap())
            .collect();
        let [count, base, select, used, id, bytes, align, a, b]: [u64; 9] =
            fields.try_into().unwrap();
        let input = inputs(select as u32);
        let mut output = vec![0xa5; bytes as usize];
        let mut image = Composed::EMPTY;
        let slot = if count == 1 {
            let client = Client {
                entry: Entry::from_loader(
                    resident.signature,
                    resident.loader,
                    resident.image.len() as u32,
                    Policy {
                        falcon_3a2: false,
                        ..LAZY_BOOTSTRAP
                    },
                ),
                image: Image::Bytes(resident.image),
                dma_context: 0,
                arguments: Some(dmem_bytes(input.pmu_hwcfg) - gv100::PMU_ARGUMENT_BYTES),
                required: true,
            };
            image = compose(&mut [client], base, false, &mut workspace, &mut output).unwrap();
            0
        } else {
            // Reserve room at the top for the existing ACR code and instance.
            // These are synthetic inputs, not an observed heap or a WPR grant.
            let full = projection(base + bytes + align);
            let area = full.internal();
            let ceiling = area.end - transport::CODE_BYTES - transport::INSTANCE_BYTES as u64;
            let mut heap = placement::InternalHeap::<4>::new(area.start, ceiling).unwrap();
            let mut scratch = vec![
                0;
                Firmware::Gp104
                    .scratch_bytes(&pack, Some(select as u32))
                    .unwrap()
            ];
            let mut held = stage_gp104(
                &mut heap,
                &pack,
                &input,
                &mut workspace,
                &mut scratch,
                &mut output,
                &mut image,
            )
            .unwrap();
            assert_eq!(held.primary_address(), base);
            assert_eq!(held.shadow_address(), base - bytes);
            assert_eq!(held.primary.bytes, bytes);
            assert_eq!(held.shadow.bytes, bytes);
            let graphics = full.below(held.shadow_address()).unwrap();
            assert_eq!(graphics.user_region(), full.user_region());
            let allocations = graphics.preflight(0xb8b00).unwrap();
            assert_eq!(allocations.dummy().end, held.shadow_address());
            for range in allocations
                .runlists()
                .iter()
                .flatten()
                .chain([&allocations.main_context()])
            {
                assert!(range.start >= area.start && range.end <= held.shadow_address());
            }
            held.release().unwrap();
            assert_eq!(heap.free_ranges(), &[(area.start, ceiling)]);
            3
        };
        let request = acr_load::Request::from_image(&image);
        assert_eq!(request.id, id as u32);
        assert_eq!(request.bytes, used as u32);
        assert_eq!(request.alignment, align as u32);
        assert_eq!(request.masks, [a as u32, b as u32]);
        assert!(!request.external);
        assert_eq!(image.request.allocation_bytes, bytes as u32);
        assert!(bytes > transport::REGION);
        assert_eq!(image.count, count as usize);
        let pmu = image.clients[slot].unwrap();
        assert_eq!(pmu.falcon_id, FALCON_PMU);
        let start = pmu.placement.image_offset as usize;
        assert_eq!(
            &output[start..start + pmu.image_bytes as usize],
            resident.image
        );
        assert_eq!(sha256(&output[..used as usize]), digest);
        assert!(output[used as usize..].iter().all(|&b| b == 0xa5));
        checked += 1;
    }
    assert_eq!(checked, 9);
}

#[test]
#[ignore = "requires GP104 runtime container"]
fn gp104_wpr_rejects_small_areas_and_rolls_back_late_failure() {
    let runtime = read("NV_RS_GP104_WPR_FIRMWARE");
    let pack = Pack::parse(&runtime).unwrap();
    let mut scratch = vec![0; Firmware::Gp104.scratch_bytes(&pack, Some(1)).unwrap()];
    let mut workspace = Box::new(Workspace::new());
    let mut output = vec![0xa5; 0xe0000];
    let mut image = Composed::EMPTY;
    let base = 0x1_ffdc_0000;
    let mut heap = placement::InternalHeap::<4>::new(base, base + 2 * transport::REGION).unwrap();
    let old = heap;
    assert_eq!(
        stage_gp104(
            &mut heap,
            &pack,
            &inputs(1),
            &mut workspace,
            &mut scratch,
            &mut output,
            &mut image
        ),
        Err(Error::Placement(placement::Error::NoSpace))
    );
    assert_eq!(heap, old);
    assert_eq!(
        stage_gp104(
            &mut heap,
            &pack,
            &inputs(1),
            &mut workspace,
            &mut scratch,
            &mut output[..transport::REGION as usize],
            &mut image
        ),
        Err(Error::Output)
    );
    assert_eq!(heap, old);
    assert!(output.iter().all(|&b| b == 0xa5));

    // A malformed DEFLATE block in the PMU stream is consumed only after
    // both grants. Discard all partial output and check the whole free list.
    let mut broken = runtime.clone();
    let pmu = pack.descriptor(GP104_RECORDS.pmu.image).unwrap();
    let index = pmu.stored.as_ptr() as usize - runtime.as_ptr() as usize;
    broken[index] |= 6;
    let corrupt = Pack::parse(&broken).unwrap();
    heap.initialize(base, base + 2 * 0xe0000).unwrap();
    assert!(matches!(
        stage_gp104(
            &mut heap,
            &corrupt,
            &inputs(1),
            &mut workspace,
            &mut scratch,
            &mut output,
            &mut image
        ),
        Err(Error::Unpack(_))
    ));
    assert_eq!(heap.free_ranges(), &[(base, base + 2 * 0xe0000)]);
    assert_ne!(output[0], 0xa5);
}
