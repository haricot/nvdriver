//! Offline helper for replay_wpr.py. The byte stream is confined to its pipe.
use nv_rs_core::{
    gpu::{
        acr_load::Request,
        firmware_pack::Pack,
        firmware_unpack::Workspace,
        gp104_pmu,
        gp10x_secure_transport::residency::{pmu::Storage, Residency},
        legacy_hal::chip::ChipId,
        lsf_entry::AllocationRequest,
        wpr_blob::{stage_gp104, Composed, Firmware, Inputs},
    },
    mmu::{
        gp10x_geometry::{GeometryRequest, Gp10xGeometry, ReservationInventory},
        gp10x_reservations::{VBIOS_GUARD_BYTES, VGA_GUARD_BYTES},
        gp10x_vram::Gp10xCapacity,
        placement::InternalHeap,
        vram::Range,
    },
    rmapi::gp10x_layout::Projection,
};
use std::io::{self, IsTerminal, Write};

fn main() {
    assert!(!io::stdout().is_terminal());
    let mut args = std::env::args().skip(1);
    let firmware = std::fs::read(args.next().unwrap()).unwrap();
    let pack = Pack::parse(&firmware).unwrap();
    let separate = std::fs::read(args.next().unwrap()).unwrap();
    let mut number = || args.next().unwrap().parse::<u32>().unwrap();
    let inputs = Inputs {
        region_base: 0,
        pmu_hwcfg: number(),
        pmu_debug_word: number(),
        nvdec_select_word: number(),
        sec2_hwcfg: number(),
    };
    let capacity = Gp10xCapacity::from_register(ChipId::Gp104, number()).unwrap();
    assert!(args.next().is_none());
    // Synthetic fixture only. Empty groups are never inferred from the
    // observation. No OwnershipReport or physical reservation is produced.
    let top = capacity.addressable_bytes();
    let guards = [
        Range {
            start: 0,
            end: VGA_GUARD_BYTES,
        },
        Range {
            start: top - VBIOS_GUARD_BYTES,
            end: top,
        },
    ];
    let full = Projection::new(
        Gp10xGeometry::plan(
            capacity,
            ReservationInventory {
                firmware: Some(&guards),
                display: Some(&[Range {
                    start: 0x800000,
                    end: 0x1000000,
                }]),
                existing_allocations: Some(&[]),
                wpr: Some(&[]),
                vpr: Some(&[]),
                other: Some(&[]),
            },
            GeometryRequest {
                alignment: 0x10000,
                internal_bytes: 16 << 20,
                min_user_bytes: 0x10000,
            },
        )
        .unwrap(),
    )
    .unwrap();
    let profile = AllocationRequest::for_lsf(0xc6000, false, false, false).unwrap();
    let layout = gp104_pmu::layout::plan(full, profile).unwrap();
    let bytes = u64::from(profile.allocation_bytes);
    // Give the real composer the entire unaligned tail up to the ACR code.
    let bounds = (layout.shadow.start, layout.acr_code.start);
    let mut heap = InternalHeap::<4>::new(bounds.0, bounds.1).unwrap();
    let mut workspace = Box::new(Workspace::new());
    let scratch_len = Firmware::Gp104
        .scratch_bytes(&pack, inputs.nvdec_select_word)
        .unwrap();
    let mut scratch = vec![0; scratch_len];
    let mut image = Composed::EMPTY;
    let mut output = vec![0xa5; bytes as usize];
    let mut regions = stage_gp104(
        &mut heap,
        &pack,
        &inputs,
        &mut workspace,
        &mut scratch,
        &mut output,
        &mut image,
    )
    .unwrap();
    assert_eq!(image.request, profile);
    assert_eq!(regions.primary_address(), layout.primary.start);
    assert_eq!(regions.shadow_address(), layout.shadow.start);
    let graphics = layout.graphics.preflight(0xb8b00).unwrap();
    assert_eq!(graphics.dummy().end, layout.excluded.start);
    regions.release().unwrap();
    assert_eq!(heap.free_ranges(), &[bounds]);
    let request = Request::from_image(&image);
    assert!(!request.external);
    assert_eq!(image.count, 5);
    assert_eq!(u64::from(image.request.allocation_bytes), bytes);
    // Independent resident extraction, compared against the PMU inside
    // the actual five-client image. No device or firmware execution.
    let mut storage = vec![0; gp104_pmu::SCRATCH_BYTES];
    let resident = gp104_pmu::prepare(
        &Pack::parse(&separate).unwrap(),
        &mut storage,
        &mut workspace,
    )
    .unwrap();
    let pmu = image.clients[3].unwrap();
    assert_eq!(pmu.falcon_id, nv_rs_core::gpu::wpr_blob::FALCON_PMU);
    let offset = pmu.placement.image_offset as usize;
    assert_eq!(pmu.image_bytes as usize, resident.image.len());
    assert!(output[offset..offset + resident.image.len()] == *resident.image);
    assert!(output[request.bytes as usize..].iter().all(|&b| b == 0xa5));
    // Compare the shared driver slot independently of the heap composer.
    // The third control case intentionally has different DMEM capacities.
    if inputs.pmu_hwcfg == 0x400e0100 && inputs.sec2_hwcfg == 0x20420100 {
        let mut slot = Residency::new();
        let mut claim = slot
            .reserve_pmu_capture(full, 1.try_into().unwrap())
            .unwrap();
        assert_eq!(slot.occupied(), Some(layout.excluded));
        let mut bound = vec![0xa5; bytes as usize];
        let mut description = Composed::EMPTY;
        let prepared = claim
            .compose(
                &pack,
                &inputs,
                &resident,
                Storage {
                    workspace: &mut workspace,
                    scratch: &mut scratch,
                    output: &mut bound,
                    composed: &mut description,
                },
            )
            .unwrap();
        assert_eq!(prepared.layout(), &layout);
        assert_eq!(prepared.request(), request);
        assert_eq!(prepared.bytes(), &output[..request.bytes as usize]);
        assert_eq!(image, description);
        slot.cancel_pmu(&mut claim).unwrap();
        assert_eq!(slot.occupied(), None);
        eprintln!("GP104_RESIDENT_SLOT=PASS");
    }
    let mut pipe = io::stdout().lock();
    for word in [
        request.id,
        image.request.allocation_bytes,
        request.alignment,
        request.masks[0],
        request.masks[1],
    ] {
        pipe.write_all(&word.to_le_bytes()).unwrap();
    }
    for word in [
        top,
        layout.primary.start,
        layout.shadow.start,
        layout.instance,
        layout.levels[0],
        layout.surface.start,
        layout.excluded.end,
    ] {
        pipe.write_all(&word.to_le_bytes()).unwrap();
    }
    pipe.write_all(&output[..request.bytes as usize]).unwrap();
}
