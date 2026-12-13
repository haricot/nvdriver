//! Offline helper for replay_wpr.py. The byte stream is confined to its pipe.
use nv_rs_core::{
    gpu::{
        acr_load::Request,
        firmware_pack::Pack,
        firmware_unpack::Workspace,
        gp104_pmu,
        legacy_hal::chip::ChipId,
        wpr_blob::{stage_gp104, Composed, Firmware, Inputs},
    },
    mmu::{gp10x_vram::Gp10xCapacity, placement::InternalHeap},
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
    let bytes = u64::from(number());
    let base = args.next().unwrap().parse::<u64>().unwrap();
    assert!(args.next().is_none());
    assert!(bytes > 0 && bytes <= 0x200000 && bytes.is_multiple_of(0x20000));
    // Both limits describe a synthetic allocation only. Report the capacity
    // separately so an unexpected capacity never becomes a placement grant.
    let bounds = (base - bytes, base + bytes);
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
    assert_eq!(regions.primary_address(), base);
    assert_eq!(regions.shadow_address(), base - bytes);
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
    pipe.write_all(&capacity.addressable_bytes().to_le_bytes())
        .unwrap();
    pipe.write_all(&output[..request.bytes as usize]).unwrap();
}
