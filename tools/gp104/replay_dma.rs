//! Offline Rust GP104 cache reconstruction. The process has no PCI handles.
use nv_rs_core::{
    gpu::{
        gp104_nvdec_ownership::{FifoProjection, Topology as Nvdec},
        timeout::GpuId,
    },
    mmu::{engine_cache::EngineCache, engine_discovery::Topology},
};
use std::io::{self, Write};

fn main() {
    let mut args = std::env::args().skip(1);
    let mut next = || u32::from_str_radix(&args.next().unwrap(), 16).unwrap();
    let boot = next();
    let cfg = next();
    let mut topo = Topology::EMPTY;
    topo.pbdma_count = cfg as u8;
    topo.fault_id_base = (cfg >> 16) as u8;
    let count = usize::from(topo.pbdma_count);
    assert!((1..=16).contains(&count));
    for raw in &mut topo.runlist_masks[..count] {
        *raw = next();
    }
    for raw in &mut topo.device_words {
        *raw = next();
    }
    assert!(args.next().is_none());
    let nvdec = Nvdec::decode(boot, cfg, &topo.runlist_masks[..count], &topo.device_words).unwrap();
    let mut cache = EngineCache::<17>::new(GpuId(1)).unwrap();
    let owner = cache.owner();
    cache.construct_gp104(owner, &topo).unwrap();
    let view = cache.published(owner).unwrap();
    FifoProjection::correlate(nvdec, view.records()).unwrap();
    let mut out = io::stdout().lock();
    for row in view.records() {
        out.write_all(&row.to_bytes()).unwrap();
    }
}
