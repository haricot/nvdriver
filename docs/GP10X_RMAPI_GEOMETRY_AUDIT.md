# NV-I2B.3B.1 — Legacy RMAPI Consumer & Geometry Audit

Reviewed snapshot cf2863a91d7c718d1a5639017bd40557cb39b9e7; upstream faf69d527585e6e98b866774df315481265a6566.
Previous owner-reported cumulative 42 host tests and Rust kernel build exit 0.
Audit and host tests only. No driver implementation change or activation.

## Findings and closure gates

Paths below relative to src/nvidia unless stated otherwise.

| ID | Source | Finding / required closure |
|---|---|---|
| RMA-01 | kernel/rmapi_node.rs:781–806 | Legacy publication uses base 0 / last 0x3_dfff_ffff before void engine activation; accept real geometry only after successful activation and propagate errors. |
| RMA-02 | kernel/rmapi_engine.rs:2590–2642,3755–3770 | Fixed 16 GiB internal window; dummy/runlist/context allocations optional; engine active despite missing resources; pool may have no slot without error. |
| RMA-03 | kernel/rmapi_engine.rs:797–805,807–837 | Bump allocator checks floor but not valid nonzero size/power-of-two alignment; PRAMIN writes use physical addresses. Preflight bounded allocations, check all failures, and establish actual owned ranges. |
| RMA-04 | src/rmapi/gpu.rs:4092–4140 | Class 0x40 video_memory admits only GV100 or GA10x; Pascal stays excluded even if facts.video exists. Do not remove gate until scrub/PTE/page semantics qualify. |
| RMA-05 | kernel/rmapi_engine.rs:3629–3650,4869–4880 | Scrub returns OK without scrubbing for non-Volta/inactive engines; pool also returns OK for absent engine. Pascal must fail closed until an actual zeroing+completion path exists. |
| RMA-06 | src/rmapi/memory.rs:626–835,1439–1458 | VideoRegion inclusive base/last; request intersects with region and allocation scan is per-GPU. Synthetic nonzero-base host tests exercise the real allocator; no Pascal ABI/page/PTE-kind proof. |
| RMA-07 | src/rmapi/gpu.rs:5421–5433 | Capacity reconstructed from video.last + 1 + 512 MiB, invalid for general geometry. Carry explicit per-GPU capacity separately from user heap. |
| RMA-08 | src/rmapi/gpu.rs:3028–3077 | FB_GET_INFO_V2 heap derived from capacity minus fixed overhead, topology reports 4096-bit HBM2, partition/LTC/L2 constants. Separate actual heap size, free accounting and architecture-specific metadata. |
| RMA-09 | kernel/rmapi_memory.rs:198–217; kernel/rmapi_node.rs:215–235 | BAR1 map translates via wrapping_add identity base; missing engine returns zero base. No evidence that this is a valid Pascal mapping; require actual mapped interval, checked arithmetic and same-device binding. |
| RMA-10 | kernel-open/nvidia/rmapi_node.c:992–1032 | C mapping helper checks aperture size and target fd, not GPU physical ownership/map geometry; 256 MiB BAR1 does not expose all 8 GiB. |
| RMA-11 | kernel/uvm_interface_ffi.rs:67–86; kernel/rmapi_node.rs:630–652 | Existing UVM registration builds V100 descriptor and sets per-GPU PMA cursor to half capacity. Legacy activation registers modeset only, not this UVM path. |
| RMA-12 | src/uvm/interface_dispatch.rs:1868–1891,1267–1287 | PMA bump cursor has no end-bound check here; half-capacity cursor alone is not proof of disjointness with RMAPI or reservations. Keep Pascal UVM excluded until a shared owned allocation policy exists. |
| RMA-13 | kernel/rmapi_node.rs:810–828 | Deactivation clears facts.video; new explicit geometry/capacity state must be retired and stale handles excluded by the same lifecycle. |
| RMA-14 | src/rmapi/memory.rs:89,229–263,714–765 | FRAME=64 KiB, page selection derived from GV100; geometry may be only 4 KiB aligned. Require consumer-specific alignment and actual Pascal page/PTE-kind semantics. Fixed/range request rounding also needs separate ABI qualification. |

These are inspected source paths, not an exhaustive call graph or hardware
reproduction. P2P, DMA-BUF, UVM external PTEs and modeset remain separate
qualification surfaces. No claim that CUDA will work after changing bounds.

## Actual consumer tests

gp10x_rmapi_geometry_audit reuses the upstream workload fixture and invokes
memory::video / video_sorted directly with a synthetic nonzero user base,
not a new allocator. Demonstrates half-open to inclusive conversion, forward
and reverse placement, fixed requests outside bounds, exhausted user heap,
and the existing FB reporting discrepancy. Expected six tests.
The model's 8 GiB capacity has [0,4 GiB) and [7,8 GiB) reserved, 64 MiB
internal request, and 2 MiB alignment. It is not a proposed board layout.

The correct future inputs are independent:
- capacity.addressable_bytes (not BAR1 or user end);
- user.base and user.end (exclusive); translate last = end - 1;
- internal.start and internal.end (exclusive); cursor = end, floor = start;
- actual reserved/unused intervals, ownership and per-device generation;
- allocation granules, BAR1 mapping and UVM admission, each independently proven.

Do not infer total memory from the heap. Do not expose unused holes or the
internal range. Do not publish geometry or enable class 0x40 before resource
allocation, scrub and runtime activation succeed.

## Recommended next change

NV-I2B.3B.2: introduce a typed, offline consumer projection and bounded
internal allocation preflight, using actual geometry and explicit alignment.
Keep existing GV100 path unchanged. Do not wire to legacy runtime until the
reservation provider, continuity/quarantine, FECS and initialization gates
close. Separate scrub/PTE semantics and BAR1/UVM bounds into explicit gates.
The existing Pascal path remains unchanged by this audit.

## Run

```sh
cargo test --locked --release -p nv-rs-core --test gp10x_rmapi_geometry_audit -- --nocapture
cargo test --locked --release -p nv-rs-core --test gp10x_vram_capacity --test gp10x_vram_geometry --test gp10x_reservation_discovery --test gp10x_native_reservation_probe --test gp10x_rmapi_geometry_audit -- --nocapture
```

Expected cumulative integration tests: 48. No kernel production source change,
no MMIO, no hardware access, no upstream submission. Host tests not executed
by the authoring environment.
