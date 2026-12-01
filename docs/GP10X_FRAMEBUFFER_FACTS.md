# NV-I2B.3B.4 — Explicit Framebuffer Facts & NVML (offline)

Baseline aa7dab1bb69a48bd3fee5210f8b4f9a0d413b973; owner reported 66 cumulative integration tests PASS.
Upstream master faf69d527585e6e98b866774df315481265a6566 at review.
Fork only. No live dispatch or actual NVML interoperability claim.

## ABI review

NVIDIA public 580.178.04 SDK:
https://github.com/NVIDIA/open-gpu-kernel-modules/blob/580.178.04/src/common/sdk/nvidia/inc/ctrl/ctrl2080/ctrl2080fb.h

FB_GET_INFO_V2 (0x20801303) is count plus 128 index/data pairs (1028 bytes).
Indices:
- 0x07 physical RAM, 0x08 total RAM including dedicated system memory,
  0x20 usable RAM; 0x09 user heap size, 0x16 free heap, 0x1e heap start.
- 0x05 BAR1 size, 0x1d available, 0x1f largest contiguous available.
  0x06 is BANK_SWIZZLE_ALIGNMENT, not BAR1 availability.
- 0x04 FBPA count, 0x14/0x37 FBPA mask; 0x19 FBP count, 0x1a FBP mask.
  0x22 LTC count, 0x23 LTS count, 0x2b/0x38 LTC mask.
- 0x0b bus width (existing RM convention bits), 0x0d RAM type,
  0x1b L2 bytes. GDDR5=8, DDR4=12, GDDR5X=16, HBM2=15.
  Do not infer type, bus width or topology from GP104 alone.

Current rmapi/gpu.rs::fb_info_v2_with_usable and CMD_FB_INFO_V2:
capacity reconstructed from heap last + 512 MiB; fixed 0x44780 KiB
heap overhead; BAR1 fallback and fixed reservation; fixed GV100 topology.
Some comments/indices differ from public ABI. Existing oracle-derived
GV100 behavior is left unchanged. CardInfo.fb_size is PCI aperture
metadata and must not be changed into physical capacity.

## New model

rmapi::gp10x_framebuffer::Facts is a separate, immutable modeled snapshot.
Bind it to CaptureId and exact Projection. No actual lease or generation
freshness proof. LocalRam is optional independently supplied evidence
for a dedicated-local-only board: encoded physical/total and ECC-adjusted
usable must agree with the admitted capacity. This is a conservative
initial qualification contract, not an assertion that every register
report is physical RAM or that every board has no dedicated system RAM.
A missing observation never produces a fabricated 32 GiB or BAR1 fallback.

HeapUsage is optional, requires explicitly established published heap
and complete accounting of unavailable bytes (including pending and
quarantined regions). Existing video_allocated_bytes counts registered
video objects only, so it is not automatically complete accounting.
Heap size = projected user length; free = size - unavailable;
heap start = actual nonzero base. No fixed subtraction. This model
does not measure fragmentation or prove actual allocations.

BAR1 total, available and largest contiguous are separate observations.
Validate bounds, KiB representability and available >= largest if both
are present. No default 2 MiB reservation. Optional topology is explicit:
counts and corresponding masks must agree when both supplied; no
device-ID or SKU table guesses. Numeric consistency is not hardware proof.

Whole-query prevalidation, fixed block length, count 1..128, checked
KiB conversion, exact ABI indices. Unknown in-range fields return
NOT_SUPPORTED; out-of-range indices INVALID_ARGUMENT. Reply unchanged
on error. Known zero differs from unknown. Mixed-request behavior is
a chosen conservative qualification policy, not verified stock Pascal
NVML status parity. No automatic heap-size, RAM, BAR1, mask or NUMA claims.
The undocumented/unqualified indices remain unsupported here.

## Tests

```sh
cargo test --locked --release -p nv-rs-core --test gp10x_framebuffer_facts -- --nocapture
cargo test --locked --release -p nv-rs-core --test gp10x_vram_capacity --test gp10x_vram_geometry --test gp10x_reservation_discovery --test gp10x_native_reservation_probe --test gp10x_rmapi_geometry_audit --test gp10x_rmapi_layout --test gp10x_vram_scrub --test gp10x_framebuffer_facts -- --nocapture
```

Eleven tests: exact units and values, distinct topology/mask indices,
unknown fields/mixed request atomicity, explicit zero, ECC, type not
inferred from chip, invalid accounting/BAR1/capacity, topology consistency,
foreign/stale identity and changed projection, malformed/max requests,
five chip/capacity vectors and existing dispatch source guard.
Expected cumulative: 77. All data synthetic, not a hardware capture.
No kernel production source change; core compiled by host tests.

## Remaining

Actual topology/VRAM semantics require VBIOS/register evidence and
independent Pascal oracle. Capture facts under actual lease, retire with
lifecycle, account for pending/scrub/quarantine and BAR1 allocations.
Wire only after transactional activation. Verify actual NVML calls,
mixed-query behavior, ABI 580.196.07, and correct error mapping.
No change to GV100, class 0x40 exclusion, hardware, clocks or upstream.
