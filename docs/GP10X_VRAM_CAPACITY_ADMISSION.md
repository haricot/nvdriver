# NV-I2B.1 — GP10x VRAM Capacity Admission

Baseline upstream faf69d527585e6e98b866774df315481265a6566, including PR #16.
Implementation branch only; no upstream submission.

## Scope and evidence

Nouveau's GP102 framebuffer capacity method is shared by GP102, GP104,
GP106, GP107 and GP108:
- https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/subdev/fb/gp102.c.html#44
- https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/engine/device/base.c.html#2110

The existing mmu::vram::usable_bytes already implements the same decode.
Reuse it unchanged, including the ECC adjustment. GP100 and Maxwell remain
outside this new admission API pending separate evidence. GV100 and its
merged helper remain untouched.

Gp10xCapacity takes an already-established chip identity and raw report.
It distinguishes raw, pre-ECC reported bytes and addressable bytes.
The initial pre-ECC admission envelope of 1–32 GiB is an explicit software
qualification policy, not a hardware limit or capacity whitelist. It covers
representative small boards through 24 GiB P40 and includes a 32 GiB test.
A valid word outside the envelope needs review, not a fabricated capacity.
ECC can reduce the addressable result below 1 GiB for a 1 GiB nominal report.

Reject all-ones, PRI 0xbadXXXXX (upstream placement convention), empty
magnitude and out-of-envelope reports. No default VRAM size. Read errors
are returned unchanged inside CapacityError::Register. The caller-supplied
provider is invoked once for LOCAL_MEMORY_RANGE, never for unsupported chips.
No MMIO provider is installed by this patch. No clock, power, firmware,
module, allocator, BAR1, RMAPI, UVM or FECS changes.

## Qualification

```sh
cargo test --locked --release -p nv-rs-core --test gp10x_vram_capacity -- --nocapture
cargo test --locked --release -p nv-rs-core --lib mmu::vram:: -- --nocapture
```

Seven host integration tests cover 60 representative chip/capacity pairs,
ECC and boundary semantics, invalid words (including a plausible-sized PRI
error), unsupported chips, read offset and error propagation, independent
capacity reports. Synthetic encodings are not hardware captures. Existing
decoder regression tests should remain unchanged.

This is NOT a capacity/ownership proof for an actual device. A valid capacity
does not establish trained DRAM, exclusive ownership, WPR/VPR state, or a
safe placement. The next step is typed geometry/reservation admission before
any live allocation or activation wiring. No hardware bring-up authorized.
