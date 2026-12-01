# NV-I2B.3A — GP10x Reservation Discovery & Ownership (offline contract)

Baseline 9117bf45fcd5ead13e8a94f08b0a639f99dc0907. No production runtime integration or MMIO changes.

## Independent source review

- Nouveau GP102 framebuffer: https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/subdev/fb/gp102.c.html#36
  VPR scrub status uses selector 2 at 0x100cd0, bit 4. A scrub is a
  separate firmware operation. A clear bit does not identify all VPR ranges.
- Nouveau GP102 ACR: https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/subdev/acr/gp102.c.html#250
  selects gm200_acr_wpr_check. https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/subdev/acr/gm200.c.html#53
  reads WPR1 using 0x100cd4 selectors 2 and 3, masks 0xffffff00,
  shifts left 8 and adds 128 KiB to the last address. This is not the
  GV100 bits 31:4 decode in acr_wpr_region.rs. Exact applicability beyond
  the reviewed GP10x framebuffer/ACR family still needs physical evidence.
- Nouveau GP102 RAM: https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/subdev/fb/ramgp102.c.html#12
  reserves 256 KiB at the head for VGA and 1 MiB at the tail for VBIOS.
  These are minimum conservative policy guards, not a full reservation map.
- NVDRIVER legacy_hal.rs::encode_wpr_query_mmio writes 0x100cd0 and
  reads 0x100cd4; adapter_start.rs::boot_maxwell_pascal_pre_gsp discards
  query results. This differs from Nouveau and the existing GV100 indexed
  query. Do not silently change live sequences pending validation.
- NVDRIVER kernel/vram.rs::VramOwner::prepare_after_memory_init documents
  exclusive ownership, completed memory init, prior users quiesced, OS
  framebuffer detached, protected ranges, and VPR requirements. GpuLease
  and LockedGpuRegisters in kernel/gpu.rs supply actual owner/IO boundaries.
  The new core module has no authority to manufacture those proofs.

## New offline contract

Decode captured WPR1 words with the documented mask and exclusive end.
Reject invalid PRI/bus words, reversed and out-of-capacity bounds. Unknown
WPR1 and independently established disabled WPR1 are distinct. Zero words
are conservatively interpreted as a bounded region, not an empty list.
Do not infer WPR2 coverage or region enable state from WPR1 alone.

Require a known clear VPR scrub status and a complete explicit six-category
reservation inventory. Require WPR1 coverage and explicit firmware guard
coverage (one containing interval per guard; supplier may merge fragments).
The GP10xGeometry planner checks all ranges, bounds, counts and alignment.
No new allocators, no implicit default reservation sizes in the planner.

Correlate snapshot with a caller-provided GPU ID, nonzero generation and
current capacity. All six ownership assertions must be confirmed. These
are **modeled assertions only**: no real owner is constructed, generation
uniqueness/freshness is not enforced by this core module, and a geometry
result is not an allocation capability. The kernel supplier must hold
and serialize the real lease through discovery, planning and activation,
bind facts to that lease, restore selectors on every failure, and prevent
stale snapshots. No real supplier exists in this patch.

## Remaining blockers

Full architecture-specific WPR/VPR enable/region discovery (including
WPR2, if present), selector restoration, authenticated VPR scrub when
needed, firmware allocations, display/console detachment, preexisting
allocations and per-GPU ownership still need qualification. Do not
substitute empty lists or Confirmed values for missing evidence.
The display-attached GP104 must not be used for module bring-up yet.
No GV100, clock, power, firmware, allocator, RMAPI, UVM or FECS changes.

## Offline validation

```sh
cargo test --locked --release -p nv-rs-core --test gp10x_reservation_discovery -- --nocapture
cargo test --locked --release -p nv-rs-core --test gp10x_vram_capacity --test gp10x_vram_geometry --test gp10x_reservation_discovery -- --nocapture
```

Ten host tests include 20 WPR1 vectors, PRI rejection, ECC bounds, VPR
status, all 12 ownership negative combinations, cross-GPU/stale generation
and capacity mismatches, missing coverage and successful synthetic geometry.
No test executes physical register access. A passing run is not hardware
qualification or evidence of complete reservation discovery.
