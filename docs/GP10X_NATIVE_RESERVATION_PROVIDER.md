# NV-I2B.3A.2 — Native GP10x reservation provider / scoped lease binding

Baseline f7de833dfc7bbbab30f998f28ddb33144a408747; owner reported cumulative host integration exit 0.
Fork-only. No existing runtime path calls this provider.

## Source and scope

Nouveau gm200_acr_wpr_check reads WPR1 from 0x100cd4 selectors 2/3.
Both GP102 and GP108 ACR implementations reuse that function.
GP102 framebuffer VPR scrub status uses 0x100cd0 selector 2 and bit 4.
References:
- https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/subdev/acr/gm200.c.html#53
- https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/subdev/acr/gp102.c.html#252
- https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/subdev/acr/gp108.c.html#96
- https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/subdev/fb/gp102.c.html#36

Core gp10x_probe requests capacity before any selector writes. It saves the
low-nibble selector, queries WPR1, restores and verifies it, then queries
VPR status and restores/verifies that selector. Only these two selector
registers are written. No VPR scrub, firmware, protected data or VRAM writes.
The low-nibble selector readback check is a conservative qualification
assumption from the existing indexed-register model, not independently
validated on Pascal silicon. A non-echoing device will be refused.
Raw WPR1 and VPR status are observations, not a complete reservation map.

Transport errors retain the exact provider error. Invalid PRI/all-ones
words and selector mismatch are rejected. Restoration is attempted even
if the query write reports failure (it may have reached hardware).
If restoration fails, the pending selector is retained, no new capture
is accepted, and explicit recovery is required. Primary and restore
errors are separately retained. No implicit Drop MMIO.

## Kernel adapter

kernel/gp10x_reservation_provider.rs borrows the actual GpuLease and the
already-held LockedGpuRegisters; matches_gpu checks retained owner identity
including probe generation. Chip is derived from lease.identity via the
existing HAL profile, not caller selection. The adapter uses the native
i32 error-preserving guard.read/write methods. It never acquires a second
operation mutex or creates an OwnershipReport/Confirmed assertion.
Its unsafe constructor requires caller-held power, actual HAL/access
policy, serialization, and live module context through recovery. No
caller, exported interface or activation hook is added. Normal finish
returns the provider if recovery is pending; Rust does not prevent
discarding it, so the future integration must retain the state or
quarantine the GPU when recovery is impossible. This is scoped binding,
NOT a complete persistent kernel recovery owner or readiness proof.

## Tests

```sh
cargo test --locked --release -p nv-rs-core --test gp10x_native_reservation_probe -- --nocapture
cargo test --locked --release -p nv-rs-core --test gp10x_vram_capacity --test gp10x_vram_geometry --test gp10x_reservation_discovery --test gp10x_native_reservation_probe -- --nocapture
```

Eight host tests cover exact 13-operation sequence on five chips,
unsupported/invalid capacity, fault injection at every operation,
uncertain writes, primary+restore error, invalid saved selectors,
invalid data and selector mismatch, failed restore readback and active
VPR status. No actual kernel lease or physical MMIO is exercised by these
tests. Kernel compilation must be checked separately.

## Open gates

Need independently established complete WPR/VPR ranges, firmware/display/
existing allocation evidence, actual exclusive ownership and memory
initialization, and persistent quarantine/recovery across failure.
Do not invent complete inventories or ownership flags. Do not connect
this provider to active runtime until these gates and FECS readiness
are resolved. No changes to existing legacy HAL, GV100 or clocks.
