# NV-I2B.3A.3 — Persistent recovery and reservation closure gate

Baseline 7dab45e234a5eda9f8c72322eae05628b4d4ed6d; owner reported cumulative 36 host tests exit 0.
Kernel build result for the baseline was not supplied. Upstream master
still faf69d527585e6e98b866774df315481265a6566 at review.

## Lifetime correction

The prior scoped ReservationProvider owned its Probe; dropping the adapter
could lose a failed-selector restoration record. Move that Probe into
KernelGpu alongside the existing operation-mutex-protected software cell.
Initialize once in KernelGpu::prepare. The state contains no self-pinning
lease, allocation or Drop MMIO. LockedGpuRegisters exposes only narrow
capture/recover/status methods, not a mutable reference to the cell.
The existing guard retains the exact GPU storage and serializes access.
The adapter borrows that guard, derives the chip from the actual lease,
rejects virtual functions, and no longer constructs a new Probe.

A restore failure survives the adapter and guard lifetimes while the
KernelGpu storage survives. The next capture through the same provider
returns RecoveryRequired before IO. A different GPU has independent state.
Explicit recovery retains pending state until verified readback succeeds.
On terminal removal the existing cleanup path owns teardown; no selector
writes are attempted from Drop or after removal.

IMPORTANT: persistent state is not global quarantine. The provider has no
runtime caller; existing legacy MMIO paths, runtime suspend/resume and
reset are not gated by it. The future caller must hold the real access
policy and exclude other users across the failure/recovery boundary.
It must not replay old selector state after unverified hardware reset or
power loss; explicit quarantine/retirement must be integrated first.
No new runtime/PM transition, reset, MMIO call site or allocation is enabled.

## Protection closure

Nouveau gm200_acr_wpr_check reads WPR1, not a complete set of protected
regions. gp102_fb_vpr_scrub_required observes a scrub condition, not
VPR extent. References:
- https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/subdev/acr/gm200.c.html#53
- https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/subdev/fb/gp102.c.html

Do not infer WPR2 registers from GV100/Turing or assume its absence.
Introduce a stricter modeled plan_from_protection_evidence gate:
require explicit evidence of additional WPR and VPR ranges (or explicitly
verified absence), matching capture ID and capacity. Bound evidence count,
reject malformed/out-of-range regions, require each to be covered by the
actual planner inventory. Retain all earlier ownership, WPR1, firmware
guard and geometry checks. No hardware evidence is fabricated, and no
actual complete evidence supplier is implemented. The older planning
functions are still model APIs, not runtime authorization.

## Validation

```sh
cargo test --locked --release -p nv-rs-core --test gp10x_native_reservation_probe --test gp10x_reservation_discovery -- --nocapture
cargo test --locked --release -p nv-rs-core --test gp10x_vram_capacity --test gp10x_vram_geometry --test gp10x_reservation_discovery --test gp10x_native_reservation_probe -- --nocapture
make -C src/nvidia all
```

Six additional host tests: two persistent-owner model tests (session
abandon/reopen, GPU isolation), four protection evidence tests (unknown,
identity/capacity mismatch, coverage, malformed/count limit).
Expected cumulative integration tests: 42. The host model does not
exercise an actual kernel mutex, PCI device, or KernelGpu lifetime.
The Rust kernel build checks compilation of the adapter and owner cell.
No installation or loading is part of this step.

## Remaining gate before runtime integration

Establish actual WPR/VPR extent and absence/enable evidence, complete
firmware/display/previous allocation ownership, device continuity and
global recovery/quarantine policy. Bind observations and these facts
under one real serialized lease and keep the result valid through
activation. Do not mark closure complete based on host tests.
No upstream submission, GV100 or power-policy changes.
