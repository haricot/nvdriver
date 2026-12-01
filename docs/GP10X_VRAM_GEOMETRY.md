# NV-I2B.2 — Dynamic GP10x VRAM Geometry & Reservations

Baseline NV-I2B.1 150a65a75961dac6c600c37601ab00eaef6bd0dd, reported host test result 7/7 and
upstream VRAM regression 3/3 PASS. Development fork only.

## Contract

Reuse Gp10xCapacity and upstream vram::Range (half-open intervals).
Gp10xGeometry::plan is a pure, allocation-free calculation. It is not a
heap, an allocation handle, a hardware ownership proof or an authorization
to expose VRAM. It has no production runtime callers.

The caller supplies complete, current reservation evidence for WPR, VPR,
firmware, display/console, existing allocations and other platform/internal
regions. None is unknown and rejected; Some(&[]) is an explicit caller
assertion that a category is empty, NOT a discovery result. Hardware
discovery, memory training, exclusive ownership, serialization, VPR/WPR
semantics, and evidence binding to a physical device remain open.
No GV100 register sequences or inferred reservation constants are added.

All ranges must be nonempty and within the ECC-adjusted addressable capacity.
Unaligned protected ranges are allowed; usable intervals align inward.
Overlapping, nested and adjacent reservations are treated as a union.
The initial limit of 64 supplied ranges bounds the scan cost and must be
reviewed if real hardware needs more; it is not a hardware limit.

The caller supplies nonzero aligned internal and minimum user sizes,
and power-of-two alignment >= 4 KiB. No default 512 MiB/48 MiB policy.
Checked request addition and bounded intervals reject overflow/no space.
The largest aligned contiguous free interval wins (lowest start on ties).
The internal range occupies its high end, user range below it. Other free
intervals are deliberately unused; a later multi-region allocator can
improve utilization. User base may be nonzero. Future RMAPI integration
must preserve base/last semantics and carry capacity explicitly, not infer
it from user end plus a guessed reserve. No changes to the GV100 helper.

## Synthetic example, not a proposed board layout

For an 8 GiB report with explicit 48 MiB high reservation, an internal
request of 464 MiB places the internal range at
[0x1_e000_0000, 0x1_fd00_0000). These are the translated old legacy
window bounds for comparison only. Neither those sizes nor the remaining
user memory are certified as safe on GP104. The actual firmware/display/
protection ranges must be discovered and established before live writes.

## Host regression

```sh
cargo test --locked --release -p nv-rs-core --test gp10x_vram_geometry -- --nocapture
cargo test --locked --release -p nv-rs-core --test gp10x_vram_capacity -- --nocapture
cargo test --locked --release -p nv-rs-core --lib mmu::vram:: -- --nocapture
```

11 integration tests, including 60 synthetic chip/capacity pairs, ECC,
all unknown categories, overlapping/unaligned ranges, fragmentation,
malformed ranges, overflow, exact fit, independent reports and count
bounds. A separate small-window bitmap oracle exhausts 256 reservation
masks x 16 request pairs = 4096 scenarios and checks chosen intervals.
Host success cannot qualify silicon or demonstrate actual reservations.

## Next gate

Before wiring any live activation, establish architecture-specific
reservation sources and ownership, prove safe placement and rollback,
and ensure RMAPI/UVM/internal heap consumers share the same per-device
geometry without exposing protected/unused gaps. FECS readiness and
transactional allocation/activation are separate gates. No module
loading, clock changes, firmware or MMIO changes in this patch.
