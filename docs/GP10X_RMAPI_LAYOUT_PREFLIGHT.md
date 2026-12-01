# NV-I2B.3B.2 — Typed geometry projection and initial allocation preflight

Baseline e5849f0569b2cd82195a2793ad9dcb12473a9f2f; owner reported cumulative 48 integration tests exit 0.
Upstream master faf69d527585e6e98b866774df315481265a6566 at review.
Fork only; no runtime hook, MMIO or physical memory operations.

## Consumer projection

rmapi::gp10x_layout::Projection reuses Gp10xGeometry, Gp10xCapacity,
and the existing rmapi::memory::VideoRegion. It retains explicit register-
encoded and ECC-adjusted capacity, the actual user base and inclusive last,
and the half-open internal heap. User size is end - start, not last + 1.
Outside-heaps bytes include protected/unused/alignment gaps, not just
reservations. BAR1 is not capacity.

The existing RMAPI allocator FRAME is 64 KiB; the projection requires
both user bounds aligned to that granule and internal bounds aligned to
4 KiB. It refuses incompatible geometry rather than widening/trimming it.
These are existing consumer requirements, not physical Pascal PTE proof.
No changes to the GV100 allocator or the Pascal class 0x40 exclusion.

## Initial allocation inventory

Reviewed kernel/rmapi_engine.rs:298–299,797–805,2590–2642.
The current activate_legacy body requests, in descending address order:

| Resource | Count | Bytes each |
|---|---:|---:|
| Dummy page | 1 | 4096 |
| Runlist buffers | 16 x 2 | 131072 |
| Main GR context | 1 | observed context size |

Fixed subtotal 4 MiB + 4 KiB = 4,198,400 bytes. Main context reservation
is rounded up to 4 KiB, while its raw requested size is retained. The
second GR context descriptor is metadata only in the reviewed activation
body. Future channel contexts, page tables, runlist operations, firmware,
and other runtime allocations are not included. Do not equate exact fit
with an operational GPU.

The preflight rejects a context word below 4096, all-ones, and PRI-family
0xbadXXXXX, with no synthetic fallback. This is a numerical filter, not
FECS readiness or completion evidence. Large non-sentinel sizes must fit
the owned interval. For each of 34 reservations, check remaining space
before decrementing the local cursor. The whole result is returned only
on success; no external state, cursor, or reply is mutated on failure.
Exact fit is allowed in the arithmetic model, with zero remaining bytes.
The result exposes remaining bounds for later allocation policy.

The runlist constants mirror the reviewed runtime; a source-anchor host
test detects drift in the current activation body. This is not a semantic
parser; share the constants and actual layout when wiring activation.

## Qualification

```sh
cargo test --locked --release -p nv-rs-core --test gp10x_rmapi_layout -- --nocapture
cargo test --locked --release -p nv-rs-core --test gp10x_vram_capacity --test gp10x_vram_geometry --test gp10x_reservation_discovery --test gp10x_native_reservation_probe --test gp10x_rmapi_geometry_audit --test gp10x_rmapi_layout -- --nocapture
```

Nine integration tests exercise explicit capacity and nonzero base, partial
frame rejection, exact block-by-block addresses, exact fit and padding,
first missing resource, FECS invalid words and capacity overflow, 60
synthetic chip/capacity pairs, ECC and independent geometry, source drift.
Expected cumulative integration tests: 57. No hardware evidence supplied.
No kernel production file is changed; core source is compiled by host tests.

## Remaining gates

The output is NOT a valid hardware ownership token. Complete reservation
discovery, actual lease continuity/quarantine, FECS readiness, zeroing and
completion, Pascal PTE/ABI, BAR1/UVM, rollback and transaction publication
remain separate. No live activation, no enablement of class 0x40, and no
change to GV100 or clocks. No upstream submission.
