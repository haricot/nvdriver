# NV-I2B.3B.3 — Pascal VRAM Scrubbing & Allocation Admission (offline)

Baseline 6618c70ada4d73125e61a6be25e3bce83392120f; owner reported 9 new and 57 cumulative host tests PASS.
Upstream master faf69d527585e6e98b866774df315481265a6566 at review.
Fork only; no live allocation, DMA or MMIO changes.

## Source evidence

The existing GP102/104/106/107/108 HAL profiles select copy class 0xc1b5.
NVIDIA public definitions:
- https://github.com/NVIDIA/open-gpu-doc/blob/master/classes/dma-copy/clc1b5.h
- https://github.com/NVIDIA/open-gpu-kernel-modules/blob/580.178.04/kernel-open/nvidia-uvm/uvm_hal.c
  PASCAL_DMA_COPY_B inherits A, which inherits Maxwell memset_8 and
  overrides semaphore_release. PLC mode remains the inherited zero.
- https://github.com/NVIDIA/open-gpu-kernel-modules/blob/580.178.04/kernel-open/nvidia-uvm/uvm_maxwell_ce.c
  memset_8 uses constants A/B, 4-byte components, two destination
  components, length in elements, physical LOCAL_FB, pitch and remap.
  maxwell_membar_after_transfer uses host WFI plus MEMBAR unless the
  next-membar-none flag is set; transfer flush alone is not sufficient.
- https://github.com/NVIDIA/open-gpu-kernel-modules/blob/580.178.04/kernel-open/nvidia-uvm/uvm_pascal_ce.c
  semaphore release uses the Pascal method fields, optionally flush,
  one-word payload and inherited PLC mode.

Existing gpu/gv100_ce_scrub.rs provides a shared method header encoder
and bounded chunk policy; reuse only the method header. The new C1B5
transfer fragment is 15 dwords (including SET_OBJECT), physical zero
fill, no transfer flush, 8-byte elements. A separate six-dword release
fragment uses FLUSH_ENABLE and RELEASE_ONE_WORD_SEMAPHORE. Do not treat
concatenation as a qualified complete submission. The host WFI/MEMBAR,
channel privilege, semaphore mapping/initialization and ordering,
fault detection, runlist scheduling and retirement require actual
Pascal-specific supplier qualification. 256 MiB is a bounded software
chunk size, not a measured Pascal latency or silicon limit.

Existing gpu/mem_scrub.rs queue is not proof of scrub: disabled enqueue
returns completed sequence, absence of a pending job means clean, and
its method encoder truncates large byte counts. Do not use it as an
admission proof. Existing live GV100 scrub retirement policy is a useful
reference; preserve RetirePending semantics. Do not reuse the existing
void PRAMIN/flush fallback as proof of completed writes.

## Model

rmapi::gp10x_scrub::Gate accepts an already selected Video extent within
Projection.user_region, with full 64 KiB frame alignment, nonzero size,
checked end, and the reviewed copy class. It does NOT reserve the actual
extent. One allocation in flight per persistent owner gate, with monotonic
nonzero u32 sequence, checked exhaustion, exact owner/generation/range
and payload match. Chunking covers the entire extent without truncation.
Take-clean is single-consumption and only after every chunk's modeled
completion, visibility and fault-free observation. Unrelated/stale
observations do not advance the state.

Timeout, uncertain submission or unproven completion -> Quarantined.
No admission or new work until explicit retirement confirmation. A late
completion cannot release quarantine. Retirement does not establish
cleanliness. A later use must scrub the entire extent again. No automatic
CPU fallback. This is a modeled state machine, not a global quarantine
implementation. The actual owner must keep all potentially affected
extents unavailable through retirement and handle other DMA consumers,
power/reset continuity and teardown. A new Gate with a reused identity
would defeat the model's correlation; the future kernel must enforce
unique generations, a persistent gate and unique initialized semaphore
slots. Completion and retirement inputs are caller assertions, not proof.

No live path creates this Gate. The existing Pascal class 0x40 exclusion,
Volta scrubber and all runtime behavior are unchanged. Page/PTE kinds,
allocation ownership, error propagation, scrub execution, completion
and atomic publication are still required before enabling class 0x40.

## Qualification

```sh
cargo test --locked --release -p nv-rs-core --test gp10x_vram_scrub -- --nocapture
cargo test --locked --release -p nv-rs-core --test gp10x_vram_capacity --test gp10x_vram_geometry --test gp10x_reservation_discovery --test gp10x_native_reservation_probe --test gp10x_rmapi_geometry_audit --test gp10x_rmapi_layout --test gp10x_vram_scrub -- --nocapture
```

Nine integration tests: independent literal packet vectors across five
chips; semaphore bounds; invalid ranges; exact multi-chunk coverage;
stale/foreign/wrong-payload rejection; retirement and full rescrub;
visibility and fault failures; single-consumption admission; live source
exclusion guard. Expected cumulative 66 tests. Host tests do not execute
hardware. No kernel production file change, no module load or upstream PR.

Next: explicit framebuffer facts (offline) can proceed independently.
Native Pascal CE channel, completion and retirement qualification remains
a blocker before live RMAPI activation; do not mark scrubbing closed.
