# NV-I1 — Generic VRAM Capacity & Hardcoded Address Audit

Upstream-first investigation, not a driver fork strategy. Baseline upstream
4472b75ccd698fb96b6a3077d283e5a18cd63610; local test baseline 36442a2db3aa0faaf9916950c329d7825aaa00a1.
No kernel or production changes. NV0A.1 host tests reported 4/4 PASS by the
board owner. Physical bring-up remains blocked.

## Upstream work to reuse, not duplicate

- [Issue #2](https://github.com/QuixiAI/nvdriver/issues/2): V100 16 GiB,
  reported FECS timeout using a 32 GiB window; moving the window allowed NVML,
  not yet CUDA in the issue report.
- [PR #16](https://github.com/QuixiAI/nvdriver/pull/16), reviewed at
  72afbdb49d8a54b6ce2ce28dc2116b07e8e9f95c, open when inspected:
  passes `Placement::usable` to GV100 engine, RMAPI, NVENC, updates V100
  UVM descriptors and per-GPU PMA base, and FB reporting. Also addresses IOMMU,
  IRQ and build issues. Do not copy the full PR into this branch.
- PR #16 does NOT change activate_legacy or its RMAPI video window. Its
  gv100_vram_window helper falls back to 32 GiB for usable < 1 GiB;
  this must not be generalized into a fail-open Pascal policy. The V100
  descriptor and FB reporting changes are not proof of GP104 UVM support.
  Recheck the PR head and upstream before any proposed patch.

## Reviewed source anchors

IDs below correspond to the audit tool; source links are paths at the baseline.
Constructor values and fixtures must not be mistaken for live allocations.

| ID | Source | Classification |
|---|---|---|
| 01–02 | kernel/rmapi_engine.rs:335–336 | 32 GiB constructor defaults; audit inactive-state gating |
| 03–04 | kernel/rmapi_engine.rs:1400–1401 | GV100 live internal window; PR #16 addresses |
| 05–06 | kernel/rmapi_engine.rs:1829–1830 | Maxwell/Pascal live window assumes 16 GiB |
| 07 | kernel/rmapi_node.rs:553 | GV100 user video region; PR #16 addresses |
| 08 | kernel/rmapi_node.rs:767 | Legacy user video region assumes 16 GiB |
| 09 | kernel/pmu_bringup.rs:2014,2141,2351 | NVENC staging address; PR #16 addresses GV100 |
| 10 | src/rmapi/memory.rs:1737 | cfg(test) workload fixture, not a production default |
| 11–12 | src/gpu/pmu_ls_start.rs:182–183 | traced_v100 input constructor; caller/ownership audit open |
| 13 | kernel/gsp_bringup.rs:56,1243–1250 | GSP fallback 16 GiB; separate from Pascal |
| 14 | src/rmapi/gpu.rs:3016–3054 | FB reporting substitutes BAR1 or 32 GiB; also hardcodes HBM2 topology |
| 15–17 | kernel/uvm_interface_ffi.rs:74–81, src/uvm/interface_dispatch.rs:72–90 | live GV100 descriptor and PMA cursor; PR #16 improves V100 only |
| 18 | kernel/rmapi_node.rs:1184 | CardInfo.fb_size is populated from BAR1: aperture metadata, not physical capacity; preserve ABI semantics until verified |

Paths above are relative to src/nvidia. The audit scans all tracked Rust/C/H
files under src/nvidia/{kernel,src} and kernel-open/nvidia. Large hexadecimal
literals and semantic size expressions are **candidates**, not defects;
test literals, bit masks, GPU virtual addresses and MMIO constants may appear.
This is a heuristic inventory; indirect sizes, aliases, decimal expressions,
other source directories and runtime reachability need manual review. No
claim of exhaustive closure.

## Existing capacity mechanisms

- `src/mmu/vram.rs::usable_bytes` decodes LOCAL_MEMORY_RANGE (0x100ce0)
  with an ECC adjustment. Probe::discover checks geometry, VPR state and WPR
  protected ranges. Heap::allocate bounds allocations and avoids protected
  ranges. Its documentation is GV100-specific; do not assume Pascal register
  semantics, ECC encoding or reservation policy without independent evidence.
- `kernel/vram.rs::VramOwner::prepare_after_memory_init` requires memory
  initialization, exclusive ownership, OS framebuffer detachment and
  serialized selector access. It is not a read-only live probe recipe.
- `kernel/adapter_start.rs::compute_placement` reads FRAMEBUFFER_RANGE,
  LTC geometry and hidden aperture with GV100_FIRST_OPEN configuration and
  a 3D-controller gate. `placement::Placement::usable` reaches BAR1 bring-up
  but upstream baseline drops it at activate_runtime. PR #16 threads it through.
- `boot_maxwell_pascal_pre_gsp` does not pass a capacity or protected-region
  object to activate_legacy_runtime. The legacy allocator checks only its
  fixed cursor/floor, and writes via PRAMIN. A physical-capacity check alone
  cannot establish exclusive safe ownership.
- GSP reads PFB_CSTATUS with fallback; not a Pascal capacity oracle.

## Address arithmetic (not a proposed layout)

All quantities below use binary GiB and exclusive upper bounds.
The current legacy internal range is [15.5 GiB, 16 GiB - 48 MiB).
Its RM user region ends at 15.5 GiB exclusive. On an 8 GiB board the
internal range is completely outside VRAM. A mathematical translation to
[7.5 GiB, 8 GiB - 48 MiB) illustrates the issue, but does NOT prove that
this region is unreserved or initialized. The same issue applies to smaller
Maxwell/Pascal boards. BAR1 of the reported board is 256 MiB, not 8 GiB.

## NV-I2 design gate, after upstream PR review

1. Independently validate architecture-specific capacity decoding on GP10x,
   including unknown, zero, all-ones, invalid and ECC encodings. Fail closed
   instead of a default 16/32 GiB. Separate physical total, addressable usable,
   reserved ranges and BAR aperture.
2. Carry typed, per-GPU capacity/placement facts through the owner and live
   activation; share geometry among RMAPI, internal heap, firmware and UVM.
3. Prove alignment, overflow/underflow rejection, bounds and non-overlap with
   WPR/VPR, framebuffer, firmware and existing allocations. Return errors
   before writes or active publication. No blind subtraction of 512 MiB.
4. Host vectors across 2/4/6/8/12/16/24/32 GiB, malformed facts and multiple
   GPU instances. Compare known GV100 layouts and preserve ABI semantics.
5. Keep initialization, clocks, power, kernel/ABI and display gates separate.
   Do not load or install the module on the daily-use GPU.

## Run

```sh
python3 tools/nvi1_vram_audit.py --self-test
python3 tools/nvi1_vram_audit.py --source-root "$PWD" --json-out target/nvi1-vram.json
```

Inventory PASS means readable scoped tracked files and exactly one occurrence
of each reviewed baseline anchor. REVIEW_REQUIRED means source drift/read
failure; reclassify, do not overwrite new upstream work. Dirty state is recorded.
The JSON contains all heuristic candidate lines and reviewed anchors. It does
not report any hardware qualification. No test or inventory execution is
claimed until observed. No upstream issue or PR has been submitted.
