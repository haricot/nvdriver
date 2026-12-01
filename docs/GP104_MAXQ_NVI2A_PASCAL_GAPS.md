# NV-I2A — Upstream Pascal VRAM & FECS Gap Analysis

Upstream snapshot: faf69d527585e6e98b866774df315481265a6566. PR #16 is merged; do not duplicate
its GV100 work. Investigation branch only; no driver source modified.
NV-I1 owner-reported inventory PASS: 618 files, 11038 heuristic candidates,
18 anchors, zero drift (old snapshot).

## Capacity provenance: GP102/104/106/107/108

Independent reference: Linux Nouveau, revision v6.19-rc8-185-g2687c848e578
as displayed by Code Browser:
- https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/engine/device/base.c.html#2143
  maps GP104 to gp102_fb_new. GP102, GP106, GP107, GP108 also use this path.
- https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/subdev/fb/gp102.c.html#44
  reads LOCAL_MEMORY_RANGE (0x100ce0), magnitude bits 9:4, scale bits 3:0,
  size = magnitude * 2^(scale+20), ECC bit 30 adjusts to 15/16.
- Upstream src/nvidia/src/mmu/vram.rs::usable_bytes implements the same
  arithmetic. vram_size_vectors.rs already covers the field combinations;
  do not add another decoder or duplicate its exhaustive arithmetic tests.
- GP100 uses gp100_fb_new in Nouveau, not gp102_fb_new; GP100 and Maxwell
  capacity admission are separate evidence tasks, not assumed equivalent.

The raw register word is not proof of trained memory, exclusive ownership,
or unreserved ranges. Invalid read, zero, all-ones and PRI error words must
not be silently turned into a usable geometry. The existing decoder is
arithmetic only. BAR1 is an aperture, not total physical VRAM.

## Remaining live path gaps at upstream snapshot

| ID | Source | Observation |
|---|---|---|
| PVR-1 | kernel/rmapi_engine.rs:2590–2642 | legacy cursor 0x3_fd00_0000, floor 0x3_e000_0000; no per-GPU capacity parameter |
| PVR-2 | kernel/rmapi_node.rs:781–806 | legacy video last 0x3_dfff_ffff, independent of capacity |
| PVR-3 | src/rmapi/gpu.rs:5423–5426 | usable inferred from video.last + 1 + 512 MiB; legacy fixed heap thus implies 16 GiB |
| PVR-4 | src/rmapi/gpu.rs:3028–3070 | FB reporting still contains V100 topology; size correction alone is not full Pascal reporting |
| PFE-1 | src/gpu/legacy_hal.rs:1318–1335 | FECS size method submits then reads mailbox once |
| PFE-2 | kernel/adapter_start.rs:1678–1697 | size predicate accepts 0xbadf1201, and stage 3 returns success after void activation |
| PFE-3 | kernel/rmapi_engine.rs:2590–2642,3755 | allocation failure is optional; engine active set even if context allocation failed; registry activation returns void |
| PFE-4 | kernel/adapter_start.rs:1593–1616 | generic Poll32 branch does not propagate an exhausted poll as timeout (not used by current FECS size request) |

Paths relative to src/nvidia. Internal legacy window is 464 MiB,
[15.5 GiB, 16 GiB - 48 MiB). It lies outside an 8 GiB GP104 board.
GP106 issue #57 reports 0xbadf1201 (3,135,181,313 bytes, ~2990 MiB);
it passes the current size predicate but cannot fit even an empty 464 MiB
internal window. Other allocations reduce available space further.
A failed context allocation can still leave stage 3 / first_open success.
This is a static explanation consistent with the report, not a reproduced
cause of CUDA failure or proof of the origin of the FECS word.

## FECS independent reference and reuse

- https://github.com/QuixiAI/nvdriver/issues/57 reports GP100 and GP106
  first-open success, not CUDA workload parity. GP106 reports the word above.
- https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/engine/gr/gf100.c.html#957
  demonstrates a bounded wait for context size; external firmware path
  starts FECS/GPCCS and waits for readiness before size discovery (lines
  1764–1814). GP104 uses gf100_gr_init:
  https://codebrowser.dev/linux/linux/drivers/gpu/drm/nouveau/nvkm/engine/gr/gp104.c.html#28
- Upstream already has gpu/fecs_mailbox.rs submit/wait and
  gpu/gr_fecs_start.rs (GV100-specific discovery). Reuse transport semantics
  where justified; do not transplant GV100 register sequences blindly.
- Upstream gr_bringup.rs and compute_placement recognize PRI 0xbadXXXXX.
  The legacy path must distinguish transport failure from firmware status,
  timeout, and validated size. Do not mask an uninitialized FECS with
  a guessed fallback size. Exact ready/firmware sequence remains open.

## Minimal upstream-first next steps

1. Narrow first contribution to GP102/104/106/107/108: reuse capacity
   decoder; validate read and architecture, discover protected ranges and
   ownership, carry typed capacity and allocation bounds into activation.
   Keep merged GV100 helper unchanged; no speculative GP100/Maxwell changes.
2. Separate FECS contribution: ensure readiness, bounded wait, distinguish
   PRI failure, verify size fits owned allocation, propagate activation
   errors, and publish active only after required resources exist.
   Do not claim that polling alone fixes firmware initialization.
3. Preserve diagnostic-only bring-up vs runtime success distinction and
   rollback on partial failures. Recheck upstream before implementing.
4. No runtime tests on the display-attached GP104 until safety gates close.

## Reproduction (no hardware)

```sh
git fetch upstream master
python3 tools/nvi2a_pascal_gap.py --self-test
python3 tools/nvi2a_pascal_gap.py --ref upstream/master --json-out target/nvi2a.json
```

The script reads committed source with git show, not the current worktree.
PASS is only a pinned-source anchor snapshot and arithmetic demonstration;
REVIEW_REQUIRED means a changed ref or anchor requires re-review. It is not
a semantic parser, runtime test, or evidence that any defects are fixed.
No issue or PR submitted upstream yet.
