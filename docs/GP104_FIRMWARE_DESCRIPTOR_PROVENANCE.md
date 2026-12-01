# NV-I3.0A.1 — GP104 firmware source provenance and candidate inventory

Baseline 00a5c6afdea43a69d341903155c6bc1430f47f8d; upstream faf69d527585e6e98b866774df315481265a6566.
NV-I3.0 audit owner reported 25 sources, zero drift and self-test PASS.

## Evidence and limits

tools/extract_gv100_firmware.py pins the reference 580.178.04 original
RM object SHA-256 to 5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b.
Its .data/.rodata analysis bases and R_X86_64_64 relocation interpretation
are reused here without changing that extractor or the GV100 pack.

src/nvidia/src/gpu/legacy_hal_data.rs gives acr_bundle_offset 0x01143150
for GP102/104/106/107/108. legacy_hal.rs acr_bootstrap_plan chooses SEC2
for these profiles. This is a source-derived candidate address, not an
independent proof of the selected original getter or its bundle schema.
Existing GV100 bundles and reports/gpu-acr-selected-bindings.json (HAL 35)
are not GP104 evidence. reports/gr-netlist-original.json verifies a selected
netlist, not the GP104 selector. reports/gpu-legacy-boot-validation.json
explicitly marks signed firmware match and ACR bootstrap incomplete.

The new metadata-only tool requires explicit gp104 and the exact binary
digest BEFORE parsing. It checks ELF64 x86-64 ET_REL layout, section
bounds, symbol tables, absolute data relocations, bounded candidate
bundle/descriptor counts, bounded DEFLATE and sizes. It assumes the same
descriptor/bundle layout as the original GV100 extractor for this
candidate; failure requires investigation, not fallback or guessing.
It emits only analysis labels, sizes and hashes, including decoded prefix
length distinct from declared padded length. No firmware payload output,
no signature patch, no installation, no MMIO or original code execution.
A PASS is structural candidate inventory only. All roles unresolved,
chip selection unproven, firmware admission false, authentication false.
No claim that a GP104 bundle is complete or that other chips can share it.

## Local verification

python3 tools/nvi3_gp104_firmware_provenance.py --self-test

Use the original object from the reference build (not the installed
580.196.07 module). Existing upstream default:
 /usr/src/nvidia-srv-580.178.04/nvidia/nv-kernel.o_binary
The exact binary may be absent on the user's system; do not install or
replace the active driver to obtain it. An extracted reference package
in a separate work directory is sufficient, provided the digest matches.

python3 tools/nvi3_gp104_firmware_provenance.py --chip gp104 --rm-object /path/to/nv-kernel.o_binary --json-out target/nvi3-0a/gp104-candidates.json

Self-test covers synthetic bundle/descriptor and compressed prefix,
wrong chip/build, invalid ELF, count, missing relocation, size,
invalid compression and duplicate descriptor. No real ELF or original
binary was available to the author; full parser and candidate structure
require local validation. No new Rust tests. Previous 108 remain intact.

## Next: NV-I3.0A.2
Recover original GP104 HAL selector/getter call paths (ACR load/unload,
SEC2, PMU, FECS/GPCCS, netlist and signature roles), preferably extend
existing isolated binary oracles with GP104 HAL 0x1f. Bind selection
evidence and record hashes to exact source build and chip. Only then
create a reviewed role manifest and pack admission; validate the real
payload hashes and preserve hardware authentication. Do not mix Nouveau
and proprietary firmware formats, do not introduce a fallback for
580.196.07. GP108 separate. No runtime changes or upstream submission.
