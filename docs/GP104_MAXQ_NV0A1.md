# NV0A.1 — GP104BM PCI Identity & HAL Dispatch Closure

Status: source review and host regression tests added; host execution pending;
**live identity closure remains open**. No production code, generated tables,
kernel module configuration, power settings or GPU registers are modified.

Baseline: 4472b75ccd698fb96b6a3077d283e5a18cd63610 (upstream-derived feature branch).

## Board identity / independent expectation

- NVIDIA PCI vendor/device 10de:1be0; ASUS subsystem 1043:1bf0.
- Physical report: GP104BM, revision a1, 8 GiB, VBIOS 86.04.6D.00.59,
  driver 580.196.07, kernel 7.3.6-1-MANJARO. These are reported facts, not
  boot-register observations or firmware/power qualification.
- NVIDIA supported products list independently identifies the exact subsystem:
  https://download.nvidia.com/XFree86/Linux-aarch64/580.76.05/README/supportedchips.html
  (product identity only, not a Linux x86 ABI compatibility claim).
- Expected discrete silicon tuple: architecture 0x13, implementation 4,
  HAL slot 31, no SoC. Synthetic boot vector 0x13400000 has zero revision
  fields; PCI revision a1 is not assumed to be the PMC revision.
- Expected pre-GSP profile: MMU V2, 49-bit VA, SEC2, compute c1c0,
  graphics c197, copy c1b5, GPFIFO c06f.

## Source trace at baseline

| Boundary | Source | Finding |
|---|---|---|
| PCI probe | kernel-open/nvidia/pci_driver.c | Target selection and pci_admitted before PCI open; reads BOOT_0/1/42 at 0/4/0xa00; copies four PCI IDs to ProbeInfo |
| Owner handoff | kernel-open/nvidia/gpu_owner.c | nv_rs_gpu_prepare_owned receives ProbeInfo |
| Product lookup | src/nvidia/src/hardware.rs + hardware/generated.rs | Exact ASUS row exists; unknown subsystem can fall back to generic product; blacklist admission is not exact identity |
| Probe tuple | src/nvidia/kernel/gpu.rs, KernelGpu::prepare | Checks known product and a separately known tuple; no cross-check between the two; rejects paired all-ones; stores boot values and device; DMA starts at 32 bits |
| Factory model | src/nvidia/src/hardware.rs, chip_dispatch | Discrete tuple requires nonzero BOOT_42 and available slot; table contains GP104 once, index 31 |
| First open | src/nvidia/kernel/adapter_start.rs, nv_rs_gpu_first_open | Checks GSP family, then legacy profile; GP104 profile returns to boot_maxwell_pascal_pre_gsp; unmatched legacy route continues to the existing non-GSP path |
| Legacy profile | src/nvidia/src/gpu/legacy_hal.rs + legacy_hal_data.rs | Exact GP104 profile exists; helper can fall back to BOOT_0 if BOOT_42 architecture field is zero |
| Generic metadata | src/nvidia/src/gpu/chip_arch.rs | Pascal family classes and no GSP; family profile is not exact tuple admission |

## Open findings / explicit exclusions

1. PCI identity and boot tuple are not bound together in KernelGpu::prepare.
   A known-but-inconsistent tuple is not explicitly rejected for this board.
2. BOOT_0/BOOT_42 precedence is not identical between the discrete probe and
   legacy profile helper. No captured PMC words from the actual board yet.
3. No proof that the GP104 factory or all downstream runtime paths are live.
   The factory-slot test supplies a synthetic mask, not a live factory.
4. Generic fallback, alternate subsystems, and other chips are outside this
   exact board qualification. Do not change global upstream admission merely
   to label them unsupported.
5. The future fail-closed board policy must be reviewed before any physical
   bring-up; guard unknown/mismatched identity without enabling other GPUs or
   altering their behavior. The separate thermal/clock/power, ABI, firmware,
   DMA and kernel compatibility gates remain open.

## Offline validation

From repository root:

```sh
cargo test --locked -p nv-rs-core --test gp104_maxq_identity
```

Four host integration tests exercise the real Rust product/admission helpers,
factory dispatch with synthetic slot masks, boot decode and profile agreement,
and document currently permissive boundaries. The last test deliberately
records upstream behavior rather than claiming mismatched identities are
rejected. No root access, MMIO, firmware load, module install or GPU access
is required. A passing test run is evidence of host behavior only and does
not close the live qualification gate. No raw UUID, host path or serial
number from the supplied hardware report is recorded here.
