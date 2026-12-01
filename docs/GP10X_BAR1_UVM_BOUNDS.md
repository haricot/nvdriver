# NV-I2B.3B.5 — BAR1 & UVM allocation bounds (offline)
Baseline 4c19e70bb87eef0489c903ea2a01534d078aa1c7; owner reported 77 cumulative integration tests PASS.
Upstream faf69d527585e6e98b866774df315481265a6566 at review. Fork only.

## Reviewed consumers
- src/nvidia/src/uvm/interface_dispatch.rs:1868–1914: PMA per-GPU
  bump cursor lacks heap end, free does not reclaim, pin only validates
  basic parameters. set_gpu_pma_base is not an allocation ownership policy.
- Same file:1090–1139: memory_alloc_fb uses virtual address bookkeeping;
  contiguous physical offset derived from low GPU VA bits is not proof of
  physical ownership. This separate consumer remains to be integrated.
- src/nvidia/kernel/rmapi_memory.rs:198–217: wrapping_add identity
  translation; helper C receives no expected GPU ID.
- src/nvidia/kernel/rmapi_node.rs:215–235: missing engine returns zero
  identity base; live UVM registration at 641 is GV100-specific.
- kernel-open/nvidia/rmapi_node.c:992–1032: aperture and target fd
  generation checked, but not expected GPU identity or physical extent
  ownership. Page rounding and address addition need checked arithmetic.

## New reference model
One fixed-capacity ledger per unique capture, sharing Projection.user_region.
Reuse memory::first_fit and expose inclusive Extent view to RMAPI. Both
RMAPI and PMA reserve the same disjoint half-open physical intervals; pending,
clean and quarantined all count as unavailable for framebuffer facts.
No internal heap, protected or unused gaps can be allocated.
PMA supports contiguous batches of power-of-two pages >= 64 KiB only;
smaller pages and scatter batches require further qualification.
Reserve whole batch before output, retain page size, require modeled clean
state and exact full output size. Errors do not mutate output.
128 records is a software modeling limit, not a practical UVM scale target.
Retirement must explicitly confirm all DMA and mapping references are gone.
Client/capture/serial correlation blocks stale tokens within one ledger;
recreating a ledger with a reused identity is forbidden by future owner contract.
Clean and retirement inputs are assertions, not actual hardware proof.

BAR1 Window represents one observed linear interval, not entire VRAM,
with explicit offset, bus base and aperture size. Validate checked arithmetic
and CPU 4 KiB alignment (initial x86_64 model). Map only a clean RMAPI
ticket, same client, capture and projection, and require the whole rounded
CPU page interval to remain inside both allocation and translated window.
BAR1 bus addresses are not GPU physical addresses. No mapping publication,
pin lifetime, descriptor validation or actual BAR1 discovery is implemented.
A Mapping result is numerical only and must not survive unvalidated changes
to the native owner/window. Native backend must bind actual fd and mapping
pins, and revoke them before retirement. No change to GV100.

## Qualification
cargo test --locked --release -p nv-rs-core --test gp10x_bar1_uvm_bounds -- --nocapture

Ten tests cover real first_fit extent sharing, atomic batch output,
overflow/exhaustion, quarantine, stale and foreign tokens, table capacity,
nonzero BAR1 translations and rounded subpages, foreign windows, aperture
bounds, ECC and multiple capacities. Expected cumulative 87 tests.
No native allocation, scrub, UVM registration, mapping or MMIO enabled.
The class 0x40 exclusion remains. Full ownership/quarantine, native CE,
FECS, initialization, PTE semantics, pin/free, BAR1 mapping and ABI remain
open. Next NV-I2C.1 FECS readiness can proceed independently.
