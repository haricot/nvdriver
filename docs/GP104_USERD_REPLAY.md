# GP104 phase 32 — USERD visibility

The GP104 pending-mask routine can return zero for both a split and an
agreed USERD sample. Keep the independent completion, withdrawal and
restoration checks in SD-34.

## Reproduce offline

Use the unmodified x86-64 580.178.04 object and Python with Unicorn
(tested with 2.1.4). The shared emulator checks the object digest and
relocates the ELF in memory. Run from the repository root.

```sh
NV_KERNEL_O_BINARY=/path/to/nv-kernel.o_binary python3 -IB tools/gp104/replay_userd.py
sh tools/test_kernel_unit.sh gp104_resident_private_execute
(cd tools/gp104 && python3 -B -m unittest test_rm_runtime_report)
```

The replay emits JSON only after all checks pass. Register event triples
give the operation, byte address and value. Addresses in the pending
mask reads are relative to the selected 512-byte USERD slot. No kernel
module, GPU, external service or privileged access is needed.

## What the original instructions establish

**[E] Pending mask.** Original setters select GP104 HAL index 0x1f and
monolithic PF runtime 2. OBJFIFO+0x1b0 resolves to `_nv027839rm`. The
channel count, table lookup, parent GPU and CCSR input are fixtures.
The original stride getter, channel lookup logic and +0x390 predicate
(`_nv027717rm`) run. For an enabled channel, the scanner reads GP_PUT
(+0x8c), GP_GET (+0x88), then only on equality Get (+0x44) and Put
(+0x40). A mismatch in either pair sets the channel bit. A disabled
channel can give zero without any USERD read.

The scanner takes one mapped pointer from KernelFifo+0x3a8. The replay
supplies that pointer. It does not derive its physical backing. The
harness separately calls the original PRAMIN reader `_nv039504rm`
before and after selected scans. The two images and all read responses
are synthetic. This arrangement tests the private diagnostic's question
without attributing that three-read protocol to the original scanner.

| Supplied GP_GET values | Low pointers | Original pending mask for slot 0 |
|---|---|---|
| 0/1/0, 0/1/1 or 1/1/1 with the middle view selected | Both 0x00402030 | 0 |
| Select the zero counter instead, GP_PUT still 1 | Unread | 1 |
| Selected counter 1 | Different | 1 |
| Selected counter 1 | Both 0x0040202c | 0 |

**[E] PRAMIN.** With the saved selector 0x200 from the V8OOFnm9 replay,
the original accessor selects 0x1fec4 to read 0x700088, corresponding
to 0x1fec40088. KernelBus+0x3e0 (`_nv039556rm`) sets the base and
aperture separately. The cached base and selector return to their
original values in this fixture. The Max-Q checked accessor writes the
selected value once and reads it back before the data read. The final
address agrees for this initial selector. This alone cannot establish
which sample was current.

**[E] Translation triggers.** For a supplied targeted command, the GP104
GMMU trigger `_nv040663rm` calls +0x170 (`_nv040941rm`) to program
both PDB words. For the supplied 0x800000c3 (ALL_PDB), it skips those
two writes. The oracle checks FIFO space before the command and a busy
then empty response afterwards. Command selection is an input.

**[E] L2.** An independent call to `_nv058239rm` dispatches through
MemorySystem+0xe78 to `_nv045418rm`. Flag 0x31 gives CLEAN 0x70010301
and INVALIDATE 0x70000301. The original loop visits eight synthetic
controller interfaces in each phase, retrying a busy controller. A
forced CLEAN timeout at controller 3 returns 0x65 without INVALIDATE.
The interfaces, timer and topology are modeled. No cache contents are
updated by this test. Convergence in `visibility_tests.rs` is injected.

## Comparing the three software paths

**[A]** Source snapshots used for the comparison are Max-Q
`d50a4e30`, [Tesla P4 #897](https://github.com/forkymcforkface/nvdriver/blob/bf401c8beb2688baf65e16455304e2748a245c25/src/nvidia/kernel/rmapi_engine.rs#L7366-L7427)
and [GTX 1070 Ti #2246](https://github.com/captainbroton/nvdriver/blob/c1150392a439d87643d43911290cb14bb177be3f/src/nvidia/kernel/rmapi_engine.rs#L12858-L12944).

| Path | USERD VRAM PTE low byte | Targeted BAR1 command | Runtime root invalidation |
|---|---|---|---|
| Max-Q private channel | 0x81 | 0x800000c5 | ALL_PDB, both PDB words written |
| P4 signed runtime | 0x01 | 0x80000085 | Targeted 0x80000081 |
| GTX 1070 Ti legacy | 0x01 | 0x800000c5 | Generic Pascal ALL_PDB, both PDB words written |

The P4 scratch setup uses a separate 0x80000005 command. The PTE
difference is ATOMIC_DISABLE. Bit 6 of the targeted runtime BAR1
command is SYS_MEMBAR. Neither difference proves a cache visibility
cause. The P4 guest CUDA comparisons check application results. The
[1070 Ti CE diagnostic](https://github.com/captainbroton/nvdriver/blob/c1150392a439d87643d43911290cb14bb177be3f/src/nvidia/kernel/rmapi_engine.rs#L18706-L18731)
accepts a matching semaphore and has separate teardown. Neither test
demonstrates the private Max-Q retirement sequence.

**[T] Host model.** In a copy of the Max-Q convergence test, the mock
register log shows the targeted BAR1 command followed by seven
ALL_PDB commands before the private PUT, none during the sampled wait,
and one during cleanup. Each global command includes both PDB writes.
This identifies a trace difference worth isolating before changing any
cache or retirement policy. No hardware run was performed.
