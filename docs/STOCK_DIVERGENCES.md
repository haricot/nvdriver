# Divergences from stock behaviour

Every place where nvdriver knowingly does something other than stock NVIDIA (580.178.04, or 620.73.04 for the 620
ABI) is listed here, with the stock reference, nvdriver's reason, and the symptom that should lead back to it. Stock
often does a thing for a reason nobody wrote down: when a bug looks unexplained, check this list for the area first.

Rules (AGENTS.md §1.4):
- A divergence is any behaviour that differs from stock on purpose: a shortcut, a simplification, a different
  mechanism, a missing step. Unknown or accidental differences are bugs, not entries.
- Each entry has an ID (`SD-<n>`, never reused). The code site says `stock divergence SD-<n>` in its comment, so
  `rg 'SD-<n>\b'` finds both ends.
- When a divergence is removed, mark the entry **Closed** with the commit instead of deleting it.
- "Stock's likely reason" is a guess unless it cites a source; label it so.

Format: **Stock** (with source), **nvdriver**, **Why**, **Stock's likely reason**, **Suspect it when**, **Code**,
**Status**.

Entries arrive with the change that introduces the divergence, filed under a section for its area (Memory and BAR1,
Display, GSP, ...). IDs are handed out once and keep their number even when another change lands first, so the list
may have gaps. SD-1 to SD-25 are taken by changes under review (SD-24 and SD-25 by the memory-ordering change);
a new entry starts at SD-26.

---

## PMU and FBQ

### SD-28 — Stricter `FAN_LOAD` reply validation (full caller copy and clean MSGQ framing)

- **Stock**: 580.178.04 `nv-kernel.o_binary` (`_nv013403rm` `0x5736fc`–`0x573708`, `_nv028644rm` `0x574006`/`0x574015`, `_nv052433rm` `0xa07828`/`0xa07b60`, `_nv052461rm` `0xa06515`/`0xa065ab`, `_nv013281rm` `0x45d7e9`). After a synchronous post, `_nv052461rm` maps caller byte `+5` (`0` -> `OK`, `0x04`/`0x13` -> `0x65`, `0x15` -> `0x2a` -> `0x56`) without requiring a full caller copy (`flags & 2 != 0` copies `0x10` bytes into private scratch and leaves outbound `0` at `+5`) or clean MSGQ framing: `_nv013403rm` logs number/checksum mismatches (rejoining copy and retirement) and checks `length + 4` against element capacity (`0x5736fc`–`0x573708`), while `_nv028644rm` checks `unit >= 0x22` (`0x574006`) and `unit != 0 && bytes > 0x30` (`0x574015`), stopping queue drain without failing an earlier matched reply in the same pass.
- **nvdriver**: Generic `Transport::execute*` preserves stock return statuses (with `Transport::receive` leaving `MSGQ_TAIL` unchanged and returning `Ok(())` on those queue-rejected frames), keeps raw `ReplyCopy` separate, and tracks `irregular_messages` and `rejected_messages` separately (both saturating at `u32::MAX`). `classify_pmu_fan_load_reply` requires a published command on a healthy transport with `ReplyCopy::CallerFull` (`flags & 2 == 0` and full `surface_read` into the caller buffer) and zero newly irregular or queue-rejected MSGQ frames (`ExecuteOutcome::irregular == false`) during the execution call (including pre-publication waits) before returning `PmuFanLoadReply::AckOk` or trusting an explicit firmware rejection (`Rejected`); published short/uncopied replies, newly irregular or queue-rejected frames, timeouts (`0x65`), failed transports, or post-publication errors return `PmuFanLoadReply::Uncertain(0x8000_0000 | status)`.
- **Why**: Fail closed for autonomous PMU fan ownership so an uncopied short reply (leaving outbound zero at `+5`), an irregular MSGQ frame, or a stuck queue-rejected MSGQ frame during a published `FAN_LOAD` cannot falsely confirm active cooling or release PMU fan ownership.
- **Stock's likely reason**: Guess: stock treats `_nv052433rm`'s short-copy flag and `_nv013403rm`/`_nv028644rm`'s framing and rejection diagnostics as non-fatal across all synchronous PMU RPCs and relies on higher-level RM dependency state rather than per-RPC copy/framing gates.
- **Suspect it when**: A `FAN_LOAD` load or unload classifies as `PmuFanLoadReply::Uncertain` even though `Transport::execute*` returned `Ok(NvStatus::OK)` (for example, firmware set `flags & 2`, or an irregular or queue-rejected MSGQ frame occurred during the same execution call).
- **Code**: `src/nvidia/src/gpu/pmu_fbq.rs` (`classify_pmu_fan_load_reply`, comment `stock divergence SD-28`).
- **Status**: Open.

### SD-29 — Session-bound `FAN_LOAD` enforcement and refusal of raw public `FAN_LOAD` dispatch

- **Stock**: 580.178.04 `nv-kernel.o_binary` (`_nv052461rm`, `_nv013281rm`, `_nv027073rm`, `_nv027074rm`, `_nv052443rm`, `_nv052433rm`). `_nv052461rm` dispatches caller-constructed synchronous RPC buffers without refusing `(RM_PMU_UNIT_FAN, RM_PMU_RPC_ID_FAN_LOAD)` or consulting fan ownership state; `_nv013281rm` calls `_nv052461rm` (`0x45d824`) with a `0x14`-byte `RM_PMU_UNIT_FAN` (`0x12`) `RM_PMU_RPC_ID_FAN_LOAD` (`0x01`) packet carrying a one-byte `bLoad` boolean at `+0x10` per GPU without a transport instance ID, monotonic generation rollover gate, or summary-level topology invalidation.
- **nvdriver**: All public `Transport::execute*` routes refuse any `RM_PMU_UNIT_FAN` / `RM_PMU_RPC_ID_FAN_LOAD` (`0x12`/`0x01`) payload (`Err(NOT_SUPPORTED)` after failed-transport and minimum-length checks, clearing `last_execute_published` with zero I/O or buffer mutation). `FAN_LOAD` can be issued only through a `Gv100CoolingSession` bound to a live `(transport_id, PmuFanIdentity)` record kept private to `pmu_fbq`, which atomically validates binding and records `PmuFanOwnership` transitions before returning. `Gv100CoolingSession::new` commits the identity immediately; replacing a bound identity on reused `Transport` storage requires a `Transport::shut_down()` boundary (before `Transport::receive_init()` reactivates the queue) and a strictly higher `generation`; `receive_init()` consumes rollover permission and downgrades any `Loaded` state to `LoadUncertain` before `ready = true`; any change in the represented `VbiosFanTableSummary` invalidates `Loaded` to `LoadUncertain`.
- **Why**: Closes untracked raw `FAN_LOAD` bypasses in both load and unload directions, prevents stale or conflicting providers from erasing newer ownership or clearing teardown debt on a live queue, and prevents stale `FAN_LOAD` acknowledgements from surviving PMU reinitialization or same-class fan cooler/policy retargeting.
- **Stock's likely reason**: Guess: stock relies on monolithic RM internal module boundaries so only `OBJFAN` (`_nv027073rm`/`_nv027074rm`) calls `_nv013281rm` over `_nv052461rm`, rather than enforcing ownership accounting at the shared FBQ transport boundary.
- **Suspect it when**: A caller passing raw `(0x12, 0x01)` bytes to `Transport::execute*` receives `Err(NOT_SUPPORTED)`, `Gv100CoolingSession::new` returns `None` for a conflicting or stale generation without a prior `shut_down()`, or cooling confirmation drops after `receive_init()` or a VBIOS fan summary update.
- **Code**: `src/nvidia/src/gpu/pmu_fbq.rs` (`execute_with_scratch_gated`, `bind_fan_session`, `execute_bound_fan_load`, `receive_init`), `src/nvidia/src/gpu/fan_cooler.rs` (`Gv100CoolingSession`, comment `stock divergence SD-29`).
- **Status**: Open.

### SD-30 — Fail-closed `PmuFanOwnership` state machine with `LoadUncertain` and topology invalidation

- **Stock**: 580.178.04 `nv-kernel.o_binary` (`_nv013281rm`, `_nv027073rm`, `_nv027074rm`, `_nv013279rm`, `_nv013280rm`, `_nv053003rm`, `_nv053004rm`). `FAN_LOAD` sends a `0x14`-byte RPC carrying a one-byte per-GPU `bLoad` boolean at `+0x10`, while dependency counters and setup state (`Fan+0x139`) are separate host bookkeeping with no ACK/uncertainty ownership record; outer `_nv013279rm` clears the unload return status after teardown (`0x45e4f0`) while `_nv027074rm` inspects the direct `FAN_LOAD` status (`0x45dcc3`), and no stock ACK reuse across fan topology changes is established.
- **nvdriver**: Models PMU fan ownership as a pure fail-closed `PmuFanOwnership` value state machine (`NotLoaded`, `Loaded`, `LoadUncertain`) where `Rejected` preserves prior state, any `Uncertain` outcome (including an ambiguous fresh unload from `NotLoaded`) enters held `LoadUncertain`, and `on_topology_change(true)` downgrades `Loaded` to `LoadUncertain` while keeping `is_held()` invariant. From `LoadUncertain`, a fresh acknowledged `FAN_LOAD(true)` (`AckOk`) restores `Loaded` (still held), while only an acknowledged `FAN_LOAD(false)` (`AckOk`) clears the held obligation back to `NotLoaded`.
- **Why**: Prevents an ambiguous load/unload or stale topology acknowledgement from silently releasing PMU fan ownership, permitting conflicting direct BAR0 fan overrides, or certifying autonomous cooling before confirmed release or fresh confirmation.
- **Stock's likely reason**: Guess: stock coordinates fan load/unload through internal `OBJFAN` dependency-callback lifecycles on a single monolithic RM instance, relying on PMU shutdown or manager rebuild to reset bookkeeping rather than tracking uncertain replies across decoupled callers.
- **Suspect it when**: Fan ownership stays held (`LoadUncertain`) after an ambiguous unload from `NotLoaded` or a VBIOS fan topology change — requiring an acknowledged `FAN_LOAD(false)` to release the held obligation (or a fresh acknowledged `FAN_LOAD(true)` to restore `Loaded`) — or refuses to treat a rejected/uncertain reply as cleared ownership.
- **Code**: `src/nvidia/src/gpu/fan_cooler/ownership.rs` (`PmuFanOwnership::transition`, `PmuFanOwnership::on_topology_change`, comment `stock divergence SD-30`).
- **Status**: Open.

---

## RM first open

### SD-32 — GP104 Laboratory control client with the firmware display still active

In 580.178.04, `nv.c` installs the interrupt handler and calls `rm_init_adapter`
on the first hardware open. Adapter initialization must succeed for that open
to succeed. The control queries for probed IDs, attached IDs and GPU ID info
have separate handlers (`_nv031430rm`, `_nv031389rm` and `_nv031410rm`).

The optional `gp104_rm_attach_check=1` profile binds one Max-Q PCI device,
keeps simpledrm, and checks BOOT0, BOOT42 and the capacity register on the
exclusive BAR0 lease before admitting a user RM open. It excludes runtime
engines, display takeover, interrupts, diagnostic opens and the general
engine register survey. It does not establish a video heap or a FIFO grant.
This lets the Laboratory check the lifetime of a control client without
reprogramming the display or using memory of unknown ownership.

An `RM_PCI_ATTACH=PASS` result with unavailable compute is expected here.
The client checks the replacement's device-use bit through allocation and
release. This is a local lifetime check, not an assertion of stock parity.
See `kernel-open/nvidia/pci_driver.c`, `kernel-open/nvidia/rmapi_node.c` and
`tools/gp104/rm_attach.py`. This divergence stays open until a full first
open can retain the allocator and graphics resources through last close.

### SD-33 — GP104 control engine under an independent hardware owner

The 580.178.04 PCI probe in `nv-pci.c` enables bus mastering.
In `nv.c` the adapter starts after interrupt setup. The original memory
manager constructs its region table before placing the heaps
(`_nv043995rm`, `_nv043988rm`, `_nv044084rm`, `_nv044071rm`).
`_nv040427rm` propagates a failed USERD allocation before publication
and `_nv040400rm` unwinds partial runlist allocations. This sequence
lets the original driver serve normal hardware clients under its own
allocator, scheduler and firmware lifecycle.

Our one-shot Max-Q control profile requires separate opt-in for the
display handoff, the engine and the exact device. Only an in-kernel
allocator can issue a pinned offer. The probe checks the physical
descriptors, all six reservation classes, eight grants, absence of prior
clients, display exclusions and firmware owner before evicting simpledrm.
Linux console removal leaves the firmware scanout exclusions in force.
The powered RM worker drains PCI mastering and parks seven empty lists.
It retains the narrowed table, the secure claim and the private USERD
mapping through stop. Publication requires verified WPR, current FECS
discovery and a match of the actual engine allocations. Only the control
client is allowed. UVM, KMS, client video allocations and DMA submissions
remain unavailable. A single GPU open consumes this attempt. Final file
release joins the worker outside the node mutex, as does a failed RM open
after a successful engine start. The log records the stop result because
the last `fput` can occur after `close` returns. Loss of continuity
prevents reuse.

For the GX501 transfer profile the lender supplies a pinned allocation
and its records. The recipient owns the signed firmware lifecycle. Stock
builds the descriptor before splitting it for reservations. In particular
`_nv043988rm` reports capacity and properties, and `_nv044000rm` finds
one containing entry. Neither operation transfers a previous owner's
resources. Before removing the console we compare the free descriptor
with the posted board, require inactive protections and check the raw
FwSec and protection words. Under the powered PCI lock we compare the
entire cycle including selector positions and permissions before parking.
An interrupted indexed read can advance a selector even before handoff.
An unverified cycle keeps the lender in quarantine with no offer replay.

The only accepted transfer for this profile covers 13 MiB ending at
`GP104_STAGE_BASE`. Its upper 8 MiB retain the SD-34 boot geometry.
The extra 5 MiB cover the resident GR and CE placement measured in the
host model. One claim and one generation exclude the entire allocation
through retirement. ACR, BAR1, runlists, MAIN and the control engine
remain bounded by the original boot floor. A FECS size that pushes
MAIN below that floor fails before engine publication. Passing a full
13 MiB binding directly to the initial firmware check still returns
`-ESTALE`. Neither mode enables bus mastering or user submissions.

In 580.178.04, `_nv044000rm` also calls `_nv044071rm` to rebuild the
performance-sorted free index. It reports assertion `0x61` if every
descriptor is reserved. Our private exclusion table can reach this
state intentionally. It must keep the last span reserved until verified
retirement, with no general allocations admitted. Run
`python3 tools/gp104/replay_grant.py` with the original object to
compare all ten fields after each insertion. The emulator records
the empty-index assertion separately and its diagnostic stub returns.

**Open.** The transfer profile still requires an external allocator.
Without an offer it returns `-EOPNOTSUPP` before display takeover.
SD-34 handles a separate initial boot. The diagnostic loan and an
already unloaded Golden Context cannot issue a transfer grant. See
`gp104_residency/runtime.rs`, `adapter_start.rs`, `rmapi_node.rs`,
`pci_driver.c` and `pci_adapter.c`.

### SD-34 — GP104 initial control allocator on the GX501 firmware display

Stock 580.178.04 builds a framebuffer descriptor from the LTC count
and the posted memory range (`_nv044754rm`, `_nv043988rm`). VGA handling
can move 128 KiB to the top of memory (`_nv044084rm`, `_nv060399rm`).
The WPR permissions and bounds come from separate indexed fields
(`_nv016745rm`). The stock mode-6 firmware protocol and the Linux
firmware PMU unload protocol have different completion conventions.

The initial path requires its own opt-in, the SD-33 target and display
constraints, and explicit consent to the signed NVDEC scrub. It only
accepts a firmware boot with matching locked VPR and WPR2, inactive
WPR1, posted 8 GiB, and the original primary VESA surface. Transport
faults and ambiguous endpoints prevent admission. Both VGA locations
stay excluded. The powered first-open task must keep the PCI and power
references, drain DMA, inspect 4096 channels and seven empty lists, and
verify the scrub and both protection cycles. The default reservation is
8 MiB immediately below staging. All other bytes stay excluded. The private
allocator never imports an earlier owner's clients or accepts a warm takeover.

The optional `gp104_rm_reserve_compute` parameter selects one cold 13 MiB
reservation before heap creation. Only the initial RM profile can request it.
The ordinary Laboratory profiles explicitly keep it off. This selection
does not attest the absence of a previous owner. The first owner still
requires a firmware-only boot with prior drivers excluded. It checks the
same signed scrub and PCI lifetime as the 8 MiB profile. There is no
fallback between sizes or to the SD-33 transfer path.

In 580.178.04, `_nv045505rm` records the FwSec extent in MiB from the
low 16 bits of 0x10e5f4 and low 20 bits of 0x10e5fc. The stock allocator
can split the original descriptor into several heaps. A private resident
layout needs a single region. The cold PCI survey thus excludes both
sides of the chosen range before handoff. The signed scrub provider
independently derives its floor from FwSec and the display, and its
ceiling from capacity minus staging and the VBIOS guard. Both require
a nonempty gap above FwSec. At a base of 0x1d3 MiB and size of 0x1e10
MiB this check rejects 13 MiB before display removal while 8 MiB fits.
The provider checks its own FIFO generation, then returns the actual
bounds. A mismatch with the pinned PCI survey stops startup in quarantine.

The extended profile emits 4c520601 and 4c520602 only after the seven
lists are parked and the matching reservation installed. These are the
start and exclusive end in 4 KiB pages (0x1fe200 and 0x1fef00). The
control engine still uses only the upper 8 MiB. The lower 5 MiB stay
unavailable to clients, with no new VRAM writes or DMA enablement.
The entire reservation remains held through verified teardown. These
markers alone do not attest successful retirement or CUDA coherence.
Physical qualification of this cold profile and independent confirmation
of firmware exclusions on the GX501 remain open.

The Laboratory mode `gp104-rm-reserve` requires its own local confirmation
after an isolated control and two visible keyboard signals. It selects the
parameter explicitly and checks it before and after the RM client. The
decoder requires both page numbers in order between the ACR placement
and step 3. It checks the signed scrub window, a stable FwSec interval
strictly below the claim, WPR and VPR, the separate client record and
the final retirement and worker stop. The scrub masks alone never attest
the final seven-list return. Only the complete sequence yields
`RM_RESERVATION_13MIO=PASS`. The normal `gp104-rm-runtime` mode still
requires the parameter off and rejects the extra pair.

Preallocated storage retains the reservation, firmware and SEC2 queues
through FECS discovery and RM shutdown. The production Linux image pair
requires the PMU unload reply `0x1d`, released WPR1 and verified retirement
before returning the lists. Only a verified unload for this generation
can update the expected disabled WPR1 pair from `1ffffe02 00000003` to
`00fffe02 00000003`. Both permission words, the other protections and
the cursor positions still have to match the parking snapshot exactly.
The private BAR1 check allows two ordered, read-matched USERD echoes on
the owning task. Direct writes remain disabled. A stock first open can
return success only after adapter initialization. Our worker completes
readiness under the PCI access lock after unmapping the checked window,
with the same live ticket and no suspend revocation. A failed echo or a
refused readiness callback prevents a successful open. The 4c52 notes
distinguish firmware, engine publication and verified retirement. They
are specific to this control path and are not CUDA completion signals.

Run gOstfP1b on the GX501 completed both publication (4c520005) and
withdrawal (4c520006). The worker then returned -116 and retained the
claim. A successful userspace close cannot attest final fput or hardware
retirement. The diagnostic only recognizes this partial result with
the complete ordered opening evidence and matching negative worker
and stop statuses. Verified retirement still requires 4c520007 and
a successful join.

On retirement failure after withdrawal, 4c520101 through 4c52010d
identify the operation and carry its original signed error. If a
scheduler comparison fails, preceding 4c5202xx and 4c5203xx pairs
give the expected and observed words in field order. The first twelve
fields are the engine sample. The next thirteen cover both selector
positions, both permission words, WPR1, WPR2, VPR and FwSec. A failed
engine sample comparison still stops before the protection walk.
No new register access, retry or exception to equality is implied.
The older run has no evidence identifying the failed operation.

On the GX501, run XfMMfQy8 reached the first parked-list check after
PMU unload (4c520107, -116). The twelve-word comparison found exactly
two differences. PMU CPUCTL changed from 0x20 to 0x10 and DMACTL from
0 to 1. This measurement occurred after the final reset. The old
module did not retain the terminal DMACTL read from that reset.

In 580.178.04 the reset path through `_nv052192rm` and `_nv028785rm`
checks DMACTL bits 2 and 1 for scrubbing. `_nv028552rm` tests CPUCTL
bit 4 for halt. Neither predicate establishes scheduler ownership.
For the GX501 Linux firmware transaction, the verified 0x1d unload
receipt now carries the complete final scrub and CPUCTL samples.
The same GPU and generation must attest unchanged words or the exact
coupled transition above. The scheduler commits WPR1 and both PMU
expectations together. It still compares all twelve words and both
protection cycles before drain, before list restoration and after it.
If the receipt is rejected, 4c520403 and 4c520404 record its CPUCTL
and DMACTL before the failure marker for step 6. No additional device
reads, register writes or retries are introduced by the PMU control check.

Run tfp4XxN4 passed that comparison and failed at the next check
(4c52020c/030c, step 7, -116). Only the WPR position differed, 0 to 2.
This does not identify which reader moved it. The module did not log
the first word of the indexed WPR check at unload. In 580.178.04,
`_nv016745rm` explicitly selects 2,3,0,1 then 4,5,0,1 and
`_nv016948rm` checks the low four echo bits. Neither proves which
position this firmware leaves for a subsequent passive reader.

The following is a local GX501 guard. Retain the first WPR word before
explicit selection, require its full value again at the selected index
and tie it to the same unload receipt. At the single pre-drain check,
require a matching passive entry word. Only 0x00fffe02 with inactive
WPR1 [0x00fffe02, 3], saved position 0, current position 2 and equality
of every other protection field can start a passive realignment. Check
the 14 reads through index 15 against the measured cycle, verify all
16 words from 0 and repeat the entire protection comparison at the
original positions. No selector write is added. Only then emit
4c520500/0501 with the entry word and restored position. Subsequent
checks on both sides of list restoration still require exact equality.
Different unload and parked entry words instead produce 4c520502/0503
and a step 7 refusal before alignment. These notes alone establish
neither successful teardown nor CUDA.

The firmware branch samples WPR after NVDEC HALT and again after PMC
restoration while all seven lists remain parked. At these two points
the first passive echo can lie outside the six fields selected by
`_nv016745rm`. Two identical 16-word cycles must agree. Reads then
consume the verified prefix up to the saved boot position and verify
one full turn from that position. No selector is written and only
indices 0 through 5 supply WPR data. VPR must keep its boot position.
Both samples must confirm release, including both permission masks.
An uncertain sample prevents list resumption. After the lists return,
the ordinary entry checks apply again. An uncertain transfer retains
the claim. There is no automatic switch between SD-33 and SD-34.

On the GP104 MemorySystem path in 580.178.04, the post-HALT check
in `_nv046026rm` consumes the lock flag returned by `_nv044833rm`
through slot +ca0. It does not compare the endpoints with their boot
values. The outer `_nv045171rm` return can hide the inner failure.
An x86 replay with simulated transport confirmed this for all eight
combinations of the two endpoint values and lock states seen on the
GX501. The original executable and local traces remain private.

SD-34 keeps the full boot span reserved even when the descriptor
changes. On run-2lLfhAj2 the initial descriptor was
`001d3000 01eff001 0000003a`. The HALT sample was
`00ff0000 00000001 0000002a`. Requiring the initial endpoints after
the scrub produced mask `180` and stopped the run before the PMC
recheck. This board policy permits either unchanged endpoints or that
specific joint invalidation from state `3a`. Every other protection check
still applies. The two complete post-scrub VPR triplets must match
while the lists are parked. A disagreement at this check is step 8.
Notes `4c470ed1` through `4c470ed6` report both observations on success.
The captures after list restoration and at return to the owner must
match them again. A repeated cleared pair after PMC has only been
tested in simulation. No free memory is inferred from inverted bounds.

On a rejected sample the diagnostic record preserves the first failing
check and its original error through NVDEC retirement. The final
quarantine status can hide several distinct failures. Notes
`4c470ec0` through `4c470ec2` identify the phase, check and error.
The following notes contain only completed reads of the two FwSec
range pairs and indexed WPR and VPR data. A release mismatch also
records the failed predicates in `4c470ed0`. These notes reuse the
sample and require no extra register accesses. On the initial path,
an unsuccessful scrub skips Falcon diagnostics after possible retirement.
All-ones placeholders for skipped fields convey no hardware state.

**Open.** This is a restricted first-owner policy. The assumptions about
firmware reservations, activation and teardown on the physical device
still require a hardware run. No compute channel, CUDA submission or DMA
coherence follows from control activation. See `gp104_residency/initial.rs`,
`gp104_boot_inventory.rs` and `gp104_fecs_lifecycle/retained.rs`.

## Memory and BAR1

### SD-31 — GV100 automatic internal VRAM reserve rounds to 2 MiB (`212 MiB + FB / 512`) instead of stock's exact per-heap split

- **Stock**: 580.178.04 `nv-kernel.o_binary` (`_nv043851rm`, `_nv043815rm`, `_nv043944rm`, `_nv043943rm`) [D] and Tesla V100-SXM2-32GB CUDA parity captures (`total_mem = 34,072,559,616` B, reserving `273.875 MiB` below 32 GiB) [O]. Stock computes the usable heap by subtracting dynamic instance/BAR/display reserves plus RM-internal fixed terms (`1 MiB`, `2 MiB`, `0x70000`, `120 MiB`) and a 4 KiB page-table array sized at `FB / 512` (`64 MiB` on 32 GiB, `32 MiB` on 16 GiB), plus optional `RMIncreaseRsvdMemorySizeMB`.
- **nvdriver**: When `v100_internal_vram_mb=0` (default), `default_gv100_internal_reserve_mb` reserves `212 MiB + FB / 512` rounded up to an even MiB and clamped to `192..=1024 MiB` (`276 MiB` on 32 GiB -> `total_mem = 34,070,331,392` B, `2.125 MiB` more reserved than stock; `244 MiB` on 16 GiB). Explicit non-zero `v100_internal_vram_mb` overrides the automatic reserve within `192..=1024 MiB` (even-MiB rounded).
- **Why**: Keeps the GV100 user heap ceiling 2 MiB-aligned for BAR1 2 MiB huge-page identity mapping while matching stock's `FB / 512` scaling within `~2 MiB` (eliminating `236 MiB` of the prior `512 MiB` fixed-reserve gap on 32 GiB V100s) without reproducing every sub-MiB dynamic RM-internal carve-out.
- **Stock's likely reason**: Guess: stock tracks each RM-internal allocation (BAR/instance/display/page-table heap splits) individually and exposes exact 64 KiB-granular heap bounds rather than reserving one 2 MiB-aligned top window.
- **Suspect it when**: `CU_DEVICE_ATTRIBUTE_TOTAL_MEMORY` or `nvidia-smi` `memory.reserved` on a GV100 differs from stock 580.178.04 by `~2.125 MiB` on 32 GiB (`34,070,331,392` vs `34,072,559,616` B) or `~2 MiB` on 16 GiB, or when a heavy context-count workload exhausts the top internal allocator window (recoverable via `v100_internal_vram_mb=512`).
- **Code**: `src/nvidia/src/mmu/vram.rs` (`GV100_INTERNAL_RESERVE_MB_BASE`, `GV100_INTERNAL_RESERVE_MB_DEFAULT`, `default_gv100_internal_reserve_mb`, `gv100_vram_window_with_reserve`, comment `stock divergence SD-31`).
- **Status**: Open.

## DisplayPort link training

### SD-19: SET_MANUAL_DISPLAYPORT is not sent when a DP connector is probed
- **Stock:** `EvoMainLink`'s constructor (`dp_evoadapter.cpp:159-165`, 620.73.04) sends
  `NV0073_CTRL_CMD_DP_SET_MANUAL_DISPLAYPORT` (0x00731365, subdevice only) once per link so RM hands off the
  DisplayPort hardware.
- **nvdriver:** does not send it at probe unless `dp_manual_at_init=1` (default 0). The DSC path still sends it
  when a mode actually needs manual watermarks. Virtual fallback connectors are not probed as sinks.
- **Why:** the control latches manual DP for the whole GPU and disables RM's automatic UHBR/watermark path.
  Shipping it on by default would change every SST mode, not only the 4K120 failure under investigation.
- **Stock's likely reason:** DPLib owns link training from the moment the link object exists.
- **Suspect it when:** a mode that stock trains with manual watermarks is left on RM auto-watermarks; dmesg has
  no `DP_SET_MANUAL_DISPLAYPORT` at probe. Set `dp_manual_at_init=1` to send it at probe as stock does. It is still
  skipped, with the warning `skip SET_MANUAL_DISPLAYPORT at probe`, while any head is active or has detach or
  disable cleanup pending, so load the module with that setting rather than changing it on a running desktop.
- **Code:** `kernel-open/nvidia-modeset/nvidia_rs_modeset.c` (`kms_query_connectors`, `dp_manual_at_init`).
- **Status:** open.

### SD-20: DP_NOTIFY_LT does not bracket training
- **Stock:** 620 `EvoMainLink::train` (`dp_evoadapter.cpp` ~1446 and ~1676) sends
  `NV0073_CTRL_CMD_DP_NOTIFY_LT` (0x0073138f, 12 bytes: subdevice, displayId, `bLTInProgress` at offset 8).
  TRUE goes out before training when `link.lanes != 0`; FALSE goes out afterwards only if TRUE succeeded.
  The control is not in the 580 tree.
- **nvdriver:** sends the bracket only when `dp_notify_lt=1` (default 0) and the GMC ABI is selected
  (`NV_RS_KMS_ABI_FLAG_GMC`). A failing FALSE send is logged and does not fail the mode.
- **Why:** 580 RM does not implement the control, and whether 620's bracket changes the AUX 0x25 window is the
  live question. Default off keeps the current train sequence.
- **Stock's likely reason:** RM wants to know link training is in progress so it can hold off other DP work.
- **Suspect it when:** 620 link training behaves differently from stock around HPD or FEC and dmesg shows no
  `DP_NOTIFY_LT`. Set `dp_notify_lt=1` on a 620 GSP to match stock.
- **Code:** `kernel-open/nvidia-modeset/nvidia_rs_modeset.c` (`kms_dp_ctrl_train`, `kms_dp_notify_lt_send`).
- **Status:** open.

### SD-21: a refused DP_CTRL retries once with FALLBACK_CONFIG, at the same rate
- **Stock:** `EvoMainLink::train` (`dp_evoadapter.cpp` ~1514-1659) clears `FALLBACK_CONFIG` before each
  `DP_CTRL`, sleeps `retryTimeMs`, and stops that inner loop after success or 3 tries or `retryTimeMs == 0`.
  The outer loop then sets `FALLBACK_CONFIG` and walks `lowerConfig` / `CR_DONE_LANE`, clearing the bit again
  before the next `DP_CTRL`.
- **nvdriver:** same inner loop (up to 3 calls, sleep `retryTimeMs` only while it is non-zero). After that,
  one `DP_CTRL` with `FALLBACK_CONFIG` (bit 14) at the same bw and lanes. No `lowerConfig` walk. With
  `TRAIN_PHY_REPEATER` set, this whole sequence runs once per target, from the last of N repeaters down to the
  sink, so one training makes up to 4 * (N + 1) `DP_CTRL` calls; the first target that still fails ends it.
  Downspread bits are set when a successful `GET_CAPS` says the GPU has no downspread. `TRAIN_PHY_REPEATER` is set
  when `bIsTrainPhyRepeater` is set, both repeater counts are valid and the DPCD count equals the DFP count,
  including 0 == 0. A failed `DFP_GET_INFO` leaves the DFP count invalid and the bit clear; a failed LTTPR read
  counts as a valid DPCD count of 0, as in stock.
- **Why:** the rate ladder is a second policy on top of the retry the 0x25 window needs. Keeping the existing
  same-rate fallback preserves the host tests and the previous DSC rollback behaviour.
- **Stock's likely reason:** a sink that fails clock recovery at the requested rate can still train at a lower one.
- **Suspect it when:** stock trains a lower rate after `DP_CTRL` fails and nvdriver either succeeds at the
  original rate via bit 14 or gives up. dmesg: `DP_CTRL bw=0x.. lanes=.. refused ... retrying with fallback`.
- **Code:** `kernel-open/nvidia-modeset/nvidia_rs_modeset.c` (`kms_dp_ctrl_train`, `kms_dp_ornament_cmd`).
- **Status:** open.

### SD-22: a failed sink-cap read installs fake DPCD immediately
- **Stock:** `DPCDHALImpl::notifyHPD(true)` (`dp_configcaps.cpp:1150-1169`, 620.73.04) calls
  `parseAndReadCaps` and, while `dpcdOffline`, tries again up to 3 times. `notifyHPD(false)` reads `NV_DPCD_REV`
  (16 AUX retries) and calls `populateFakeDpcd` only when that read fails.
- **nvdriver:** probe and hotplug try the cap read once. A failed read of DPCD `0x000e` or of the 16-byte receiver
  capability block stores fake DPCD (revision 1.1, HBR3 x4, the `populateFakeDpcd` ceiling) and drops the previous
  slot. A failed DSC, FEC, UHBR or LTTPR read keeps the real rate and lanes; without the DSC and FEC bytes the sink
  counts as having no DSC. A disconnected DP display is stored as fake without an AUX read. Validation and training
  use these stored capabilities and do not read them again. Other AUX traffic remains: DPCD `0x600` (sink power)
  in the switch away from the firmware's SST mode, and the DSC and FEC enables.
- **Why:** the live failure is an AUX read that already succeeded at probe and then returns 0x25 during
  atomic_check. Re-reading there is what admitted the GPU maximum. A second or third read on the hotplug path
  can be added if the single attempt proves too eager.
- **Stock's likely reason:** some eDP and LG panels answer AUX only after HPD has settled.
- **Suspect it when:** a sink that stock trains at its real rate is trained at the fake HBR3 ceiling (or
  rejected) after one AUX failure at probe or hotplug. The caps line ends in `fake`. If a mode that
  needs DSC is rejected and the caps line says `live`, the DSC or FEC read may have failed.
- **Code:** `kernel-open/nvidia-modeset/nvidia_rs_modeset.c` (`kms_dp_refresh_sink_caps_gsp`).
- **Status:** open.

## Pre-GSP system memory

### SD-70 — L2 eviction at release and before an external UVM mapping

- **Stock** [D] 580.178.04 uses a common timeout in `_nv041575rm` for the two L2 operations after the
  system barrier. `_memdescFreeInternal` releases ordinary cached system pages even on failure.
  `_nv046777rm` checks `_nv041642rm` before installing cached external system PTEs.
- **nvdriver** Each of the three registers gets up to 10,000 reads. The first failure is retained.
  An explicit pre-GSP eviction fails without its active engine. An external map aborts before installing
  PTEs. The ordinary RM destructor still releases its pages. This rule does not retire in-flight DMA pins.
- **Why** This reuses the bounded bus poll while requiring a register lease for every access.
- **Stock's likely reason** A time limit is independent of poll rate.
- **Suspect it when** `sysmem: GPU L2 eviction failed` or `l2-evict` appears in the logs.
- **Code** `rmapi_engine.rs` (`uflush_checked_pci`, `evict_sysmem_from_l2`), `memory.rs` (`release`),
  `rmapi_node.rs`, `uvm_node.rs`.
- **Status** Open.

### SD-247 — Scope of FB_FLUSH_GPU_CACHE

- **Stock** [D] `_nv057649rm` dispatches to `_nv041590rm` with operation flags at byte 4016.
  It distinguishes whole-cache and addressed operations and can issue a separate FB flush.
- **nvdriver** Maxwell, Pascal and Volta use the full system-memory sequence of SD-70 for a system
  writeback, invalidation or FB flush. This includes addressed requests. Video and peer operations alone
  retain the previous empty response. A success for either one cannot establish VRAM visibility.
- **Why** Only the system-memory sequence is qualified here.
- **Stock's likely reason** Targeted operations can avoid unrelated traffic.
- **Suspect it when** frequent flushes take longer or peer data is stale.
- **Code** `ctrl_ext7.rs` (`flush_gpu_cache_evicts_sysmem`) and `gpu.rs` (`CMD_SUBDEV_130E`).
- **Status** Open.
