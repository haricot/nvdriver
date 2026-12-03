# NV-I3.0 — Pascal firmware & engine initialization audit

Reviewed fork 3f717aac147a5f6e34df6a2e1bcb724db6776c89; upstream faf69d527585e6e98b866774df315481265a6566.
Owner reported 108 cumulative integration tests PASS. Audit only.

## Findings

- adapter_start.rs:1624–1704 selects the ACR plan, logs Falcon base,
  queries WPR (discards result), resets PMU PRI, enables replayable-fault
  interrupt and requests FECS size. No firmware authentication, secure
  bootstrap, memory-owner admission or GR/FIFO initialization occurs
  in this body. First-open dispatch at 1710–1785 returns to this path
  before cold IRQ/device_software preparation of the GV100 path.
  Firmware state inherited from prior boot is unknown.
- kernel/firmware_pack.rs requests nvidia-rs/580.178.04/gv100.fw;
  tools/extract_gv100_firmware.py selects GV100 descriptors. The core
  Pack validates layout, not recorded SHA-256. Signature placement
  is not authentication. Need exact binary build identity, selected
  chip/role descriptors, verified hashes, explicit provenance, no
  chip/version fallback. Preserve signed bytes and hardware checks.
  Do not redistribute proprietary payloads.
- gpu_arch.rs uses LegacyHal::gv100 even in keyed cache construction.
  pf_construct supports recovered GV100 legacy PF profile. Do not
  transplant device_software preparation unchanged.
- Existing native ACR/PMU/GR/FIFO providers are documented for GV100.
  ACR load/unload, LSFM transport, PMU INIT, Falcon start, netlist
  replay and golden context are references, not validated GP10x paths.
- Pascal MMU and legacy FIFO encoders have original-instruction oracle
  coverage. Live runlist_group/channel convert to 8-byte entries but
  runlist_submit flips the buffer even on timeout; bounds/retirement
  remain open.
- tools/oracle_maxwell_pascal.py run_checks has nine checks: MMU v1/v2,
  TLB/fault interrupt, selected ACR/PMU reset and FIFO/CCSR primitives.
  check_acr_hal_and_pmu_reset checks PMU dispatch/reset, not full secure
  ACR load or FECS/GPCCS boot. No binary oracle executed in this audit.
- NV-I2 components remain offline/unwired; capacity/reservation closure,
  native CE, shared admission and owner continuity remain open.

## Independent Nouveau v6.18 architecture reference

https://github.com/torvalds/linux/blob/v6.18/drivers/gpu/drm/nouveau/nvkm/engine/device/base.c#L2110

| Chip | ACR | SEC2 | GR |
|---|---|---|---|
| GP102 | gp102 | gp102 | gp102 |
| GP104 | gp102 | gp102 | gp104 |
| GP106 | gp102 | gp102 | gp104 |
| GP107 | gp102 | gp102 | gp107 |
| GP108 | gp108 | gp108 | gp108 |

All five select gp102 framebuffer/PMU/CE and gp100 FIFO/MMU constructors.
Constructor sharing is NOT signed firmware interchangeability. GP100
itself remains outside GP10x admission. GP108 has distinct ACR/SEC2
constructors. Nouveau declares per-chip ACR load/unload and GR FECS/GPCCS
bootloader, instruction/data/signature, sw_ctx, sw_nonctx, sw_bundle_init,
sw_method_init files. GP106 uses gp104 GR constructor with its own
firmware declarations. These roles are not a proprietary descriptor map.
Do not mix firmware ABIs.

References (v6.18):
- https://github.com/torvalds/linux/blob/v6.18/drivers/gpu/drm/nouveau/nvkm/subdev/acr/gp102.c
- https://github.com/torvalds/linux/blob/v6.18/drivers/gpu/drm/nouveau/nvkm/subdev/acr/gp108.c
- https://github.com/torvalds/linux/blob/v6.18/drivers/gpu/drm/nouveau/nvkm/engine/gr/gp104.c
- https://github.com/torvalds/linux/blob/v6.18/drivers/gpu/drm/nouveau/nvkm/engine/gr/gp108.c
- https://github.com/torvalds/linux/blob/v6.18/drivers/gpu/drm/nouveau/nvkm/engine/gr/gf100.c#L1751
  External firmware load or secure bootstrap, Falcon startup and ready,
  then main/ZCULL/PM sizes. Independent protocol reference only.

## Proposed dependency gates

| Gate | Deliverable |
|---|---|
| NV-I3.0A | Exact-chip firmware descriptor provenance: GP104 first, then GP102/106/107, distinct GP108; exact 580.178.04 binary, no GV100 fallback |
| NV-I3.0B | CPU owner/HAL & memory bootstrap: PCI/chip binding, PF owner, complete protection inventory, memory readiness and continuity |
| NV-I3.0C | Native ACR/SEC2 and PMU dependencies: authenticated load/unload, actual order, bounded failures and retirement |
| NV-I3.0D | FIFO/PBDMA and MMU native preparation: topology, runlist bounds, RAMFC/PTE ABI, IRQ and timeout recovery |
| NV-I3.0E | FECS/GPCCS + GR context: firmware, netlists, ZCULL/PM sizes, golden context and completion |
| NV-I3.1 | Native Pascal CE execution/retirement: channel, barriers, semaphore, faults and retirement |
| NV-I3.2 | Native activation/consumer publication: common gate, real rollback, BAR1/UVM pins, ledger and quarantine |

These are dependency gates, not exact hardware execution order. Memory,
ACR, PMU and FIFO ordering requires independent qualification before
side effects. Keep existing hardware path unchanged until safety/ABI gates.

## Reproducible inventory

tools/nvi3_pascal_firmware_inventory.json binds 25 reviewed files to Git
blob IDs and a text anchor. GV100_ONLY describes the reviewed provider
or profile, not every internal primitive. REUSE_CANDIDATE is a candidate,
not qualification. PARTIAL, UNWIRED, OFFLINE do not imply readiness.
This is scoped, not an exhaustive call graph or firmware manifest.
Any changed/missing reviewed blob requires review. Reads committed Git
objects, not dirty worktree or hardware. PASS means snapshot unchanged
and baseline ancestor, not runtime closure.

```sh
python3 tools/nvi3_pascal_firmware_audit.py --self-test
python3 tools/nvi3_pascal_firmware_audit.py --source-root "$PWD" --json-out target/nvi3-0/inventory.json
```

No new Rust tests. Previous 108 remain applicable. No module compilation,
loading, clock changes or upstream submission.

## NV-I3.0B — First memory-bootstrap integration increment

Resume the original dependency gates; do not rebuild the NV-I2 capacity,
reservation, geometry, FECS or transactional activation models.
NV-I3.0A completed scoped GP104 offline provenance and policy qualification;
runtime identity, complete catalog qualification, and authentication remain open.

The existing ReservationProvider now exposes a capacity-only observation
through LockedGpuRegisters and the persistent Probe. Full capture uses
the same read_capacity implementation and retains its previous 13-operation
sequence. Pending selector recovery refuses either observation before IO.
Existing owner-derived chip selection and capacity decoding are reused.
There is no new runtime caller, no new register address or value, no
allocation, and no authority to use the returned capacity as a memory map.

Three new host tests in gp10x_native_reservation_probe cover exact one-read
capacity observation for five chips, matching full capture, unsupported
chip/transport/invalid-word handling, and refusal during persistent recovery.
Run with the existing capacity tests and compile the existing kernel adapter.
Neither test establishes hardware readiness.

Next: recover the original GP104 normal-PCI CPU construction and HAL
binding evidence. Architecture::prepare_image and PF Profile/construct
currently accept GV100 only. Reuse the native lifetime and manager
ownership scaffolding, not GV100-specific object images or callbacks.
A capacity-only observation cannot resolve WPR/VPR extent, memory training,
exclusive ownership, or retirement. Keep the existing runtime path unwired
until these dependencies are established; no hardware experiment authorized.

### NV-I3.0B.2 — CPU constructor integration, first increment

The original 580.178.04 CPU-only Unicorn probe completed for GV100 and
GP104 using synthetic root-form/normal-PF factors. At logical base
0x24030000 the 152-byte GpuArch images differ only at words 0x48
(HAL 0x23 vs 0x1f) and 0x88 (architecture/implementation).
The original GP104 image SHA-256 is
cb8b7a6299d5855afb8082a6b74df4a137e6e8c78b60700423f16f664860b239;
the four selected callback labels are unchanged. Reconstructing the
image from the existing GV100 fixture and these two observed words
reproduces that digest.

Reuse Architecture::prepare_image for the exact GP104 key
(0x13, 4, 0, 0). Its existing emission and method-value implementations
remain shared. Do not widen the supported kernel GpuArchOwner: it still
embeds LegacyHal::gv100, and must refuse GP104 before allocation.

PF prefix observations: GV100 381 stores, GP104 376; both have 291
binding stores. Identical counts are not proof of identical values.
The observed six constructor scenarios per chip have matching status
and allocation counts/extent, but different GPU image hashes.
Complete ordered prefix traces are needed before porting PF metadata.
Do not enable PF selection, instantiate a GV100 HAL for GP104, or wire
this CPU image into active runtime. No MMIO or firmware changes.

#### GP104 CPU PF metadata integration

The two complete constructor-observation reports (GV100/GP104) have
identical root, prefix and base executed-function inventories. Both
ordered trace SHA-256 digests and both root image digests were recomputed.
The 291 binding rows contain 249 identical positions, 36 changed
constants (including HAL index) and three adjacent-row permutations.
Retain the original generated GV100 table unchanged; GP104 reuses its
binding sequence with exact substitutions/permutations and an independent
85-store field suffix. The existing base constructor/allocation logic was
independently reconstructed with both prefixes and matched all 12
observed GPU image digests and 12 scratch digests.

New Rust tests check compact independently derived FNV vectors for both
ordered traces, both architectures' six allocation scenarios, and refusal
before effects for unsupported profiles/overflow. These are CPU image
tests, not physical-device selection or authentication. GP104 construction
accepts only explicit PF3 factors (0x13,4,0,0), display IP zero.
Profile::from_normal_pci and the kernel GpuArchOwner remain GV100-only.
No runtime routing, firmware, MMIO or HAL-owner change in this increment.

#### NV-I3.0B.2c — Selected GP104 OBJHAL CPU metadata

The fixed-reference registration report found _nv054023rm loading
index 0x1f and .rodata+0x1ddd0, then tail-jumping to _nv053989rm.
The resulting GP104 setup descriptor is 0x0113b430, versus GV100
0x0113b3f0. The original registration routine stores the descriptor
at OBJHAL+0x48. Both setup callback pairs copy identical tables:
205 words at 0x01137f20 (SHA-256 of LE64 words
a7ac7735968ad48913864d758077a729205ef7ee02a5c0f892dcf523ae6314ca)
and 67 at 0x0113afe0 (6fdf1f36e32e55bd265f9a262c266f9e47f650ee254603ade84e9ce3379e9659).
GP104 callbacks are 0x06176580 and 0x061769a0.

Reuse LegacyHal root construction and the existing primary interface
table; expose one common secondary table. Parameterize bind_boot's
one available factory slot by the selected HAL, preserving the
original store sequence and refusal on missing matches. Host tests
compare the derived root image, tables, relocations and synthetic
selected-slot binding. These are static/derived CPU evidence, not
an original GP104 OBJHAL execution oracle or hardware qualification.
The generated legacy_hal_data.rs is unchanged. Kernel GpuArchOwner
and normal-PCI PF selection remain GV100-only until the next increment.
No change to hardware access, firmware, or runtime activation.

#### NV-I3.0B.2d — CPU owner composition

Reuse the actual kernel ArchitectureRegistry and GpuArchOwner for the
two exact recovered keys. Pair the prepared architecture image with
the matching LegacyHal before allocating the immutable Inner. No change
to the cache reference protocol, PF constructor, cleanup ordering or
hardware-facing algorithms. The existing PfSoftware in-place constructor
retains that owner and checks all four factors and logical identity.
Mismatch retains partial allocations for cleanup, not a ready object.

Extend the existing host PF ownership fixture: coexistence of GV100
and GP104 in the same cache, exact selected descriptor, retained reference
after cache close, allocation failure, in-place PF construction and
selected BOOT/HAL binding, mismatch and cleanup. No register aperture
attachment or MMIO. Run tools/test_pf_software.sh and existing manager,
device-software and architecture-codegen tests.

Profile::from_normal_pci and device_software::select_profile are unchanged.
The latter is also called by admit_cold_irq; widening it would affect
hardware admission, not merely CPU construction. GP104 live PCI selection,
device graph publication, cold IRQ, memory protection and authentication
remain unqualified. This increment is explicit CPU-only owner composition,
not a native hardware bring-up or a replacement for the REA-first gate.

### NV-I3.0B.3a — Shared original WPR region decoder

The GP104 fixed-reference selector report confirms OBJACR+148
_nv016916rm and +150 _nv016745rm, identical to the existing GV100
bindings. The former returns 2. The latter uses bits 31:4, shifts
by 12, adds 0x1ffff to the inclusive last bound when ordered, and
reads the two access nibbles. This differs from the earlier
Nouveau-based GP10x WPR1 mask 0xffffff00. Reuse the original decoder
and data-read order in acr_wpr_region, without changing its existing
status precheck/diagnostic ordering. Do not mix the two conventions.

The existing persistent Probe now offers an explicit GP104 diagnostic
method, with one capacity read, one saved selector read, two sets of
four selected reads and verified restoration (20 modeled operations).
Its error handling and pending selector state are shared with the
existing capture path. The result is original-format inclusive bounds
and attributes, not a reservation inventory. Reversed bounds are not
evidence of absence. No changes to the earlier capture or planner,
no new register IO call site in the kernel, no runtime admission.
The original _nv031156rm precheck and physical continuity remain
unqualified; no successful original precondition is synthesized.

The VPR literal scan found _nv046005rm and _nv045156rm. The supplied
windows are partial. Recover complete bodies and selected caller
context before translating VPR extent or changing selector semantics.
The +1 MiB arithmetic in _nv046005rm is an observed instruction,
not an established complete VPR inventory. No assumption of empty VPR.

### NV-I3.0B.3b — Native VPR evidence (static bodies, partial closure)

Local validation at 345d9d5: acr_wpr_region 2 passed / 1 ignored
(original oracle); gp10x_native_reservation_probe 17 passed;
make -C src/nvidia all exit 0 (five PMU dead-code warnings).
The original object SHA-256 reported for the three complete extracted
bodies is 5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b.

_nv046005rm (0x48d200) calls _nv053912rm once with index argument
zero at 0x100cd0 and _nv053907rm four times without intervening
explicit selection in this body. For returned u32 words a,b,c,d:
base = u64(a >> 4) << 12; upper = (u64(b >> 4) << 12) + 0x100000;
size = upper - base (original machine arithmetic, not checked admission);
flag = (c >> 4) & 1;
opaque = u64(c >> 5) | (u64(d >> 4) << 27).
The original compares base, size and flag against an existing
descriptor, compares opaque against saved state, and has descriptor
creation/update/release-like branches. The zero-mode early return,
zero-size branch and flag-clear branch are not evidence of an empty
physical reservation. Preserve raw evidence; do not infer authorization
from a status or an absent descriptor.

_nv045156rm (0x48d960) explicitly selects a requested index and
compares raw & 3 to the full requested index, retrying on mismatch.
For index 0/1 it returns raw >> 4, for 2/3 raw & 0xfffffff0.
It does not establish an unconditional hardware access path.
The existing Probe uses a common low-nibble selector mask; do not
change it globally or use the existing VPR capture as proof of extent.
The explicit indexed reader does not establish why four consecutive
reads in the other body produce distinct words.

_nv031156rm (0x5ddf00) is a GPU-object access precondition, not a
constant success stub. Early rejection reads object bytes/word at
0x917/0x918/0x926 (status 0x10), or tests 0x915 (status 0xf);
the later 0x918 test is dominated by the earlier word test in the
static path. It calls a function pointer at GPU+0x2c8, forwards its
nonzero status, and otherwise tests _nv030927rm, GPU+0x69e4,
_nv030949rm on the value-3 branch, and further object flags.
The residual rejection is status 0x11. Optional output stores differ
between local rejection and callback failure; successful paths leave
it untouched. Do not assign semantics to unclassified GPU offsets or
substitute success for the original precondition.

Next evidence: selected GP104 caller/HAL binding and register-access
wrapper context for _nv046005rm/_nv045156rm, plus ownership and
selected callback provenance for _nv031156rm. Direct relocation
references are candidates, not an exhaustive indirect call graph.
No new IO path, no protection-state modification, no memory admission,
no PCI/runtime activation. B.3b remains partial until those gates close.

#### NV-I3.0B.3b.2 — Caller and register wrapper discovery

The hash-pinned local report completed with four helper bodies and
13 named allocated-section relocation references: 12 PC32 references
to _nv031156rm (including _nv016745rm and _nv016746rm), none to
_nv045156rm, and one R_X86_64_32S reference to _nv046005rm.
The last reference at 0xbb9dfb belongs to _nv005939rm and installs
a function pointer at object+0xea0, not a direct call. A nearby
comparison of ecx with 0x1f branches to 0xbbba7a, outside the
extracted window. Neither the meaning of that comparison in the
complete constructor nor the final GP104 slot value is established
by the window alone. Zero named references do not exclude section
relocations, alias symbols or indirect callers.

_nv053907rm dispatches via a conditional object chain and vtable
+0x28, or tail-jumps via PC32 .text+0x5decdc (effective target
0x5dece0 for the observed rel32 instruction). Null input returns
0x3d. No explicit VPR index increment occurs in this wrapper.
_nv053912rm handles GPU-object selection/iteration and invokes
_nv053913rm. The selected downstream read/write paths remain
unresolved; four consecutive reads are not evidence of physical
auto-increment in isolation.

_nv030927rm is exactly the predicate
(gpu_u32_at_0x908 & 0x00ffff00) == 0.
_nv030949rm extracts the low two bytes and upper dword of the
qword at GPU+0xd70 and tests the pointer result of _nv049766rm.
No semantic classification of these fields or GP104+0x2c8
callback is established.

Next: recover the complete _nv005939rm constructor and evaluate
the exact GP104 selection, rather than assuming the +0xea0 method
from a nearby relocation. Obtain downstream register wrappers and
inspect section-relative/alias relocation candidates where needed.
This discovery is OBSERVED, not selected-method or transport
closure. No changes to runtime code, protection registers, or
admission.

#### NV-I3.0B.3b.2a — Static GP104 VPR method selection

The complete constructor _nv005939rm at 0xbb9a50 (11029 bytes)
loads two u16 fields at argument objects +0x10. The first is
split into upper bits and a five-bit index. A restricted instruction
replay of the supplied disassembly (symbolic relocation labels,
not original machine-code execution) reaches return with 97 distinct
slots for GP104 0x1f and GV100 0x23 for second words 0 and 2.
Both install _nv046005rm at +0xea0 via 0xbb9df4. GP104 reaches
that store through 0xbba15c, 0xbbb1a8, 0xbbb1b1: bit 31 is clear
in 0x03000000 and set in 0xfc000000. The earlier nearby 0x1f
comparison is not executed on this input path.
For second words 0, 2 and 0xffff, first words 0x1d..0x23
(all six Pascal profiles and GV100) select the same +0xea0 label.
Control 0x3f selects _nv046006rm; 0x18/0x19 select .text+0xbbfa50.
This is selection for explicit constructor inputs, not evidence that
a physical GPU instantiated the corresponding owner.

Three additional section-relative rel32 candidates to _nv045156rm
at 0x48db64, 0x48db7b and 0x48db98 were found. Their containing
function and executed roles remain unclassified.

The read fallback is _nv015884rm at 0x5dece0 (365 bytes).
It obtains a pointer through _nv030477rm, has a special 32-bit
branch when GPU+0x927 is nonzero, and otherwise invokes
_nv031156rm before .text+0x5dd310 and width-specific fallbacks.
For 32-bit reads _nv049612rm is a downstream candidate. Error
and alternate branches cannot be treated as ordinary MMIO.
The _nv053913rm write wrapper dispatches through the same
conditional object chain as read, but vtable+0x40; its alternate
call resolves to .text+0x5de2c0. _nv049766rm contains a lookup
via _nv031402rm or os_pci_init_handle; it is not a constant
predicate. No implicit successful precheck is authorized.

Next: classify the owner of the three section-relative reader
references and the downstream register transport. Keep arithmetic
decoding separate from observation provenance and memory ownership;
the selected method does not establish physical VPR auto-increment,
complete reservations, or allocator admission.

#### NV-I3.0B.3b.2b — Transport discovery and independent indexed reader

The local hash-pinned report resolves all five requested address roles
to six distinct function bodies. The three rel32 references to
_nv045156rm are calls within _nv044833rm (0x48db50, 94 bytes),
with explicit index arguments 0, 1, 2. For raw words a,b,c the
output structure receives u64(a >> 4) << 12 at +8,
(u64(b >> 4) << 12) | 0xfffff at +0x10, and (c >> 4) & 1 at +0.
This inclusive upper bound differs from the sequential reader's
exclusive upper bound: after converting to exclusive, they agree
only when the intermediate high address is 1 MiB aligned. Do not
normalize the two formulas by assumption. The indexed reader's
GP104 binding and executed caller remain unqualified.

The write fallback is _nv015885rm, with context lookup, _nv031156rm
precheck, intermediary at 0x5dd4c0, and width-32 fallback
_nv049615rm. The read intermediary _nv013539rm traverses filtered
callback entries with synchronization and deferred list cleanup.
_nv030477rm resolves/caches an object context; index-zero fallback
is GPU+0xe30. _nv049612rm calls _nv060447rm first; if its handled
byte is clear and offset is within the context's limit, it reads
a mapped dword at base + 4*(offset >> 2).
_nv031155rm distinguishes all-ones and 0xbadxxxxx reads, using
additional reads/recovery or GPU+0x2b8 callback on applicable paths.
The existing Rust conservative refusal of these raw words is not
a reproduction of the RM recovery path. None of these observations
proves which transport branch is active on physical GP104.

#### NV-I3.0B.3b.3a — Pure typed VPR arithmetic

Add gp10x_probe::vpr_decode with separate Indexed and Sequential
outputs retaining raw words, inclusive/exclusive upper bounds,
unclassified flag and (sequential only) opaque 55-bit value.
Preserve original wrapping size and expose checked subtraction
separately. No conversion to Range, no implicit absence or
readiness claim, no changes to Probe, selector mask, recovery,
reservation planner or kernel hardware call sites. Six unit tests
cover aligned and all 256 sub-MiB page offsets, maximum words,
55-bit data and flag independence, reversed/zero sizes and low
nibble independence. Tests are derived vectors, pending local Rust
execution; not an original executable oracle.

Remaining gates: original differential oracle on the two bodies,
selected GP104 indexed-reader provenance, downstream write and
read handling, WPR precheck ownership and physical continuity.
No transport or runtime admission.

Local result on 329b7f0: all six VPR unit tests and all 17 native
reservation probe tests passed, and the freestanding Rust kernel build
completed (five existing PMU dead-code warnings). B.3b.3a is PASS for
the pure implementation and compilation only.

#### NV-I3.0B.3b.3b — Original VPR arithmetic differential oracle

tools/nvi3_vpr_arithmetic_oracle.py pins the ELF SHA-256, three
function addresses/spans, ten PC32 call relocations and their targets.
It maps one original text page and synthetic CPU-only objects.
The actual _nv044833rm and _nv045156rm execute through normal return;
the _nv046005rm arithmetic prefix stops at 0x48d2f3 before descriptor
handling. The end-exclusive is observed before the fourth read
(0x48d2ce), and start, wrapping size, flag and opaque are observed at
the stop. Only transport call targets are replaced with synthetic
write/read stubs, with the trace checked. Other calls are rejected.
Indexed selector echoes are synthesized for indices 0/1/2, not a
claim that hardware behaves that way. No device, descriptor lifecycle,
or RM error recovery is executed.

The generated TSV contains 1286 cases: six edge cases, all 256
sub-MiB page offsets, and 1024 deterministic pseudorandom cases.
The ignored integration test gp10x_vpr_arithmetic_oracle imports
the actual Rust module and compares eight observed fields per case
(10288 matches required), with checked size as an additional
Rust policy test. No Python implementation of the Rust formulas
is used as the expected result. The oracle and integration test
are pending local execution; OBSERVED is extraction only and PASS
requires the Rust comparison. No runtime source changes in this gate.

Local result: original_vpr_arithmetic_parity reported PASS, 1286 cases,
three indexed fields and five sequential fields, 10288 matching fields,
one test passed and exit 0. B.3b.3b is PASS for arithmetic against the
generated original corpus under its synthetic transport contract.
The current report is the Rust comparison log, not an independent
re-execution of the original oracle. Transport continuity, descriptor
lifecycle and hardware admission remain unqualified.

#### NV-I3.0B.3b.4a — Indexed reader binding and access gate discovery

Before extending Probe with VPR bounds, establish the selected GP104
binding of _nv044833rm and the relevant transport/precheck path.
tools/nvi3_vpr_observation_audit.py searches allocated ELF section
relocations for _nv044833rm and _nv031156rm, including absolute
bindings and conventional rel32 candidates. It records all overlapping
function owners and extracts indexed-reader text owners, the write
intermediary containing 0x5dd4c0, _nv049615rm, _nv060447rm and
_nv031156rm. Extraction is bounded and explicitly reports unresolved
or oversized bodies. It verifies the original reference hash before
and after extraction. No candidate is asserted to be an executed
call or selected HAL method.

Keep the existing GP10x selector/recovery model unchanged until
indexed selection and readback semantics are established. In
particular, the original indexed VPR reader checks two selector
bits, while the existing Probe uses a common four-bit policy.
A future typed observation must keep per-register restoration
policy in its persistent pending record, preserve failures and
not infer absence from a zero flag or reversed bounds. The sequential
arithmetic oracle does not prove hardware auto-increment.
No allocator, MMIO backend, firmware admission or runtime activation
changes in this discovery gate.

Local discovery: three R_X86_64_32S references to _nv044833rm
at 0xbc35fe, 0xbc46b0 and 0xbc61e5 belong to _nv005936rm
(0xbc1600, 21851 bytes). All feed slot +0xca0, via stores
0xbc361e or 0xbc46c5. Restricted static instruction replay of
the block from 0xbc3052 (reload of first input word) to 0xbc3874
(before the next nested constructor call), with symbolic relocations,
writes 88 distinct slots per tested input. For GP104 0x1f the
381-instruction trace reaches 0xbc40b9, 0xbc46a8 and 0xbc46c5:
bit 31 is clear in 0x0f000000 and set in 0xf0000000. The final
+0xca0 label in this block is _nv044833rm. All six Pascal indices
0x1d..0x22 and GV100 0x23 agree; GM206 0x1c also agrees.
Controls 0x18..0x1b select .text+0xbbf660, and 0x3f selects
_nv044834rm. This is a bounded static replay, not execution of
the original whole constructor; nested calls and final object
ownership remain unqualified.

The write intermediary is _nv013540rm: context lookup, filtered
callback list with callback pointer +0x20, synchronization and
deferred cleanup. _nv049615rm invokes _nv060448rm first, then
writes the mapped dword only when the handled byte is clear and
the offset is within the context limit. _nv060447rm has an
alternate read branch gated by GPU+0x1e90, GPU/global flags,
a callback at the pointed object's +0x228, address range, and
GPU+0x9f0. It can return a value via _nv049768rm. Neither its
applicability to 0x100cd0 on GP104 nor the corresponding
write interception is established. _nv031156rm still depends on
the unresolved GP104 GPU+0x2c8 callback. Discovery is complete
for requested bodies, not transport qualification.

#### NV-I3.0B.3b.4b.1 — Typed indexed VPR observation model

Reuse Probe's persistent recovery record with an explicit mask
stored alongside offset and selector. Existing WPR and legacy
VPR capture retain the original four-bit policy. The new
model_gp104_vpr_indexed is GP104-only, synthetic transport only,
with index sequence 0,1,2 and the original two-bit echo check.
The modeled saved selector is raw & 3; physical restoration
semantics are NOT established. No retries on selector mismatch,
no automatic scrub, no allocator conversion, no interpretation
of flag clear or inverted bounds as absence. No live caller.

Five added integration tests exercise nine operations, all
operation failures, both primary/restore errors, repeated
recovery, invalid and mismatched readback, unrelated low bits,
unsupported chip and raw inverted bounds with clear flag.
Pending local compilation and tests: 22 integration tests
expected (17 existing + 5 new). The arithmetic module is
unchanged. Follow-up gates: original executable selection
oracle including nested constructors, selected access callback
and read/write transport provenance, hardware-specific selector
restoration and ownership. No physical GPU activation.

#### NV-I3.0B.3c.4b.5 — Typed HS firmware adapter

Based on the observed GP102/GP104 NVIDIA linux-firmware scrubber (3840
bytes, SHA-256 0f70a43c184d6db4c4c4f1821bc51576decc9e3d61f45349ed113621df1e06e7).
The new gpu::firmware_hs_v1::Gp104Scrubber accepts only the observed
magic 0x10de/v1 and exact interpreted header words. The 8 remaining
load-header bytes are not interpreted. Layout acceptance is deliberately
not a hash or authentication decision. The independent file SHA check
must precede the real-file test. The adapter exposes borrowed IMEM
segments (256 nonsecure, 2816 secure), and 256-byte DMEM, with no heap
allocation in the library. It reuses firmware_signature::apply on caller
scratch with explicit production/debug selection and no fallback. Patch
location is payload-relative 0xc00, DMEM-relative zero; patch selection
is zero. No real signature bytes or proprietary firmware are committed.
No device access, fuse discovery, engine reset, MMIO, authentication,
VPR state change or allocator admission. Existing Falcon execution
paths remain unchanged. Four ordinary tests and one ignored real-file
test; 736 single-bit header mutations and every truncated length are
covered. Local compile, format and real-file parity remain pending.

#### NV-I3.0B.3c.4b.6a — GP104/GV100 Falcon execution convergence

Source audit at fbe20783002b8c6711d008c4b1c264227660a3e9. External comparison is Nouveau Linux
v6.19-rc8-185-g2687c848e578 (source reference, not a dependency):

- drivers/gpu/drm/nouveau/nvkm/engine/device/base.c: nv134_chipset selects
  gp102_fb_new, gm107_nvdec_new, gp100_mc_new and gk104_top_new.
- engine/nvdec/gm107.c: engine reset via MC; Falcon debug offset 0xd00,
  GM200 IMEM/DMEM PIO and reset-memory-scrub primitives. The base is
  discovered from TOP (falcon/base.c), not a constant from the V100 trace.
- falcon/base.c: HWCFG1 +0x12c supplies port counts and security capability;
  HWCFG +0x108 supplies IMEM/DMEM limits. The observed image requires
  12 IMEM pages and one DMEM page. Actual hardware facts remain unknown.
- falcon/gm200.c: port-zero IMEM PIO and DMEM PIO agree with the relative
  register semantics of the existing Rust transfers for aligned segments.
  Direct image load uses no instance binding and writes the local +0x624
  configuration before DMACTL. GM200 boot requires HALT and mailbox0
  success for this scrubber; its deadline is 2 s, memory scrub wait 10 ms.
  These are reference policies, not measured GP104 deadlines.
- falcon/fw.c: firmware signature selection precedes reset/load/boot;
  ownership release is not hardware reset. An older gp102 secboot
  implementation explicitly resets NVDEC after halt and checks VPR again
  (Linux bbfe0d6b8b730af4954a0e0e741217eb3e1c58bc).
- subdev/fb/gp102.c: the VPR predicate is index 2, bit 0x10.

Rust baseline findings:
- falcon_imem::load is a reuse candidate for the fixed aligned, port-zero
  transfers (64 + 704 data dwords, 12 tags, two control writes = 782
  writes). DMEM is 64 data dwords + one control write = 65. This is
  arithmetic for a transfer model, not an executed trace.
- nvdec_hs_run::direct_load combines GV100 owner/reset/clock policy,
  image transfer and start. Extract/reuse primitives rather than reuse
  that wrapper unmodified. Its dmem helper is private. The existing
  imem wrapper ignores Empty/Unaligned; the new adapter path must refuse
  those before IO. Existing falcon_boot::bootloader path is VM/DMA
  oriented and is not the direct PIO HS loader.
- nvdec_hs_run::run selects original RM bundles 0x1146eb0/0x1146be8,
  uses the PMU debug register 0x10ac08, waits for halt and checks VPR.
  This is not a GP104 NVDEC debug-fuse proof. Nouveau's NVDEC-relative
  0xd00 bit 20 is a candidate for the GP104 scrubber; actual read,
  base, accessibility and security mode need qualification.
- kernel/nvdec_bringup.rs uses the traced GV100 PMC bit 15, GPU/OBJLSFM,
  FIFO and clock-gating inputs. It already calls falcon_slot_220(false)
  for cleanup after the run. Do not copy GV100 constants, gate tables,
  stub answers, or cleanup success semantics to GP104.
- Existing direct_load discards some inner statuses and scrub_wait can
  return success following a nonzero timeout status. Preserve existing
  parity path; new GP104 execution must fail closed on all transport,
  timeout, mailbox and cleanup errors with explicit persistent ownership.
  HALT alone is insufficient. Verify the VPR flag and a post-reset
  state under the same serialized owner; no VPR range programming.

Added tools/nvi3_gp104_nvdec_binding_audit.py. It reuses the pinned
upstream constructor trace definitions only, substitutes the exact
local reference ELF path, and replays OBJBSP, MemorySystem, OBJMC,
KernelFifo, OBJSEC2 for HAL 0x23 and 0x1f (RM index 2, Tegra 0,
display 20). GV100 selected slots/properties are checked against the
committed report. Missing slots are retained as unobserved, not zeros.
The original tracer stubs non-constructor callees; this is static
constructor binding evidence, not an original runtime oracle.
Local execution and comparison are pending. No firmware data,
hardware access, runtime integration or allocation policy change.

Next: inspect differing original bodies, then qualify actual TOP
mapping, per-engine MC ownership, debug selection and IMEM/DMEM limits.
Do not start any Falcon in this audit.

##### NV-I3.0B.3c.4b.6a.2 — Observed bindings and divergent-body evidence

User-reported execution of the constructor oracle at 7cf141e: 10
constructor executions, 30 rows, GV100 baseline mismatches 0, exit 0.
21 equal observations, 7 different function-pointer bindings, one
different property observation (OBJBSP+423 stored zero on GV100, no
store observed on GP104), one property unobserved on both (OBJBSP+f9).
These are reported results, not an independently read full JSON here.

| Owner/slot | GV100 | GP104 |
|---|---|---|
| OBJBSP+260 | _nv018230rm | _nv018229rm |
| OBJBSP+270 | _nv018224rm | _nv018225rm |
| MemorySystem+cc0 | _nv045387rm | _nv045386rm |
| MemorySystem+dc8 | _nv044493rm | _nv044494rm |
| OBJMC+158 | _nv043619rm | _nv043618rm |
| KernelFifo+170 | _nv040326rm | _nv040327rm |
| KernelFifo+1b8 | _nv040256rm | _nv040255rm |

Common MemorySystem+cb8/c78/c80/c88 and OBJBSP+3c8/1e0/238
bindings reinforce reuse of original NVDEC HS orchestration. Equal
function pointers do not prove equal executed branches or register
traces. The GP104 property +423 must not be interpreted as false
merely because no store was observed. Same for +f9 until allocation
and initialization closure.

The new offline tool consumes the actual local binding report, checks
the exact observed divergence inventory and source identity, extracts
14 divergent bodies and 11 context bodies with ELF relocations.
Context bodies include known GV100 consumers or producers; inclusion
alone is not evidence that a GP104 untraced slot selects them.
The bundle getters are especially relevant: their data references
may identify the RM's native Pascal scrubber, allowing a later
comparison with linux-firmware's HS v1 image rather than assuming
equivalence. The current three-bundle gp10x pack contains ACR/PMU,
not an admitted NVDEC image.

Next: classify these bodies, close the +423 initialization and
GP104 MC/FIFO lookup semantics, determine actual firmware provenance
and whether the existing RM loader can be reused directly. Do not
copy GV100 constants or execute either firmware yet. No runtime
source or allocation policy change; local extraction pending.

##### NV-I3.0B.3c.4b.6a.2 — Static classification of extracted bodies

Reviewed local delta report SHA-256
1ff70ebb031a171c610f3392216dff58e096f7abd01237b715a97edb32a0bdcc
(25 bodies, source 580.178.04).
- OBJBSP+260 GP104 _nv018229rm returns .rodata+298b8
  (R_X86_64_32S at 14307), analysis address 0x1146f18 using the
  existing .rodata base 0x111d660. GV100 root 0x1146eb0 agrees
  with the existing extractor. GP104+270 _nv018225rm returns NULL.
- MemorySystem+dc8 GP104 _nv044494rm is a void no-op, not a clear
  of +8cc5. GV100 reads 0x1180fc bits 24:20 and sets +8cc5 if <=6.
- Correction to the preceding audit: GP104+423 is explicitly zeroed
  by the overlapping 16-bit store at b28f6d in _nv005811rm, for
  chip HAL 0x1f. The byte-oriented observation missed that write.
  _nv006624rm also requests a zero fill of the entire 0x4f8-byte
  allocation before binding. +f9 has no observed explicit store.
- MemorySystem+cc0 GP104 _nv045386rm checks nonnull GPU+1f70,
  byte +190a clear, and qword at [GPU+1ed0]+828 <= 0x9ff.
  GV100 returns one. Do not assign semantics or fabricate these
  owner facts; the common scrub predicate calls this in its
  flag-clear branch, not unconditionally.
- KernelFifo+170 GP104 _nv040327rm returns 2. +1b8 _nv040255rm
  is the common base lookup used by GV100 _nv040256rm; the latter
  adds a special input-type-4 translation. NVDEC MC lookup uses
  input type 8 and output type 6, not type 4.
- OBJMC+158 _nv043618rm versus _nv043619rm: Pascal direct
  engine type 0xd maps to 0x20, Volta calls +148; type 0x0e
  maps to 0x2000 in both. Several other types use FIFO lookup.
  No GP104 NVDEC PMC mask inferred without actual engine records.
- Common OBJBSP+3c8 writes base 0x84000, secondary 0x84600,
  flag one; +3d8 returns !(read32(0x21644)&1). This is not
  the signature debug fuse. GP104 PMU +3d8 binding is not
  established by this report. Nouveau's NVDEC debug register
  and RM's GV100 PMU debug register remain distinct references.
- Common _nv045174rm calls the selected +dc8, prepares the bundle,
  applies signature placement, invokes Falcon +228 or +230,
  then waits through MemorySystem+c80. Common _nv046026rm checks
  VPR after halt unless argument bit 0x20 is set. No execution
  or transport qualification by static disassembly.

##### NV-I3.0B.3c.4b.6b.1 — Native NVDEC bundle inventory

New tools/nvi3_gp104_nvdec_bundle_audit.py reuses the bounded
ELF reader and descriptor inventory from nvi3_gp104_firmware_provenance.
Pins the observed delta, exact original object and local HS v1 hashes.
Compares original GP104 and normal GV100 bundles, candidate image/layout
pairs, segment hashes/equality and signature equality against the HS v1
scrubber. Does not export payloads or infer missing decoded padding.
The first seven layout words follow nvdec_hs_run::Layout; remaining
words preserved without new semantics. No production extractor or
runtime change. Next: use actual tag inventory to decide whether
nvdec_hs_run::prepare can be reused, then validate in Rust.
Local execution pending; not hardware authentication or admission.

### Checkpoint — 2026-12-02 evening — NV-I3.0B.3c.4b.6b.1 complete (offline)

Resume here before changing the native runtime. Branch:
`feature/pascal-upstream-wave7-reconciliation`.
Previous source checkpoint: 4fd337ff27e7bae0cb31d8cfdb7f367208087b2d.

Evidence received and reviewed:
- Original RM 580.178.04 SHA-256:
  5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b.
- Local nvdec-bundle-inventory.json SHA-256:
  0ce938c24decaa8389a8dbdab0587c2dfee157eabdf6a3bd13e1558382032b3d.
  The report is retained locally, not committed.
- HAL convergence: 30 rows, 0 GV100 baseline mismatches, 21 same,
  7 divergent function bindings, one property difference subsequently
  explained by overlapping initialization, one unobserved property.
  Delta extraction: 25 original function bodies.
- GP104 RM bundle 0x1146f18 and GV100 normal bundle 0x1146eb0
  both contain the six tags consumed by the native NVDEC preparer.
  GP104 records observed:

| Tag | Descriptor | Decoded bytes | Stored bytes | Consumed bytes |
|---|---|---:|---:|---:|
| 0x23 | 0x114b318 | 3584 | 2038 | 2030 |
| 0x18 | 0x114b330 | 36 | 25 | 17 |
| 0x31 | 0x114b348 | 4 | 4 | 4 |
| 0x32 | 0x114b360 | 4 | 4 | 4 |
| 0x0d | 0x114b378 | 16 | 16 | 16 |
| 0x0e | 0x114b390 | 16 | 16 | 16 |

All six records produced their declared decoded length. Compressed image
and layout each retain eight trailing stored bytes. GP104 layout words:
[0, 256, 3328, 256, 1, 256, 3072, 256, 0].
Patch location 3328 (0xd00), patch index 0. No explicit count/version
tags observed; qualify the existing preparer's default policy.
GP104 RM image SHA-256:
c581260c32738792a606c437d4b25b55014de6969f7d3aa084a54d3a5e434dc2.
GP104 RM requires 13 IMEM pages and one DMEM page; GV100 RM 14+1;
Linux HS v1 12+1. Both IMEM segments and both signature records differ
from Linux HS v1. The original 256-byte DMEM agrees. These are different
signed firmware images: do not mix signatures, layout or patch offsets.
The report's generic descriptor roles and admission flags remain
unqualified; no hardware authentication or firmware execution occurred.

Decision for resumption: prefer the exact GP104 original RM bundle,
using existing NVRSFW01 extraction, firmware_unpack, nvdec_hs_run::prepare
and firmware_signature services. Keep HS v1 as a separately qualified
offline reference, not an automatic fallback. Do not change the default
GP10x family pack or GV100 behavior until parity is established.

**Next step: B.3c.4b.6b.2 — Native Firmware Decoder Parity.**
1. Add an exact-GP104 offline extraction/packing option using existing
   descriptor infrastructure; preserve previous family packs and provenance.
2. Run the actual Rust preparer against all six records; compare decoded
   hashes, nine layout words, signature lengths, patch words and the
   production/debug prepared image independently. Refuse mismatched
   image/signature provenance. Do not export firmware into Git.
3. Re-run fmt, strict clippy, core regressions and kernel module gate.
   HS v1 synthetic tests/core and module gate were reported passing;
   post-fix fmt/clippy and the real HS v1 test were not explicitly reported.
4. Then qualify GP104 hardware facts: TOP/MC/FIFO engine ownership,
   IMEM/DMEM capacities (13+1 pages for RM), actual signature selection,
   memory predicates and transport. Reuse Falcon PIO primitives with
   checked bounds, bounded waits, failure propagation and verified reset.
5. Only after simulated transaction and recovery validation, consider
   controlled physical VPR scrub using the existing dedicated laboratory
   boot. Native memory bootstrap follows that proof.

Earlier cumulative offline validation: 1135 passed, 0 failed, QEMU
normal/IOMMU and module codegen gates passed at the Wave 7 reconciliation
checkpoint. That result is historical, not a fresh run of this commit.
The later HS adapter module gate passed (maximum stack 1000 bytes,
zero unsupported GOT relocations). No new physical run authorized here.

This checkpoint is documentation only. No raw proprietary payload,
signature bytes, local paths, private laboratory script or machine
logs are added. No module installation/loading, GRUB modification,
runtime admission change or hardware access. Original extraction and
physical test evidence should remain local.

### NV-SYNC.2 — Wave 8 reconciliation candidate (2026-12-03)

Pinned merge inputs:
- Prior GP104 checkpoint: 5bc97987e920aae36b952dd962439a2d441eb6fd.
- Common base: db720ba4a63275b30f604d574908a641638ff354.
- Upstream master: c2d4788a80cca630fdc8fe80c31736d658eeacfe (includes merged PR #209).
- Full tree comparison: 106 locally changed paths, 703 upstream changed paths, 17 divergent shared paths.

All upstream-only and local-only tree changes are preserved. The shared
files were reconciled using exact three-way line edits verified against
both parent texts and explicitly reviewed overlap resolutions. This is a
candidate merge, not a local cargo/kernel validation result.

Resolution decisions:
- Keep the retained GP10x probe owner and direct in-place preparation
  (previous GOT relocation fix); initialize the new upstream GP100 HBM
  recovery field and preserve all upstream teardown/restore logic.
- Retain opt-in GP104 diagnostic and the four-operation WPR1 observation.
  WPR1 diagnostic note IDs move from 0x4c470007/8 to 0x4c470130/131
  to avoid the new upstream HBM diagnostic IDs. The dedicated GP104
  protection-note group 0x4c470100..0x4c470122 is unchanged.
- Reuse upstream per-BDF VRAM limit selection and legacy_vram_window
  through a single checked LegacyVramLayout across adapter, RM node,
  and engine. Reject zero/invalid geometry before the upstream
  unprobed fallback; accept valid small positive capped layouts.
  Preserve upstream GSP physical-top WPR2/FRTS logic unchanged.
- Keep shared original WPR bounds decoder and GP106 additions, without
  conflating Nouveau and original RM conventions.
- Combine GP104, GP106 and GV100 CPU metadata profiles; GP104 remains
  an explicit PF3 construction profile, not a new from_normal_pci
  admission. GP106's upstream constructor path is preserved.
- Keep upstream hardened normal/check generators. Historical
  --registration-probe and --cpu-owner-probe dispatch to separately
  named offline probes; the probes refuse ordinary generator mode.
- Update stale negative-test architecture selectors from GP106/GP104
  to GP108 where those tests are intended to reject an unqualified
  constructor; check the explicit framebuffer-byte path added in #209.
  Preserve the independent GP104 original vectors and add positive
  small-cap geometry coverage instead of removing bounds checks.

GP106 convergence audit:
- mmu/gp106.rs: framebuffer placement, comptag and BAR2-specific facts.
- mmu/gp106_bootstrap.rs: typed retained heap, VGA reservation and
  caller-supplied memory POST/ownership preconditions. Review shared
  placement and inventory contracts before a GP104 port.
- gpu/gp106_acr.rs: common nvdec_hs_run::Layout and signature helper,
  ACR root 0x1143150, SEC2 loader root 0x11401d8.
- gpu/gp106_wpr.rs: PMU+SEC2 composition, no physical authentication proof.
- gpu/gp106_sec2_boot.rs and gp106_sec2_run.rs: existing checked loader
  and retained mapped-run lifecycle; exact chip-specific inputs remain
  separate. Do not copy GP106 register or topology constants to GP104.

Unmerged PR audit (read-only; not imported):
- QuixiAI/nvdriver#332, mstsirkin GP107 runtime, head
  562c8863a31965669475c3513e90a6509cd4819a. Reported GP107 CUDA and
  signed PMU/board VBIOS boost; do not reuse board voltage values.
- #358 festeraeb, head 38e29d9fef9b89203b972c561431a4137b97424e.
  Draft stacked on #332. The top commit changes only adapter_start,
  gp107_firmware, gp107_gr, rmapi_engine, and rmapi/gpu. It uses
  Linux-firmware GP104/GP106 directories, chip-specific GR tables,
  dynamic topology, GP104 context sizing and a GP107-only boost gate.
  Reported GTX 1070 CUDA at boot clocks; P106 GO_IDLE failure.
  Not a cold GP104BM/Max-Q or original RM NVDEC validation.
- #382 Selten23, head 8292c2d3ab34161cde037881885e5682ce442a1d.
  USERD/CE/runlist and GO_IDLE diagnostics; no completed P104 context.
  Review concrete diffs and failure reports as evidence, not as a
  second parallel implementation.

Next investigation: compare GP106 bootstrap/SEC2 and #332/#358
firmware/GR ownership with our exact GP104 RM NVDEC inventory, then
finish B.3c.4b.6b.2 only where it fills a real gap. Do not merge the
open stacked runtime PRs blindly or activate any new hardware path.

Validation status: source reconciliation and tree coverage only.
No Rust toolchain, kernel build, original ELF or physical GPU is
available to this remote editing environment. Run fmt, clippy, all
workspace tests, kernel archive/module and offline QEMU gates on the
target host before loading anything. Recheck historical GP104 original
WPR/VPR and NVDEC parity. No new firmware, local logs, or laboratory
script included. The previous Wave 7 branch remains unchanged.

##### NV-I3.0B.3c.4b.6b.2 — Native Firmware Decoder Parity (candidate)

Wave 8 local user report at 89bb337: strict clippy, targeted GP10x
regression, release workspace and kernel module build exit 0. No new
physical admission. Diff/fmt exit values not separately reported.

The exact GP104 NVDEC bundle at 0x1146f18 already matches the public
nvdec_hs_run::prepare contract, shared with the GP106 preparation
infrastructure. Add a separate offline parity tool using the bounded
ELF/zlib reader, pinned inventory and existing NVRSFW01 pack writer.
No change to the family extractor defaults, production runtime, or
GV100/GP106 behavior. Temporary private fixtures are removed on exit;
only the hash/accounting report persists. The Rust integration test
compares all six records with the independent oracle, checks both
image-selection inputs and both signature-placement branches, and
rejects wrong source, foreign bundle and changed signature bytes.
This establishes no real fuse selection, signature authentication,
VPR ownership or Falcon execution. Local real-object run pending.

##### NV-I3.0B.3c.4b.6c.1a — Falcon & Engine Ownership binding inventory

6b.2 local report at f926de4: diff/fmt, exact native parity (six
records, four preparations, three negative cases), core tests and
module gate passed. Module max stack 984 bytes, zero unresolved code
targets, zero unsupported GOT relocations, IBT gate passed. Clippy
not separately reported. No physical admission.

The current engine_discovery metadata and nvdec_hs_inputs are GV100
references. GP106 SEC2 has a narrower PTOP projection; neither proves
GP104 NVDEC topology or ownership. Reuse the pinned constructor tracer
for GP104 (0x1f), GP106 (0x20), GV100 (0x23), with six selected objects
and explicit slots/properties. Extract selected original bodies with
relocations, preserving unobserved values. Prior parity receipt is
checked for scope; this is not a cryptographic attestation of its run.
No register reads, reset, firmware execution, production change or
new hardware admission. Next classify actual selected bodies and
separately obtain physical PTOP/HWCFG and owner-lifetime evidence.
The V100 MC index, reset bit and LSFM identifier must not be used as
GP104 defaults. Local constructor inventory execution pending.

##### NV-I3.0B.3c.4b.6c.1b — Original engine and ownership body oracle

6c.1a local inventory observed 68 rows and 54 bodies, no GV100 baseline
drift. GP104/GP106 share all 43 selected function bindings; two property
observations differ (OBJBSP+423 missing distinct write, OBJFIFO+7ce width).
The exact local receipt is pinned by SHA-256 b472a5dd846f436677c51b4079c2809fd81e1b01f362aef2e1af38be9d3e58bc.

Execute the selected original bodies with the existing isolated Unicorn
harness: 5-bit/7-bit DATA extraction with invalid-output preservation,
constructor final-state and overlapping-store observations, direct FIFO
vs GV100 GR normalization with synthetic subcontext count, MC projection
with synthetic FIFO records and intercepted bit-list services, NVDEC
configuration, and LSFM mask query. In particular MC input 0x41 is a
synthetic lookup key, not an admitted GP104 MC index; 0x15 distinguishes
selected Pascal and Volta dynamic lookup ranges. MC policy outside these
vectors remains unqualified. No MMIO or physical topology, no firmware
execution, no Rust runtime changes. Local original-object run pending.

##### NV-I3.0B.3c.4b.6c.1c.1 — Bounded GP104 PTOP evidence

6c.1b local PASS, 3217 vectors; exact receipt SHA-256
40f301dae13746b40b4ec87dbac139ae4cfd6c68eb7bf78064b9564d0ae57160.
Use existing read_gpu_registers.py sysfs conventions in a narrower
opt-in collector. Two matching GP104 PTOP/PBDMA snapshots with NVIDIA
bound and D0/active checks, explicit BDF, bounded read-only BAR0.
Record NVDEC instance 0, matching 0x84000 base, Pascal five-bit fault ID,
ENUM and PBDMA projection, raw PMC samples. No claim that the ENUM bit
establishes complete original MC policy. No runtime-power changes,
Falcon reads or driver replacement. Userspace observation is not a
serialized register lease and cannot prove ownership. If inaccessible,
refuse rather than wake or reset. Direct MMIO reads still carry risk.
Pure capacity interpretation follows Nouveau falcon/base.c (HWCFG
+108 bits 8:0/17:9, 256-byte blocks; HWCFG1 +12c); the IMEM field is also
used by native falcon_imem::bootloader_transfer. External references
are corroboration, not RM or hardware admission. HWCFG acquisition
is deferred to c.1c.2 after transport and engine state review.

##### NV-I3.0B.3c.4b.6c.1d.1 — Typed GP104 NVDEC evidence contract

6c.1c.1 synthetic tests passed (10 topology, 3 capacity and 6 BDF
negative cases, 2 positive BDF cases). Physical transport refused EINVAL
on 7.3.7-1-MANJARO, GP104BM 10de:1be0, D0/active, nvidia bound;
16 MiB BAR0 db000000-dbffffff reserved by nvidia; IO_STRICT_DEVMEM=y.
No register reads completed. Exclusivity is strongly supported, not
instrumented proof of the exact kernel refusal branch. Do not weaken
kernel policy. Defer 6c.1c.2 to a qualified diagnostic owner or dedicated
boot session if necessary. No driver rebind/mmiotrace now.

New no_std GP104 evidence model: candidate PTOP, unique correlated FIFO
records, capacity reference interpretation, separate LSFM identity and
owner claims, capture generation matching, explicit observation origin.
MC subset 0x41/0x15 is only the synthetic original-body vector policy,
never a physical MC assignment. No owner token or runtime admission:
review always returns a blocker, even with all asserted evidence.
The receipt adapter tests 1,619 Pascal/shared vectors from the exact
6c.1b local SHA-256 receipt, excluding Volta-only vectors and constructor
and configuration stores (not part of this contract). Native Rust tests
and kernel build pending local execution. No hardware provider added.

##### NV-I3.0B.3c.4b.6c.2a — Signature selector evidence and upstream cross-check

6c.1d.1 local fmt, clippy, workspace and exact 1,619-vector Rust parity PASS
at 8d510ff. Kernel gate and physical ownership remain outstanding.
Upstream snapshot 4e46f44 (2026-12-03 18:27 UTC): #432 GP102 copy-class/PTOP
and #454 GP106 oracle gate merged; #388 scatterlist/UC/WC affects future
reconciliation. Review open #433 randomchaos7800-hub/gp102-vpr-scrub
225f06c, #456 LN-NG/gp106-runtime 4f7cdac, #453 Selten23/pascal-p100-p104
437b5bb, #332 mstsirkin/gp107-runtime 64f2d58, #358 festeraeb/gp10x-cuda-runtime
38e29d9. No upstream or fork merge in this commit. #433 reports live GP102
VPR release with Nouveau/linux-firmware scrubber; no GP104 silicon proof.
It selects signature using NVDEC+0xd00 bit20, distinct from the original
RM NVDEC image-selector _nv046969rm at 0x21644 and GV100 PMU signature
service at 0x10ac08. Never substitute registers or mix firmware formats.
#456 reports offline GP106 SEC2 owner/cleanup and explicitly defers #433.
#453 reports experimental GP104/P104 work; not Max-Q qualification.

New offline oracle verifies original GP104 OBJBSP+3d8 body over 260 synthetic
register words and exact _nv053907rm transport arguments. Invalid response
arithmetic is recorded, not accepted as a live selection. Trace PMU+3d8
bindings on GP104/GP106/GV100, then inventory original signature consumer
_nv016965rm and transport bodies for the next classification. No presumption
that GP104 PMU matches GV100. 6c.2b will qualify exact signature call chain
and bounded transport; 6c.3 compare native scrub/recovery with #433 before
any physical activation. Physical PTOP/HWCFG gate stays blocked.

##### NV-I3.0B.3c.4b.6c.2b — Typed signature and transport evidence

6c.2a local PASS: 260 image-selector vectors; all three PMU bindings select
_nv052308rm via _nv006035rm. The null class label is an inventory label,
not a missing constructor (_nv006725rm). Selector receipt SHA-256
b241f069f7668a0186aea2d1897117d98357ef8a4d3978fa5527fe35565c01e9.
GP104 OBJACR+370 selects _nv016945rm (constant zero). Exact GP104 bundle
uses one 16-byte signature, patch at 3328, index zero. New typed samples
separate offset, Result, origin and CaptureId. Reject stale or mixed evidence,
wrong registers and invalid transport words. An actual raw 0x3d is not
intrinsically invalid: terminal transport must distinguish errors from data.
Reuse firmware_signature::apply; no separate decoder or acquisition API.
Ownership review remains blocked. The new original oracle executes both
selectors, the ACR version body, placement and dispatcher with synthetic
terminal services and synthetic signatures of exact bundle shape. 260 image,
36 PMU, 68 placement vectors for Rust and 10 dispatch-only original vectors.
The prior exact-byte bundle test is distinct. Local execution pending.
No hardware authorization, authentication or physical transport claimed.
Nouveau NVDEC+0xd00 debug selection is a separate linux-firmware protocol.

##### NV-SYNC3 — Wave 9 upstream reconciliation (2026-12-03)

Parents: Wave 8 `3f86b0bedb98ab9f864e997f3725e74a7279032d` and upstream `fe16cf34e25da9953cab71fa678440b42ff6b80a`; common base
`c2d4788a80cca630fdc8fe80c31736d658eeacfe`. User-reported 6c.2b contract and original parity passed
(260 image, 36 PMU, 68 placement, 10 dispatch). Latest fmt, clippy,
workspace and kernel checks still required. No physical admission.
Tree comparison: 134 upstream and 120 fork changed paths, six divergent
shared paths. Reconcile adapter_start, rmapi_engine, rmapi_node with one
validated LegacyVramLayout and upstream Result/USERD rollback lifecycle;
retain upstream 256 MiB USERD threshold. Merge independent module declarations
and legacy HAL changes. Preserve GP104 diagnostic termination, WPR/VPR raw
observations and existing native admission exclusions. No new firmware,
no open PR integration (#433/#453/#332/#358; #456 closed unmerged).
This is a candidate merge, not a validated kernel or hardware release.
Next: offline gates then native GP104 bootstrap under a qualified owner.
