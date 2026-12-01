# NV-I3.0A.2a — Original GP104 ACR selector and tag lookup

Baseline 1c5272b5436e8982e1938804744354e4f62886eb; owner reported provenance inventory PASS, six descriptors.
Original RM SHA-256 5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b.
Unicorn 2.1.4 and pyelftools 0.33 available on user's machine.

## Evidence

reports/gpu-acr-firmware.txt and reports/gpu-acr-selected-bindings.json
describe original setters _nv005947rm / _nv005809rm with chipHAL35,
RMHAL2, ACR+0x1f0=_nv016889rm returning 0x11430c8. REA instruction
records for _nv016889rm and _nv016905rm show the constant getter and
the default mode1 branch (flags 0x383/0x384 clear). The latter calls
the tagged lookup at analysis address 0x061795b0. It attempts 0x26/0x1a,
with fallback 0x23/0x18, and has other signature/selection paths.
This is source evidence, not execution of the full GP104 parent.

User's exact-object GP104 candidate root 0x1143150:
| tag | descriptor | decoded bytes | stored bytes |
|---|---|---:|---:|
| 0x23 | 0x114fcb0 | 17152 | 7572 |
| 0x18 | 0x114fcc8 | 36 | 27 |
| 0x3d | 0x114fce0 | 16 | 16 |
| 0x39 | 0x114fcf8 | 16 | 16 |
| 0x3b | 0x114fd10 | 4 | 4 |
| 0x3a | 0x114fd28 | 4 | 4 |

Likely image/layout and signature-related records by upstream role
evidence. Do not equate them to six independent engine firmwares,
or assign a final role without GP104 parent/selection evidence.
No payloads in the repository.

## Oracle

Reuse rmapi_binary_emulator.Emulator relocation loader, with verified
immutable object bytes for both reads. Do not alter upstream loader.
Bound each invocation to 2s and 1M instructions; require return to STOP.
No native execution, hardware or external service fixtures. Use original
setter argument layout from gpu_acr_payload_recover.py. Explore only
constant-return function entries with a real data pointer, execute them
and compare actual result; no arbitrary vtable calls. Known GV100
control must pass before GP10x selector observations. Report all five
Pascal selectors independently, not inferred interchangeability.
Only GP104 default mode1 slot matching candidate with default flags
clear allows this scoped PASS. If it does not match, write report
and exit 2 INCOMPLETE (candidate slots useful for next investigation).
Any original lookup disagreement or provider failure is REFUSED.
Compare all six original lookup results with exact descriptor addresses,
recompute entire candidate report from source and compare supplied JSON.
The output contains hashes/metadata only. Overall chip selection and role
closure stay false; no full parent execution, production/debug policy,
authentication or pack admission. SEC2/PMU/FECS/GPCCS/netlist getters
remain outside this focused stage.

Self-test is synthetic, tests constant-leaf filter, label translation,
report comparison and frozen input. Run the binary oracle locally;
authoring environment has no verified reference object. No production
files or driver settings modified. No upstream submission.

## Commands
python3 tools/nvi3_gp104_acr_selector_oracle.py --self-test
python3 tools/nvi3_gp104_acr_selector_oracle.py --rm-object /path/to/nv-kernel.o_binary --candidate-json target/nvi3-0a/gp104-candidates.json --json-out target/nvi3-0a/gp104-acr-selector.json


## NV-I3.0A.2A-final — Scoped Oracle Consolidation

Owner execution of the temporary diagnostic returned all six exact
descriptor addresses and GP104_MATCH=True (exit 0), with six synthetic
process-context invocations. All five Pascal HAL selectors returned
_nv016888rm at slot 0x1f0, bundle 0x1143150; GV100 returned _nv016889rm,
bundle 0x11430c8. This is a shared default bundle observation only.

The initial unrestricted lookup failed before scanning the array:
_nv017872rm+0x10 calls _nv049765rm, which reads the uninitialized global
_nv029075rm and reaches _nv058764rm with a null argument. The original
lookup saves root/tag in R12/EBX, then scans the array; the context
callee's return is not used. Prior unpack/parent oracles already model
this process precondition. The consolidated CPU-only oracle explicitly
models that same precondition, only during a single armed lookup,
checking the exact relocated CALL, return PC, root, tag and one call
per lookup. The hook is removed after the lookup phase. No selector,
descriptor pointer, lookup algorithm, external kernel service or
authentication result is substituted. No production code is changed.

Six present tags must return exact pointers; six absent tags
(26, 1a, 24, 19, 2e, 3c) must return NULL. The self-test exercises
eight refused fixture state/caller/root/tag cases. The report records
synthetic context, unvalidated context and shared default bundle chips.
A scoped PASS never qualifies the real RM context, complete parent,
roles, firmware admission or hardware authentication. The full parent
remains a separate gate. Run the new self-test and exact-object oracle
locally; the six absent-tag tests and consolidated binary execution
are not yet owner-validated.
