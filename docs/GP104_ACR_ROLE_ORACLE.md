# NV-I3.0A.2B.3a — Read-only semantic consumer contract

Owner A.2B.2b execution (bf669287) passed 36 getter vectors and two
complete original parent scenarios, with identical six outputs.
Evidence: target/nvi3-0a/pmu-selection-ciS9Ee/gp104-acr-pmu-selection.json.

Same-object historical REA records in reports/gpu-acr-bootstrap-rea
for _nv016741rm and _nv016965rm establish the consumer-side roles.
The new tool verifies 31 instruction anchors and two direct-call
relocations against fresh GNU objdump disassembly of the exact
SHA-256-pinned ELF snapshot, then re-executes the full A.2B.2b chain
and compares the complete owner report. It verifies all six tag,
offset, length and digest records across the two scenarios.

Roles: 23 primary image; 18 image layout metadata (not a complete
field-level schema); 3d production signature source; 39 debug
signature source; 3b patch-location parameter; 3a patch-index parameter.
These are consumer-side semantic classifications, not authenticated
identities of signatures or proof of the real platform policy.
The historical 80-case signature oracle used synthetic inputs and
callbacks, and is not re-executed or substituted for GP104 evidence.

The consumer is deliberately not executed. No signature placement,
payload export, hardware access or change to the production driver.
The temporary file is a private snapshot of the original ELF only.
The static contract can pass while role_closure remains false.
Dynamic consumer reachability and real metadata interpretation remain
separate gates; admission and authentication remain false.
The new self-test and exact-object audit await owner execution.


## A.2B.3a-fix1 — GNU zero displacement notation

Owner execution of deaa9355 passed the five self-test negative cases,
then refused at ELF offset a3cc36 (REA 06bac446). The expected operand
is DWORD PTR [r13]. An independent GNU as/objdump synthetic instruction
reproduces the notation DWORD PTR [r13+0x0]. The exact original object
has not been re-run by the author; this is a narrowly scoped notation
correction based on that reproduction. Only base-only rbp/r13 operands
with explicit +0x0 are normalized. Register identity, width, scale,
nonzero displacements, instruction addresses, call relocations and
object digest checks remain strict. Two positive notation cases and
five extra negative cases are added. Future mismatches include both
expected and observed disassembly. All 31 anchors remain required.
No consumer execution or admission changes.
