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


## A.2B.3b — Metadata structure and observed consumer reads

Owner A.2B.3a-fix1 (0651a61b) passed all 31 anchors, two relocations
and cumulative original producer/PMU checks. Evidence:
target/nvi3-0a/semantic-roles-fix1-C5IEky/gp104-acr-semantic-roles.json.

The independent nvi3_gp104_acr_metadata_oracle.py re-executes the full
static-role audit and compares its complete report. It checks 24
metadata instruction anchors (12 read sites plus 12 pointer/address
anchors) against the exact object. It identifies six observed u32
words (00,04,08,0c,14,18) in the selected consumer and accounts for
the eight-byte read at 14. Three words (10,1c,20) have no selected
read evidence; do not infer that they are reserved. These observations
are not exhaustive interprocedural coverage. The metadata-only
independent decode is bounded to 36 bytes, verified by digest, and
checks the observed image-relative address expression within the
primary length. Only boolean checks, types, field offsets and counts
are emitted. No decoded bytes or word values are exported. No
consumer is executed. No firmware or hardware policy is inferred.
Full region schema, complete semantics and role_closure remain false.
The production driver is unchanged. Owner validation remains pending.


## A.2B.3-final — Scoped residual metadata and typed audit contract

Owner A.2B.3b (15e48598) passed 24 anchors, 12 read sites, six observed
words, metadata digest and observed address bounds. Evidence:
target/nvi3-0a/metadata-contract-ipVT4t/gp104-acr-metadata-contract.json.

The new final audit re-executes and compares the entire metadata
report, verifies six selected read/store pairs in the original
consumer against fresh disassembly (12 anchors including six previous
read anchors), and runs six Rust synthetic tests. The local record
transfers are not evidence of exhaustive indirect consumption or
hardware ABI. No new semantic names are inferred from the transfer.

The standalone no_std Rust audit module uses exact 36-byte input,
little-endian private words, typed evidence classes, checked arithmetic
and bounds. It preserves unknown words but exposes no raw getter,
serialization or hardware operation. It is not linked to the driver.
Synthetic Rust tests do not establish parity on the exact decoded
metadata; the existing Python exact-object audit remains the separate
provenance check. No real metadata is passed to the Rust test runner.
No consumer execution, hardware access, signature placement, payload
export or admission. A scoped audit PASS closes this consolidation
only: full semantics, region schema, role_closure and admission remain
false. Owner validation remains pending; no Rust compiler or reference
object available to the author.


## A.3a — Exact-chip provenance and admission prerequisite ledger

Owner A.2B.3-final (70c2e9f0) passed six Rust synthetic tests and
six original selected transfers. Evidence:
target/nvi3-0a/metadata-final-fv0cO4/gp104-acr-metadata-final.json.

The read-only prerequisite audit verifies six reviewed Git blob
identities, the historical GV100 manifest (85 entries, no GP104
candidate bundle entries), the exact source inventory and a fresh
cumulative final report. Blob SHA-1 is a source identity check,
not firmware authentication. The SHA-256-pinned RM object remains
the independent provenance reference. The reviewed parser checks
layout, not stored digest or explicit chip identity. The reviewed
Linux loader requests GV100. GP104 and GP106 share a static bundle
reference; that is not runtime chip identity. The historical manifest
is not a verification of any installed file.

Eight unresolved requirement categories are recorded. The report
always says BLOCKED and never grants admission, regardless of input.
There is no runtime admission API, no new catalog, no extraction,
no payload export, no loader change and no hardware operation.
Eight synthetic rejection tests cover altered or overstated evidence.
A PASS means that the prerequisite inventory was reconciled, not
that firmware is eligible for execution. Owner validation pending.
