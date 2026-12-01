# NV-I3.0A.2B.1 — Original parent CPU preparation boundary

A.2A-final owner validation (762a6aa3): self-test PASS 8 negative cases;
exact-object oracle PASS, 6 positive and 6 absent tags, 12 scoped context
calls, GP104 match, shared default bundle across five Pascal selectors.
Evidence directory supplied by owner: target/nvi3-0a/final-suafge.
No admission or hardware authentication.

## A.2B design

Re-execute A.2A against the exact object, then execute original
_nv005947rm/_nv005809rm and _nv016905rm with GP104/RMHAL2, mode1, zeroed
private GPU/ACR fixture, null PMU. This selects the CPU-only null-PMU
case; it does not establish a real PMU/fuse policy or production mode.
The old parent-package oracle substituted the prepared image function;
this new probe instead executes the original parent and decoder.

Expected original lookup order: 26,1a,23,18,3d,39,3b,3a,2e,3c (hex).
The first pair is absent, then the original fallback is expected.
The actual original lookup returns exact descriptor pointers or NULL.
The original _nv012101rm and _nv017881rm graph must prepare the six
outputs, checked by independent inventory hashes, allocation sizes and
pointer ownership. The original parent output offsets are 08,30,38,40,48,50
respectively. These are structural roles, not independently established
semantic signature/authentication roles. Size/default fields 00,58,5c,60
are checked. No payload bytes are written to the report.

Synthetic context, bounded CPU allocation/free, CPU copy/set and the
specific fallback logging call are explicitly modeled; all other
unexpected services or faults refuse. No arbitrary diagnostic success
or MMIO fixture. The probe stops before the original final indirect call
at .text+a3d1bd (ACR slot 1c8). It does not claim that the parent returns.
This deliberate boundary is the first A.2B subgate: next reconcile the
final method, the real PMU selection and semantic roles independently.
All admission flags remain false.

The first run on the reference object is owner-side validation; no
complete A.2B PASS is claimed. The decoder graph may expose additional
unmodeled dependencies; inspect exact failing call sites rather than
broadening the fixtures indiscriminately.


## A.2B.1-fix1 — Scoped original DEFLATE helper reconciliation

Owner execution of d77f12b9 reached the original fallback tags
26,1a,23,18 and entered the original decoder. It refused at
_nv052687rm, called through _nv052705rm from _nv035890rm.
The same-digest reports/gpu-acr-original-unpack-oracle.json contains
the complete historical helper-entry union, including _nv035890rm
and _nv035891rm. It does not contain a GP104 bundle case and does
not independently establish every direct allocation caller.

The additional eight historical helper symbols are allowed only for
bounded CPU allocation/free while _nv017881rm is active, with an
original relocated direct call from one of the two known return
sites, exact descriptor, owned destination and expected length.
Every successful decoder return is checked immediately against the
independent decoded hash. Six original decoder returns in order
are required, in addition to the parent output ownership and hashes.
No helper instructions are replaced, no new process-context or
hardware service is installed. Unrecognized allocation/free callers
still refuse, now with return PC, size/pointer and decoder state.
Ten negative caller-policy cases are covered by the self-test.

The updated oracle still awaits execution on the exact reference
object; this is a fixture-coverage correction, not a parent PASS.


## NV-I3.0A.2B.2a — Final HAL return and independent PMU bindings

Owner A.2B.1-fix1 execution (a585a19f) passed ten lookups and six
original decoder returns with matching independent hashes. Evidence:
target/nvi3-0a/parent-fix1-jyTqjq/gp104-acr-parent.json. The final
boundary selected _nv016950rm in ACR slot 1c8; it was not executed.

The optional --reconcile-final --parent-json path re-executes A.2B.1
and compares the complete prior report. It then executes the original
parent through its actual final HAL call, with entry/return checks and
no synthetic final HAL services. Writes during that method are limited
to the private stack/GPU/ACR objects and reported by offset; prepared
output bytes and allocation ownership/hashes must remain unchanged.
A real original parent return with status zero is required.
Unexpected dependencies refuse. Default A.2B.1 report remains unchanged.

Afterwards the original _nv006035rm setter is executed independently
for the five Pascal HAL IDs and GV100 (RMHAL2), observing PMU slot 3d8.
The same-object historical GV100 control must select _nv052308rm.
The method identities and relocated symbol hashes are recorded without
exporting instructions. No PMU getter is executed, no fuse is injected,
and no PMU policy or production/debug selection is claimed. This is
the first subgate of A.2B.2, not the full PMU reconciliation. The exact
GP104 getter and its actual dependencies must be examined before the
next subgate. Context remains synthetic and all admission flags false.
Owner validation of the new path is pending.


## NV-I3.0A.2B.2b — Original getter and selection logic

Owner A.2B.2a (4a7e58c) passed with original _nv016950rm returning,
parent status zero, zero synthetic final services, unchanged outputs.
All six PMU bindings select the same 43-byte original _nv052308rm.
Evidence: target/nvi3-0a/final-hal-Krrg7P/gp104-acr-final-hal.json.

--reconcile-pmu revalidates the full prior A.2B.1 and A.2B.2a reports.
It then executes the selected original getter using 36 independent
synthetic 32-bit read inputs, including every single bit. The only new
fixture is a private CPU emulator read-response boundary, checked
against the exact relocated call, arguments, caller and one read per
getter invocation. No physical register is read or written, no fuse
is changed, and no authentication result is modeled.

Two complete GP104 parent scenarios with PMU present use the original
setter and original getter. Expected primary tag pairs are 26/1a and
24/19 respectively, followed by the same original fallback 23/18
and the six auxiliary lookups. Exact original lookup pointers,
original decode hashes, allocation ownership and final parent return
remain mandatory. Both output sets must equal the null-PMU baseline.
This tests selection logic conditional on synthetic input, NOT the
real hardware PMU state or the signature authentication policy.
The default and --reconcile-final modes retain their prior reports.
All admission flags remain false; owner execution pending.
