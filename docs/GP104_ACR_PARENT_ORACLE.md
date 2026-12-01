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
