# NV-I2C.2 — Transactional Runtime Activation (offline)
Baseline d41d4928e36c2baf4f500e3166d216796ab98d70; owner reported cumulative 97 integration tests PASS.
Upstream master faf69d527585e6e98b866774df315481265a6566 at review.
Fork only; no native activation or hardware access.

## Source audit
- kernel/rmapi_engine.rs:2590–2642: mandatory dummy/runlist/context
  allocation failures are ignored and active is set unconditionally.
- Same file:3755–3770: pool selection returns void, can silently lack
  a slot, or select an already-active GPU.
- kernel/rmapi_node.rs:781–806: facts.video published before engine
  activation, modeset registered without checking engine success.
- adapter_start.rs:1676–1704: fallback FECS size and unconditional
  stage-3 success after the void activation call.
- kernel/rmapi_engine.rs:2311 onward: existing teardown is not a
  qualified Pascal retirement proof; do not assume completion of bounded
  preemption loops or transplant GV100 BAR1/fault paths.
- rmapi_node.rs:810–828 clears facts.video after engine deactivation.
  The future shared admission gate must close before consumer drain.
These paths are unchanged by this patch.

## Contract
gpu::gp10x_activation::Plan requires actual typed gp10x_fecs::Discovery
(including the 34-placement InitialAllocations), exact capture and
Projection, and seven explicit modeled evidence assertions. These
are NOT independently established native facts. No synthetic default
size, no guessing hardware readiness. Plan can be copied, so the real
owner must enforce unique boot generation and one transaction per owner.

Transaction owns its backend and keeps an explicit phase and rollback
cursor. Prepare order: reserve all ranges and private engine slot;
initialize internal resources with visibility; prepare engines (including
construction/validation of the golden context, not a pre-reservation
assertion); stage
RMAPI/framebuffer/UVM/modeset privately; one shared publish commit.
No provider implementation is supplied. Every forward step must be
fallible; attempted operations can have partial side effects. Publication
failure must externally fail closed, even before rollback. The model
is_active flag alone is NOT an actual shared native visibility gate.

Any failed step triggers cleanup even if a step was not reached, because
firmware may already have been started and failed calls may have
partially executed. Undo must be safe and idempotent in all cases:
close admission; drain consumers/references; prove hardware quiescence;
discard private state; release reservations last. On failure stop, keep
the exact unfinished cleanup step and report primary plus cleanup error.
Never proceed past failed retirement. Explicit retire retries that step
only, using the same owned backend. No reactivation after retirement.
No automatic Drop writes or hardware cleanup. Native owner must keep the
transaction alive through retirement or verified terminal device removal.

Check current binding before and after each forward and cleanup call.
Model is_active also checks current binding, so invalidation after commit
refuses admission even before explicit retirement. This is not a native
synchronization primitive.
If continuity/geometry is lost, no further IO until independently
established continuity; never replay saved state across unverified reset
or power loss. A binding getter is a modeled assertion; actual provider
must serialize lifecycle and enforce real owner continuity. If a release
has executed but its post-check fails, completion is uncertain and
retry must be idempotent, not a second release.

## Validation
cargo test --locked --release -p nv-rs-core --test gp10x_transactional_activation -- --nocapture

Eleven tests use actual FECS discovery through host mock, typed preflight,
all seven missing evidence conditions, successful activation/retirement,
all five forward failures, all 25 forward+rollback failure pairs,
all five normal retirement failures, stale/foreign binding, continuity
loss at each forward and undo step, active invalidation, independent
transactions and source exclusion. Expected cumulative 108 integration tests. No kernel production
file changed. No actual firmware, native scrub, golden context, allocation,
runtime publication, quarantine or hardware retirement proof.

## Next
NV-I3: native Pascal firmware/engine initialization audit and provider
closure. Need independently sourced actual WPR/VPR extents, real owner
continuity/quarantine, authenticated FECS/GPCCS and golden contexts,
bounded engine and CE execution/retirement, PTE/mapping ABI, PMA pins,
Max-Q power/thermal safety, and shared visibility gate before wiring.
Keep existing GV100 path and Pascal class 0x40 exclusion unchanged.
No module load, clocks or upstream submission.
