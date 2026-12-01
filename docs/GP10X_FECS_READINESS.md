# NV-I2C.1 — GP10x FECS readiness and response validation (offline)
Baseline 45546190a27c65e2342d0f16f763c9c050753c40; owner reported cumulative 87 tests PASS.
Upstream master faf69d527585e6e98b866774df315481265a6566 at review.

## Source discrepancies
- legacy_hal.rs:1158,1318: 0x409040 labeled mailbox0; method data/push
  0x409500/504; immediate read rather than documented poll.
- adapter_start.rs:1593–1620: exhausted Poll32 loop does not return error.
  Lines 1676–1684 accept any >=4096 except all-ones, including 0xbadf1201;
  other values can become fabricated 0x180000 fallback.
- gpu/gr_fecs_start.rs and fecs_mailbox.rs: existing mailbox0 0x409800,
  ready == 1, main method 0x10, data zero, wait for nonzero. Existing wait
  returns Completion with status, so outer Ok is not sufficient.
- Independent Nouveau v6.18:
  https://github.com/torvalds/linux/blob/v6.18/drivers/gpu/drm/nouveau/nvkm/engine/gr/gf100.c#L957
  main size query clears 0x409800, submits data 0 and method 0x10, waits
  up to 2000 ms for nonzero. External firmware startup at L1751 loads or
  securely bootstraps FECS/GPCCS, clears mailbox0, starts both, waits for
  bit0, sets watchdog then requests sizes. GP102/104/107 use gf100_gr_init.
  This is protocol evidence, not proof of physical GP10x readiness.
  No claim that the discrepancy caused the reported GP106 sentinel.

## New model
gpu::gp10x_fecs reuses existing FECS_MAILBOX0, method constant and
fecs_mailbox::submit (clear_index=0 skips its optional clear). Explicit
mailbox clear plus verified zero precedes method submission. The provider
must establish authenticated firmware/protocol, fresh boot with pre-start
clear, serialized method access and no stale work. These are modeled
assertions, not a native owner. The provider's prepare_submit must preserve
the cleared mailbox and not submit a competing method. Real provider
must implement actual ordering/access/power, monotonic timer and yield.
No live provider or firmware bootstrap is added.

Ready == 1 is a conservative qualification policy based on existing RM
reference (Nouveau tests bit0). Reject other nonzero ready words, PRI
0xbadXXXXX and all-ones at every read. No synthetic context-size fallback.
Use one elapsed-time budget <= 2 seconds across ready, clear, submit and
response; poll count independently bounded <= 1,000,000 per wait even if
timer stalls. Check clock before/after reads; expiration cannot be
overridden by a late response. Provider operations themselves must be
bounded; this is not a preemptive watchdog. Clock failure/regression
fails closed. Reuse Projection::preflight to validate context word and
all 34 initial reservations. The result is a modeled allocation plan,
not golden image construction or GR readiness.

Gate is one attempt per current owner/boot generation, poisoned before
provider access. Timeout, uncertain writes, invalid response or provider
error prevent retry on that gate. Actual native owner must persist the
gate and retire/quarantine old work before establishing a unique new
generation; recreating a gate with reused identity is not permitted.
No existing legacy/GV100 runtime path changed.

## Qualification
cargo test --locked --release -p nv-rs-core --test gp10x_fecs_readiness -- --nocapture

Ten tests: exact reference sequence across five chips, evidence and budget,
ready timeout/poll count, PRI rejection, stale clear/ready, response size
and timeout, all eleven modeled operation failures, timer regression/late
response, live source exclusion. Expected cumulative 97 integration tests.
Host model only. No actual FECS/GPCCS initialization, watchdog programming,
ACR, firmware authentication, ZCULL/PM sizes, golden context generation,
kernel provider, global quarantine or hardware qualification. No module
loading, clocks or upstream submission.

Next NV-I2C.2: transactional activation contract, then real initialization
and persistent owner wiring only after complete reservation/firmware and
retirement evidence. Preserve current Pascal exclusion until qualified.
