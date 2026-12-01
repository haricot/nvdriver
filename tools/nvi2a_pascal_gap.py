#!/usr/bin/env python3
"""NV-I2A pinned upstream source evidence. No hardware access."""
import argparse
import json
from pathlib import Path
import subprocess

BASELINE = "faf69d527585e6e98b866774df315481265a6566"
MIB = 1 << 20
GIB = 1 << 30
# Expected occurrence counts on the reviewed snapshot, not safety assertions.
ANCHORS = [
    ("decoder", "src/nvidia/src/mmu/vram.rs", "let bytes = u64::from((raw >> 4) & 0x3f) << ((raw & 15) + 20);", 1),
    ("ecc", "src/nvidia/src/mmu/vram.rs", "bytes / 16 * 15", 1),
    ("gv100_dynamic", "src/nvidia/kernel/rmapi_engine.rs", "let (vram_cursor, vram_floor, _) = gv100_vram_window(vram_usable);", 1),
    ("legacy_cursor", "src/nvidia/kernel/rmapi_engine.rs", "self.vram_cursor = 0x3_fd00_0000;", 1),
    ("legacy_floor", "src/nvidia/kernel/rmapi_engine.rs", "self.vram_floor = 0x3_e000_0000;", 1),
    ("context_alloc_occurrences", "src/nvidia/kernel/rmapi_engine.rs", "if let Some(ctx_vram) = self.alloc_vram(main_sz, 0x1000) {", 2),
    ("legacy_rm_region", "src/nvidia/kernel/rmapi_node.rs", "last: 0x3_dfff_ffff,", 1),
    ("legacy_activation", "src/nvidia/kernel/rmapi_node.rs", ".activate_legacy(gpu_id, pci, profile, main_ctx_size);", 1),
    ("fecs_acceptance", "src/nvidia/kernel/adapter_start.rs", "if fecs_size >= 0x1000 && fecs_size != u32::MAX", 1),
    ("legacy_activation_call", "src/nvidia/kernel/adapter_start.rs", "crate::rmapi_node::activate_legacy_runtime(pci, profile, main_ctx_size);", 1),
    ("fecs_submit", "src/nvidia/src/gpu/legacy_hal.rs", "pub fn fecs_method_push_mmio(method: u32, data: u32) -> [MmioOp; 4]", 1),
    ("existing_wait", "src/nvidia/src/gpu/fecs_mailbox.rs", "pub fn wait<I: WaitIo>(io: &mut I, request: Request)", 1),
]

def arithmetic():
    floor, cursor = 0x3e0000000, 0x3fd000000
    reported = 0xbadf1201
    return {
        "legacy_floor": floor, "legacy_cursor_exclusive": cursor,
        "legacy_window_bytes": cursor - floor,
        "reported_gp106_fecs_word": reported,
        "accepted_by_current_size_predicate": reported >= 0x1000 and reported != 0xffffffff,
        "fits_empty_legacy_window": reported <= cursor - floor,
        "capacity_examples": [
            {"bytes": n * GIB, "legacy_window_in_bounds": cursor <= n * GIB}
            for n in (2, 4, 6, 8, 11, 12, 16, 24, 32)
        ],
    }

def check(sources, anchors=ANCHORS):
    result = []
    for name, path, anchor, expected in anchors:
        hits = [n for n, line in enumerate(sources[path].splitlines(), 1)
                if anchor in line]
        result.append({"id": name, "path": path, "lines": hits, "expected": expected,
                       "status": "present" if len(hits) == expected else "review"})
    return result

def self_test():
    a = arithmetic()
    assert a["legacy_window_bytes"] == 464 * MIB
    assert a["accepted_by_current_size_predicate"]
    assert not a["fits_empty_legacy_window"]
    assert not a["capacity_examples"][3]["legacy_window_in_bounds"]
    assert a["capacity_examples"][6]["legacy_window_in_bounds"]
    anchors = [("test", "f", "unique anchor", 1)]
    assert check({"f": "unique anchor\n"}, anchors)[0]["status"] == "present"
    assert check({"f": "changed\n"}, anchors)[0]["status"] == "review"
    assert check({"f": "unique anchor\nunique anchor\n"}, anchors)[0]["status"] == "review"
    print("NVDRIVER_NVI2A_SELF_TEST=PASS")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--source-root", type=Path, default=Path.cwd())
    p.add_argument("--ref", default=BASELINE)
    p.add_argument("--json-out", type=Path)
    args = p.parse_args()
    if args.self_test:
        self_test()
        return 0
    if args.json_out is None:
        p.error("--json-out is required")
    root = args.source_root.resolve()
    def git(*argv):
        return subprocess.check_output(["git", "-C", str(root), *argv], text=True)
    ref = git("rev-parse", "--verify", "--end-of-options", args.ref + "^{commit}").strip()
    sources = {path: git("show", ref + ":" + path) for path in sorted({a[1] for a in ANCHORS})}
    checks = check(sources)
    drift = sum(x["status"] != "present" for x in checks)
    ok = ref == BASELINE and drift == 0
    report = {"ref": ref, "baseline": BASELINE, "anchors": checks,
              "baseline_match": ref == BASELINE, "drift": drift,
              "arithmetic": arithmetic(), "hardware_qualified": False,
              "runtime_closure": False}
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("NVDRIVER_NVI2A_SNAPSHOT=" + ("PASS" if ok else "REVIEW_REQUIRED"),
          "ref=" + ref[:12], "anchors=" + str(len(checks)), "drift=" + str(drift),
          "hardware_qualified=false runtime_closure=false")
    return 0 if ok else 1

if __name__ == "__main__":
    raise SystemExit(main())
