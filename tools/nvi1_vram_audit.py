#!/usr/bin/env python3
"""NV-I1 read-only candidate inventory; PASS is NOT a hardware safety gate."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

GIB = 1 << 30
# Exact baseline anchors. These deliberately detect drift, not certify safety.
REVIEW = [
    ("VRAM-01", "src/nvidia/kernel/rmapi_engine.rs", "vram_cursor: 0x7_fd00_0000", "constructor-default"),
    ("VRAM-02", "src/nvidia/kernel/rmapi_engine.rs", "vram_floor: 0x7_e000_0000", "constructor-default"),
    ("VRAM-03", "src/nvidia/kernel/rmapi_engine.rs", "self.vram_cursor = 0x7_fd00_0000", "live-gv100"),
    ("VRAM-04", "src/nvidia/kernel/rmapi_engine.rs", "self.vram_floor = 0x7_e000_0000", "live-gv100"),
    ("VRAM-05", "src/nvidia/kernel/rmapi_engine.rs", "self.vram_cursor = 0x3_fd00_0000", "live-legacy"),
    ("VRAM-06", "src/nvidia/kernel/rmapi_engine.rs", "self.vram_floor = 0x3_e000_0000", "live-legacy"),
    ("VRAM-07", "src/nvidia/kernel/rmapi_node.rs", "last: 0x7_dfff_ffff", "live-gv100-rmapi"),
    ("VRAM-08", "src/nvidia/kernel/rmapi_node.rs", "last: 0x3_dfff_ffff", "live-legacy-rmapi"),
    ("VRAM-09", "src/nvidia/kernel/pmu_bringup.rs", "const NVENC_UCODE_VRAM: u64 = 0x7_fd00_0000", "live-gv100-firmware"),
    ("VRAM-10", "src/nvidia/src/rmapi/memory.rs", "last: 0x7_eef5_ffff", "test-fixture"),
    ("VRAM-11", "src/nvidia/src/gpu/pmu_ls_start.rs", "instance_address: 0x7_fdf7_e000", "trace-input-callers-open"),
    ("VRAM-12", "src/nvidia/src/gpu/pmu_ls_start.rs", "surface_address: 0x7_fdb9_8000", "trace-input-callers-open"),
    ("VRAM-13", "src/nvidia/kernel/gsp_bringup.rs", "const GSP_DEFAULT_FB_SIZE: u64 = 16u64 << 30", "gsp-fallback"),
    ("VRAM-14", "src/nvidia/src/rmapi/gpu.rs", "0x200_0000 // 32 GiB in KiB", "rmapi-reporting"),
    ("VRAM-15", "src/nvidia/kernel/uvm_interface_ffi.rs", "iface.set_pma_base(0x4_0000_0000)", "live-gv100-uvm"),
    ("VRAM-16", "src/nvidia/src/uvm/interface_dispatch.rs", "fb_size_bytes: 32 * 1024 * 1024 * 1024", "gv100-descriptor"),
    ("VRAM-17", "src/nvidia/kernel/uvm_interface_ffi.rs", "UvmGpuDescriptor::tesla_v100_32gb(uuid)", "live-gv100-descriptor"),
    ("VRAM-18", "src/nvidia/kernel/rmapi_node.rs", "fb_size: gpu.bar1_size", "pci-aperture-not-capacity"),
]
HEX = re.compile(r"\b0x[0-9a-fA-F_]+\b")
SEM = re.compile(r"\b(?:vram|vidmem|framebuffer|fb|bar1|pma|video|local_memory|pramin|ucode|instance|surface)[A-Za-z0-9_]*\b", re.I)
CAP = re.compile(r"\b(?:[1-9][0-9]*(?:u64|ULL|UL)?)\s*(?:<<\s*30|\*\s*1024\s*\*\s*1024\s*\*\s*1024)\b", re.I)
UNITS = re.compile(r"\b(?:GiB|GB|MiB|KiB)\b", re.I)
PREFIXES = ("src/nvidia/kernel/", "src/nvidia/src/", "kernel-open/nvidia/")
SUFFIXES = (".rs", ".c", ".h")

def candidates(line):
    # Not a parser: include comments, tests, GPU VA, masks and trace literals.
    # Large hex literals are intentionally broad; semantic sizes catch shifts
    # and multiplications. Decimal-only and indirect expressions may be missed.
    big = [m.group() for m in HEX.finditer(line)
           if int(m.group().replace("_", ""), 16) >= GIB]
    semantic = bool(SEM.search(line) and (CAP.search(line) or UNITS.search(line)))
    return big, semantic

def collect(root, paths, review=REVIEW):
    anchors = []
    inventory = []
    by_path = {}
    errors = []
    for rel in sorted(set(paths)):
        if not rel.startswith(PREFIXES) or not rel.endswith(SUFFIXES):
            continue
        try:
            lines = (root / rel).read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError) as exc:
            errors.append({"path": rel, "error": str(exc)})
            continue
        by_path[rel] = lines
        for n, line in enumerate(lines, 1):
            big, semantic = candidates(line)
            if big or semantic:
                inventory.append({"path": rel, "line": n, "text": line.strip(),
                                  "large_hex": big, "semantic_size": semantic})
    for key, rel, anchor, kind in review:
        hits = [n for n, line in enumerate(by_path.get(rel, []), 1) if anchor in line]
        anchors.append({"id": key, "path": rel, "anchor": anchor, "kind": kind,
                        "lines": hits, "status": "present" if len(hits) == 1 else "drift"})
    return {"files_scanned": len(by_path), "anchors": anchors,
            "candidates": inventory, "errors": errors,
            "inventory_complete": not errors,
            "baseline_anchors_match": all(a["status"] == "present" for a in anchors),
            "hardware_qualified": False, "runtime_closure": False}

def self_test():
    assert candidates("self.vram_floor = 0x3_e000_0000;")[0] == ["0x3_e000_0000"]
    assert candidates("let fb_size = 16u64 << 30;")[1]
    assert candidates("fb_size_bytes: 32 * 1024 * 1024 * 1024,")[1]
    assert not any(candidates("let reg = 0x100ce0;"))
    # Broad inventory must include non-address literals for manual triage.
    assert candidates("let mask = 0xffff_ffff;")[0]
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        rel = "src/nvidia/kernel/example.rs"
        p = root / rel
        p.parent.mkdir(parents=True)
        a = ("T", rel, "vram_floor = 0x3_e000_0000", "fixture")
        p.write_text(a[2] + "\n", encoding="utf-8")
        assert collect(root, [rel], [a])["baseline_anchors_match"]
        p.write_text(a[2] + "\n" + a[2] + "\n", encoding="utf-8")
        assert not collect(root, [rel], [a])["baseline_anchors_match"]
        p.write_text("changed\n", encoding="utf-8")
        assert not collect(root, [rel], [a])["baseline_anchors_match"]
        p.unlink()
        assert not collect(root, [rel], [a])["inventory_complete"]
    print("NVDRIVER_NVI1_SELF_TEST=PASS")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--source-root", type=Path, default=Path.cwd())
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if args.json_out is None:
        parser.error("--json-out is required for inventory")
    root = args.source_root.resolve()
    git = lambda *a: subprocess.check_output(["git", "-C", str(root), *a])
    if Path(git("rev-parse", "--show-toplevel").decode().strip()).resolve() != root:
        parser.error("--source-root must be the git repository root")
    paths = git("ls-files", "-z").decode("utf-8").split("\0")
    result = collect(root, paths)
    result["head"] = git("rev-parse", "HEAD").decode().strip()
    result["worktree_dirty"] = bool(git("status", "--porcelain", "--untracked-files=no"))
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    ok = result["inventory_complete"] and result["baseline_anchors_match"]
    print("NVDRIVER_NVI1_INVENTORY=" + ("PASS" if ok else "REVIEW_REQUIRED"),
          "files=" + str(result["files_scanned"]),
          "candidates=" + str(len(result["candidates"])),
          "anchors=" + str(len(result["anchors"])),
          "drift=" + str(sum(a["status"] != "present" for a in result["anchors"])),
          "hardware_qualified=false runtime_closure=false")
    return 0 if ok else 1

if __name__ == "__main__":
    raise SystemExit(main())
