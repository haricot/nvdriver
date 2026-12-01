#!/usr/bin/env python3
"""NV-I3.0: verify committed source inventory; no device access."""
import argparse
import collections
import json
from pathlib import Path
import re
import subprocess
import sys

STATES = {"GV100_ONLY", "REUSE_CANDIDATE", "PARTIAL", "UNWIRED", "OFFLINE"}
MANIFEST = Path(__file__).with_name("nvi3_pascal_firmware_inventory.json")

def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], stderr=subprocess.PIPE)

def validate(m):
    if not re.fullmatch(r"[0-9a-f]{40}", m["baseline"]):
        raise ValueError("invalid baseline")
    seen, paths = set(), set()
    if not m["entries"]:
        raise ValueError("empty inventory")
    for e in m["entries"]:
        p = e["path"]
        if (e["id"] in seen or p in paths or e["state"] not in STATES
                or not re.fullmatch(r"[0-9a-f]{40}", e["blob"])
                or not p.startswith(("src/nvidia/", "tools/"))
                or ".." in Path(p).parts or not e["anchor"]):
            raise ValueError("invalid inventory row: " + e["id"])
        seen.add(e["id"])
        paths.add(p)

def compare(m, read):
    drift = []
    for e in m["entries"]:
        try:
            blob, data = read(e["path"])
        except (KeyError, subprocess.CalledProcessError):
            drift.append({"id": e["id"], "reason": "missing"})
            continue
        if blob != e["blob"]:
            drift.append({"id": e["id"], "reason": "blob_changed"})
        elif e["anchor"] not in data:
            drift.append({"id": e["id"], "reason": "anchor_missing"})
    return drift

def self_test():
    e = {"id":"FW01","path":"src/nvidia/test.rs","state":"OFFLINE",
         "blob":"a"*40,"anchor":"reviewed","detail":"fixture"}
    m = {"baseline":"b"*40,"entries":[e]}
    validate(m)
    assert compare(m,lambda p:("a"*40,"reviewed")) == []
    assert compare(m,lambda p:("c"*40,"reviewed"))[0]["reason"] == "blob_changed"
    assert compare(m,lambda p:("a"*40,"different"))[0]["reason"] == "anchor_missing"
    assert compare(m,lambda p:{}[p])[0]["reason"] == "missing"
    for rows in [[], [e,e], [dict(e,state="QUALIFIED")], [dict(e,path="../secret")]]:
        try:
            validate(dict(m,entries=rows))
        except ValueError:
            pass
        else:
            raise AssertionError("invalid manifest admitted")
    print("NVDRIVER_NVI3_0_SELF_TEST=PASS negative_cases=7")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--source-root", type=Path, default=Path.cwd())
    parser.add_argument("--ref", default="HEAD")
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if args.json_out is None:
        parser.error("--json-out required")
    m = json.loads(MANIFEST.read_text())
    validate(m)
    ref = git(args.source_root, "rev-parse", "--verify", args.ref+"^{commit}").decode().strip()
    def read(path):
        blob = git(args.source_root, "rev-parse", "--verify", ref+":"+path).decode().strip()
        data = git(args.source_root, "cat-file", "blob", blob).decode("utf-8")
        return blob, data
    drift = compare(m, read)
    ancestry = subprocess.run(["git","-C",str(args.source_root),"merge-base",
        "--is-ancestor",m["baseline"],ref],capture_output=True).returncode == 0
    result = {"ref":ref,"baseline":m["baseline"],"upstream":m["upstream"],
        "baseline_ancestor":ancestry,"inventory":m["entries"],"drift":drift,
        "states":dict(collections.Counter(e["state"] for e in m["entries"])),
        "runtime_closure":False,"hardware_qualified":False,"scope":m["scope"]}
    args.json_out.parent.mkdir(parents=True,exist_ok=True)
    args.json_out.write_text(json.dumps(result,indent=2)+"\n")
    status = "PASS" if ancestry and not drift else "REVIEW_REQUIRED"
    print(f"NVDRIVER_NVI3_0_INVENTORY={status} ref={ref[:12]} "
          f"sources={len(m['entries'])} drift={len(drift)} "
          "runtime_closure=false hardware_qualified=false")
    return 0 if status == "PASS" else 1

if __name__ == "__main__":
    sys.exit(main())
