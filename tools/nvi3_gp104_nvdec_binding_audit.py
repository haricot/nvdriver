#!/usr/bin/env python3
"""Compare original GP104/GV100 NVDEC-related constructor bindings offline.

Reuse the pinned upstream constructor tracer, not its developer-local
decompilation inputs or its report-writing main. This is constructor
selection evidence with stubbed callees, not a hardware execution oracle.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
BASE = "fbe20783002b8c6711d008c4b1c264227660a3e9"
DIGEST = "5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b"
TRACER = "tools/gpu_engine_hal_bindings.py"
REPORT = "reports/gv100-engine-hal-bindings.json"
SELECTED = {
    "OBJBSP": ("0x1e0", "0x238", "0x260", "0x268", "0x270", "0x3c8", "0x3d8"),
    "MemorySystem": ("0xc68", "0xc78", "0xc80", "0xc88", "0xca0", "0xcb8",
                     "0xcc0", "0xdc8", "0xe98"),
    "OBJMC": ("0x150", "0x158", "0x188", "0x190"),
    "KernelFifo": ("0x170", "0x1b8"),
    "OBJSEC2": ("0x438",),
}
PROPERTIES = {"OBJBSP": ("0x50", "0xf8", "0xf9", "0xfa", "0xfb", "0xfc", "0x423")}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def pinned(path):
    return subprocess.check_output(
        ["git", "-C", str(ROOT), "show", f"{BASE}:{path}"], text=True
    )


def tracer_source(reference):
    source = pinned(TRACER)
    marker = '\nworklist = json.loads((ROOT / "reports/gpu-stage-engine-worklist.json").read_text())'
    require(source.count(marker) == 1, "unexpected tracer main boundary")
    source = source.split(marker, 1)[0]
    old = 'ORIGINAL = Path("/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary")'
    require(source.count(old) == 1, "unexpected tracer reference anchor")
    return source.replace(old, "ORIGINAL = Path(" + repr(str(reference)) + ")", 1)


def capture(source, chip, classes):
    ns = {"__file__": str(ROOT / TRACER), "__name__": "nvi3_nvdec_trace"}
    exec(compile(source, str(ROOT / TRACER), "exec"), ns)
    ns["CHIP_INDEX"] = chip
    require(ns["TEGRA_INDEX"] == 0 and ns["RM_INDEX"] == 2
            and ns["DISP_IP_INDEX"] == 20, "unexpected reference selectors")
    result = {}
    for label, wanted in SELECTED.items():
        cls = classes[label]
        top = cls["creation_routine"]
        state = ns["trace"](top)
        assembled = ns["assemble"](
            top, state, vtable=int(cls["class_vtable_rodata_offset"], 16)
        )
        result[label] = {
            "creator": top,
            "slots": {slot: assembled["hal_slots"].get(slot) for slot in wanted},
            "properties": {
                slot: assembled["hal_properties"].get(slot)
                for slot in PROPERTIES.get(label, ())
            },
            "binders": assembled["binders"],
            "property_binders": assembled["property_binders"],
            "selector_reads": assembled["argument_conventions"],
        }
        print(f"CONSTRUCTOR={label} CHIP={chip:#x}", flush=True)
    return result


def compare(gv, gp, classes):
    rows = []
    for label in SELECTED:
        for group, original in (("slots", "hal_slots"), ("properties", "hal_properties")):
            for slot, value in gv[label][group].items():
                expected = classes[label][original].get(slot)
                other = gp[label][group][slot]
                rows.append({
                    "class": label, "kind": group, "offset": slot,
                    "gv100_reference": expected, "gv100": value, "gp104": other,
                    "baseline_matches": expected == value,
                    "classification": (
                        "unobserved_both" if value is None and other is None
                        else "same" if value == other else "different"
                    ),
                })
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rm-object", type=Path, required=True)
    parser.add_argument("--json-out", type=Path, required=True)
    args = parser.parse_args()
    require(__debug__, "Python assertions must be enabled")
    reference = args.rm_object.resolve(strict=True)
    output = args.json_out.resolve()
    require(output != reference and not output.exists(), "unsafe output path")
    require(reference.stat().st_size <= 256 * 1024 * 1024, "reference size limit")
    with reference.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == DIGEST,
                "reference digest mismatch")
    baseline = json.loads(pinned(REPORT))
    require(baseline["original_sha256"] == DIGEST and baseline["chip_hal"] == "0x23",
            "baseline identity mismatch")
    classes = {row["class_label"]: row for row in baseline["classes"]}
    source = tracer_source(reference)
    gv = capture(source, 0x23, classes)
    gp = capture(source, 0x1f, classes)
    rows = compare(gv, gp, classes)
    with reference.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == DIGEST,
                "reference changed")
    mismatches = sum(not row["baseline_matches"] for row in rows)
    report = {
        "source_sha256": DIGEST, "tracer_commit": BASE,
        "selectors": {"gp104": 0x1f, "gv100": 0x23, "rm": 2, "tegra": 0, "display": 20},
        "gv100_baseline_mismatches": mismatches,
        "rows": rows, "gp104": gp, "gv100": gv,
        "constructor_callees_stubbed": True, "engine_bodies_executed": False,
        "physical_gpu_access": False, "firmware_executed": False,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    for row in rows:
        def value(item):
            return item.get("function", item.get("value")) if item else None
        print(f"{row['class']} {row['offset']} {row['classification']} "
              f"GV100={value(row['gv100'])} GP104={value(row['gp104'])}")
    print(f"REPORT={output}")
    print(f"NVDRIVER_NVI3_0B3C4B6A_BINDINGS={'OBSERVED' if not mismatches else 'PARTIAL'} "
          f"classes={len(SELECTED)} rows={len(rows)} baseline_mismatches={mismatches} "
          "physical_gpu_access=false")
    return int(mismatches != 0)


if __name__ == "__main__":
    raise SystemExit(main())
