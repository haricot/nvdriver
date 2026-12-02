#!/usr/bin/env python3
"""Extract GP104/GV100 NVDEC HAL differences from the pinned original ELF.

Consumes the constructor-binding audit. No execution of the ELF or firmware,
no hardware access. Relocations identify candidates, not executed targets.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from elftools.elf.elffile import ELFFile

SHA = "5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b"
TRACER = "fbe20783002b8c6711d008c4b1c264227660a3e9"
PAIRS = {
    ("OBJBSP", "0x260"): ("_nv018230rm", "_nv018229rm"),
    ("OBJBSP", "0x270"): ("_nv018224rm", "_nv018225rm"),
    ("MemorySystem", "0xcc0"): ("_nv045387rm", "_nv045386rm"),
    ("MemorySystem", "0xdc8"): ("_nv044493rm", "_nv044494rm"),
    ("OBJMC", "0x158"): ("_nv043619rm", "_nv043618rm"),
    ("KernelFifo", "0x170"): ("_nv040326rm", "_nv040327rm"),
    ("KernelFifo", "0x1b8"): ("_nv040256rm", "_nv040255rm"),
}
# Common selected bodies or known GV100 consumer/producer anchors.
# Inclusion does not establish a GP104 binding for an untraced slot.
CONTEXT = (
    "_nv005811rm", "_nv006624rm", "_nv018167rm", "_nv045174rm",
    "_nv045404rm", "_nv046026rm", "_nv046934rm", "_nv046969rm",
    "_nv046468rm", "_nv052308rm", "_nv016965rm",
)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def validate_bindings(report):
    require(report["source_sha256"] == SHA, "binding source identity")
    require(report["tracer_commit"] == TRACER, "binding tracer identity")
    require(report["selectors"] == {
        "gp104": 0x1f, "gv100": 0x23, "rm": 2, "tegra": 0, "display": 20,
    }, "binding selectors")
    require(report["gv100_baseline_mismatches"] == 0, "GV100 baseline drift")
    require(report["constructor_callees_stubbed"] is True
            and report["engine_bodies_executed"] is False
            and report["physical_gpu_access"] is False,
            "binding scope")
    rows = report["rows"]
    keys = [(row["class"], row["kind"], row["offset"]) for row in rows]
    require(len(keys) == len(set(keys)) == 30, "binding row coverage")
    require(all(row["baseline_matches"] is True for row in rows), "baseline row")
    differences = [row for row in rows if row["classification"] == "different"]
    slots = {
        (row["class"], row["offset"]):
        (row["gv100"]["function"], row["gp104"]["function"])
        for row in differences if row["kind"] == "slots"
    }
    require(slots == PAIRS, "unexpected function differences")
    properties = [row for row in differences if row["kind"] == "properties"]
    require(len(properties) == 1, "property differences")
    prop = properties[0]
    require((prop["class"], prop["offset"]) == ("OBJBSP", "0x423")
            and prop["gv100"]["value"] == "0x0" and prop["gp104"] is None,
            "unexpected property observation")
    require(sum(row["classification"] == "same" for row in rows) == 21,
            "same row count")
    missing = [row for row in rows if row["classification"] == "unobserved_both"]
    require(len(missing) == 1 and missing[0]["class"] == "OBJBSP"
            and missing[0]["offset"] == "0xf9"
            and missing[0]["gv100"] is None and missing[0]["gp104"] is None,
            "unobserved row")
    return differences


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rm-object", type=Path, required=True)
    parser.add_argument("--bindings", type=Path, required=True)
    parser.add_argument("--json-out", type=Path, required=True)
    args = parser.parse_args()
    reference = args.rm_object.resolve(strict=True)
    bindings = args.bindings.resolve(strict=True)
    output = args.json_out.resolve()
    require(output not in (reference, bindings) and not output.exists(), "unsafe output")
    require(reference.stat().st_size <= 256 * 1024 * 1024, "reference size")
    require(bindings.stat().st_size <= 4 * 1024 * 1024, "bindings size")
    require(digest(reference) == SHA, "reference SHA mismatch")
    raw_bindings = bindings.read_bytes()
    differences = validate_bindings(json.loads(raw_bindings))
    names = sorted(set(CONTEXT) | {name for pair in PAIRS.values() for name in pair})
    bodies = {}
    with reference.open("rb") as stream:
        elf = ELFFile(stream)
        require(elf["e_machine"] == "EM_X86_64", "ELF architecture")
        idx = elf.get_section_index(".text")
        text_section = elf.get_section(idx)
        table = elf.get_section_by_name(".symtab")
        symbols = list(table.iter_symbols())
        for name in names:
            matches = [s for s in symbols if s.name == name and s["st_shndx"] == idx
                       and s["st_info"]["type"] == "STT_FUNC" and s["st_size"] > 0]
            spans = {(s["st_value"], s["st_size"]) for s in matches}
            require(len(spans) == 1, f"{name}: missing or ambiguous text symbol")
            start, size = spans.pop()
            require(size <= 0x20000 and start + size <= text_section["sh_size"],
                    f"{name}: invalid extraction span")
            bodies[name] = {
                "start": hex(start), "size": size,
                "disassembly": subprocess.check_output([
                    "objdump", "-dr", "-M", "intel", "--no-show-raw-insn",
                    "-j", ".text", f"--start-address={start}",
                    f"--stop-address={start + size}", str(reference),
                ], text=True, timeout=120),
                "relocations": [],
            }
            print(f"EXTRACTED={name} SIZE={size}")
        spans = [(int(body["start"], 16), int(body["start"], 16) + body["size"], name)
                 for name, body in bodies.items()]
        relocations = elf.get_section_by_name(".rela.text")
        require(relocations["sh_info"] == idx and relocations.is_RELA(), "text relocations")
        linked = elf.get_section(relocations["sh_link"])
        for rel in relocations.iter_relocations():
            offset = rel["r_offset"]
            owners = [name for lo, hi, name in spans if lo <= offset < hi]
            if not owners:
                continue
            symbol = linked.get_symbol(rel["r_info_sym"])
            section = symbol["st_shndx"]
            kind = rel["r_info_type"]
            addend = rel["r_addend"]
            row = {
                "offset": hex(offset), "type": kind, "symbol": symbol.name,
                "section": elf.get_section(section).name if isinstance(section, int) else section,
                "symbol_value": hex(symbol["st_value"]), "addend": addend,
                "symbol_plus_addend": hex(symbol["st_value"] + addend),
            }
            # Only a candidate for instructions with a terminal rel32 field.
            if kind in (2, 4):
                row["rel32_candidate"] = hex(symbol["st_value"] + addend + 4)
            for name in owners:
                bodies[name]["relocations"].append(row)
    require(digest(reference) == SHA, "reference changed")
    require(bindings.read_bytes() == raw_bindings, "bindings changed")
    result = {
        "source_sha256": SHA, "bindings_sha256": hashlib.sha256(raw_bindings).hexdigest(),
        "differences": differences, "functions": bodies,
        "physical_gpu_access": False, "original_bodies_executed": False,
        "firmware_executed": False, "transport_qualified": False,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print("NVDRIVER_NVI3_0B3C4B6A2_DELTA_BODIES=OBSERVED "
          f"pairs={len(PAIRS)} functions={len(bodies)} property_unobserved=1 "
          "physical_gpu_access=false")
    print(f"REPORT={output}")


if __name__ == "__main__":
    main()
