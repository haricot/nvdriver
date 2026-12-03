#!/usr/bin/env python3
"""Offline three-chip Falcon ownership constructor and body inventory.

The constructor tracer stubs callees. Disassembly is not an execution trace.
No register access, engine reset, firmware loading, or admission.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from elftools.elf.elffile import ELFFile
import nvi3_gp104_nvdec_binding_audit as binding
from nvi3_gp104_firmware_provenance import MAX_OBJECT
from nvi3_gp104_nvdec_bundle_audit import read_bounded

# Explicit offsets in the pinned GV100 constructor inventory. The other
# chips must select their own bindings; no GV100 value is a default.
SLOTS = {
    "OBJBSP": ("0x1c8", "0x1d0", "0x1d8", "0x1e0", "0x238", "0x260",
               "0x270", "0x3c8", "0x3d8"),
    "OBJFIFO": ("0x2f0", "0x4f8", "0x700"),
    "KernelFifo": ("0x170", "0x1b8"),
    "OBJMC": ("0x148", "0x150", "0x158", "0x188", "0x190"),
    "OBJLSFM": tuple(hex(i) for i in range(0x100, 0x190, 8)),
    "OBJACR": ("0x100", "0x148", "0x150", "0x1b0", "0x1c0", "0x370"),
}
PROPERTIES = {
    "OBJBSP": ("0x50", "0xf8", "0xf9", "0xfa", "0xfb", "0xfc", "0x423"),
    "OBJFIFO": ("0x50", "0x7c1", "0x7ce"),
    "OBJLSFM": ("0x50", "0x190", "0x191"),
    "OBJACR": ("0x50", "0x37f", "0x380", "0x382", "0x385", "0x386",
               "0x387", "0x388", "0x38b", "0x391", "0x392", "0x393"),
}
CHIPS = {"gv100": 0x23, "gp106": 0x20, "gp104": 0x1f}
CONTEXT = ("_nv028412rm", "_nv021629rm", "_nv043190rm", "_nv046468rm",
           "_nv027760rm", "_nv027812rm", "_nv028098rm", "_nv040255rm",
           "_nv043618rm", "_nv043619rm", "_nv046984rm", "_nv005811rm",
           "_nv006624rm")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def classify(captures, classes):
    rows = []
    for label, slots in SLOTS.items():
        for group, offsets, key in (
            ("slots", slots, "hal_slots"),
            ("properties", PROPERTIES.get(label, ()), "hal_properties"),
        ):
            for offset in offsets:
                values = {chip: captures[chip][label][group][offset] for chip in CHIPS}
                require(values["gv100"] == classes[label][key].get(offset),
                        f"GV100 baseline drift: {label}+{offset}")
                rows.append(dict(owner=label, group=group, offset=offset,
                                 values=values,
                                 gp104_gp106_equal=values["gp104"] == values["gp106"]))
    return rows


def extract_bodies(reference, names):
    bodies = {}
    with reference.open("rb") as stream:
        elf = ELFFile(stream)
        require(elf["e_machine"] == "EM_X86_64", "ELF architecture")
        idx = elf.get_section_index(".text")
        text = elf.get_section(idx)
        symbols = elf.get_section_by_name(".symtab")
        spans = {name: set() for name in names}
        for symbol in symbols.iter_symbols():
            if (symbol.name in spans and symbol["st_shndx"] == idx
                    and symbol["st_info"]["type"] == "STT_FUNC"
                    and symbol["st_size"] > 0):
                spans[symbol.name].add((symbol["st_value"], symbol["st_size"]))
        for name, candidates in sorted(spans.items()):
            require(len(candidates) == 1, f"ambiguous or missing body: {name}")
            start, size = candidates.pop()
            require(0 < size <= 0x20000 and start + size <= text["sh_size"],
                    f"body bounds: {name}")
            bodies[name] = {
                "start": hex(start), "size": size,
                "disassembly": subprocess.check_output(
                    ["objdump", "-dr", "-M", "intel", "--no-show-raw-insn",
                     "-j", ".text", f"--start-address={start}",
                     f"--stop-address={start + size}", str(reference)],
                    text=True, timeout=120),
                "relocations": [],
            }
        intervals = [(int(body["start"], 16),
                      int(body["start"], 16) + body["size"], name)
                     for name, body in bodies.items()]
        rels = elf.get_section_by_name(".rela.text")
        require(rels.is_RELA() and rels["sh_info"] == idx, "text relocation table")
        linked = elf.get_section(rels["sh_link"])
        for rel in rels.iter_relocations():
            off = rel["r_offset"]
            for lo, hi, name in intervals:
                if lo <= off < hi:
                    sym = linked.get_symbol(rel["r_info_sym"])
                    sec = sym["st_shndx"]
                    bodies[name]["relocations"].append({
                        "offset": hex(off), "type": rel["r_info_type"],
                        "symbol": sym.name,
                        "section": elf.get_section(sec).name if isinstance(sec, int) else sec,
                        "symbol_value": hex(sym["st_value"]), "addend": rel["r_addend"],
                    })
    return bodies


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rm-object", type=Path, required=True)
    parser.add_argument("--parity", type=Path, required=True)
    parser.add_argument("--json-out", type=Path, required=True)
    args = parser.parse_args()
    require(__debug__, "assertions must be enabled")
    reference = args.rm_object.resolve(strict=True)
    output = args.json_out.resolve()
    require(not output.exists() and output not in
            (reference, args.parity.resolve()), "unsafe output")
    require(reference.stat().st_size <= MAX_OBJECT and digest(reference) == binding.DIGEST,
            "exact RM identity")
    receipt = read_bounded(args.parity, 4 * 1024 * 1024)
    parity = json.loads(receipt)
    require(parity["source_sha256"] == binding.DIGEST
            and parity["bundle"] == "0x1146f18"
            and parity["inventory_sha256"] ==
            "0ce938c24decaa8389a8dbdab0587c2dfee157eabdf6a3bd13e1558382032b3d"
            and len(parity["records"]) == 6
            and parity["native_unpack_parity"] is True
            and parity["native_prepare_parity"] is True
            and parity["signature_placement_parity"] is True
            and parity["firmware_admitted"] is False
            and parity["physical_gpu_access"] is False
            and parity["firmware_executed"] is False, "6b.2 receipt scope")
    baseline = json.loads(binding.pinned(binding.REPORT))
    require(baseline["original_sha256"] == binding.DIGEST
            and baseline["chip_hal"] == "0x23", "GV100 baseline identity")
    classes = {row["class_label"]: row for row in baseline["classes"]}
    binding.SELECTED = SLOTS
    binding.PROPERTIES = PROPERTIES
    source = binding.tracer_source(reference)
    captures = {chip: binding.capture(source, selector, classes)
                for chip, selector in CHIPS.items()}
    rows = classify(captures, classes)
    # Include the GP104-selected targets of every audited slot plus the
    # context anchors. Missing bindings remain explicit in the report.
    names = set(CONTEXT)
    for row in rows:
        if row["group"] == "slots":
            for value in row["values"].values():
                if value is not None:
                    names.add(value["function"])
    bodies = extract_bodies(reference, names)
    require(digest(reference) == binding.DIGEST
            and read_bounded(args.parity, 4 * 1024 * 1024) == receipt,
            "input changed during audit")
    for row in rows:
        values = {chip: (value.get("function", value.get("value"))
                         if value else None)
                  for chip, value in row["values"].items()}
        print(f"{row['owner']}+{row['offset']} {row['group']} "
              f"GP104={values['gp104']} GP106={values['gp106']} GV100={values['gv100']}")
    report = {
        "source_sha256": binding.DIGEST,
        "parity_receipt_sha256": hashlib.sha256(receipt).hexdigest(),
        "tracer_commit": binding.BASE, "selectors": CHIPS,
        "rows": rows, "captures": captures, "functions": bodies,
        "gv100_baseline_mismatches": 0,
        "constructor_callees_stubbed": True,
        "engine_bodies_executed": False,
        "physical_gpu_access": False, "firmware_executed": False,
        "physical_topology_observed": False, "falcon_capacity_observed": False,
        "lsfm_ownership_proven": False, "firmware_admitted": False,
        "hardware_ownership_proven": False,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print("NVDRIVER_NVI3_0B3C4B6C1A_OWNERSHIP_BINDINGS=OBSERVED "
          f"chips=3 classes={len(SLOTS)} rows={len(rows)} bodies={len(bodies)} "
          "hardware_ownership_proven=false firmware_admitted=false")
    print(f"REPORT={output}")


if __name__ == "__main__":
    main()
