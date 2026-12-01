#!/usr/bin/env python3
"""Find the exact indexed VPR reader binding and remaining transport bodies.

Static, hash-pinned ELF evidence only. No driver loading or GPU access.
A relocation candidate is not an executed call or selected HAL method.
"""
import argparse
import bisect
import hashlib
import io
import json
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

SHA = "5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--json-out", type=Path, required=True)
    args = parser.parse_args()
    raw = args.reference.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SHA:
        raise RuntimeError("reference SHA mismatch")
    elf = ELFFile(io.BytesIO(raw))
    idx = elf.get_section_index(".text")
    symtab = elf.get_section_by_name(".symtab")
    syms = list(symtab.iter_symbols())
    funcs = sorted((s["st_value"], s["st_value"] + s["st_size"], s.name)
                   for s in syms if s["st_shndx"] == idx
                   and s["st_info"]["type"] == "STT_FUNC"
                   and s["st_size"] > 0)
    by_name = {name: (lo, hi) for lo, hi, name in funcs}
    starts = [lo for lo, _, _ in funcs]
    prefix_end = []
    end = 0
    for _, hi, _ in funcs:
        end = max(end, hi)
        prefix_end.append(end)

    def owners(pc):
        j = bisect.bisect_right(starts, pc) - 1
        found = []
        while j >= 0 and prefix_end[j] > pc:
            lo, hi, name = funcs[j]
            if lo <= pc < hi:
                found.append(name)
            j -= 1
        return sorted(found)

    targets = {by_name[n][0]: n for n in ("_nv044833rm", "_nv031156rm")}
    rows = []
    unresolved = []
    names = {"_nv049615rm", "_nv060447rm", "_nv031156rm"}
    write_owners = owners(0x5dd4c0)
    if not write_owners:
        unresolved.append("write intermediary 0x5dd4c0")
    names.update(write_owners)
    # Include absolute pointer bindings and conventional rel32 call/jump
    # candidates. PC32 data-relative expressions are not classified as calls.
    for sec in elf.iter_sections():
        if not isinstance(sec, RelocationSection):
            continue
        dest = elf.get_section(sec["sh_info"])
        if not dest["sh_flags"] & 2 or not sec.is_RELA():
            continue
        table = elf.get_section(sec["sh_link"])
        symbols = syms if sec["sh_link"] == elf.get_section_index(".symtab") else list(table.iter_symbols())
        for rel in sec.iter_relocations():
            symbol = symbols[rel["r_info_sym"]]
            if symbol["st_shndx"] != idx:
                continue
            kind = rel["r_info_type"]
            if kind not in (1, 2, 4, 10, 11):
                continue
            addend = rel["r_addend"]
            candidate = symbol["st_value"] + addend + (4 if kind in (2, 4) else 0)
            target = targets.get(candidate)
            if target is None:
                continue
            off = rel["r_offset"]
            own = owners(off) if dest.name == ".text" else []
            row = {
                "target": target, "section": dest.name, "offset": hex(off),
                "relocation_type": kind, "symbol": symbol.name, "addend": addend,
                "candidate_address": hex(candidate), "owners": own,
            }
            rows.append(row)
            if target == "_nv044833rm":
                names.update(own)
                print("INDEXED_VPR_REFERENCE=", row)

    bodies = {}
    cache = {}
    for name in sorted(names):
        if name not in by_name:
            unresolved.append(name)
            continue
        lo, hi = by_name[name]
        # Never silently truncate a candidate constructor.
        if hi - lo > 0x20000:
            unresolved.append(f"{name}: body exceeds extraction bound")
            continue
        key = (lo, hi)
        if key not in cache:
            cache[key] = subprocess.check_output([
                "objdump", "-dr", "-M", "intel", "--no-show-raw-insn",
                "-j", ".text", f"--start-address={lo}", f"--stop-address={hi}",
                str(args.reference),
            ], text=True, timeout=120)
        bodies[name] = {"start": hex(lo), "size": hi-lo, "disassembly": cache[key]}
        print("EXTRACTED=", name, "SIZE=", hi-lo)
    if hashlib.sha256(args.reference.read_bytes()).hexdigest() != SHA:
        raise RuntimeError("reference changed during extraction")
    result = {
        "source_sha256": SHA, "physical_gpu_access": False,
        "indexed_binding_validated": False, "transport_validated": False,
        "write_intermediate_owners": write_owners,
        "references": rows, "functions": bodies, "unresolved": unresolved,
    }
    count = sum(r["target"] == "_nv044833rm" for r in rows)
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    with args.json_out.open("x") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print("INDEXED_VPR_REFERENCES=", count)
    print("UNIQUE_FUNCTION_BODIES=", len(cache))
    print("UNRESOLVED=", unresolved)
    print("NVDRIVER_NVI3_0B3B4A_BINDING_DISCOVERY="
          + ("PARTIAL" if unresolved or not count else "OBSERVED"))
    print("REPORT=", args.json_out)


if __name__ == "__main__":
    main()
