#!/usr/bin/env python3
"""CPU-only VPR arithmetic oracle for the exact RM 580.178.04 ELF.

Execute the original indexed reader and the sequential arithmetic prefix.
Only register transport is stubbed. Never execute descriptor lifecycle,
GPU access, error recovery or any other RM body. Output is test evidence,
not an admission contract.
"""
import argparse
import hashlib
import io
import random
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn.x86_const import (
    UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_R8, UC_X86_REG_R9,
    UC_X86_REG_R12, UC_X86_REG_R14, UC_X86_REG_RBP, UC_X86_REG_RSP,
    UC_X86_REG_RIP,
)

SHA = "5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b"
PAGE = 0x48d000
GPU = 0x10000000
OWNER = 0x10010000
OUT = 0x10020000
STACK = 0x10030000
FRAME = 0x10040000
STUB_WRITE = 0x10050000
STUB_READ = STUB_WRITE + 0x10
RETURN = STUB_WRITE + 0x20
SEQ_STOP = 0x48d2f3
SEQ_END = 0x48d2ce
BODIES = {
    "_nv046005rm": 0x48d200,
    "_nv045156rm": 0x48d960,
    "_nv044833rm": 0x48db50,
}
CALLS = {
    0x48d255: "_nv053912rm",
    0x48d269: "_nv053907rm",
    0x48d283: "_nv053907rm",
    0x48d2a1: "_nv053907rm",
    0x48d2ce: "_nv053907rm",
    0x48d9cb: "_nv053912rm",
    0x48d9df: "_nv053907rm",
    0x48db63: "_nv045156rm",
    0x48db7a: "_nv045156rm",
    0x48db97: "_nv045156rm",
}


def require(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def load(path):
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == SHA, "source SHA mismatch")
    elf = ELFFile(io.BytesIO(raw))
    idx = elf.get_section_index(".text")
    syms = {s.name: s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_shndx"] == idx and s.name}
    spans = {}
    for name, addr in BODIES.items():
        s = syms[name]
        require(s["st_value"] == addr and s["st_size"] > 0, name)
        spans[name] = (addr, addr + s["st_size"])
        require(PAGE <= addr < spans[name][1] <= PAGE + 4096, name)
    text = bytearray(elf.get_section(idx).data()[PAGE:PAGE + 4096])
    require(len(text) == 4096, "text page truncated")
    found = set()
    for sec in elf.iter_sections():
        if not isinstance(sec, RelocationSection) or sec["sh_info"] != idx:
            continue
        require(sec.is_RELA(), "expected RELA")
        symtab = elf.get_section(sec["sh_link"])
        for rel in sec.iter_relocations():
            pc = rel["r_offset"] - 1
            if pc not in CALLS:
                continue
            name = CALLS[pc]
            sym = symtab.get_symbol(rel["r_info_sym"])
            require(rel["r_info_type"] == 2, "unexpected call relocation")
            require(sym["st_shndx"] == idx, "unexpected target section")
            target = sym["st_value"] + rel["r_addend"] + 4
            require(target == syms[name]["st_value"], f"target {pc:x}")
            require(text[pc-PAGE] == 0xe8 and pc not in found, f"call {pc:x}")
            dest = {"_nv053912rm": STUB_WRITE, "_nv053907rm": STUB_READ,
                    "_nv045156rm": BODIES["_nv045156rm"]}[name]
            struct.pack_into("<i", text, pc-PAGE+1, dest-(pc+5))
            found.add(pc)
    require(found == set(CALLS), "missing call relocation")
    return bytes(text), spans


def execute(code, spans, raw, indexed):
    cpu = Uc(UC_ARCH_X86, UC_MODE_64)
    cpu.mem_map(PAGE, 4096)
    cpu.mem_write(PAGE, code)
    for addr, size in [(GPU, 0x5000), (OWNER, 0x5000), (OUT, 4096),
                       (STACK, 0x2000), (FRAME, 0x2000), (STUB_WRITE, 4096)]:
        cpu.mem_map(addr, size)
    cpu.mem_write(STUB_WRITE, b"\xc3")
    cpu.mem_write(STUB_READ, b"\xc3")
    cpu.mem_write(GPU + 0x915, b"\x01")
    cpu.mem_write(OWNER + 0x407c, struct.pack("<I", 1))
    cpu.mem_write(OUT, b"\xa5" * 32)
    rsp = STACK + 0x1000 - 8
    cpu.mem_write(rsp, struct.pack("<Q", RETURN))
    for reg, val in [(UC_X86_REG_RSP, rsp), (UC_X86_REG_RBP, FRAME + 0x1000),
                     (UC_X86_REG_RDI, GPU), (UC_X86_REG_RSI, OWNER),
                     (UC_X86_REG_RDX, OUT)]:
        cpu.reg_write(reg, val)
    trace = []
    observed = {}
    reads = 0
    writes = 0
    expected_writes = [0, 1, 2] if indexed else [0]
    allowed = [spans["_nv044833rm"], spans["_nv045156rm"]] if indexed else [
        (BODIES["_nv046005rm"], SEQ_STOP + 1)]

    def reg(r):
        return cpu.reg_read(r)

    def hook(uc, pc, size, _):
        nonlocal reads, writes
        if pc in (STUB_WRITE, STUB_READ):
            require(reg(UC_X86_REG_RDI) == GPU + 0x4120, "transport owner")
            require(reg(UC_X86_REG_RCX) == 0x100cd0, "transport register")
            require(reg(UC_X86_REG_RSI) == reg(UC_X86_REG_RDX) == 0,
                    "transport instance")
            if pc == STUB_WRITE:
                require(writes < len(expected_writes), "extra write")
                index = reg(UC_X86_REG_R8)
                require(index == expected_writes[writes], "selector")
                require(reg(UC_X86_REG_R9) == 0, "write auxiliary argument")
                require(reads == writes if indexed else reads == 0, "write order")
                writes += 1
                trace.append(("w", index))
                uc.reg_write(UC_X86_REG_RAX, 0)
            else:
                require(reads < len(raw), "extra read")
                require(writes == (reads + 1 if indexed else 1), "read order")
                require(reg(UC_X86_REG_R8) == 0, "read auxiliary argument")
                trace.append(("r", reads))
                uc.reg_write(UC_X86_REG_RAX, raw[reads])
                reads += 1
            return
        require(any(lo <= pc < hi for lo, hi in allowed), f"unexpected code {pc:x}")
        if pc == SEQ_END and not indexed:
            observed["end"] = reg(UC_X86_REG_R12)
        if pc == SEQ_STOP and not indexed:
            observed["seq"] = (
                reg(UC_X86_REG_R14), observed["end"], reg(UC_X86_REG_R12),
                struct.unpack("<I", bytes(uc.mem_read(reg(UC_X86_REG_RBP)+12, 4)))[0],
                reg(UC_X86_REG_RBX),
            )
            uc.emu_stop()
            return
        # No unmodeled call, including diagnostics or descriptor operations.
        if bytes(uc.mem_read(pc, 1)) == b"\xe8":
            require(pc in CALLS, f"unexpected call {pc:x}")

    cpu.hook_add(UC_HOOK_CODE, hook)
    entry = BODIES["_nv044833rm" if indexed else "_nv046005rm"]
    cpu.emu_start(entry, RETURN, count=2000)
    require(reads == len(raw) and writes == len(expected_writes), f"trace {trace}")
    if indexed:
        require(reg(UC_X86_REG_RIP) == RETURN and reg(UC_X86_REG_RAX) == 0,
                "indexed return")
        data = bytes(cpu.mem_read(OUT, 32))
        require(data[1:8] == b"\xa5"*7 and data[24:] == b"\xa5"*8,
                "unexpected output modification")
        return (struct.unpack_from("<Q", data, 8)[0],
                struct.unpack_from("<Q", data, 16)[0], data[0])
    require("seq" in observed and reg(UC_X86_REG_RIP) == SEQ_STOP,
            "sequential checkpoint missing")
    return observed["seq"]


def vectors():
    yield from [
        (0, 0, 0, 0),
        (0xffffffff,)*4,
        (0x00100000, 1, 2, 3),
        (0x00001000, 1, 0x12, 3),
        (0xbad00000, 0xbadffff1, 0xbad00012, 0xbad00003),
        (0x00100000, 0x00200001, 0xfffffff2, 0xfffffff3),
    ]
    for page in range(256):
        yield (0x00100000, 0x00200001 | (page << 4), 0x12, 3)
    rng = random.Random(58017804)
    for _ in range(1024):
        yield tuple(rng.getrandbits(32) for _ in range(4))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--tsv-out", type=Path, required=True)
    args = parser.parse_args()
    code, spans = load(args.reference)
    rows = []
    for raw in vectors():
        # Force only the two selector echo bits for the indexed path.
        idx = tuple((w & ~3) | i for i, w in enumerate(raw[:3]))
        a = execute(code, spans, idx, True)
        b = execute(code, spans, raw, False)
        require(a[2] in (0, 1) and b[3] in (0, 1), "nonbinary flag")
        rows.append(" ".join(f"{n:x}" for n in (*raw, *idx, *a, *b)))
    require(len(rows) == 1286, "wrong case count")
    args.tsv_out.parent.mkdir(parents=True, exist_ok=True)
    with args.tsv_out.open("x") as f:
        f.write(f"nvi3-vpr-v1 {SHA} {len(rows)}\n")
        f.write("\n".join(rows) + "\n")
    print("NVDRIVER_NVI3_0B3B3B_ORIGINAL_ORACLE=OBSERVED "
          f"cases={len(rows)} original_bodies=3 physical_gpu_access=false "
          "transport_stubbed=true descriptor_lifecycle_executed=false")
    print("REPORT=", args.tsv_out)


if __name__ == "__main__":
    main()
