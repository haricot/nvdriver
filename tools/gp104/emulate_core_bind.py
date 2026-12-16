"""One-device 580 KMS constructor, context bind, first sync and teardown.

All RM requests terminate in a checked RAM fixture. No driver or GPU access.
"""
from io import BytesIO
from pathlib import Path
import os
import struct

from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn import x86_const as x

from emulate_core_update import (
    link, CHANNEL, RECORDS, PORTS, PAGES, ARGS, SUB, TABLE, INDIRECT, END, DEV, TEXT, STACK, DATA,
)
from replay_engine_cache import require

ROOT, DEVICE, DISPLAY, SUBDEVICE = 77, 12, 14, 16
SURFACE = DATA + 0xb000
HOST = END + 0x200
CLIENT = DATA + 0xc000
EXTERNAL = ("nvkms_memset",) + tuple("_nv"+s+"kms" for s in (
    "003079", "003080", "002956", "002953", "003172", "003178", "003174", "003177",
    "003180", "003291", "002882"))
LOCAL = ("003154", "000750", "003170", "003171", "000166", "002680", "000215",
         "000169", "002681", "003149", "000191", "000752", "003194", "000193", "002682")


def prepare(path):
    cpu, _ = link(path)  # checks the complete modeset SHA before linking
    elf = ELFFile(BytesIO(path.read_bytes()))
    sym = elf.get_section_by_name(".symtab")
    names = {s.name: s for s in sym.iter_symbols()}
    def addr(key):
        return names["_nv"+key+"kms"]["st_value"]

    rel = {r["r_offset"]: r for r in elf.get_section_by_name(".rela.rodata").iter_relocations()}
    for off, k in [(0x1d8, "000166"), (0x1e0, "000193"), (0x1e8, "000169"), (0xe8, "000215")]:
        r = rel[names["_nv002769kms"]["st_value"] + off]
        require(r["r_info_type"] == 1 and r["r_addend"] == addr(k) and
                sym.get_symbol(r["r_info_sym"])["st_shndx"] == elf.get_section_index(".text"),
                "Méthode 987d incorrecte")
        cpu.mem_write(TABLE + off, struct.pack("<Q", TEXT + addr(k)))
    spans = [(addr(k), addr(k) + names["_nv"+k+"kms"]["st_size"]) for k in LOCAL]
    for r in elf.get_section_by_name(".rela.text").iter_relocations():
        off = r["r_offset"]
        if not any(a <= off < b for a, b in spans):
            continue
        target = sym.get_symbol(r["r_info_sym"])
        name = target.name
        if target["st_shndx"] == elf.get_section_index(".rodata"):
            continue  # strings only passed to the stubbed logger, unused multi-head paths
        require(r["r_info_type"] == 2, "Type de déplacement")
        if name == "__x86_indirect_thunk_rax":
            dest = INDIRECT
        elif name == "_nv002836kms":
            dest = CLIENT
        elif name in EXTERNAL:
            dest = HOST + 8*EXTERNAL.index(name)
        elif target["st_shndx"] == elf.get_section_index(".text"):
            dest = TEXT + target["st_value"]
            # Abort if any out-of-profile branch reaches an unlinked function.
            if dest + r["r_addend"] + 4 - TEXT not in {a for a, _ in spans}:
                dest = HOST + 0x300 - r["r_addend"] - 4
        else:
            raise ValueError(f"Cible externe {name}")
        cpu.mem_write(TEXT+off, struct.pack("<i", dest + r["r_addend"] - TEXT - off))
    cpu.mem_write(HOST, b"\xc3" * (8*len(EXTERNAL)))
    cpu.mem_write(HOST+0x300, b"\x0f\x0b")
    return cpu, [TEXT+addr(k) for k in ("003154", "002923", "003149")]


def cycle(cpu, entries, base, reject=False, resolve=None):
    def w(at, val, fmt="<I"):
        cpu.mem_write(at, struct.pack(fmt, val))

    def ptr(at, val):
        w(at, val, "<Q")

    def get(at, fmt="<I"):
        return struct.unpack(fmt, cpu.mem_read(at, struct.calcsize(fmt)))[0]

    def run(pc, *args):
        top = STACK + 0xeff8
        ptr(top, END)
        cpu.reg_write(x.UC_X86_REG_RSP, top)
        for reg, value in zip([x.UC_X86_REG_RDI, x.UC_X86_REG_RSI, x.UC_X86_REG_RDX,
                               x.UC_X86_REG_RCX], args):
            cpu.reg_write(reg, value)
        cpu.emu_start(pc, END, count=12000)
        require(cpu.reg_read(x.UC_X86_REG_RIP) == END, "Instruction hors profil")
        return cpu.reg_read(x.UC_X86_REG_RAX) & 0xff

    cpu.mem_write(DEV, bytes(0x4000))
    cpu.mem_write(SUB, bytes(0x8000))
    cpu.mem_write(STACK, bytes(0x10000))
    cpu.mem_write(PAGES, bytes(4096))
    cpu.mem_write(PORTS, bytes(8192))
    w(CLIENT, ROOT)
    w(DEV+0xc0, DEVICE)
    w(DEV+0x26c, DISPLAY)
    w(DEV+0x25c, 4)
    w(DEV+0x288, 1)
    ptr(DEV+0x290, SUB)
    ptr(SUB+8, DEV)
    w(SUB, SUBDEVICE)
    ptr(DEV+0xc20, TABLE)
    ptr(DEV+0x608, DATA+0x1000)
    w(DEV+0x988, 0x987d)
    ptr(DEV+0x990, 4096)
    w(DEV+0x998, 0)
    w(DEV+0x9a7, 1, "<B")  # direct system memory policy
    issued, free, unmap, puts, calls, bindings = [], [], [], [], [], []

    def external(cpu, pc, size, data):
        name = EXTERNAL[(pc - HOST)//8]
        a,b,c,d,e,f = [cpu.reg_read(reg) for reg in (x.UC_X86_REG_RDI, x.UC_X86_REG_RSI,
                        x.UC_X86_REG_RDX, x.UC_X86_REG_RCX, x.UC_X86_REG_R8, x.UC_X86_REG_R9)]
        rc = 0
        if name == "nvkms_memset":
            cpu.mem_write(a, bytes([b & 255])*c)
        elif name == "_nv003079kms":
            rc = {0x1a8: CHANNEL, 0x78: SURFACE}[a]
        elif name == "_nv002956kms":
            rc = base + len(issued)
            issued.append(rc)
        elif name == "_nv003172kms":
            require(a == ROOT, "Client")
            if d == 0x3e:
                require(b == DEVICE and get(e+64, "<Q") == 4096, "Mémoire 4 Kio")
            elif d == 2:
                bindings.append((get(e+4), get(e+8), get(e+16, "<Q"), get(e+24, "<Q")))
            else:
                require(d == 0x987d and b == DISPLAY and get(e+4) == base+3, "Contexte de file")
            calls.append((c,d))
        elif name == "_nv003178kms":
            require(e == 4096 and d == 0, "Mappage CPU")
            ptr(f, {base: RECORDS, base+2: PAGES, base+4: PORTS}[c])
        elif name == "_nv003174kms":
            require((a,b,c,get(d),e) == (ROOT,base+1,0x20102,base+4,4), "Liaison canal")
            calls.append((b,c))
            rc = 0x11 if reject else 0
        elif name == "_nv003177kms":
            free.append(c)
        elif name == "_nv003180kms":
            unmap.append(c)
        else:
            require(name in ("_nv003080kms", "_nv002953kms", "_nv002882kms", "_nv003291kms"),
                    "Service inattendu")
        cpu.reg_write(x.UC_X86_REG_RAX, rc)

    def publish(cpu, access, addr, size, value, data):
        require(not reject and size == 4, "Publication non autorisée")
        puts.append(value)
        if len(puts) == 1:
            # A modeled response. Optionally require the submitted name
            # and offset to resolve through an installed RM instance first.
            if resolve is not None:
                require(value == 56, "Position initiale inattendue")
                resolve(bytes(cpu.mem_read(PAGES, value)))
            w(RECORDS, 1)

    hooks = [cpu.hook_add(UC_HOOK_CODE, external, begin=HOST, end=HOST+8*len(EXTERNAL)-1),
             cpu.hook_add(UC_HOOK_MEM_WRITE, publish, begin=PORTS, end=PORTS+3)]
    try:
        ok = run(entries[0], DEV)
        require(calls == [(base,0x3e),(base+1,2),(base+2,0x3e),(base+3,2),
                          (base+4,0x987d),(base+1,0x20102)], f"Objets {calls}")
        require(bindings == [(0x20100000, base, 0, 4095),(0x20000000, base+2, 0, 4095)],
                f"Contextes {bindings}")
        require(ok == int(not reject), "Résultat de liaison")
        if not reject:
            require(get(CHANNEL+0xf8) == 0x3f2-8 and get(CHANNEL+0xf4) == 0
                    and get(CHANNEL+0xe0, "<Q") == PAGES+32 and not puts, "Initialisation Core")
            run(entries[1], SUB, 1, ARGS, 1)
            require(puts == [56,72], f"Positions {puts}")
            run(entries[2], DEV)
        require(free == [base+i for i in (4,3,2,1,0)], f"Libération {free}")
        require(unmap == [base+4,base+4,base+2,base] and not get(DEV+0x340, "<Q"),
                f"Retrait des mappages {unmap}")
    finally:
        for h in hooks:
            cpu.hook_del(h)
    return struct.unpack("<18I",cpu.mem_read(PAGES,72))


if __name__ == "__main__":
    path = Path(os.environ["NV_RS_580_BINARY"]).parents[1] / "nvidia-modeset/nv-modeset-kernel.o_binary"
    machine, routines = prepare(path)
    for start in (0x210, 0x6104, 0xff000001):
        for failure in (False, True):
            words = cycle(machine, routines, start, failure)
            print("BIND", hex(start), int(failure), *(f"{v:08x}" for v in words))
