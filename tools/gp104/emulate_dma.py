"""Run just the linked Rust FIFO sampler from the offline x86-64 module in Unicorn.

Map a closed set of Rust functions. Only the mock BAR read, log sink and return
thunk are provided. No Linux driver is loaded. Unexpected branches trap.
"""
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE
from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RDI, UC_X86_REG_RDX,
                              UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP)

BASE, READ, NOTE, RET, END = 0x1000000, 0x3000000, 0x3000010, 0x3000020, 0x3000030
LEASE, BUF, STACK = 0x4000000, 0x5000000, 0x6000000
ENTRY = "nv_rs_gp104_fifo_observe"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


class Sampler:
    def __init__(self, path, *, scan=False, surface=False):
        require(not surface or scan, "Les surfaces nécessitent les deux passages des canaux")
        surface_entry = "nv_rs_gp104_surface_observe"
        entry = "nv_rs_gp104_scan_observe" if scan else ENTRY
        self.size = 4098 * 8 if scan else 320
        self.limit = 2000000 if scan else 100000
        self.pages = (self.size + 4095) & ~4095
        cpu = self.cpu = Uc(UC_ARCH_X86, UC_MODE_64)
        with Path(path).open("rb") as source:
            elf = ELFFile(source)
            require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL", "module ELF")
            text = elf.get_section_by_name(".text")
            index = elf.get_section_index(".text")
            symbols = elf.get_section_by_name(".symtab")
            funcs = {s.name: (s["st_value"], s["st_size"]) for s in symbols.iter_symbols()
                     if s["st_shndx"] == index and s["st_info"]["type"] == "STT_FUNC"
                     and not s.name.startswith("__pfx_") and
                     (entry in s.name or (surface and surface_entry in s.name)
                      # Bounded 0208 arrays, 10 VGA words and 16 output
                      # words. Both use the linked Enumerate::next.
                      or (surface and "4core4iter8adapters9enumerate" in s.name
                          and "9Enumerate" in s.name
                          and ("5array4iter8IntoItermKja_" in s.name or
                               "5array4iter8IntoItermKj10_" in s.name)
                          and "8Iterator4next" in s.name and s.name.endswith("12nv_rs_kernel"))
                      or (not scan and "gp104_nvdec_ownership" in s.name
                                          and s.name.endswith("8Topology6decode")) or
                      (scan and s.name.endswith("20channel_status_flags")) or
                      # rustc may outline .enumerate().next() for the bounded
                      # Take<IterMut<u64>> walk. Execute the real helper.
                      (scan and "4core4iter8adapters9enumerate" in s.name and
                       "9Enumerate" in s.name and "4take4Take" in s.name and
                       "5slice4iter7IterMuty" in s.name and "8Iterator4next" in s.name))}
            self.entry = BASE + funcs[entry][0]
            self.surfaces = BASE + funcs[surface_entry][0] if surface else None
            raw = text.data()
            image = bytearray(b"\xcc" * ((len(raw) + 4095) & ~4095))
            for start, size in funcs.values():
                require(0 < size < 32768 and start + size <= len(raw), "extent")
                image[start:start + size] = raw[start:start + size]
            hooks = {"nv_rs_pci_read32": READ, "nv_rs_bringup_note": NOTE, "__x86_return_thunk": RET}
            for rel in elf.get_section_by_name(".rela.text").iter_relocations():
                pos = rel["r_offset"]
                if not any(start <= pos < start + size for start, size in funcs.values()):
                    continue
                require(rel["r_info_type"] in (2, 4), "relocation")
                sym = symbols.get_symbol(rel["r_info_sym"])
                target = hooks.get(sym.name)
                if target is None:
                    require(sym["st_shndx"] == index, "appel hors du simulateur")
                    target = BASE + sym["st_value"]
                struct.pack_into("<i", image, pos, target + rel["r_addend"] - BASE - pos)
        cpu.mem_map(BASE, len(image), UC_PROT_READ | UC_PROT_EXEC)
        cpu.mem_write(BASE, bytes(image))
        cpu.mem_map(READ, 4096, UC_PROT_READ | UC_PROT_EXEC)
        for pc in (READ, NOTE, RET):
            cpu.mem_write(pc, b"\xc3")
        cpu.mem_map(BUF, self.pages, UC_PROT_READ | UC_PROT_WRITE)
        cpu.mem_map(STACK, 16384, UC_PROT_READ | UC_PROT_WRITE)
        cpu.hook_add(UC_HOOK_CODE, self.callback, begin=READ, end=NOTE)

    def callback(self, cpu, pc, _size, _data):
        require(cpu.reg_read(UC_X86_REG_RDI) == LEASE, "bail PCI inattendu")
        arg = cpu.reg_read(UC_X86_REG_RSI) & 0xffffffff
        dest = cpu.reg_read(UC_X86_REG_RDX)
        if pc == READ:
            require(self.n < len(self.trace), "lecture supplémentaire")
            reg, raw = self.trace[self.n]
            require(reg == cpu.reg_read(UC_X86_REG_RSI), f"adresse attendue {reg:x}, obtenue {arg:x}")
            require(STACK <= dest <= STACK + 16384 - 4, "destination")
            self.n += 1
            cpu.mem_write(dest, struct.pack("<I", raw))
            cpu.reg_write(UC_X86_REG_RAX, 0xfffffffb if self.n == self.fault else 0)
        else:
            require(pc == NOTE and arg >> 16 == 0x4c47, "journal")
            self.notes.append((arg & 65535, dest & 0xffffffff))

    def run(self, trace, fault=None, *, phase=0, surface=False):
        self.trace, self.fault, self.n, self.notes = trace, fault, 0, []
        cpu = self.cpu
        # Scratch ends exactly at the unmapped page boundary. Only phase
        # zero gets fresh memory. The second pass must compare the first.
        ptr, sp = BUF + self.pages - self.size, STACK + 16384 - 8
        if phase == 0 and not surface:
            cpu.mem_write(ptr, bytes(self.size))
        cpu.reg_write(UC_X86_REG_RDX, phase)
        cpu.mem_write(sp, struct.pack("<Q", END))
        for reg, value in ((UC_X86_REG_RDI, LEASE), (UC_X86_REG_RSI, ptr), (UC_X86_REG_RSP, sp)):
            cpu.reg_write(reg, value)
        entry = self.surfaces if surface else self.entry
        require(entry is not None, "Point d’entrée absent")
        cpu.emu_start(entry, END, timeout=3000000, count=self.limit)
        require(cpu.reg_read(UC_X86_REG_RIP) == END, "limite d'émulation")
        rc = cpu.reg_read(UC_X86_REG_RAX) & 0xffffffff
        return rc - (1 << 32) if rc >> 31 else rc, self.n, self.notes


def trace_from(notes):
    """Expand one saved stable topology to the repeated reads in acquire_topology."""
    data = dict(notes)
    count = data[0x40a] & 255
    headers = [(0, data[0x409]), (0x2004, data[0x40a]), (0x200, data[0x408])]
    topology = headers + [(0x2390 + 4*i, data[0x410+i]) for i in range(count)]
    topology += [(0x22700 + 4*i, data[0x440+i]) for i in range(64)]
    reads = [(0x100ce0, data[0x407])] + topology * 2 + headers
    for base in (0x490, 0x4d0):
        reads += [(0x2630, data[base]), (0x2638, data[base+1])]
        reads += [(0x3080 + 4*i, data[base+16+i]) for i in range(count)]
        reads += [(0x2640 + 8*i, data[base+32+i]) for i in range(16) if base+32+i in data]
        reads += headers
    return reads + [(0x100ce0, data[0x482])]


def verify(cpu, notes):
    trace = trace_from(notes)
    rc, n, out = cpu.run(trace)
    require((rc, n, out) == (0, len(trace), notes), f"divergence du module rc={rc} lectures={n}")
    return trace


def topology_matrix(cpu):
    """Reuse the pinned GP104 decoder vectors, including noncontiguous PTOP."""
    from nvi3_gp104_ptop_decoder_parity import cases
    import report
    positive = negative = 0
    for name, image, expected in cases():
        count = image["cfg"] & 255
        rows = [(0x407, 0x208), (0x409, image["boot0"]), (0x40a, image["cfg"]), (0x408, 0x100),
                *enumerate(image["masks"], 0x410), *enumerate(image["words"], 0x440)]
        well_sized = 1 <= count <= 16 and len(image["masks"]) == count
        if well_sized:
            tag = expected["fifo_tag"] if expected else 0
            for base in (0x490, 0x4d0):
                rows.extend([(base, 0), (base+1, 0), *enumerate([0]*count, base+16),
                             (base+32+tag, 0x8000)])
        rows.append((0x482, 0x208))
        try:
            report.decode_fifo(rows, {})
        except ValueError:
            require(expected is None, name)
        else:
            require(expected is not None, name)
        if expected is not None:
            verify(cpu, rows)
            positive += 1
        else:
            # A malformed vector length is an offline input error. A real
            # read callback supplies exactly one value at a time.
            if well_sized:
                rc, _, out = cpu.run(trace_from(rows))
                require(rc < 0 and not any(k >= 0x490 for k, _ in out), name)
            negative += 1
    require((positive, negative) == (505, 28), "matrice PTOP")
    print(f"PTOP_RAPPORT=OK VALIDES={positive} REFUS={negative}")


if __name__ == "__main__":
    here = Path(__file__).resolve().parent
    sys.path[:0] = [str(here), str(here.parent)]
    from test_dma import fixture
    sampler = Sampler(sys.argv[1])
    rows = fixture()[4:-3]
    reads = verify(sampler, rows)
    for i, (offset, _) in enumerate(reads, 1):
        rc, n, log = sampler.run(reads, i)
        require((rc, n, log[-1]) == (-5, i, (0x406, offset)), f"refus {i}")
    print(f"MODULE_FIFO_EMULE=OK LECTURES={len(reads)} REFUS={len(reads)} NOTES={len(rows)}")
    topology_matrix(sampler)
