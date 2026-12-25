"""Unicorn oracle for the 580.178.04 GP10x UVM push encoders on x86-64.
The fixture supplies HAL bindings and non-peer local buffers. No device I/O.
"""
import hashlib
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile
import unicorn as u
from unicorn import x86_const as x

BASE, STUB, RETURN = 0x100000, 0x800000, 0x880000
PUSH, GPU, PARENT, HOST, CE, OUT, STACK = range(0x900000, 0x970000, 0x10000)
HAL = {
    HOST: {0x18: "maxwell_host_wait_for_idle", 0x20: "pascal_host_membar_sys"},
    CE: {0x30: "pascal_ce_offset_in_out", 0x38: "maxwell_ce_phys_mode",
         0x40: "maxwell_ce_plc_mode", 0x48: "maxwell_ce_memcopy_copy_type",
         0x58: "ce_memcopy_patch_src_stub"},
}
# Instrumentation, return and indirect branch thunks, plus the non-peer fixture.
STUBS = {"__fentry__": "c3", "__x86_return_thunk": "c3",
         "__x86_indirect_thunk_rax": "ffe0", "__x86_indirect_thunk_rcx": "ffe1",
         "uvm_gpu_address_is_peer": "31c0c3"}
INIT, COPY = "uvm_hal_maxwell_ce_init", "uvm_hal_maxwell_ce_memcopy"
NAMES = {INIT, COPY, "maxwell_membar_after_transfer"}
NAMES.update("uvm_hal_" + name for table in HAL.values() for name in table.values())


def oracle(module):
    if not __debug__:
        raise RuntimeError("run the oracle with Python assertions enabled")
    if hashlib.sha256(module.read_bytes()).hexdigest() != "2292d9d2ffe9967eb12c4c7a98859ade8f37c23f6a6da0c83c6751119ea508eb":
        raise ValueError("expected the 580.178.04 x86-64 server nvidia-uvm.ko fixture")
    cpu = u.Uc(u.UC_ARCH_X86, u.UC_MODE_64)
    cpu.mem_map(BASE, 0x900000)
    with module.open("rb") as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name(".symtab")
        text = elf.get_section_by_name(".text")
        cpu.mem_write(BASE, text.data())
        symbols = {k: syms.get_symbol_by_name(k)[0] for k in NAMES}
        def address(k):
            return BASE + symbols[k]["st_value"]
        for reloc in elf.get_section_by_name(".rela.text").iter_relocations():
            site = BASE + reloc["r_offset"]
            if not any(address(k) <= site < address(k) + s["st_size"] for k, s in symbols.items()):
                continue
            name = syms.get_symbol(reloc["r_info_sym"]).name
            if name in STUBS:
                target = STUB + 16 * list(STUBS).index(name)
                cpu.mem_write(target, bytes.fromhex(STUBS[name]))
            else:
                target = STUB + 0x200
                cpu.mem_write(target, bytes.fromhex("0f0b"))  # unexpected cold path
            assert reloc["r_info_type"] in (2, 4)
            cpu.mem_write(site, struct.pack("<i", target + reloc["r_addend"] - site))

    def put(at, value):
        cpu.mem_write(at, struct.pack("<Q", value))

    for base, methods in HAL.items():
        for offset, method in methods.items():
            put(base + offset, address("uvm_hal_" + method))
    put(PUSH + 0x10, GPU)
    put(GPU, PARENT)
    put(PARENT + 0x220, HOST)
    put(PARENT + 0x228, CE)
    def run(method, *args):
        for reg, value in zip([x.UC_X86_REG_RDI, x.UC_X86_REG_RSI, x.UC_X86_REG_RDX,
                               x.UC_X86_REG_RCX, x.UC_X86_REG_R8, x.UC_X86_REG_R9], (PUSH, *args)):
            cpu.reg_write(reg, value)
        put(STACK - 8, RETURN)
        cpu.reg_write(x.UC_X86_REG_RSP, STACK - 8)
        cpu.emu_start(address(method), RETURN, count=4000)
        assert cpu.reg_read(x.UC_X86_REG_RIP) == RETURN
    # UVM_APERTURE_SYS = 9 and UVM_APERTURE_VID = 11 (uvm_hal_types.h).
    # PASCAL_DMA_COPY_B inherits the A table (uvm_hal.c).
    for cls in (0xc0b5, 0xc1b5):
        put(PARENT + 0x134, cls)
        for src, dst, size, src_ap, dst_ap in [
            (0x123456780040, 0x123456780800, 24, 9, 9),
            (0x123456780800, 0x123456780f80, 4, 9, 9),
            (0x100000040, 0x1f0010000, 24, 9, 11),
            (0x1f0010000, 0x100000800, 24, 11, 9),
            (0x1f0010000, 0x1f0020000, 4096, 11, 11),
        ]:
            put(PUSH + 8, OUT)
            put(PUSH + 0x30, 0)
            run(INIT)
            run(COPY, dst, dst_ap, src, src_ap, size)
            end, = struct.unpack("<Q", cpu.mem_read(PUSH + 8, 8))
            print(" ".join(f"{word:08x}" for word, in struct.iter_unpack("<I", cpu.mem_read(OUT, end - OUT))))


if __name__ == "__main__":
    oracle(Path(sys.argv[1]))
