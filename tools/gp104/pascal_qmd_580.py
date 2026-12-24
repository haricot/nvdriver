# SPDX-License-Identifier: MIT
"""Offline libcuda 580.178.04 oracle for the one-block add_sm61 fixture.

Only pinned ELF bytes enter Unicorn. The host never loads the library. The
Pascal property case and method binder run on a synthetic device, followed by
the caller dispatching both the CB0 and QMD writers and their callees. No CUDA
context is opened. Kernel arguments, release address, payload and subsequent
submission updates are outside this fixture.
"""
import hashlib
from pathlib import Path
import struct

from unicorn import UC_ARCH_X86, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import (UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14,
                               UC_X86_REG_R15, UC_X86_REG_RAX, UC_X86_REG_RDI,
                               UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP)

from _gpu_pmu_oracle_check import require
from build_parity_ledger import USERSPACE_SHA256


def pinned_libcuda_580(path: Path) -> bytes:
    """Return the exact x86-64 image whose offsets this oracle uses."""
    image = path.read_bytes()
    if hashlib.sha256(image).hexdigest() != USERSPACE_SHA256["libcuda.so.580.178.04"]:
        raise ValueError("expected the pinned x86-64 libcuda 580.178.04")
    return image


def qmd_580(path: Path, program_va: int, cb0_va: int, threads: int) -> bytes:
    """Return the initial 256-byte QMD. program_va is relative to the code base."""
    return launch_580(path, program_va, cb0_va, threads)[0]


def cb0_580(path: Path, cb0_va: int, threads: int) -> bytes:
    """Return CB0 bytes [0, 0x140) preceding the add_sm61 kernel arguments."""
    # With launch +0xcc clear, 0x436940 reads the zeroed auxiliary records
    # below. The program offset of the subsequent QMD is immaterial here.
    return launch_580(path, 0, cb0_va, threads)[1]


def launch_580(path: Path, program_va: int, cb0_va: int, threads: int) -> tuple[bytes, bytes]:
    if not (0 <= program_va < 1 << 32 and 0 < cb0_va < 1 << 49 and 1 <= threads <= 1024):
        raise ValueError("outside the Pascal add_sm61 launch fixture")
    image = pinned_libcuda_580(path)
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    # ELF .text and .rodata share VMAs with file offsets in this exact build.
    for va, size in ((0x221000, 0x1000), (0x258000, 0x1000), (0x28e000, 0x1000), (0x2be000, 0x1000),
                     (0x321000, 0x6000), (0x430000, 0x2000), (0x436000, 0x1000),
                     (0x440000, 0x1000),
                     (0x1183000, 0x3000), (0x5459000, 0x2000), (0x5921000, 0x1000)):
        vm.mem_map(va, size, UC_PROT_READ | (UC_PROT_EXEC if va < 0x10ea000 else 0))
        vm.mem_write(va, image[va:va + size])
    vm.mem_map(0x5bd7000, 0x6000, UC_PROT_READ)  # zero global option bytes in .bss
    device = 0x10000000
    context = device + 0x8000
    module = device + 0xd000
    function = device + 0xe000
    launch = device + 0xf000
    qmd = device + 0x10000
    cb0 = device + 0x11000
    stack = device + 0x1fff8
    vm.mem_map(device, 0x20000, UC_PROT_READ | UC_PROT_WRITE)

    def put(address, fmt, *values):
        vm.mem_write(address, struct.pack("<" + fmt, *values))

    def get(address, fmt):
        return struct.unpack("<" + fmt, vm.mem_read(address, struct.calcsize("<" + fmt)))

    def run(start, end, frame_size=0):
        vm.reg_write(UC_X86_REG_RSP, stack - frame_size)
        vm.emu_start(start, end, count=10000)
        require(vm.reg_read(UC_X86_REG_RIP) == end, "unexpected Pascal oracle exit")

    # Decode GP104 via the architecture/implementation tables at 0x1183ac0
    # and 0x1183800, preserving both the converted and raw pairs.
    stop = 0x440ff0
    put(stack, "Q", stop)
    vm.reg_write(UC_X86_REG_RDI, 0x130)
    vm.reg_write(UC_X86_REG_RSI, 4)
    vm.reg_write(UC_X86_REG_RDX, device + 0xc48)
    run(0x221d50, stop)
    require(vm.reg_read(UC_X86_REG_RAX) == 0, "GP104 selector lookup")
    require(get(device + 0xc48, "6I") == (4, 0x1e, 6, 1, 5, 7), "GP104 SM61")
    # Selector 4 of the table at 0x5459c80 enters 0x3235cd. Then the
    # 0x1e case of the table at 0x5459d1c selects 0x32563c
    # (4 GPCs, 20 TPCs). The earlier device discovery is outside this fixture.
    vm.reg_write(UC_X86_REG_R13, device)
    run(0x321747, 0x324538)
    require(get(device + 0xd70, "I") == (0xc1c0,), "Pascal B class")
    require(get(device + 0xd78, "I") == (0xc06f,), "Pascal channel class")
    require(get(device + 0xdd8, "I") == (4,) and get(device + 0xecc, "I") == (20,))
    require(get(device + 0xf00, "III") == (8, 256, 256), "constant buffer geometry")
    require(get(device + 0x4504, "I") == (0,), "expected CB0 selection")
    binder, = get(device + 0x6480, "Q")
    require(binder == 0x430cc0, "Pascal binder")
    vm.reg_write(UC_X86_REG_RDI, device)
    run(binder, stop)
    require(get(device + 0x65c8, "Q") == (0x436750,), "CB0 writer")
    require(get(device + 0x6528, "Q") == (0x440690,), "QMD writer")
    # Synthetic plain context and function. All other fields, including
    # code-selection flags, shared/local sizes and the barrier input, are zero.
    put(context + 0x40, "Q", device)
    put(module + 0x18, "Q", context)
    put(function + 0x20, "Q", module)
    put(function + 0x68, "Q", program_va)
    put(function + 0x188, "I", 7)  # add_sm61 EIATTR_REGCOUNT from nvcc 12.9
    # Empty auxiliary records read at 0x4368f7 and 0x436940. In particular
    # context +0x770 and +0x437b and global 0x5bdc6de are zero for 0x436a60.
    put(context + 0xb88, "Q", device + 0x12000)
    put(function + 0x60, "Q", device + 0x13000)
    put(device + 0x13000 + 0x48, "Q", device + 0x14000)
    put(launch + 8, "Q", qmd)
    put(launch + 0x18, "Q", cb0)
    put(launch + 0x28, "Q", cb0_va)
    put(launch + 0x68, "I", 0x154)  # .nv.constant0.add_sm61 section bytes
    put(launch + 0x90, "III", 1, 1, 1)  # CB0 grid
    put(launch + 0x9c, "IIIIII", 1, 1, 1, threads, 1, 1)  # QMD grid and block
    # Zero +0xd5 selects CB0 invalidation at 0x440c59. Zero +0xcb selects release 0.
    # Restore the caller's saved arguments and frame from 0x2beaf0..0x2beb10.
    # Enter after launch policy decisions. 0x2becfb dispatches the CB0 writer,
    # then 0x2bed22..0x2bed37 tail-calls the QMD writer.
    guard = b"\xa5" * 0x14
    vm.mem_write(cb0 + 0x140, guard)
    vm.reg_write(UC_X86_REG_R12, launch)
    vm.reg_write(UC_X86_REG_R13, context)
    vm.reg_write(UC_X86_REG_R14, function)
    vm.reg_write(UC_X86_REG_R15, device + 0x15000)
    run(0x2becbb, stop, frame_size=0x68 + 6 * 8)
    require(vm.reg_read(UC_X86_REG_RAX) == 0, "Pascal launch writer error")
    require(vm.reg_read(UC_X86_REG_RSP) == stack + 8, "launch writer did not return")
    require(vm.mem_read(cb0 + 0x140, len(guard)) == guard, "CB0 arguments modified")
    return bytes(vm.mem_read(qmd, 256)), bytes(vm.mem_read(cb0, 0x140))
