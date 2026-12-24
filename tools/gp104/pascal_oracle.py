# SPDX-License-Identifier: MIT
"""Compare the GP104 add_sm61 packet with libcuda 580 and NVIDIA's C headers.

The QMD, release update, individual methods, CB0 prefix, GPFIFO entry and
GPPut update run in Unicorn for one synthetic channel.
No device or loaded driver is involved.
"""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from unicorn import UC_ARCH_X86, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import (UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14,
                               UC_X86_REG_R15, UC_X86_REG_RAX,
                               UC_X86_REG_RBP, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDI,
                               UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI,
                               UC_X86_REG_RSP)

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
from _gpu_pmu_oracle_check import require
from pascal_qmd_580 import launch_580, pinned_libcuda_580

# NVIDIA/open-gpu-doc 9fdf5c4062007929d9f4e6cbad9c9771fe61b880, classes/{compute,host}.
HEADERS = {
    "clc1c0.h": "0d234edd90843da39448178e0613508a9832ac50bb70c16138d9d171e65fa3f2",
    "clc1c0qmd.h": "e271812ed966abe84056512d32973633ceaa876e6acdfa7bb8080c4b058073e7",
    "clc06f.h": "cea2a527393a1f0bfbca2078ae6ce3d6bf4aa9e6477593df1f1c94432fa7c45f",
}
FIFO_VA = 0x200400000
PROGRAM, CB0, QMD, COMPLETION, PUSH = (FIFO_VA + i * 4096 for i in range(4, 9))


def build_header_oracle(headers: Path, work: Path) -> Path:
    for name, digest in HEADERS.items():
        data = (headers / name).read_bytes()
        require(hashlib.sha256(data).hexdigest() == digest, f"unexpected header {name}")
        (work / name).write_bytes(data)
    # Only the PascalAControlGPFifo declaration needs the NVIDIA typedef.
    (work / "nvtypes.h").write_text("#include <stdint.h>\ntypedef uint32_t NvU32;\n")
    exe = work / "pascal"
    source = HERE.parents[1] / "tests/native-compute/pascal.c"
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-I", work, source, "-o", exe], check=True)
    return exe


def check_gp_put(vm, run, device, userd, sequence):
    """Run the final publication block of the general +0x94e0 submitter."""
    # 0x460af0's earlier conditional coherency callbacks at 0x460c60 and
    # 0x460c9a are outside this suffix. USERD is private, with no GPU consumer.
    channel = device + 0x10000
    owner, mode = device + 0x1a000, device + 0x1b000
    mapping, ring, batch = device + 0x1d000, device + 0x1e000, device + 0x1f000
    vm.mem_write(owner + 0x40, struct.pack("<Q", device))
    vm.mem_write(device + 0xc50, struct.pack("<I", 6))
    vm.mem_write(device + 0x6a58, struct.pack("<Q", mode))  # mode+0x1530 is zero
    vm.mem_write(channel + 0x9488, struct.pack("<Q", mapping))
    vm.mem_write(mapping + 8, struct.pack("<Q", userd))
    entries = 1024
    vm.mem_write(ring + 8, struct.pack("<I", entries))
    vm.reg_write(UC_X86_REG_RBX, owner)
    vm.reg_write(UC_X86_REG_R12, channel)
    vm.reg_write(UC_X86_REG_R14, ring)
    vm.reg_write(UC_X86_REG_R15, batch)
    for start, count in ((sequence - 1, 1), (1023, 1), (1023, 3)):
        vm.mem_write(batch + 0x18, struct.pack("<II", start, count))
        # A nonzero sentinel also detects a missing write on wrap to zero.
        expected = bytearray(b"\xa5" * 4096)
        vm.mem_write(userd, bytes(expected))
        struct.pack_into("<I", expected, 0x8c, (start + count) % entries)
        run(0x460be3, 0x460c34)
        require(vm.mem_read(userd, len(expected)) == expected, f"GPPut {start}+{count}")


def methods_and_release(image: bytes, initial: bytes, sequence: int) -> bytes:
    """Check GPPut and return the QMD, methods and GP entry for this launch."""
    require(len(initial) == 256, "QMD size")
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    # Isolate submission from QMD construction. Only these text pages and
    # the read-only PCAS pair at 0x57b7f88 are visible from the pinned ELF.
    for page in (0x430000, 0x431000, 0x433000, 0x434000, 0x43f000, 0x460000, 0x57b7000):
        perms = UC_PROT_READ if page == 0x57b7000 else UC_PROT_READ | UC_PROT_EXEC
        vm.mem_map(page, 4096, perms)
        vm.mem_write(page, image[page:page + 4096])
    device = 0x10000000
    vm.mem_map(device, 0x20000, UC_PROT_READ | UC_PROT_WRITE)
    obj, op, fence, frame = (device + i * 4096 for i in range(7, 11))
    qmd, dst, userd, stack = device + 0xb000, device + 0xc000, device + 0xd000, device + 0xfff8
    stop = 0x434ff0
    vm.mem_write(stack, struct.pack("<Q", stop))

    def run(start, end=stop):
        sp = stack if end == stop else stack - 8
        vm.reg_write(UC_X86_REG_RSP, sp)
        vm.emu_start(start, end, count=2048)
        require(vm.reg_read(UC_X86_REG_RIP) == end, f"unexpected exit from {start:#x}")
        require(vm.reg_read(UC_X86_REG_RSP) == sp + (8 if end == stop else 0),
                f"unexpected stack position after {start:#x}")

    def slot(offset):
        return struct.unpack("<Q", vm.mem_read(device + offset, 8))[0]

    vm.mem_write(device + 0xd70, struct.pack("<I", 0xc1c0))
    vm.reg_write(UC_X86_REG_RDI, device)
    run(0x430cc0)
    program, pcas = slot(0x6670), slot(0x65b8)
    gp_put, entry = slot(0x6710), slot(0x6720)
    require((slot(0x6528), program, pcas, gp_put, entry) ==
            (0x440690, 0x431800, 0x434680, 0x433f00, 0x433f20),
            "unexpected Pascal B method bindings")

    # SET_OBJECT block, separate program-region methods, invalidate and schedule.
    vm.mem_write(obj + 0x70, struct.pack("<I", 0xc1c0))
    vm.mem_write(obj + 0x648, struct.pack("<Q", PROGRAM & ~0xffffffff))
    vm.reg_write(UC_X86_REG_RBX, dst)
    vm.reg_write(UC_X86_REG_RSI, obj)
    run(0x43445e, 0x43446e)
    require(vm.reg_read(UC_X86_REG_RBX) == dst + 8, "SET_OBJECT size")
    vm.reg_write(UC_X86_REG_RDI, dst + 8)
    run(program)
    require(vm.reg_read(UC_X86_REG_RAX) == dst + 24, "program region size")
    vm.reg_write(UC_X86_REG_RDI, dst + 24)
    vm.reg_write(UC_X86_REG_RSI, QMD)
    vm.reg_write(UC_X86_REG_RDX, 1)
    run(pcas)
    require(vm.reg_read(UC_X86_REG_RAX) == dst + 40, "PCAS size")

    # Zero flags at frame+0x20 and no alternate target at obj+0x430
    # select the sequence-based release block at 0x43fb30.
    vm.mem_write(qmd, initial)
    vm.mem_write(op + 0x18, struct.pack("<Q", fence))
    vm.mem_write(fence + 0x18, struct.pack("<Q", COMPLETION))
    vm.mem_write(op + 0x60, struct.pack("<Q", sequence))
    vm.reg_write(UC_X86_REG_RBX, op)
    vm.reg_write(UC_X86_REG_RBP, frame)
    vm.reg_write(UC_X86_REG_R13, obj)
    vm.reg_write(UC_X86_REG_R14, qmd)
    run(0x43f6fa, 0x43f74e)

    # The GP entry writer takes bytes and sets the subroutine bit.
    vm.reg_write(UC_X86_REG_RDI, dst + 40)
    vm.reg_write(UC_X86_REG_RSI, PUSH)
    vm.reg_write(UC_X86_REG_RDX, 40)
    vm.reg_write(UC_X86_REG_RCX, 0)
    run(entry)
    check_gp_put(vm, run, device, userd, sequence)
    return bytes(vm.mem_read(qmd, 256) + vm.mem_read(dst, 48))


def vectors(lib: Path, headers: Path) -> bytes:
    image = pinned_libcuda_580(lib)
    data = bytearray()
    with tempfile.TemporaryDirectory(prefix="gp104-pascal-") as directory:
        exe = build_header_oracle(headers, Path(directory))
        for sequence, threads in enumerate((32, 257, 1024), start=1):
            initial, prefix = launch_580(lib, PROGRAM & 0xffffffff, CB0, threads)
            actual = methods_and_release(image, initial, sequence)
            args = (PROGRAM, CB0, QMD, COMPLETION, PUSH, threads, sequence * 4 + 2)
            expected = subprocess.check_output([exe, *map(hex, args)])
            require(len(expected) == len(actual) == 304, "packet sizes")
            for i, (original, header) in enumerate(zip(actual, expected)):
                require(original == header,
                        f"{threads} threads, byte {i:#x}: 580 {original:#x}, header {header:#x}")
            require(len(prefix) == 0x140, "CB0 prefix size")
            data.extend(actual)
            data.extend(prefix)
    return bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("libcuda", type=Path)
    parser.add_argument("headers", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    data = vectors(args.libcuda, args.headers)
    with args.output.open("xb") as out:
        out.write(data)


if __name__ == "__main__":
    main()
