# SPDX-License-Identifier: MIT
"""Compare the GP104 add_sm61 packet with libcuda 580 and NVIDIA's C headers.

The QMD, release update, individual methods, CB0 prefix, GPFIFO entry and
GPPut update run in Unicorn for one synthetic channel. A conditional RM
cache operation is checked up to its dispatch boundary.
No device or loaded driver is involved.
"""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from unicorn import (UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_64,
                     UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc)
from unicorn.x86_const import (UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R12, UC_X86_REG_R13,
                               UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RAX,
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


def check_gp_put(vm, run, slot, device, userd, sequence, stack):
    """Run the general submitter from its entry, with private USERD and no GPU."""
    channel, owner, mode = device + 0x10000, device + 0x1a000, device + 0x1b000
    mapping, ring, batch = (device + i * 4096 for i in range(29, 32))
    meta = device + 0x20000  # 1024 records of 56 bytes, ending at +0x2e000
    (manager, link, pb, pb_desc, gp_desc, pb_alloc, gp_alloc, frame,
     state, rm) = (device + i * 4096 for i in range(46, 56))
    entries = 1024

    # The QMD writer's local put() closes over a separate Unicorn instance.
    def put(addr, fmt, *values):
        vm.mem_write(addr, struct.pack("<" + fmt, *values))

    # The backend selected at 0x47d30d installs the methods called from
    # 0x423d9c and 0x226f76. Execute all three binders, including the actual
    # +0x8f8 callback installed by 0x47f465.
    vm.reg_write(UC_X86_REG_RDI, device)
    run(0x457510)
    require((slot(0x6e60), slot(0x6e68)) == (0x47f2b0, 0x456020), "backend bindings")
    for addr, offset in ((manager, 0x6e60), (channel, 0x6e68)):
        vm.reg_write(UC_X86_REG_RDI, addr)
        run(slot(offset))
    submit = slot(0x94e0, channel)
    require((slot(0x8f8, manager), submit) == (0x47f8b0, 0x460af0), "publication bindings")

    put(channel, "Q", link)
    put(link + 8, "Q", owner)
    put(owner + 0x40, "Q", device)
    put(owner + 0x50, "Q", manager)
    put(device + 0xc50, "I", 6)
    put(device + 0x6a58, "Q", mode)
    put(mode, "Q", state)
    put(state + 0x78, "Q", device)
    put(channel + 0x9488, "Q", mapping)
    put(mapping + 8, "Q", userd)
    put(ring, "QI", channel, entries)
    put(ring + 0x18, "Q", gp_desc)
    put(ring + 0x40, "Q", meta)
    put(pb, "Q", pb_desc)
    put(pb_desc + 0x48, "QQ", pb_alloc, 0x100)
    put(gp_desc + 0x48, "QQ", gp_alloc, 0)
    # Synthetic single-span backing records for the two allocation callbacks.
    for alloc, size in ((pb_alloc, 4096), (gp_alloc, entries * 8)):
        backing = alloc + 0x400
        put(alloc + 0xe8, "Q", alloc + 0x380)
        put(alloc + 0x380, "Q", backing)
        put(backing + 8, "Q", backing + 0x100)
        put(backing + 0x110, "Q", state)
        put(backing + 0xa8, "I", 1)
        put(backing + 0xb0, "Q", backing + 0x200)
        put(backing + 0x208, "Q", size)
        put(alloc + 0x2a8, "Q", manager)

    # Equal-version branch of the 580.178.04 RM table selector. At ELF
    # base zero, the RELATIVE addend at 0x5aa23f0 is the callback address.
    put(0x5bd7bc8, "Q", rm)
    vm.reg_write(UC_X86_REG_R13, rm + 0x48)
    run(0x46c66a, 0x46c675)
    require(slot(0x430, slot(0x48, rm)) == 0x473d20, "RM cache callback")

    def ring_options(options):
        # 0x3bf015..0x3bf03d copies options into ring+8. Reuse that copy
        # as input to the allocation request and stop before 0x424240.
        put(ring + 0xc, "I", options)
        for reg, value in ((UC_X86_REG_RBP, frame), (UC_X86_REG_RBX, ring + 8),
                           (UC_X86_REG_R12, ring), (UC_X86_REG_R13, channel),
                           (UC_X86_REG_R14, owner), (UC_X86_REG_R15, entries)):
            vm.reg_write(reg, value)
        run(0x3bf050, 0x3bf147)
        request = vm.reg_read(UC_X86_REG_RSI)
        require(vm.reg_read(UC_X86_REG_RDX) == entries * 8, "GP allocation size")
        # Use the request as supplied, without simulating allocator policy.
        vm.reg_write(UC_X86_REG_RAX, gp_alloc)
        vm.reg_write(UC_X86_REG_R12, manager)
        vm.reg_write(UC_X86_REG_R14, request)
        run(0x41f77a, 0x41f79d)
        require(slot(0x110, gp_alloc) & 0x3f == {0: 0x11, 4: 0x12, 8: 0x19}[options],
                "GP allocation flags")

    def memory_type(desc):
        # cuPointerGetAttribute -> 0x35c6f0 -> 0x1cd800. Invoke only the
        # resolved-descriptor helper at 0x1cd9b6, with attribute 2 (memory
        # type), one output pointer and no address lookup or live context.
        args = state + 0x200
        put(args, "QQQ", 2, args + 16, 0)
        put(stack + 8, "Q", args + 8)
        vm.reg_write(UC_X86_REG_RDI, owner)
        vm.reg_write(UC_X86_REG_RSI, desc)
        vm.reg_write(UC_X86_REG_RDX, 0)
        vm.reg_write(UC_X86_REG_RCX, 0)
        vm.reg_write(UC_X86_REG_R8, 1)
        vm.reg_write(UC_X86_REG_R9, args)
        run(0x1cbfc0)
        require(vm.reg_read(UC_X86_REG_RAX) == 0, "memory type query")
        return slot(16, args)

    events = []
    before, after = 0x460be3, 0x460c31
    fences = (0x47f8db, 0x47f8fe)

    def trace(machine, pc, _size, _data):
        if pc == 0x47f8b0:
            events.append(tuple(machine.reg_read(r) for r in (
                UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_RCX)))
        elif pc in (before, after, *fences, 0x473d20):
            events.append(pc)

    def write(machine, _access, addr, size, value, _data):
        events.append((machine.reg_read(UC_X86_REG_RIP), addr - userd, size, value))

    vm.hook_add(UC_HOOK_CODE, trace)
    vm.hook_add(UC_HOOK_MEM_WRITE, write, begin=userd, end=userd + 4095)

    def check(start, count, options, flags, *, expect_pb=None, expect_gp=None,
              absent=False, attached=False, skip=False, flush=False):
        ring_options(options)
        put(batch + 0x10, "QII", ring, start, count)
        put(pb_desc + 0x210, "Q", pb if attached else 0)
        put(pb_alloc + 0x1a8, "B", skip)
        put(pb_alloc + 0x110, "Q", flags)
        put(state + 0x1c8, "B", flush)
        # CU_MEMORYTYPE_HOST=1, CU_MEMORYTYPE_DEVICE=2. A host PB can
        # independently suppress its callback with alloc+0x1a8.
        require(memory_type(gp_desc) == (2 if expect_gp is None else 1), "GP memory type")
        if not absent:
            require(memory_type(pb_desc) == (1 if expect_pb is not None or skip else 2),
                    "PB memory type")
        expected = []
        for i in range(count):
            index = (start + i) % entries
            record = meta + index * 56
            offset = 0x80 + i * 64
            put(record, "Q", 0 if absent else pb)
            put(record + 0x10, "Q", offset)
            put(record + 0x1c, "I", 40)
            for effect, alloc, at, size in ((expect_pb, pb_alloc, 0x100 + offset, 40),
                                             (expect_gp, gp_alloc, 8 * index, 8)):
                if effect is not None:
                    expected.extend(((alloc, at, size, 0), *effect))
        page = bytearray(b"\xa5" * 4096)
        vm.mem_write(userd, bytes(page))
        events.clear()
        vm.reg_write(UC_X86_REG_RDI, batch)
        if flush:
            # Stop on entry to RM, never fake its return or run an ioctl.
            run(submit, 0x494f60, nested_frame=0x110)
            require(vm.reg_read(UC_X86_REG_RDX) == 0x3d02 and
                    vm.reg_read(UC_X86_REG_R8) == 0x28, "FLUSH_USER_CACHE command")
            params = vm.mem_read(vm.reg_read(UC_X86_REG_RCX), 0x28)
            _, at, size, _ = expected[0]
            # For one span 0x47f986..0x47f9ae stores the relative start
            # and clipped end, even for a nonzero offset. Handles are zero.
            require(params == struct.pack("<QQI20x", at, at + size, 1), "flush parameters")
        else:
            run(submit)
            require(vm.reg_read(UC_X86_REG_RAX) == 0, "submit status")
            next_put = (start + count) % entries
            expected.extend((before, (0x433f00, 0x8c, 4, next_put), after))
            struct.pack_into("<I", page, 0x8c, next_put)
        require(events == expected, f"publication order {start}+{count}: {events!r}")
        require(vm.mem_read(userd, len(page)) == page, "unexpected USERD bytes")

    # None skips the callback, () executes its immediate return. Exercise
    # both gates independently and together across the page and ring edges.
    check(sequence - 1, 1, 4, 0x12)
    check(1023, 1, 4, 0x11, expect_pb=fences)
    check(1023, 3, 0, 0x11, expect_pb=fences, expect_gp=fences)
    check(511, 2, 8, 0x19, expect_pb=(), expect_gp=())
    check(512, 1, 0, 0x11 | 1 << 51, expect_gp=fences)
    check(0, 1, 4, 0x11, absent=True)
    check(0, 1, 4, 0x11, attached=True)
    check(0, 1, 4, 0x11, skip=True)
    to_rm = (fences[0], 0x473d20)
    check(0, 1, 4, 0x11, expect_pb=to_rm, flush=True)
    check(512, 1, 0, 0x12, expect_gp=to_rm, flush=True)


def methods_and_release(image: bytes, initial: bytes, sequence: int) -> bytes:
    """Check GPPut and return the QMD, methods and GP entry for this launch."""
    require(len(initial) == 256, "QMD size")
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    # Isolate submission from QMD construction. Keep RM dispatch unmapped.
    for page in (0x1cb000, 0x1cc000, 0x3bf000, 0x41f000, 0x430000, 0x431000, 0x433000,
                 0x434000, 0x43f000,
                 0x456000, 0x457000, 0x460000, 0x46c000, 0x473000, 0x47f000):
        vm.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
        vm.mem_write(page, image[page:page + 4096])
    # Memory type switch and PCAS pair in .rodata, cache slot in .data.rel.ro.
    for page, offset in ((0x1182000, 0x1182000), (0x57b7000, 0x57b7000), (0x5aa2000, 0x5aa1000)):
        vm.mem_map(page, 4096, UC_PROT_READ)
        vm.mem_write(page, image[offset:offset + 4096])
    vm.mem_map(0x5bd6000, 0x5000, UC_PROT_READ)  # zero global option bytes
    device = 0x10000000
    vm.mem_map(device, 0x38000, UC_PROT_READ | UC_PROT_WRITE)
    obj, op, fence, frame = (device + i * 4096 for i in range(8, 12))
    qmd, dst, userd, stack = device + 0xc000, device + 0xd000, device + 0xe000, device + 0xffe8
    stop = 0x434ff0
    vm.mem_write(stack, struct.pack("<Q", stop))

    def run(start, end=stop, *, nested_frame=0):
        sp = stack if end == stop or nested_frame else stack - 8
        vm.reg_write(UC_X86_REG_RSP, sp)
        vm.emu_start(start, end, count=2048)
        require(vm.reg_read(UC_X86_REG_RIP) == end, f"unexpected exit from {start:#x}")
        require(vm.reg_read(UC_X86_REG_RSP) == sp + (8 if end == stop else -nested_frame),
                f"unexpected stack position after {start:#x}")

    def slot(offset, base=device):
        return struct.unpack("<Q", vm.mem_read(base + offset, 8))[0]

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
    check_gp_put(vm, run, slot, device, userd, sequence, stack)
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
