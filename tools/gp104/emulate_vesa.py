"""Offline INT 10h path in the user's GP104 86.04.6D.00.59 shadow ROM.

No firmware in the tree. Inputs must be a regular, previously identified
ROM and its separate archived digest. Only Unicorn's private RAM, hooks
for all input/output and bounded execution. No hardware provider.
First stop at the banked screen clear or a timed-out predicate. Then run
the ROM through IRET with a synthetic sink, including failed training.
Neither the status nor this emulator proves that the panel is back.
"""
import argparse
from collections import Counter
import hashlib
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_CODE, UC_HOOK_INSN
from unicorn import x86_const as x


def load(path, digest):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != 59392:
        raise ValueError("Expected a regular shadow ROM file")
    rom = path.read_bytes()
    if hashlib.sha256(rom).hexdigest() != digest:
        raise ValueError("Different ROM digest")
    assert not sum(rom) % 256 and rom[:2] == b"\x55\xaa"
    pcir, = struct.unpack_from("<H", rom, 0x18)
    assert struct.unpack_from("<4sHH", rom, pcir) == (b"PCIR", 0x10de, 0x1be0)
    assert b"86.04.6D.00.59" in rom[:512]
    # IVT installation at 1140, segment word read from CS:008b.
    assert struct.unpack_from("<H", rom, 0x1144)[0] == 0x181a
    assert struct.unpack_from("<H", rom, 0x8b)[0] == 0xc000
    assert struct.unpack_from("<HHH", rom, 0x420d) == (0x7ff7, 0x82bf, 0x8307)
    # Condition descriptors resolved by 0xb7e. The 8-bit retry argument
    # is multiplied by 50 at 0x9e8. Each missed predicate calls 0x325b.
    waits = [(0x6194e8, 2, 2), (0x6194e8, 0x40, 0), (0x619418, 0x100, 0),
             (0x610490, 0x80000000, 0), (0x610490, 0x80000000, 0), (0x6194e8, 4, 0)]
    for pos, condition in zip((0x2e3a, 0x2e42, 0x2e46, 0x2e4a, 0x2e4e, 0x2e64), waits):
        index, attempts = rom[pos:pos+2]
        assert index >= 128 and attempts == 255
        assert struct.unpack_from("<III", rom, 0x4fae+12*(index-128)) == condition
    assert struct.unpack_from("<H", rom, 0x325d)[0] == 2000
    return rom


class Sink:
    """Synthetic DPCD, not a way to control physical AUX or a DP trace.

    The ROM emits native AUX transactions to the bank at d980. Only
    model the transfers it issues. Do not copy the addresses of the
    generic dp_aux.rs transport onto the GP104. The capabilities, timing,
    completion, power state and training replies below are test inputs.
    """
    def __init__(self, fault=None):
        self.fault = fault
        self.dpcd = bytearray(0x700)
        self.dpcd[:4] = bytes([0x12, 0x14, 0x84, 0])
        self.dpcd[0x600] = 2
        self.transactions = []
        self.pending = 0

    def request(self, bank, control):
        opcode, size = control >> 12 & 15, (control & 255) + 1
        addr = bank[0xd9a0]
        assert opcode in (8, 9) and not control & 0x100
        assert size <= 16 and addr + size <= len(self.dpcd)
        if opcode == 8:
            block = b"".join(struct.pack("<I", bank[0xd980+i]) for i in range(0, 16, 4))
            self.dpcd[addr:addr+size] = block[:size]
        else:
            if addr == 0x202:
                # Model clock recovery, then equalization and symbol lock.
                pattern = self.dpcd[0x102] & 3
                status = {1: 0x11, 2: 0x77}.get(pattern, 0)
                if self.fault == "lanes":
                    status = 0
                self.dpcd[0x202:0x205] = bytes([status, status, int(status == 0x77)])
            block = self.dpcd[addr:addr+size].ljust(16, b"\0")
            for i in range(0, 16, 4):
                bank[0xd990+i], = struct.unpack_from("<I", block, i)
        self.transactions.append((opcode, addr, bytes(self.dpcd[addr:addr+size])))
        bank[0xd9a8] = size if opcode == 9 else 0
        self.pending = 2 if self.fault == "late" else 0

    def status(self, bank, reg):
        value = bank.get(reg, 0)
        if reg == 0xd9a4:
            if self.pending:
                self.pending -= 1
                return value
            return (value & ~0x03010000) | ((value & 0x300000) << 4)
        if reg in (0x61c804, 0x61c834) and reg != self.fault:
            return value & 0x7fffffff
        return value


def execute(rom, ax, mode=0, *, switch=0, old=3, bar=0xc0000000, control=0x803, transition=None,
            sink=None, observe=None):
    cpu = Uc(UC_ARCH_X86, UC_MODE_16)
    cpu.mem_map(0, 0x200000)
    cpu.mem_write(0xc0000, rom)
    cpu.mem_write(0x449, bytes([old]))
    cpu.mem_write(0x463, struct.pack("<H", 0x3d4))
    # _nv046894rm's return frame. The BDA, monitor and register
    # responses in this test are synthetic. ES:DI holds mode info.
    cpu.mem_write(0x10ffa, struct.pack("<HHH", 0, 0x1000, 0x200))
    for reg, value in [(x.UC_X86_REG_AX, ax), (x.UC_X86_REG_BX, mode if ax == 0x4f02 else 0),
                       (x.UC_X86_REG_CX, mode if ax == 0x4f01 else 0), (x.UC_X86_REG_ES, 0x2000),
                       (x.UC_X86_REG_CS, 0xc000), (x.UC_X86_REG_SS, 0x1000), (x.UC_X86_REG_SP, 0xffa)]:
        cpu.reg_write(reg, value)
    base, = struct.unpack_from("<H", rom, 0x129)
    bank = {0x8801c: bar, 0x6194e8: control, 0x610490: 0x48070088, 0x619f00: 9, 0x619f04: 0x20e09}
    if sink:
        # Seed the archived routing values. Changes after this point
        # belong to the emulator. No hardware readback is fabricated.
        bank.update({0x61c804: 1, 0x61c800: 0xb000b00, 0x612b00: 0x03d10040,
                     0x61c984: 0, 0x660220: 0x901, 0x640220: 0x901})
        bank.update({0x612308+128*i: 0x732 if i == 3 else 0x800 for i in range(7)})
    selected, counts, reads = {}, Counter(), Counter()
    writes, hits, pages = [], [], []
    # CRTC index readback is separate from asynchronous MMIO status.
    # A request never manufactures the completion bit or an IRQ.
    indexed = {0xe8: control & 255}
    trace = []
    latch = 0

    def port_in(_, port, size, ctx):
        counts[port] += 1
        if sink and port == 0x80:
            # 1ab9 polls the legacy BDA tick counter with an IN delay.
            cpu.mem_write(0x46c, struct.pack("<I", counts[port]))
        if port in (0x3b4, 0x3d4):
            return latch | (indexed.get(latch, 0) << 8 if size == 2 else 0)
        if port in (0x3ba, 0x3da):
            return (counts[port] & 1) << 3
        if port in (base+12, base+20):
            assert size == 4
            reg = selected[port-4]
            reads[reg] += 1
            if reg == 0x9400:
                return reads[reg] * 10000000 & 0xffffffff
            if reg == 0x6194e8 and reads[reg] == transition:
                bank[reg] = 0x803
                indexed[0xe8] = 3
            if reg in (0x6194e8, 0x619418, 0x610490, 0x619f00):
                trace.append(("read", reg, bank.get(reg, 0)))
            value = sink.status(bank, reg) if sink else bank.get(reg, 0)
            if observe:
                observe("r", reg, value)
            return value
        return switch if port == 0x3ca else 0

    def port_out(_, port, size, value, ctx):
        nonlocal latch
        counts[port] += 1
        if port in (0x3b4, 0x3d4):
            latch = value & 255
            if size == 2:
                indexed[latch] = value >> 8
                if latch in (0x19, 0xe8, 0x94):
                    trace.append(("crtc", latch, value >> 8))
        if port in (base+8, base+16):
            assert size == 4
            selected[port] = value
        if port in (base+12, base+20):
            assert size == 4
            reg = selected[port-4]
            if observe:
                observe("w", reg, value)
            writes.append((reg, value))
            bank[reg] = value
            if sink and reg == 0xd9a4 and value & 0x10000:
                sink.request(bank, value)

    def checkpoint(c, addr, length, ctx):
        pc = addr - 0xc0000
        hits.append(pc)
        if pc == 0x30ce:
            assert c.reg_read(x.UC_X86_REG_ES) == 0xa000
            assert c.reg_read(x.UC_X86_REG_DI) == 0
            assert c.reg_read(x.UC_X86_REG_DX) == len(pages)
            # Poison the window independently for each bank. Check that
            # the ROM's REP STOS actually clears the complete 64 KiB.
            c.mem_write(0xa0000, b"\x55" * 65536)
        if pc == 0x30e2:
            assert not any(c.mem_read(0xa0000, 65536))
            pages.append(c.reg_read(x.UC_X86_REG_DX))
        if pc == 0xa0b or (not sink and pc == 0x30eb):
            c.emu_stop()

    cpu.hook_add(UC_HOOK_INSN, port_in, None, 1, 0, x.UC_X86_INS_IN)
    cpu.hook_add(UC_HOOK_INSN, port_out, None, 1, 0, x.UC_X86_INS_OUT)
    for pc in (0x30ce, 0x30e2, 0x30eb, 0x82df, 0x337b, 0x18a8, 0xa0b, 0x9de):
        cpu.hook_add(UC_HOOK_CODE, checkpoint, None, 0xc0000+pc, 0xc0000+pc)
    cpu.emu_start(0xc181a, 0x10000, count=18000000 if sink else 4500000)
    returned = cpu.reg_read(x.UC_X86_REG_CS) == 0x1000 and not cpu.reg_read(x.UC_X86_REG_IP)
    assert returned or hits[-1] == 0xa0b or (not sink and hits[-1] == 0x30eb)
    if sink:
        assert cpu.mem_read(0x449, 1) == bytes([mode & 255])
        assert not any(reg in (0x610010, 0x619f04) for reg, _ in writes)
    if returned:
        assert cpu.reg_read(x.UC_X86_REG_AX) == 0x4f
    if ax == 0x4f02 and not switch:
        assert trace[:3] == [("crtc", 0x19, 8)] * 2 + [("crtc", 0xe8, control & 255 | 1)]
        initial = ("read", 0x6194e8, control)
        if control & 2 or transition:
            misses = transition - 1 if transition else 0
            ready = ("read", 0x6194e8, 0x803 if transition else control)
            prefix = [initial]*misses + [
                ready, ("crtc", 0x19, 8), ready, ("read", 0x619418, 0),
                ("read", 0x610490, 0x48070088), ("read", 0x610490, 0x48070088),
                ("crtc", 0x94, 8), ("crtc", 0xe8, 7), ready,
                ("read", 0x619f00, 9), ("read", 0x619f00, 1)]
            assert (trace[3:3+len(prefix)] if sink else trace[3:]) == prefix
        else:
            misses = 255 * 50
            assert trace[3:] == [initial]*misses
        if not sink:
            assert reads[0x9400] == 2*misses
    return (cpu.mem_read(0x20000, 256), cpu.reg_read(x.UC_X86_REG_BX),
            reads, writes, pages, hits, returned)


def compare_crtc():
    # Separate x86-64 CPU. Cross-check the address and byte lanes only.
    # This does not substitute RM's MMIO for the VBIOS port protocol.
    from emulate_vga_release import construct, f, Legacy, bind

    construct(0, 0, 0)
    count = 0
    with Legacy(f) as d:
        bind(d)
        f.cpu.ctl_flush_tb()
        leaf = f.q(d.vga+0x58)
        assert leaf == f.by_name["_nv060423rm"]
        for index, value, reg, shift in [(0x19, 8, 0x619418, 8), (0x94, 8, 0x619494, 0),
                                         (0xe8, 1, 0x6194e8, 0), (0xe8, 7, 0x6194e8, 0)]:
            for initial in (0, 0x800, 0x803, 0xf30000, 0x1234abcd):
                d.io.clear()
                d.reads = [initial]
                f.call(leaf, f.GPU, d.vga, 0, index, value)
                expected = (initial & ~(255 << shift)) | (value << shift)
                assert not d.reads and d.io == [("r", reg, initial), ("w", reg, expected)]
                count += 1
    print(f"CRTC_580={count}/20")


def verify_panel(rom):
    for fault in [None, "late", "lanes", 0x61c804, 0x61c834, "preserve"]:
        sink = Sink(fault)
        mode = 0x814d if fault == "preserve" else 0x14d
        _, _, reads, writes, pages, hits, returned = execute(
            rom, 0x4f02, mode, control=0x800, transition=4, sink=sink)
        tx = sink.transactions
        # DPCD 600h, power D3 at entry. Firmware requests D0 twice.
        # Neither the requests nor an AX=004f at IRET qualify the link.
        assert tx[:4] == [(9, 0x600, b"\x02"), (8, 0x600, b"\x01"),
                          (9, 0x600, b"\x01"), (8, 0x600, b"\x01")]
        assert pages == ([] if mode & 0x8000 else list(range(127)))
        assert (0x61c804, 0x80000001) in writes
        assert reads[0xd9a4] == len(tx) * (8 if fault == "late" else 6)
        statuses = [(addr, value) for op, addr, value in tx if op == 9 and addr in (0x202, 0x204)]
        routed = [v for reg, v in writes if reg == 0x61cf00]
        toggles = [v for reg, v in writes if reg == 0x619f00]
        if fault in (0x61c804, 0x61c834):
            assert not returned and hits[-1] == 0xa0b
            assert not statuses and not routed and toggles == [1, 9]
            before, count = (2, 4) if fault == 0x61c804 else (1, 11)
            assert reads[fault] == 12750 + before and len(tx) == count
            print(f"VBE_WAIT={fault:06x} MISSES=12750 STOP=TIMEOUT AUX={count}")
            continue
        assert returned and routed == [0x901] and toggles == [1, 9, 1, 9]
        assert tx[-1] == (8, 0x102, b"\x00")
        assert (0x612488, 0x732) in writes and (0x61c834, 0x80000000) in writes
        assert writes.index((0x61c834, 0x80000000)) < writes.index((0x61cf00, 0x901))
        # Final receiver state left by the script. It can select a
        # lower rate and still leave every lane unsynchronized.
        rates = [value[0] for op, addr, value in tx if op == 8 and addr == 0x100]
        assert sink.dpcd[0x600] == 1
        assert sink.dpcd[0x101:0x103] == bytes([0x84, 0])
        assert sink.dpcd[0x100] == rates[-1]
        if fault == "lanes":
            assert rates == [0x14, 0x0a, 0x06]
            assert sink.dpcd[0x202:0x205] == bytes(3)
            assert len(tx) == 116 and statuses
            assert all(pair == (0x202, b"\0\0") for pair in statuses)
            training = "FAILED"
        else:
            assert rates == [0x14]
            assert sink.dpcd[0x202:0x205] == bytes([0x77, 0x77, 1])
            assert len(tx) == 27 and statuses == [
                (0x202, b"\x11\x11"), (0x202, b"\x77\x77"), (0x204, b"\x01")]
            training = "SIMULATED"
        print(f"VBE_CASE={fault or 'normal'} AX=004f SOR=0901 AUX={len(tx)} "
              f"BANKS={len(pages)} TRAINING={training}")


def verify_switch(rom):
    # _nv022255rm and _nv000839rm run in the x86-64 oracle. At the
    # _nv046894rm boundary run real-mode INT 10h on a separate CPU.
    # Only the register pair crosses the boundary. The OS, controls,
    # primary flags, PCI command and BDA remain synthetic.
    from emulate_vga import f, vt_switch

    def service(ax, bx):
        steps.append((ax, bx))
        if ax == 0x4f03:
            result = execute(rom, ax, old=0x4d)
        else:
            assert (ax, bx) == (0x4f02, 0x14d)
            result = execute(rom, ax, bx, control=0x800, transition=4, sink=sink)
            assert result[4] == list(range(127))
        # execute checks AX=004f at IRET. No status on a timeout.
        assert result[-1]
        return 0x4f, result[1]

    for fault in (None, "lanes"):
        steps = []
        sink = Sink(fault)
        f.cpu.ctl_flush_tb()
        vt_switch(service)
        assert steps == [(0x4f03, 0), (0x4f02, 0x14d)]
        assert len(sink.transactions) == (116 if fault else 27)
        print(f"VT_580_ROM={fault or 'normal'} GET=014d SET=014d BANKS=127 POST_FLAG=1")


def verify(rom):
    for bar in (0xc0000000, 0xa000000c):
        for index, depth in enumerate((8, 16, 32)):
            mode = 0x14b + index
            info, _, reads, _, _, _, returned = execute(rom, 0x4f01, mode, bar=bar)
            assert returned and reads[0x8801c] and info[25] == depth
            assert struct.unpack_from("<HHH", info, 16) == (1920*depth//8, 1920, 1080)
            assert struct.unpack_from("<I", info, 40)[0] == (bar & ~15) + 0x1000000
            assert execute(rom, 0x4f03, old=mode & 255)[1] == mode
    print("VBE_INFO=6/6 MATCH=014d WIDTH=1920 HEIGHT=1080 PITCH=7680 DEPTH=32")
    _, _, reads, writes, pages, hits, returned = execute(rom, 0x4f02, 0x14d, switch=8)
    assert returned and not reads and not writes and not pages and hits == [0x18a8]
    print("VBE_FAST_PATH AX=004f SET_MODE_HANDLER=SKIPPED")
    for value, transition in [(0x800, None), (0x801, None), (0x802, None), (0x803, None), (0x800, 4)]:
        _, _, reads, writes, pages, hits, returned = execute(rom, 0x4f02, 0x14d,
                                                            control=value, transition=transition)
        assert not returned and 0x82df in hits
        if value & 2 or transition:
            assert hits[-1] == 0x30eb and pages == list(range(127))
            assert writes == [(0x619f00, 1), (0x619f00, 9)]
        else:
            assert hits[-1] == 0xa0b and reads[0x6194e8] == 12750 and not pages and not writes
        print(f"VBE_CTRL={value:03x} TRANSITION_AT={transition or 0} POLLS={reads[0x6194e8]} "
              f"CLEARED={len(pages)*65536:#x} STOP_PC={hits[-1]:04x}")
    compare_crtc()
    verify_panel(rom)
    verify_switch(rom)
    print("ROM_CPU_ONLY=PASS PHYSICAL_OUTPUT=UNTESTED")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rom", type=Path)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    verify(load(args.rom, args.sha256))
