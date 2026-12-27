# SPDX-License-Identifier: MIT
"""Replay GP104 USERD, PRAMIN, TLB and LTC functions in Unicorn.

Run with NV_KERNEL_O_BINARY pointing at the 580.178.04 object. The emulator
checks the digest before relocation. All channel objects, CPU mappings, timer
services and MMIO responses are fixtures. There is no physical cache model.
"""
import json
from pathlib import Path
import sys

from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from _gpu_pmu_oracle_check import require
from rmapi_binary_emulator import DIGEST, Emulator

USERD = 0x1fec40000  # phase 32, channel zero


class Fixture:
    """Keep the original dispatch tables and getters, including _nv030608rm.

    oracle_maxwell_pascal.MmioHooks replaces that getter with zero. Here the
    scanner needs the actual KernelFifo, and unexpected register reads fail.
    """

    def __init__(self):
        e = self.e = Emulator()
        self.gpu = e.allocate(0x6000)
        chip, rm = e.allocate(0x40), e.allocate(0x40)
        e.wd(chip + 0x10, 0x1f)  # GP104
        e.wd(rm + 0x10, 2)       # monolithic PF

        def table(setters, slots):
            obj = e.allocate(0x10000)
            for name in setters:
                e.call(name, obj, chip, rm)
            for slot, symbol in slots.items():
                require(e.q(obj + slot) == e.address_of(symbol), (slot, symbol))
            return obj

        self.fifo = table(("_nv005970rm", "_nv005971rm", "_nv005972rm"),
                          {0x1b0: "_nv027839rm", 0x390: "_nv027717rm"})
        self.kfifo = table(("_nv005912rm",), {0x1e0: "_nv040359rm"})
        self.bus = table(("_nv005902rm", "_nv005903rm"),
                         {0x398: "_nv039552rm", 0x3e0: "_nv039556rm", 0x3e8: "_nv039394rm"})
        self.obus = table(("_nv005953rm",), {0x268: "_nv018613rm"})
        self.mmu = table(("_nv005914rm", "_nv005915rm", "_nv005794rm"),
                         {0x160: "_nv040639rm", 0x168: "_nv040663rm", 0x170: "_nv040941rm",
                          0x178: "_nv040946rm", 0x180: "_nv040949rm"})
        self.ms = table(("_nv005936rm",), {0xb10: "_nv044754rm", 0xe78: "_nv045418rm"})
        e.wq(self.gpu + 0x22d0, self.kfifo)
        e.wq(self.gpu + 0x22d8, self.fifo)
        e.wq(self.gpu + 0x1ec0, self.ms)
        e.wb(self.gpu + 0x915, 1)
        e.install("_nv031426rm", lambda a: a[0])  # one GPU
        self.events = []
        self.reads = []
        e.install("_nv053907rm", lambda a: self.read(a[3]))
        e.install("_nv053912rm", lambda a: self.write(a[3], a[4]))
        e.install("_nv059509rm", lambda _: 0)  # start timer
        e.install("_nv059505rm", lambda _: self.timeout)
        e.install("_nv049819rm", lambda _: 0)  # yield
        e.install("_nv047869rm", lambda _: 0)  # timeout diagnostic

    def begin(self, reads, timeout=0):
        self.timeout = timeout
        self.events = []
        self.reads = list(reads)

    def read(self, reg):
        require(self.reads and self.reads[0][0] == reg, ("unexpected read", hex(reg)))
        _, value = self.reads.pop(0)
        self.events.append(("R", reg, value))
        return value

    def write(self, reg, value):
        require(len(self.events) < 128, "unexpected write loop")
        self.events.append(("W", reg, value & 0xffffffff))
        return 0

    def finish(self, expected):
        require(not self.reads and self.events == expected, (self.reads, self.events, expected))
        return self.events


def pramin_get(f, dest, supplied):
    """Run a separate four-byte VRAM read with V8OOFnm9's saved window."""
    e = f.e
    win, saved, selected = 0x1700, 0x200, USERD >> 16
    # KernelBus+598 caches the old base after the initial getter.
    cached = e.q(f.bus + 0x598)
    require(cached in (0, saved << 16), "unexpected cached window")
    expected = [] if cached else [("R", win, saved)]
    for old, new in ((saved, selected), (selected, saved)):
        # _nv039556rm sets the base, then the video aperture. In this
        # fixture the original upper byte is zero, so both writes match.
        expected.extend([("R", win, old), ("W", win, new), ("R", win, new), ("W", win, new)])
        if new == selected:
            expected.append(("R", 0x700088, supplied))
    f.begin([(reg, value) for op, reg, value in expected if op == "R"])
    e.wd(dest, 0xffffffff)
    status = e.call("_nv039504rm", f.gpu, f.bus, USERD + 0x88, dest, 4, 1, stack=(2,))
    require(status == 0 and e.d(dest) == supplied, "PRAMIN read")
    require(e.q(f.bus + 0x598) == saved << 16, "window not restored")
    return dict(value=e.d(dest), events=f.finish(expected))


def pending_cases(f):
    """Compare two independent inputs to the same mapping, never a dual read by RM."""
    e = f.e
    context, table, entry, channel, outer, inner = [e.allocate(0x800) for _ in range(6)]
    e.wd(context + 0x20, 4096)  # cached channel count
    e.wq(context + 8, table)
    e.wq(table + 0x40, table + 0x100)
    e.wq(entry + 0x80, channel)
    e.wq(channel + 0x260, outer)
    e.wq(outer + 0x470, inner)
    lookups = []

    def lookup(args):
        require(args[0] == table, "channel table")
        lookups.append(args[1])
        return entry

    e.install(table + 0x100, lookup)
    stride = 0x200
    size = stride * 4096
    base = e.allocate(2 * size)
    reads = []

    def observe(cpu, access, addr, width, value, data):
        require(access == UC_MEM_READ and width == 4, "unexpected USERD access")
        reads.append((addr - base, e.d(addr)))

    e.cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, observe, begin=base, end=base + 2 * size - 1)
    end = 0x00402030  # V8OOFnm9 BAR1 low Get and Put
    dest = e.allocate(4)
    rows = []
    # The harness brackets selected scans with two independent PRAMIN
    # calls. The second buffer is a counterfactual input to the scanner.
    for name, chid, enabled, counters, mapped, get, put, pending, bracket in (
        ("V8OOFnm9-BAR1", 0, True, (1, 0), 0, end, end, False, (0, 1, 0)),
        ("crossing", 0, True, (1, 0), 0, end, end, False, (0, 1, 1)),
        ("agreed", 0, True, (1, 1), 0, end, end, False, (1, 1, 1)),
        ("substitute-PRAMIN-counter", 0, True, (1, 0), 1, end, end, True, None),
        ("low-pointer-pending", 0, True, (1, 1), 0, end - 4, end, True, None),
        ("equal-away-from-end", 0, True, (1, 0), 0, end - 4, end - 4, False, None),
        ("disabled", 0, False, (0, 1), 0, end, end, False, None),
        ("channel-16", 16, True, (0, 1), 0, end, end, True, None),
        ("last-channel", 4095, True, (1, 0), 0, end - 4, end, True, None),
    ):
        slot = mapped * size + chid * stride
        gp_get = counters[mapped]
        words = [(0x8c, 1), (0x88, gp_get), (0x44, get), (0x40, put)]
        for i, counter in enumerate(counters):
            for offset, word in words:
                e.wd(base + i * size + chid * stride + offset, counter if offset == 0x88 else word)
        e.wq(f.kfifo + 0x3a8, base + mapped * size)
        e.wd(inner + 0x274, chid)
        group, bit = divmod(chid, 32)
        reg = 0x800004 + 8 * chid
        if bracket is not None:
            before = pramin_get(f, dest, counters[1])
        f.begin([(reg, int(enabled))])
        reads.clear()
        lookups.clear()
        mask = e.call(e.q(f.fifo + 0x1b0), f.gpu, f.fifo, group, 1 << bit, 0, context)
        f.finish([("R", reg, int(enabled))])
        expected = (words if gp_get else words[:2]) if enabled else []
        require(lookups == [chid] and mask == int(pending) << bit, (name, lookups, mask))
        require(reads == [(slot + off, word) for off, word in expected], (name, reads))
        row = dict(case=name, channel=chid, enabled=enabled, mask=hex(mask),
                   synthetic_gp_get=counters, selected=mapped,
                   reads=[(hex(addr - slot), hex(word)) for addr, word in reads])
        if bracket is not None:
            after = pramin_get(f, dest, bracket[2])
            observed = (before["value"], reads[1][1], after["value"])
            require(observed == bracket, (name, observed, bracket))
            row.update(pramin=[before, after], bracket=observed)
        rows.append(row)
    return rows


def tlb_cases(f):
    """Supply each command as an input. These leaves do not select policy."""
    e = f.e
    params = e.allocate(0x80)
    bar_root = USERD - 6 * 4096  # instance and five table pages
    gr_root = 0x1fe229000  # private channel fixture, common input across profiles
    ctrl = 0x100c80
    rows = []
    for label, command, root in (("Max-Q / GTX1070Ti BAR1", 0x800000c5, bar_root),
                                 ("P4 runtime BAR1", 0x80000085, bar_root),
                                 ("P4 scratch BAR1", 0x80000005, bar_root),
                                 ("P4 runtime GR", 0x80000081, gr_root),
                                 ("ALL_PDB", 0x800000c3, gr_root)):
        e.wq(params, root)
        e.wd(params + 0x10, command)
        f.begin([(ctrl, 0x10000), (ctrl, 0), (ctrl, 0x8000)])
        for slot in (0x160, 0x168):
            require(e.call(e.q(f.mmu + slot), f.gpu, f.mmu, params) & 0xffffffff == 0, label)
        pdb = [] if command & 2 else [("W", 0x100cb8, root >> 8), ("W", 0x100cec, 0)]
        events = f.finish([("R", ctrl, 0x10000), *pdb, ("W", 0x100cbc, command),
                           ("R", ctrl, 0), ("R", ctrl, 0x8000)])
        rows.append(dict(case=label, root=hex(root), command=hex(command), events=events))
    return rows


def tlb_parent_cases(f):
    """Execute the non-delegated _nv040843rm path. The command is an output.

    The caller's arguments are fixtures. No production call site or effect on
    translations is inferred. This parent returns void, including on timeout.
    """
    e = f.e
    require(e.d(f.gpu + 0xc9c) == 0 and e.q(e.address_of("_nv000672rm")) == 0,
            "expected local submission on GPU 0")
    e.wq(f.gpu + 0x1f78, f.obus)
    e.wq(f.gpu + 0x1f80, f.bus)

    # Keep both the parent and the full post-acknowledgement flush path.
    # Supply the OS memset, single-GPU iteration services and timer reset.
    def zero(args):
        require(args[1:3] == [0, 0x30], "invalidate parameter initialization")
        e.write(args[0], bytes(0x30))
        return args[0]

    e.install("os_mem_set", zero)
    e.install("_nv031390rm", lambda _: 0)
    e.install("_nv031395rm", lambda _: 1)
    e.install("_nv031478rm", lambda _: 0)
    e.install("_nv059492rm", lambda _: 0)
    # Targeted controls use the original aperture and per-GPU getters
    # (_nv043705rm +0x70 and _nv043717rm +0x90). Supply the physical address.
    desc = e.allocate(0x100)
    e.wd(desc + 0x70, 2)
    e.wd(desc + 0x90, 1)
    e.install("_nv031448rm", lambda _: 0)

    def address(args):
        require(args[:3] == [desc, 1, 0], "unexpected PDB lookup")
        return root

    e.install("_nv043721rm", address)
    e.trace_calls()
    e.cpu.ctl_flush_tb()  # trace leaves previously run by tlb_cases too
    bar, gr = USERD - 6 * 4096, 0x1fe229000
    ctrl, flush = 0x100c80, 0x70000
    tracked = ("_nv040843rm", "_nv040639rm", "_nv040946rm", "_nv040949rm", "_nv040663rm",
               "_nv040941rm", "_nv039553rm", "_nv039552rm", "_nv018613rm")
    rows = []
    for label, root, flags, arg5, command, expiry in (
        ("all", 0, 0, 1, 0x80000083, None),
        ("all-hub", 0, 1, 1, 0x80000087, None),
        ("all-no-ack", 0, 0, 0, 0x80000003, None),
        ("all-hub-no-ack", 0, 1, 0, 0x80000007, None),
        ("all-skip-178", 0, 0x100, 1, 0x80000003, None),
        ("target", gr, 0, 1, 0x80000081, None),
        ("target-hub", bar, 1, 1, 0x80000085, None),
        ("target-hub-no-ack", bar, 1, 0, 0x80000005, None),
        ("no-space", 0, 0, 1, None, "space"),
        ("still-busy", 0, 0, 1, 0x80000083, "empty"),
    ):
        expected = [("R", ctrl, 0x8000 if expiry == "space" else 0x10000)]
        path = ["_nv040843rm", "_nv040639rm"]
        if command is not None:
            if command & 0x80:
                path.append("_nv040946rm")
            path.extend(["_nv040949rm", "_nv040663rm"])
            if root:
                path.append("_nv040941rm")
                expected.extend([("W", 0x100cb8, root >> 8), ("W", 0x100cec, 0)])
            expected.extend([("W", 0x100cbc, command), ("R", ctrl, 0)])
            if not expiry:
                expected.append(("R", ctrl, 0x8000))
                if command & 0x80:
                    path.extend(["_nv039553rm", "_nv039552rm", "_nv018613rm"])
                    expected.extend([("W", flush, 1), ("R", flush, 2), ("R", flush, 0)])
        f.begin([(reg, value) for op, reg, value in expected if op == "R"], 0x65 if expiry else 0)
        e.calls.clear()
        e.call("_nv040843rm", f.gpu, f.mmu, desc if root else 0, flags, arg5, 0, stack=(0,))
        events = f.finish(expected)
        if expiry:
            require(e.calls.count("_nv059505rm") == 1, (label, "missing timer expiry"))
        calls = [name for name in e.calls if name in tracked]
        require(calls == path, (label, calls, path))
        observed = next((hex(word) for op, reg, word in events if op == "W" and reg == 0x100cbc), None)
        rows.append(dict(case=label, root=hex(root) if root else None, flags=hex(flags), param_5=arg5,
                         timer_expiry=expiry, command=observed,
                         dispatch=calls, events=events))
    return rows


def ltc_cases(f):
    """Run the original dispatch and loops with eight synthetic LTC interfaces.

    The completion words are supplied independently of the USERD fixtures.
    Timeout case: one busy LTC on CLEAN, one expired timer and a busy retry.
    """
    e = f.e
    params, client, device, geometry = [e.allocate(0x200) for _ in range(4)]
    e.wq(client + 0x158, device)
    e.wq(device + 0xe0, f.gpu)
    require(e.call("_nv045001rm", f.gpu, f.ms, geometry, geometry + 4, geometry + 8) == 0)
    first, broadcast, stride = (e.d(geometry + i) for i in (0, 4, 8))
    require((first, broadcast, stride) == (0x140000, 0x17e000, 0x2000), "LTC geometry")
    count = 8
    interfaces = e.allocate(0x88 * (count + 1))
    e.wq(f.ms + 0x8d00, interfaces)
    e.wd(f.ms + 0x8d08, count + 1)
    # _nv045002rm selects the last interface for the broadcast index -1.
    vtable = e.allocate(0x100)
    for i in range(count + 1):
        interface = e.allocate(0x20)
        e.wq(interfaces + i * 0x88 + 0x50, interface)
        e.wq(interface, vtable)
        e.wd(interface + 8, broadcast if i == count else first + stride * i)
    e.wq(vtable + 0x28, vtable + 0x80)
    e.wq(vtable + 0x40, vtable + 0x90)
    e.install(vtable + 0x80, lambda a: f.read(e.d(a[0] + 8) + a[1]))
    e.install(vtable + 0x90, lambda a: f.write(e.d(a[0] + 8) + a[1], a[2]))
    rows = []
    for name, flags, clean, timeout in (
        ("phase32", 0x31, 0x70010301, 0),
        ("without-WAIT_FB_PULL", 0x11, 0x70000301, 0),
        ("clean-timeout", 0x31, 0x70010301, 0x65),
    ):
        e.wd(params, flags)
        expected = [("R", 0x12006c, count)]
        for offset, word in ((0x2a4, clean), (0x2a0, 0x70000301)):
            expected.append(("W", broadcast + offset, word))
            for i in range(count):
                address = first + stride * i + offset
                # Bit 1 can stay set when bit 0 clears.
                if i == 3:
                    expected.append(("R", address, 3))
                    if timeout:
                        expected.append(("R", address, 1))
                        break
                expected.append(("R", address, 2))
            if timeout:
                break
        f.begin([(reg, value) for op, reg, value in expected if op == "R"], timeout)
        status = e.call("_nv058239rm", client, params) & 0xffffffff
        require(status == timeout, (name, status))
        rows.append(dict(case=name, flags=hex(flags), status=hex(status), events=f.finish(expected)))
    return rows


def main():
    f = Fixture()
    print(json.dumps(dict(object_sha256=DIGEST, evidence="E", gpu_access=False,
                          pending=pending_cases(f), tlb=tlb_cases(f), ltc=ltc_cases(f),
                          tlb_parent=tlb_parent_cases(f)), indent=2))


if __name__ == "__main__":
    main()
