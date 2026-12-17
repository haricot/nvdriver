"""Cross-check GP104 AUX1 against original 580.178.04 RM instructions.

The VBE return in the driver follows the shadow ROM. This separate RM
path uses different reset and auto-polling semantics. Never compose the
two sequences. The display, buffers, device responses, timeout services,
diagnostic logging, pad assignment and polling ownership are synthetic.
No kernel entry or physical PCI operation.
"""
from emulate_vga import Legacy, construct, f

CTRL = 0xd9a4
STATUS = 0xd9a8
POLLING = 0xd9b8
HPD = 0x10000000


def compare(aux, buf, size, reply, write, addr, length, value, count, nack=False):
    opcode = 8 if write else 9
    base = 0x02200000
    ctrl = base | (opcode << 12) | (length - 1)
    stat = HPD | count | (int(nack) << 16)
    f.state["case"]["reads"] = {
        CTRL: [base, ctrl], STATUS: [HPD, HPD, stat],
        0xd990: [value], 0xd994: [0], 0xd998: [0], 0xd99c: [0],
        POLLING: [0x10000, 0], 0xd9bc: [0], 0xdc60: [0], 0xdc68: [0],
    }
    f.state["case"]["check"] = []
    f.wd(size, length-1)
    f.wd(reply, 0xfefefefe)
    poison = b"\xa5" * 16
    f.cpu.mem_write(buf, poison)
    if write:
        f.wb(buf, value)
    f.state["events"].clear()
    fn = f.q(aux + (0x1d8 if write else 0x1c0))
    rc = f.call(fn, f.GPU, aux, 0, 0, opcode, addr, stack=(buf, size, reply)) & 0xffffffff
    log = f.state["events"]
    assert log[:9] == ["r:d9a8:10000000", "r:dc60:0", "r:dc68:0",
                       "r:d9b8:10000", "w:d9b8:0", "r:d9bc:0", "ts:190:20",
                       "r:d9a8:10000000", f"w:d9a0:{addr:x}"], log
    assert log[-4:] == ["r:dc60:0", "r:dc68:0", "r:d9b8:0", "w:d9b8:10000"], log
    if write:
        assert log[9:13] == [f"w:d980:{value:x}", "w:d984:0", "w:d988:0", "w:d98c:0"]
    commands = [event for event in log if event.startswith("w:d9a4:")]
    pulse = [f"w:d9a4:{ctrl | 0x80000000:x}", f"w:d9a4:{ctrl:x}"]
    assert commands == pulse + [f"w:d9a4:{ctrl | 0x10000:x}"] + pulse
    assert f.d(reply) == int(nack)
    if write:
        # Even a NACK can return zero. The caller must inspect reply.
        assert rc == 0 and f.d(size) == count
    elif nack:
        assert rc == 0x40 and bytes(f.cpu.mem_read(buf, 16)) == poison
    else:
        used = min(length, count)
        assert rc == (0 if used else 0x25) and f.d(size) == used
        assert bytes(f.cpu.mem_read(buf, 16)) == value.to_bytes(4, "little")[:used] + poison[used:]


def verify():
    construct(0, 0, 0)
    with Legacy(f) as d:
        d.bind_208()
        aux = f.allocate(0x700)
        f.call("_nv005967rm", aux, d.owner, f.CHIP)
        for offset, target in [(0x1c0, "026138"), (0x1d8, "026154"), (0x1e0, "026149"),
                               (0x298, "026228"), (0x2a8, "026160")]:
            assert f.q(aux+offset) == f.by_name["_nv"+target+"rm"]
        f.wd(aux+0x3a4, 1)
        f.wd(aux+0x3b8, 1)
        f.wb(f.GPU+0x90e, 0)
        f.wb(f.GPU+0x4de2, 0)
        for num in ["059579", "026318", "026319", "049819"]:
            name = "_nv"+num+"rm"
            if name not in f.HANDLERS:
                d.hook(f.by_name[name], lambda *_: 0)
        f.cpu.ctl_flush_tb()
        buf, size, reply = f.allocate(16), f.allocate(4), f.allocate(4)
        # GP104 +2a8 is the exact idle test called by +298.
        for bitfield in range(16):
            f.state["case"]["reads"] = {STATUS: [HPD | bitfield << 20]}
            idle = f.call(f.q(aux+0x2a8), f.GPU, aux, 1) & 255
            assert idle == int(bitfield == 0)
        cases = 0
        for value in (1, 0xa1):
            for count, nack in [(0, False), (1, False), (0, True)]:
                compare(aux, buf, size, reply, True, 0x600, 1, value, count, nack)
                cases += 1
        for addr, length, value in [(0, 3, 0x841412), (0x100, 3, 0x8414),
                                    (0x202, 3, 0x17777), (0x600, 1, 2)]:
            for count, nack in [(length, False), (length-1, False), (0, True)]:
                compare(aux, buf, size, reply, False, addr, length, value, count, nack)
                cases += 1
        print(f"EDP_RM_HAL=5/5 IDLE=16/16 CASES={cases} WRITE_NACK=RC0_REPLY1")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions")
    verify()
