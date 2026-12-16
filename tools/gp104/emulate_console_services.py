"""Generate offline GP104 VGA save/return records for gp104_first_open_inputs.

Run from the repository root with NV_RS_580_BINARY and Unicorn. Keep registers
in one bank for all four calls. Performance methods, time samples, panel
and interrupts are synthetic. Clock and delay dispatches run in Unicorn.
--evo-run reuses only the VGA fields and Core control of an archived run.
Neither a driver nor a real device is opened.
"""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_gpu_memory_placement_binary as o


def archived_frame(run):
    """Reuse the original paired EVO reads, never mix different boots."""
    import emulate_sor1_return as core
    import replay_dma
    import report

    scan = {}
    replay_dma.parse((run/"result.log").read_text(), (run.parent/"receipt").read_text(),
                     (run/"boot").read_text().strip(), scan=scan, surface=True)
    words = dict(scan["surface"])
    frames = []
    for base in (0x900, 0xb00):
        pairs = [(r, words[base+i]) for i, r in enumerate(report.sor1_registers())]
        frame = dict(pairs)
        assert all(frame[r] == v for r, v in pairs)
        frames.append(frame)
    channels = core.controls(words)
    assert channels and frames[0] == frames[1]
    evo = core.evo_inputs(words, channels)
    crtc = [tuple(words[b+i] for i in range(10)) for b in (0x709, 0x714, 0x809, 0x814)]
    assert evo and len(set(crtc)) == 1
    assert crtc[0][:4] == (0x100, 0x803, frame[0x619f00], frame[0x619f04])
    frame.update({0x610490: channels[0], 0x619494: crtc[0][4], 0x619498: evo[2]})
    regs = [0x610490, 0x619480, 0x619494, 0x619498,
            *(0x619e00+16*h+i for h in range(4) for i in (4, 8, 12))]
    return {r: frame[r] for r in regs}


def check_initial(bios, disp, events, bank, image):
    # _nv059933rm tests the result of _nv060180rm. On a first lookup,
    # +1728 is clear. A cached answer must instead read software +929.
    assert o.q(disp+0x518) == o.by_name["_nv024177rm"]
    assert o.q(disp+0x4b8) == o.by_name["_nv023280rm"]
    output = o.allocate(4)

    def evaluate():
        events.clear()
        o.wb(output, 0xfe)
        assert not o.call("_nv060180rm", bios, o.GPU, output) & 0xffffffff
        assert all(op == "r" for op, _, _ in events)
        return o.cpu.mem_read(output, 1)[0]

    for cached in (0, 1):
        o.wb(bios+0x1728, 1)
        o.wb(o.GPU+0x929, cached)
        assert evaluate() == cached and not events
    o.wb(bios+0x1728, 0)
    o.wb(o.GPU+0x929, 0)
    for scratch in (0, 1):
        for selected in (0, 1):
            for state in range(32):
                bank.clear()
                bank.update({0x1580: scratch, 0x619480: selected << 8, 0x610490: state << 16})
                assert evaluate() == (scratch and (not selected or state == 5))
                reads = [0x1580, 0x619480]
                if scratch and selected:
                    reads.append(0x610490)
                assert [r for _, r, _ in events] == reads
        if image is not None:
            bank.clear()
            bank.update(image)
            bank[0x1580] = scratch
            answer = evaluate()
            print(f"EVO_FIRST_LOOKUP SCRATCH_BIT_SIMULATED={scratch} RESULT={answer}",
                  file=sys.stderr)
            assert answer == 0, "Archived image does not admit the selected VT path"


def replay(run=None):
    if not __debug__:
        raise RuntimeError("Assertions required for the binary oracle")
    image = archived_frame(run) if run is not None else None
    o.TEMPLATE = o.build_template(0x1f, 0x134000a1, 0x134a1000)
    o.reset(dict(registers={}, registry={}, sizes={}))
    disp, bios, vga, rm, policy = map(o.allocate, (0x60000, 0x2000, 0x400, 0x200, 0x30))
    control, res, args = map(o.allocate, (0x200, 0x100, 4))
    owner, peer, table, element = map(o.allocate, (0x3000, 0x400, 0x200, 0x80))
    device, interface, methods = map(o.allocate, (0x100, 0x100, 0x100))
    timer = o.allocate(0x3000)
    o.cpu.mem_write(rm, bytes(o.cpu.mem_read(o.RM, 0x12)))
    o.call("_nv006053rm", rm+0x12, 0x208 << 16)
    o.call("_nv006018rm", bios, o.CHIP)
    o.call("_nv006019rm", vga, o.CHIP, rm)
    for binder in ("005962", "005963", "005966", "005960", "005816"):
        o.call("_nv"+binder+"rm", disp, rm, o.CHIP)
    for binder in ("005865", "005866", "005867"):
        o.call("_nv"+binder+"rm", owner, o.CHIP)
    o.call("_nv006016rm", timer, o.CHIP, o.RM)
    o.wq(o.GPU+0x1f60, timer)
    o.wb(o.GPU+0x915, 1)
    for obj, slot, name in [(owner, 0x6e0, "020714"), (owner, 0x390, "020435"),
                            (owner, 0x608, "020442"), (owner, 0x5f8, "020681"),
                            (timer, 0x180, "059553"), (timer, 0x1c0, "059608"),
                            (bios, 0x238, "060173"), (bios, 0x240, "060210"),
                            (vga, 0x48, "060343"), (vga, 0x50, "060357"),
                            (vga, 0x58, "060423"), (disp, 0x1338, "024085")]:
        assert o.q(obj+slot) == o.by_name["_nv"+name+"rm"]
    for offset, obj in [(0x1f70, disp), (0x2058, owner), (0x20c8, bios), (0x6b48, policy)]:
        o.wq(o.GPU+offset, obj)
    o.wq(control+0x158, res)
    o.wq(res+0xe0, o.GPU)
    o.wq(disp+0x1a70, vga)
    o.wd(disp+0x1a20, 4)
    o.call(o.q(vga+0x48), vga)
    assert o.d(vga+0x14c) == 16
    o.wq(disp+0x3d38, device)
    o.wq(device+0x50, interface)
    o.wq(interface, methods)
    o.wq(owner+0x14b8, table)
    o.wb(table+0x170, 1)
    events = []
    bank = {}

    def record(op, x=0, y=0):
        events.append((op, x, y))
        return 0

    def read(address):
        record("r", address, bank[address])
        word = bank[address]
        if address == 0x9400:
            assert len(events) < 280
            bank[address] = (word+1280) & 0xffffffff
        return word

    def write(address, value):
        assert address in bank
        bank[address] = value & 0xffffffff
        return record("w", address, bank[address])

    def indexed(a):
        assert a[:2] == [table, 0]
        record("index")
        return element

    def check(a, op, result):
        assert a[:3] == [o.GPU, owner, element]
        record(op)
        return result

    def lookup(a):
        assert a[:2] == [o.GPU, peer]
        record("query", *a[2:4])
        o.wd(a[4], field)
        return status

    def commit(a):
        assert a[:2] == [o.GPU, peer]
        return record("apply", a[2])

    def send(a):
        assert a[:2] == [o.GPU, peer]
        for i in range(66):
            record("word", a[2], o.d(a[3]+4*i))
        return 0

    def finish(a):
        assert a[:2] == [o.GPU, peer]
        return record("finish", a[2])

    def resolve_timer(a):
        assert a[:2] == [timer, 0x7ef3cb]
        return o.GPU

    def cast(a):
        assert a[0] == o.GPU
        return o.GPU

    def crtc(a, store):
        assert a[0] == interface
        return write(a[1], a[2]) if store else read(a[1])

    callbacks = [(methods+0x28, lambda a: crtc(a, False)),
                 (methods+0x40, lambda a: crtc(a, True)),
                 (table+0x38, indexed),
                 (element+0x60, lambda a: check(a, "veto", veto)),
                 (element+0x70, lambda a: check(a, "enabled", enabled)),
                 (peer+0x2f8, commit)]
    for index, (slot, handler) in enumerate(callbacks):
        hook = o.STOP+0x800+16*index
        o.install(hook, handler, replace=True)
        o.wq(slot, hook)
    for name, handler in [("053907", lambda a: read(a[3] & 0xffffffff)),
                          ("053912", lambda a: write(a[3] & 0xffffffff, a[4])),
                          ("047867", lambda a: record("event", *a[:2])),
                          ("049086", resolve_timer), ("005245", cast),
                          ("050428", lookup), ("050510", send), ("050526", finish)]:
        o.install(o.by_name["_nv"+name+"rm"], handler, replace=True)
    # Observe the leaf return before the caller overwrites RAX with +1338.
    after_bios = o.by_name["_nv057599rm"]+0x2bc

    def bios_status(cpu, *_):
        record("scratch", cpu.reg_read(o.UC_X86_REG_RAX) & 0xffffffff,
               cpu.mem_read(o.GPU+0x929, 1)[0])

    o.cpu.hook_add(o.UC_HOOK_CODE, bios_status, begin=after_bios, end=after_bios)
    o.cpu.ctl_flush_tb()
    check_initial(bios, disp, events, bank, image)
    for case in range(320):
        mask = case & 15
        mode = case >> 4
        present, found, veto, enabled = mode != 0, mode != 1, mode == 2, mode != 3
        status = 0x3f if mode & 1 else 0
        minimum = [0, 7, 0, 0x80000001][mode % 4]
        field = [0, 5, 0xfffffffe, 13][(mode+mask) % 4]
        option = (mask ^ mode) & 1
        selector = [0xff, 0, 1, 0x32, 0x31][(case+mode) % 5]
        store, capture = (mode >> 1) & 1, int(mode % 4 != 2)
        if case >= 256:
            store, capture = 0, 0
        o.wq(o.GPU+0x2068, peer if present else 0)
        o.wb(element+0x34, 7 if found else 1)
        o.wd(owner+0x1eac, minimum)
        o.wb(bios+0x65c, selector)
        for offset, value in [(0x909, store), (0x90a, capture), (0x929, 0),
                              (0x970, option), (0x96f, 1)]:
            o.wb(o.GPU+offset, value)
        o.wd(disp+0x43e0c, 0)
        events.clear()
        bank = {0x619498: 0x45008814, 0x619494: 0x12345678, 0x619480: 0x4001,
                0x61949c: 0x42000409, 0x1580: 0x12345600+mask,
                0x9400: 0xfffff800 if case & 1 else 0x100000}
        for h in range(4):
            bank[0x614140+0x800*h] = 0x32105401 | (((mode >> h) & 1) << 1)
            b = 0x619e00+16*h
            bank[b+4] = 0x420 | ((mask >> h) & 1)
            bank[b+8] = 0xabcd0123+case+17*h
            bank[b+12] = 0x173eaa55
        if image is not None:
            bank.update(image)
        print("START", case, int(present), int(found), int(veto), int(enabled),
              status, minimum, field, option, selector, store, capture)
        for save, post, phase in [(1, 0, 2), (1, 1, 3), (0, 0, 1), (0, 1, 0)]:
            o.wd(args, save)
            result = o.call("_nv057598rm" if post else "_nv057599rm", control, args) & 0xffffffff
            refused = not save and post and capture and not store and (mask & 1)
            assert result == (0x56 if refused else 0), (case, phase, result)
            assert o.d(disp+0x43e0c) == (1 if refused else phase)
            assert o.cpu.mem_read(o.GPU+0x96f, 1)[0] == int(not save and post and not refused)
            record("stage", phase, result)
        assert [x for op, x, _ in events if op == "scratch"] == [0 if store or capture else 0x3f]
        for entry in events:
            print(*entry)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evo-run", type=Path, help="archived EVO run beside its original receipt")
    replay(parser.parse_args().evo_run)
