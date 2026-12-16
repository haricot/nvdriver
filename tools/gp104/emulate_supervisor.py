"""CPU-only GP104 supervisor. Events, elapsed time, OS/HAL services,
and the response to each write are simulated. No live backend.
"""
import os
from collections import Counter
from itertools import product
from unittest.mock import patch

from classe_capture import REGS as CLASS_REGS
from cycle_capture import CLASSE, HEAD, LIMIT, BLOCK, REGS, HEADER, delta
from emulate_sor1 import f
import emulate_sor1_return as core
from emulate_core_init import prepare
from emulate_core_vga import event_zero, ordering
from emulate_return_sequence import begin, console, VGA, apply_vga
from replay_engine_cache import require, rust_check
from core_capture import render

ACK = [("w", 0x6101d4, 0), ("w", 0x6101d0, 0x80000000)]
LOOKUP = [("lookup", None, None)]
BASE_LOG = [f"e:ea2b7ac:{n:x}0000" for n in range(0x83a, 0x844, 2)] + [
    "e:e2b6ab2:26361100", "e:e2b6ab2:26d51110"]


def services(d, disp, events):
    # Both variants are synthetic. One supplies zero at +198 with no
    # secondary provider. The other supplies 0x1234 and a provider
    # that rejects both +498 calls. Neither value is a measured rate.
    def compare(a, b, size, *_):
        require((a, b, size) == (disp+0x43e9c, disp+0x45094, 0x3c4), "Comparaison du contexte")
        x, y = bytes(f.cpu.mem_read(a, size)), bytes(f.cpu.mem_read(b, size))
        events.append(("cmp", x == y))
        return (x > y)-(x < y)

    def clock(gpu, obj, key, out, a, b):
        require((gpu, obj, key, a, b) == (f.GPU, f.q(f.GPU+0x2058), 7, 0, 0)
                and f.STACK < out < f.STACK+0x100000, "Service +198")
        events.append("clock")
        f.wd(out, 0x1234 if f.q(f.GPU+0x1ec0) else 0)
        return 0

    def peer(slot):
        def call(gpu, obj, *_):
            require(gpu == f.GPU and obj == f.q(disp+0x1ed8), "Objet pair")
            events.append(slot)
            return 0
        return call

    def provider(gpu, obj, *_):
        require((gpu, obj) == (f.GPU, f.q(f.GPU+0x1ec0)), "Fournisseur +498")
        events.append("refused")
        return 1

    def notify(gpu, obj, code, *_):
        require((gpu, obj) == (f.GPU, f.q(f.GPU+0x1ec0)) and code in (0, 11, 12), "Fin +8b8")
        events.append(code)
        return 0

    d.hook(f.externals["os_mem_cmp"], compare)
    for slot, handler in ((0xa00, clock), (0xa08, peer(0x270)), (0xa10, peer(0x188)),
                          (0xa18, provider), (0xa20, notify)):
        d.hook(f.STOP+slot, handler)
    f.cpu.ctl_flush_tb()


def seed(d, disp, ctx, record, calls, frame, row, owner, steps, sub, manage, trace):
    bank = frame.copy()
    f.wb(disp+0x192e, 0)
    for post in (False, True):
        console(d, steps, sub, disp, frame, bank, True, post)
    ids = prepare(d, disp, steps, frame, trace)
    _, _, result, io, log = row
    manage(log, 0)
    begin(d, steps, (int(x.split(":")[2], 16) for x in io.split(",") if x.startswith("r:")),
          (int(x.split(":")[2], 16) for x in log.split(",") if x.startswith("tc:")))
    core.lifecycle(f, disp, ctx, record, owner, "cycle", (0, 0), (int(result, 16),), calls, Counter(), ids=ids)
    require(not d.reads and core.trace(d) == io and not f.state["case"]["check"]
            and f.state["events"] == log.split(",") and not f.b(disp+0x192e), "Préparation du cycle")
    apply_vga(bank, d.io)
    for op, r, value in d.io:
        if op == "w" and r in (0xe2f0, 0xe2f4, 0xe600):
            bank[r] = value
    require(f.d(ctx+0x49f4) == 4 and f.d(ctx+0x2110) == 1 and f.b(disp+0x1914), "Contexte initial")
    calls.clear()
    return bank


def submit(d, disp, steps, task, fail):
    # _nv049781rm after os_queue_work_item. Simulate success or
    # rejection. Never run the worker after a rejected submission.
    text = f.BASES[".text"]
    require(f.q(task+16) == disp+0x55550 and f.by_name["_nv049781rm"] == text+0xd5fdd0,
            "Tâche pour le répartiteur")
    f.cpu.reg_write(f.UC_X86_REG_RAX, int(fail))
    f.cpu.emu_start(text+0xd5feaa, text+0x354ad2, count=10000)
    require(f.cpu.reg_read(f.UC_X86_REG_RIP) == text+0x354ad2 and steps == [("notify", 34)]
            and not f.b(disp+0x1930) and not f.b(disp+0x192e) and not f.state["events"],
            f"Fin de mise en file {fail} {steps} {f.state['events']}")
    steps.clear()
    return not fail


def trace_io(records):
    # Actual checked instruction I/O. No fixture addresses are passed to Rust.
    for op, address, value in records:
        print("SV", op, address or 0, value or 0)


def phase_zero(d, disp, ctx, steps, bank, queued, extended, events, trace):
    peer = f.q(disp+0x1ed8)
    f.cpu.mem_write(peer+0x400, b"\xa5"*0x180)
    f.wq(f.q(f.GPU+0x2058)+0x198, f.STOP+0xa00)
    f.wq(peer+0x270, f.STOP+0xa08)
    f.wq(peer+0x188, f.STOP+0xa10)
    if extended:
        dev = f.allocate(0x900)
        f.wq(f.GPU+0x1ec0, dev)
        f.wq(dev+0x498, f.STOP+0xa18)
        f.wq(dev+0x8b8, f.STOP+0xa20)
        f.wq(dev+0x480, f.STOP+0xa20)
    event_zero(d, disp, steps, bank, queued=queued, trace=trace,
               dispatch=lambda task: submit(d, disp, steps, task, queued == 2))
    bank[0x619494] &= ~8
    if queued == 2:
        begin(d, steps, [])
        rc = f.call("_nv024937rm", f.GPU, disp) & 0xffffffff
        require(rc == 0 and not d.io and not steps and f.state["events"] == ["ts:0:0"]
                and f.b(disp+0x1914) and f.b(disp+0x2be0) and not f.b(disp+0x192e), "Rappel refusé")
        return
    require(f.d(ctx+0xb70+0x120) == 0 and f.d(ctx+0x2110) == 1, "Liste avant conversion")
    io = [("r", 0x6194e8, 0x800)]+LOOKUP
    for reg in HEAD:
        io.extend(LOOKUP*2+[("r", reg, bank[reg])])
    io.extend(LOOKUP)
    if extended:
        for reg in LIMIT:
            io.append(("r", reg, bank[reg]))
            if bank[reg] & 63 != 63:
                io.append(("w", reg, 63))
                bank[reg] = 63
    io.extend(ACK)
    begin(d, steps, (v for op, _, v in io if op == "r"))
    text = f.BASES[".text"]
    end = text+(0x350e6b if queued else 0x354ad2)
    f.cpu.emu_start(text+0x353791, end, count=200000)
    require(f.cpu.reg_read(f.UC_X86_REG_RIP) == end and not d.reads and d.io == io
            and steps == ([] if queued else [("notify", 34)]) and not f.b(disp+0x1930)
            and f.b(disp+0x192e) and f.d(ctx+0x2110) == 0,
            f"Fin 0 {queued} {extended} {steps} {core.trace(d)}")
    expected = (["e:e05e0f7:c200000"]*2 if extended else [])+BASE_LOG
    require(f.state["events"] == expected, f"Diagnostics 0 {f.state['events']}")
    require(bytes(f.cpu.mem_read(peer+0x400, 0x180)) == b"\xa5"*0x58+bytes(0xe8)+b"\xa5"*0x40,
            "Débordement de la zone +458")
    expected_calls = ([11, ("cmp", False), "clock", "clock", "refused", "clock", "refused", 0]
                      if extended else [("cmp", False), "clock", "clock", "clock"])
    require(events == expected_calls, f"Services du superviseur 0 {events}")
    if trace:
        trace(d.io)
    events.clear()


def output_ids(d, disp, ctx, steps, reset):
    # Isolate _nv023979rm. The synthetic DCB ID of the panel depends
    # on the identifier bank. Never use a report word as a device ID.
    reset()
    panel, other = (f.d(disp+0x1d0c+4*i) for i in (0, 3))
    require((panel, other) in ((0x400, 0x800), (0x4000, 0x8000)), "Identifiants du banc DCB")
    cases = [(0, 0, 0), (panel, 0, 1), (0, panel, 1), (panel, panel, 1), (other, 0, 8)]
    for changed, (a, b, mask) in product((False, True), cases):
        reset()
        begin(d, steps, [])
        src = f.call(f.q(disp+0x10d8), f.GPU, disp)
        dst = f.call(f.q(disp+0x10e0), f.GPU, disp)
        require((src, dst) == (ctx+0xb70, ctx+0x2110) and f.d(src+0x1454) == 1
                and f.d(src+0x120) == panel and f.d(dst) == 1, "Contexte précédent")
        f.wd(src+0x1454, int(not changed))
        f.wd(src+0x120, a)
        f.wd(src+0x124, b)
        f.call("_nv023979rm", f.GPU, disp, src, dst)
        log = ["e:ed0b833:1290000"] if mask == 1 else []
        require([f.d(dst+4*h) for h in range(4)] == [mask, 0, 0, 0] and d.io == LOOKUP and not steps
                and f.state["events"] == log, f"Association de la tête 0 {a:x} {b:x} {d.io} {f.state['events']}")
    print(f"ASSOCIATION_580=10/10 ID_DCB_SIMULE={panel:04x} PAIRE_NULLE=0 PAIRE_AVEC_ID=1")


@patch.dict(f.HANDLERS, {"os_mem_cmp": None})
def replay(d, disp, ctx, record, calls, frame, saved, owner, steps, sub, reset, manage):
    if tuple(frame[r] for r in CLASS_REGS) != CLASSE:
        print("CYCLE_SUPERVISEUR=HORS_PROFIL_CLASSE")
        return
    for slot, name in ((0xc28, "024834"), (0xbb0, "022725"), (0x13d0, "024932"), (0x13a8, "024925"),
                       (0xd38, "023770"), (0xc30, "025096"), (0xc58, "025091"), (0xe48, "025077")):
        require(f.q(disp+slot) == f.by_name["_nv"+name+"rm"], "HAL du superviseur")
    output_ids(d, disp, ctx, steps, reset)
    events = []
    with ordering(d, disp):
        services(d, disp, events)
        archived = all(r in frame for r in REGS)
        require(archived or not any(r in frame for r in REGS), "Cycle incomplet")
        samples = [tuple(frame[r] for r in REGS)] if archived else [(0,)*21, (0x3555aaaa,)*21]
        for words in samples:
            completed = refused = 0
            projections = [delta(words, mode) for mode in (False, True)]
            expected = [HEADER.split("=")[1], *map(render, projections)]
            require(rust_check("emulate_cycle_words.rs", words).decode().splitlines() == expected,
                    "Modèle du cycle Rust")
            for queued, extended, changed, delay in product((0, 1, 2), (False, True), (False, True), range(3)):
                if queued == 2 and (delay or changed):
                    continue
                reset()
                events.clear()
                # delay=2 deliberately executes an unsafe early VT_PRE in the
                # reference. It is not a valid input for the Rust dispatcher.
                trace = trace_io if delay != 2 and os.environ.get("NV_RS_GP104_TRACE_SUPERVISOR") == "1" else None
                if trace:
                    print("SV START", queued, int(extended), int(changed), delay)
                bank = seed(d, disp, ctx, record, calls, frame, saved[0], owner, steps, sub, manage, trace)
                if trace:
                    print("SV EVENTS")
                bank.update(zip(REGS, words, strict=True))
                if changed:
                    # Independent hypothesis: the SOR method reached the first view.
                    bank[0x660220] &= ~1
                phase_zero(d, disp, ctx, steps, bank, queued, extended, events, trace)
                if queued != 2:
                    finish(d, disp, ctx, steps, bank, frame, sub, extended, events, calls, delay=delay, trace=trace)
                    completed += 1
                    diff = tuple(bank[r] ^ v for r, v in zip(REGS, words, strict=True))
                    require(diff == projections[extended], "Écarts de fin de cycle")
                else:
                    refused += 1
                if trace:
                    print("SV END")
            require((completed, refused) == (24, 2), "Couverture des événements du superviseur")
            print("CYCLE_SUPERVISEUR_580_RUST=24/24 FILE_REFUSEE_SIMULEE=2/2 "
                  f"SOURCE={'ARCHIVE' if archived else 'SIMULATION'} "
                  f"MOTS_DIFFERENTS={','.join(str(sum(bool(v) for v in group)) for group in projections)} "
                  "TETE0_MASQUE=1->0 ECART_619E08=24/24 RETOUR_PHYSIQUE=NON_TENTE")


def prefix(bit):
    return ([("r", 0x6100ac, 0x100 | bit)]*2+[("w", 0x6100ac, bit), ("r", 0x6101d0, 0)]
            +[("r", 0x6101d4+0x800*h, 0) for h in range(4)]+[("r", 0x6194e8, 0x800)])


def phase_one(bank):
    # _nv023682rm, four present heads and no method ID after +9a8.
    heads = [[("r", r, bank[r]) for r in (0x612004, 0x616104+0x800*h, 0x616108+0x800*h, 0x61610c+0x800*h)]
             for h in range(4)]
    io = prefix(2)+LOOKUP*2+sum(heads, [])*5+LOOKUP*2

    def change(reg, mask, value=0):
        old = bank[reg]
        bank[reg] = (old & ~mask) | value
        io.extend([("r", reg, old), ("w", reg, bank[reg])])

    for r in (0xe610, 0xe61c):
        change(r, 15, 10)
    io.extend(LOOKUP)
    change(0xe1b8, 0x01800000)
    for r in (0xe2f0, 0xe2f4):
        change(r, 0x07000000, 0x0c000040)
    change(0xe600, 0x00e000e0)
    io.extend(("r", r, bank[r]) for r in (0xe610, 0xe61c))
    for r in (0xe610, 0xe61c):
        bank[r] |= 15
        io.append(("w", r, bank[r]))
    io.extend(LOOKUP)
    for i in range(0, len(BLOCK), 3):
        a, b, c = BLOCK[i:i+3]
        change(a, 0x8000)
        io.extend(("r", r, bank[r]) for r in (b, c))
        for r in (b, c):
            bank[r] &= ~15
            io.append(("w", r, bank[r]))
    io.extend(LOOKUP)
    if bank[0x616300] & 0x7fff:
        change(0x616300, 0x7fff)
    else:
        io.append(("r", 0x616300, bank[0x616300]))
    return io + sum((pair*2 for pair in heads), []) + ACK


def phase_two(bank, extended):
    # _nv023679rm with empty head masks. In particular it skips the
    # SOR clock and caps reads in the earlier nonempty-mask fixtures.
    io = prefix(4) + LOOKUP*3
    for h in range(4):
        r = 0x619e08+16*h
        src, dst = bank[r], bank[r+4]
        for mask in (255, 0xff00):
            io.extend([("r", r, src), ("r", r+4, dst)])
            dst = (dst & ~mask) | (src & mask)
            io.append(("w", r+4, dst))
        io.extend([("r", r, src), ("w", r, src & ~255),
                   ("r", r, src & ~255), ("w", r, src & ~65535)])
    require(bank[0x619e0c] == 1 and bank[0x619e08] in (0, 1) and not bank[0x616308], "Profil de la tête 0")
    for h in range(4):
        r = 0x619e0c + 16*h
        io.append(("r", r, bank[r-4]))
        if bank[r-4] & 255:
            break
    for h in range(4):
        r = 0x619e04+16*h
        io.extend([("r", r, bank[r])]*2+[("w", r, (bank[r] & ~1) | int(not h))])
    io.append(("r", 0x616308, 0))
    io.extend([("r", 0x619480, bank[0x619480])]*2+[("w", 0x619480, bank[0x619480] | 0x4000)])
    if extended:
        io.extend(("r", r, bank[r]) for r in LIMIT)
    for h in range(4):
        io.extend(LOOKUP+[("bus", 0x610798+0x800*h, 0)])
    io.extend([("sub_b8", None, None), ("sub_278", None, None)]+ACK+[("r", 0x6194e8, 0x800)])
    io.extend([("r", 0x619494, bank[0x619494])]*2+[("w", 0x619494, bank[0x619494] | 8)])
    return io


def wait(d, disp, steps, io, checks, expected_steps, log):
    begin(d, steps, (v for op, _, v in io if op == "r"), checks)
    rc = f.call("_nv024937rm", f.GPU, disp) & 0xffffffff
    actual = d.io
    mismatch = next((i for i, (a, b) in enumerate(zip(actual, io)) if a != b), min(len(actual), len(io)))
    require(not rc and not d.reads and not f.state["case"]["check"] and actual == io
            and steps == expected_steps and f.state["events"] == log,
            f"Attente {rc:x} {steps} {f.state['events']} écart {mismatch} "
            f"{actual[mismatch:mismatch+3]} / {io[mismatch:mismatch+3]}")


def return_pre(d, steps, sub, disp, frame, bank):
    console(d, steps, sub, disp, frame, bank, False, False)
    # Optional CPU-only oracle for gp104_display_return.rs. Emit the actual
    # instruction trace after console() has checked all service boundaries.
    if os.environ.get("NV_RS_GP104_TRACE_VT") == "1":
        print("VT START", *(frame[0x619e04+16*h+i] for h in range(4) for i in (0, 4)))
        for op, register, value in d.io:
            print("VT", op, register, value)


def finish(d, disp, ctx, steps, bank, frame, sub, extended, events, calls, *, delay, trace):
    io1 = phase_one(bank)
    log = ["ts:0:0", "e:ea2b7ac:6870000"]
    first = [("notify", 35)]
    last = ["023679", "041460", ("exit", 0x56), "notify", "049819"]
    if delay:
        wait(d, disp, steps, io1, [0x65], first, log+["tc:13d4:65"])
        if trace:
            trace(d.io)
        require(f.b(disp+0x192e) and f.b(disp+0x1914) and not f.b(disp+0x1931), "Expiration entre 1 et 2")
        if delay == 2:
            return_pre(d, steps, sub, disp, frame, bank)
        io2 = phase_two(bank, extended)
        wait(d, disp, steps, io2, [0], last, ["ts:0:0"]*2+["tc:13d4:0"])
    else:
        io2 = phase_two(bank, extended)
        wait(d, disp, steps, io1+io2, [0, 0], first+["049819"]+last, log+["tc:13d4:0", "ts:0:0", "tc:13d4:0"])
    if trace:
        trace(d.io)
    require(not any(f.b(disp+i) for i in (0x1914, 0x192e, 0x1930, 0x1931, 0x1932, 0x2be0))
            and not f.d(ctx+0x2110) and not f.d(f.q(disp+0x19e0)+0x6d4)
            and events == [0x270, 0x188]+([12] if extended else []), f"Sortie 2 {events} {calls}")
    apply_vga(bank, io2)
    if delay != 2:
        return_pre(d, steps, sub, disp, frame, bank)
    console(d, steps, sub, disp, frame, bank, False, True)
    diff = {r for r in VGA if bank[r] != frame[r]}
    expected = {0x619480, 0x619e08, 0x619e0c} if delay == 2 else {0x619494, 0x619e08}
    require(calls == ["024002", "025028", "025040", "024002"] and diff == expected
            and bank[0x619e08] == 0, f"Écart VT {delay} {calls} {diff}")
