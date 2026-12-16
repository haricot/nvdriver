"""Private report + 580.178.04 Core constructor/destructor in Unicorn.

Eight initial masks and optionally 0x6100b8 come from the laptop.
All active-channel responses and hardware readback are simulated.
"""
import os
from collections import Counter

import emulate_sor1_return as core
from emulate_sor1 import f
from unicorn import UC_HOOK_MEM_WRITE
from replay_engine_cache import require
from repli_capture import MASKS, CLEAR

ENABLE = (1, 1, 0x40, 0x40, 0x40, 0x40, 0x307, 0xf00ff)


def mask_writes(trace, data, b8, accepted):
    expected = [("r", 0x6100b8, b8), ("w", 0x6100b8, b8 | 7)]
    final = {}
    for reg, mask in zip(MASKS, ENABLE, strict=True):
        expected.extend([("r", reg, data[reg]), ("w", reg, data[reg] | mask)])
    for reg, enable, clear in zip(MASKS, ENABLE, CLEAR, strict=True):
        readback = data[reg] | (accepted if reg == 0x6100d0 else enable)
        final[reg] = readback & ~clear
        expected.extend([("r", reg, readback), ("w", reg, final[reg])])
    require([entry for entry in trace if entry[1] in (*MASKS, 0x6100b8)] == expected,
            "Masques de création et de fermeture")
    return final


def event_only(d, disp, ctx, record, calls, bank, steps, row):
    # No _nv024007rm injection. Use the records left by the destructor.
    from emulate_return_sequence import begin, apply_vga
    _, _, outputs, trace, log = row
    require(outputs == "56,0,1" and log == "ts:0:0", "Sortie de l’événement seul")
    require(f.d(ctx+0x48) == 21 and f.q(ctx+0x40) == record and all(
        not f.b(p) and not f.b(p+0x58) and not f.b(p+0x59) and not f.d(p+0x68)
        for p in range(record, record+21*0x70, 0x70)), "Canal encore référencé")
    calls.clear()
    begin(d, steps, (int(x.split(":")[2], 16) for x in trace.split(",") if x.startswith("r:")), [0])
    rc = f.call("_nv024937rm", f.GPU, disp) & 0xffffffff
    require(not rc and steps == ["023679", "041460", ("exit", 0x56), "notify", "049819"]
            and calls == ["025028", "025040", "024002"] and not d.reads
            and not any(f.b(disp+i) for i in (0x1914, 0x192e, 0x1932, 0x2be0))
            and not f.state["case"]["check"] and f.state["events"] == ["ts:0:0", log, "tc:13d4:0"]
            and core.trace(d) == trace, f"Retour sans références {steps} {calls} {core.trace(d)} / {trace}")
    apply_vga(bank, d.io)


def verify_cycle(d, disp, ctx, record, calls, data, rows, single, owner, steps, sub, reset, *, manage=None, prepare=None):
    from emulate_return_sequence import console, apply_vga, VGA
    from emulate_recovery import request_vga
    for offset, name in ((0x2a0, "023114"), (0x2c0, "023103"), (0x298, "023025")):
        require(f.q(disp+offset) == f.by_name["_nv"+name+"rm"], "HAL des masques Core")
    require(not f.q(f.GPU+0x22c8) or not f.q(f.q(f.GPU+0x22c8)+0x11c0), "Chemin 0x610108")
    require([row[:2] for row in single] ==
            [[name, "0,0,0,0,0,0,0"] for name in ("solo_event_pre", "solo_pre_event")],
            "Rejeu sans références différées")
    refs = f.q(f.q(f.GPU+0x2068)+0x881b8)+0x324
    writes = []

    def track_ref(cpu, access, addr, size, value, user):
        writes.append((addr, size, value))

    d.hooks.append(f.cpu.hook_add(UC_HOOK_MEM_WRITE, track_ref, begin=refs, end=refs+3))
    f.cpu.ctl_flush_tb()
    counts, results = Counter(), {}
    for event in single:
        for i, (mode, fields, out, trace, log) in enumerate(rows):
            if i == 96:
                require((mode, fields, out) == ("cycle", "0,3", "65"), "Expiration avant les masques")
                errors = 3
            else:
                selector, errors = divmod(i, 3)
                b8 = data.get(0x6100b8, selector & 7)
                accepted = 0x7000f | ((selector & 15) << 4) | ((selector >> 4) << 19)
                require((mode, fields, out) == ("readback", f"0,{errors:x},{b8:x},{accepted:x}",
                                                "65" if errors == 2 else "0"), "Ordre des cycles Core")
            reset()
            bank = data.copy()
            for post in (False, True):
                console(d, steps, sub, disp, data, bank, True, post)
            if prepare:
                ids = prepare(d, disp, steps, data)
            else:
                ids = None
                request_vga(d, disp, steps, data)
            if manage:
                manage(log, errors)
            d.io.clear()
            d.reads = [int(x.split(":")[2], 16) for x in trace.split(",") if x.startswith("r:")]
            f.state["events"].clear()
            f.state["checks"] = 0
            f.state["case"]["check"] = [int(x.split(":")[2], 16) for x in log.split(",") if x.startswith("tc:")]
            # Exercise the actual constructor with several coherent DMA
            # addresses and an empty page, including both 40-bit boundaries.
            # Only the private trace changes. Keep the two default banks intact.
            emit = prepare and os.environ.get("NV_RS_GP104_TRACE_CORE") == "1"
            push, put = 0x45678000, 0x18
            if emit and event == single[-1]:
                push, put = (0x1000, 0x100001000, 0xfffffff000)[(i // 3) % 3], 0
                trace = trace.replace("w:611494:456781,", f"w:611494:{(push >> 8) | 1:x},", 1)
                trace = trace.replace("w:640000:18,", "w:640000:0,", 1)
            writes.clear()
            core.lifecycle(f, disp, ctx, record, owner, "cycle", (0, errors), (int(out, 16),),
                           calls, counts, ids=ids, push=push, put=put)
            require(writes == [(refs, 4, 9), (refs, 4, 1)] and f.d(refs) == 1,
                    f"Référence temporaire du canal {i} {writes}")
            require(not d.reads and core.trace(d) == trace and not f.state["case"]["check"]
                    and f.state["events"] == log.split(","),
                    f"Cycle Core {i} {f.state['events']} / {log} {d.reads}")
            if emit:
                print(f"CH {push:x} {put:x} {errors} {out} {core.trace(d)} {log}")
            if errors == 3:
                require(not any(reg in (*MASKS, 0x6100b8) for _, reg, _ in d.io), "Masques après échec")
            else:
                final = mask_writes(d.io, data, b8, accepted)
                require(final == results.setdefault(accepted, final), "Variation des masques après expiration")
            apply_vga(bank, d.io)
            if manage:
                # Close may succeed even though no VGA return was serviced.
                require(f.b(disp+0x192e) == 1 and not f.b(disp+0x1932)
                        and not f.d(f.q(f.GPU+0x1f58)+0x304)
                        and not f.d(f.q(f.GPU+0x1f58)+0x32c), "Service prématuré après fermeture")
                if errors != 3:
                    from emulate_return_sequence import pending
                    calls.clear()
                    pending(d, disp, steps, data, [0, 0x65], False)
                    require(not calls and f.b(disp+0x192e), "Demande perdue après expiration")
            for phase in event[0].split("_")[1:]:
                if phase == "event":
                    if errors != 3:
                        event_only(d, disp, ctx, record, calls, bank, steps, event)
                else:
                    console(d, steps, sub, disp, data, bank, False, False)
            console(d, steps, sub, disp, data, bank, False, True)
            diff = {r for r in VGA if bank[r] != data[r]}
            wanted = {0x619e0c, 0x619480} if event[0] == "solo_pre_event" and errors != 3 else {0x619e08, 0x619494}
            if data[0x619498] & 0x8814:
                wanted.add(0x619498)
            require(diff == wanted and f.b(disp+0x192e) == int(errors == 3)
                    and core.occupancy(f, ctx) == (0 if errors == 3 else 0xfffe),
                    f"Retour {event[0]} {diff} après {errors}")
    require(len(rows) == 97 and len(results) == 32 and counts["partial"] == 192,
            "Couverture des masques après ouverture")
    equal = sum(all(bank[r] == data[r] for r in MASKS) for bank in results.values())
    source = f"{data[0x6100b8]:08x}" if 0x6100b8 in data else "SIMULE"
    label = "CYCLE_CORE_PMC_580_RUST" if manage else "CYCLE_CORE_580_RUST"
    if prepare:
        label = "CYCLE_CORE_INITIALISE_580_RUST"
    print(f"{label}=194/194 SANS_COUCHES_AJOUTEES=192 LECTURES_SIMULEES=32 RETOURS_IDENTIQUES={equal} "
          f"B0={data[0x6100b0]:08x}->{results[0xf00ff][0x6100b0]:08x} "
          f"D0={data[0x6100d0]:08x}->{data[0x6100d0] | 0xf00ff:08x} "
          f"D0_SI_RELU_INTEGRALEMENT={results[0xf00ff][0x6100d0]:08x} "
          f"D0_SI_5_BITS_NON_RETENUS={results[0x7000f][0x6100d0]:08x} "
          f"B8={source} ECRITURES_MATERIELLES=NON VRAM=REFUSEE")
