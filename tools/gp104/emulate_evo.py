"""EVO 0208 checks in the 580.178.04 ELF, entirely on the CPU.

Only the first read of each predicate comes from a report. The software
records, supported class list, reference counts and wait replies are models.
"""
import report
from replay_engine_cache import require


def selectors(d, disp, ctx, calls, selector, count, vga):
    f = d.f
    kd = f.q(f.GPU+0x1f58)
    f.call(f.q(disp+0xdd0), f.GPU, disp)
    require(not f.q(disp+0x1ee0) and not f.b(ctx+0x64), "Option de classe EVO")
    f.wd(ctx+0x54, 0x280)
    f.wd(ctx+0x60, 1)
    f.state["checks"] = 0
    f.state["case"]["check"] = []
    f.state["events"].clear()
    d.io.clear()
    calls.clear()
    d.reads = [vga, count, selector, selector]
    expected = [("r", 0x619498, vga), ("heads", None, None), ("r", 0x612018, count),
                ("r", 0x61000c, selector), ("r", 0x61000c, selector)]
    bit = f.call("_nv060364rm", f.GPU, f.q(disp+0x1a70), 0, 0x17) & 255
    heads = f.call(f.q(disp+0x438), f.GPU, disp) & 0xffffffff
    present = f.call(f.q(disp+0x1f8), f.GPU, disp) & 255
    require((bit, heads, present) == ((vga >> 15) & 1, count & 15, (selector & 65535) == 0x280),
            "Sélecteur VGA, têtes ou classe EVO")
    change = selector & 0x0100ffff != 0x280
    if change:
        # Simulated successful waits. The initial comparison and the
        # preserved bits must agree even if the second read is different.
        request = (selector & 0xbeff0000) | 0x40000280
        d.reads += [0x80000280, 0x280]
        expected += [("r", 0x61000c, 0x80000280), ("w", 0x61000c, request),
                     ("r", 0x61000c, 0x280)]
    rc = f.call(f.q(kd+0x120), f.GPU, kd, 0x9870) & 0xffffffff
    require(not rc and calls == [0] and f.state["events"] == ["ts:0:0"] * (2*change)
            and not d.reads and d.io == expected, "Sélection de classe 9870")


def method(d, disp, record, channel, reg, raw):
    # Simulate one reference, including an already asserted port. With a
    # zero initial software count, release clears bit 0 even in that case.
    f = d.f
    ref = record + channel*0x70 + 0x68
    f.wd(ref, 0)
    d.io.clear()
    d.reads = [raw, raw | 1]
    rc = f.call(f.q(disp+0x640), f.GPU, disp, channel) & 0xffffffff
    require(not rc and f.d(ref) == 1, "Prise du port EVO simulé")
    f.call(f.q(disp+0x648), f.GPU, disp, channel)
    expected = [("r", reg, raw)]
    if not raw & 1:
        expected.append(("w", reg, raw | 1))
    expected.extend([("r", reg, raw | 1), ("w", reg, raw & ~1)])
    require(not f.d(ref) and not d.reads and d.io == expected, "Retour du port EVO simulé")


def channels(d, disp, record, controls, ports):
    f = d.f
    kd = f.q(f.GPU+0x1f58)
    out = f.allocate(16)
    mapped = []
    for channel in range(21):
        f.cpu.mem_write(out, b"\xff"*16)
        rc = f.call(f.q(disp+0x530), disp, channel, out, out+4) & 0xffffffff
        if channel not in report.EVO_IDS:
            require(rc == 0x21 and f.q(out) == 0xffffffffffffffff, "Trou dans les fiches EVO")
            continue
        kind, head = f.d(out), f.d(out+4)
        reverse = f.call(f.q(kd+0x128), kd, kind, head, out+8) & 0xffffffff
        require(not rc and not reverse and f.d(out+8) == channel, "Index de canal EVO")
        reg = 0x610490+16*len(mapped)
        raw = controls[len(mapped)]
        mapped.append(channel)
        d.io.clear()
        d.reads = [raw, raw]
        enabled = f.call(f.q(disp+0x510), f.GPU, disp, kind, head) & 255
        require(enabled == (raw & 1) and d.io == [("r", reg, raw)], "Contrôle de canal EVO")
        for active in (0, 1):
            # An inactive record skips the read. An active record with a
            # clear hardware bit reports a conflict and still returns true.
            f.state["events"].clear()
            f.wb(record+0x70*channel, active)
            result = f.call(f.q(disp+0x508), f.GPU, disp, kind, head) & 255
            conflicts = ["e:e126bc6:5510000", "A:551"] if active and not enabled else []
            require(result == active and f.state["events"] == conflicts
                    and d.io == [("r", reg, raw)] * (1+active), "Fiche ou bit EVO")
        f.wb(record+0x70*channel, 0)
        require(not d.reads, "Lecture de canal absente")
        rc = f.call(f.q(disp+0x650), disp, channel, out+12, 0) & 0xffffffff
        if channel < 9:
            require(not rc and f.d(out+12) == 0x611700+8*channel, "Adresse du port EVO")
            method(d, disp, record, channel, f.d(out+12), ports[channel])
        else:
            require(rc == 0x1f and f.d(out+12) == 0xffffffff, "Port EVO inattendu")
    require(tuple(mapped) == report.EVO_IDS, "Liste des canaux EVO")


def replay(rows):
    from emulate_sor1 import Legacy, bindings, construct, f
    from emulate_sor1_dcb import Topology
    from emulate_sor1_return import fixtures
    words = dict(rows)
    starts = [s for s in (0x900, 0xb00) if s in words]
    if not starts:
        print("CANAUX_EVO_580=HORS_PROFIL")
        return
    construct(0, 0, 0)
    with Legacy(f) as d:
        disp, _, _ = bindings(d, topology=True)
        ctx, record = f.allocate(0x8000), f.allocate(21*0x70)
        f.wq(f.q(disp+0x19d8)+8, ctx)
        f.wq(ctx+0x40, record)
        f.wq(ctx+0x4760, f.allocate(21*0xc0))
        f.wd(ctx+0x48, 21)
        calls = fixtures(d, disp, Topology(d, disp, ctx))
        for slot, method_id in ((0x530, "023267"), (0x640, "023098"),
                                (0x648, "023011"), (0x650, "023356"), (0x4b8, "023280")):
            require(f.q(disp+slot) == f.by_name["_nv"+method_id+"rm"], f"HAL EVO {slot:x}")
        require(f.q(f.q(f.GPU+0x1f58)+0x128) == f.by_name["_nv040093rm"], "HAL des index EVO")
        for start in starts:
            values = [words[start+310+i] for i in range(len(report.EVO_REGS))]
            for group in (values[:3], values[-3:][::-1]):
                selectors(d, disp, ctx, calls, *group)
            channels(d, disp, record, values[3:20], values[20:29])
    print(f"CANAUX_EVO_580=PASS PASSES={len(starts)} CONTROLES={17*len(starts)} "
          f"PORTS={9*len(starts)} FICHES=SIMULEES PROPRIETE=NON_ETABLIE")
