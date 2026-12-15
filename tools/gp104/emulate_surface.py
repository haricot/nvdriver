"""Exercise the linked module in Unicorn. Never load a driver or touch a PCI bus."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nvi3_gp104_fifo_stop_oracle import construct, f
from emulate_dma import Sampler, require
import replay_scan
import replay_display
import replay_surface
import replay_vga
import report
from test_scan import fifo, scan, surfaces, sor1_rows


def fixture(count, heads, version, active):
    rows = scan(count, heads, active)
    _, samples = report.scan_details(rows, dict(fifo()))
    extra = (sor1_rows(count, active) if heads == 0x30700f0f
             else surfaces(count, heads, active, version))
    result = report.surface_details(extra, dict(rows), 0x90003, "3 100 200", "- - -")
    return dict(rows=rows, samples=samples, surface=extra, moving=result["SURFACE_MOVING_MASK"]), result


def check(path):
    construct(0, 0, 0)
    cpu = Sampler(path, scan=True, surface=True)
    windows, _ = replay_display.evo_windows(f)
    for count, mask, version, active in ((1, 1, 0x204, False), (4096, 15, 0x209, True),
                                         (4096, 15, 0x208, True)):
        data, result = fixture(count, mask, version, active)
        require(replay_scan.verify(path, data["rows"], data["samples"], cpu=cpu), "Canaux")
        replay_surface.replay(f, cpu, data)
        replay_vga.replay(f, data["surface"])
        require(result["SURFACE_MOVING_MASK"] == ("9" if active else "0"), "Masque")
    data, result = fixture(4, 0x30700f0f, 0x208, True)
    require(result["SOR1_CAPTURE"] == "STABLE", "Contexte SOR1")
    replay_scan.verify(path, data["rows"], data["samples"], cpu=cpu)
    replay_surface.replay(f, cpu, data)
    import emulate_sor1
    emulate_sor1.replay(data["surface"])
    import emulate_evo
    require(result["EVO_CAPTURE"] == "STABLE", "Contexte EVO")
    emulate_evo.replay(data["surface"])
    # Distinguish the class list comparison from the forced transition
    # bit. Exercise both cases of each channel and an asserted busy port.
    changed = dict(data["surface"])
    for start, selector in ((0xa36, 0x81000280), (0xc36, 0x409a0270)):
        changed[start] = changed[start+31] = selector
        changed[start+2] = changed[start+29] = 0
        for offset in range(3, 29):
            changed[start+offset] |= 0x80000001
    emulate_evo.replay(list(changed.items()))
    with replay_surface.Display(f) as display:
        controls = display.bind(0x208)
    reads = [replay_surface.trace(dict(data["surface"]), base, windows, controls)
             for base in (0x700, 0x800)]

    def prefix(phase):
        replay_scan.verify(path, data["rows"], data["samples"], cpu=cpu)
        require(cpu.run([], phase=1, surface=True) == (-22, 0, []), "Inversion des deux passes")
        if phase:
            require(cpu.run(reads[0], surface=True)[0] == 0, "Premier relevé des surfaces")

    def denied():
        for phase in (0, 1):
            require(cpu.run([], phase=phase, surface=True) == (-22, 0, []), "Reprise après échec")

    denied()
    faults = 0
    for phase, entries in enumerate(reads):
        for i, (reg, _) in enumerate(entries, 1):
            prefix(phase)
            rc, n, log = cpu.run(entries, i, phase=phase, surface=True)
            require((rc, n, log[-1]) == (-5, i, (0x7fe+phase*256, reg)), "Refus incorrect")
            denied()
            faults += 1
    print(f"SURFACES_DEFAUTS=PASS CAS={faults} REPRISES_REFUSEES={2*faults}")
    changed = 0
    for phase in (0, 1):
        # All 16 repeated head capabilities inside the 580 context must
        # still agree, including a change after the last output head.
        identity = [j for j, (reg, _) in enumerate(reads[phase]) if reg == 0x612004][1:-1]
        require(len(identity) == 16, "Profil SOR1 incomplet")
        for i, value, error in ((0, 0x13500001, -116), (1, 0x108, -116), (2, 0, -116),
                                (3, 5, -116), (4, 1, -116), (5, 0x203ffff, -19),
                                (5, 0x20a0000, -19), (5, 0x3000000, -19),
                                (6, 0xffffffff, -5), (7, 0xbad00001, -5),
                                *[(j, 0x30700e0f, -116) for j in identity],
                                *[(j, 0, -116) for j in range(-8, 0)]):
            prefix(phase)
            altered = reads[phase].copy()
            altered[i] = (altered[i][0], value)
            rc, n, _ = cpu.run(altered, phase=phase, surface=True)
            require((rc, n) == (error, i % len(altered) + 1), f"Identité {phase} {i}")
            denied()
            changed += 1
    print(f"SURFACES_PROFIL=PASS REFUS={changed}")


if __name__ == "__main__":
    require(len(sys.argv) == 2, "Un seul module à examiner")
    check(Path(sys.argv[1]))
