"""Fault-inject the linked GP104 scan entry point on a fake PCI lease."""
from pathlib import Path
import sys

from emulate_dma import Sampler, require
import report
from replay_scan import trace, verify
from test_scan import fifo, scan


def check(path):
    def cases(count, mask, active=True):
        rows = scan(count, mask, active)
        _, samples = report.scan_details(rows, dict(fifo()))
        return rows, samples

    lengths = [verify(path, *cases(*args)) for args in
               [(1, 1, False), (4096, 15, True)]]
    print(f"SCAN_MODULE=PASS LECTURES_MIN={lengths[0]} LECTURES_MAX={lengths[1]}")
    cpu = Sampler(path, scan=True)
    rows, samples = cases(4, 9)
    first, second = [trace(dict(rows), base, samples[i])
                     for i, base in enumerate((0x500, 0x600))]
    faults = 0
    for phase, reads in enumerate((first, second)):
        for i, (offset, _) in enumerate(reads, 1):
            if phase:
                require(cpu.run(first)[0] == 0, "Premier passage")
            rc, n, log = cpu.run(reads, i, phase=phase)
            require((rc, n, log[-1]) == (-5, i, (0x5fe + 256*phase, offset)), "Arrêt sur erreur")
            require(cpu.run([], phase=1) == (-22, 0, []), "Nouvelle lecture après refus")
            faults += 1
    print(f"SCAN_FAULTS=PASS REFUS={faults} REPRISES_INTERDITES={faults}")
    for i, value, error in ((0, 0x13500001, -19), (1, 0x108, -19), (3, 0, -71),
                            (8, 0, -34), (8, 4097, -34), (9, 0, -34),
                            (10, 0xffffffff, -5), (11, 0xbad00001, -5)):
        altered = first.copy()
        altered[i] = (first[i][0], value)
        rc, n, _ = cpu.run(altered)
        require(rc == error and n <= 10 + max(0, i-9), f"Profil invalide {i}")
    for i, value in ((7, 0x40000000), (8, 3), (9, 1), (-5, 5), (-4, 8), (-3, 0)):
        altered = second.copy()
        altered[i] = (second[i][0], value)
        require(cpu.run(first)[0] == 0, "Initialisation du témoin")
        rc, _, _ = cpu.run(altered, phase=1)
        require(rc == -116, f"Changement pendant la collecte {i}")
    require(cpu.run([], phase=2) == (-22, 0, []), "Passe imprévue")
    print("SCAN_LIMITS=PASS PROFILS_REFUSES=8 IDENTITES_MODIFIEES=6")


if __name__ == "__main__":
    require(len(sys.argv) == 2, "Un seul module à examiner")
    check(Path(sys.argv[1]))
