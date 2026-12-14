"""Differential replay of individually owned synthetic EVO channels.

Only the original x86 ELF and a Rust CPU model execute. All device, timeout
and service boundaries below are artificial. No argument accepts real state.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nvi3_gp104_fifo_stop_oracle import construct, f
from replay_engine_cache import require, rust_check
from replay_surface import Display


class ChannelStop(Display):
    def __enter__(self):
        super().__enter__()

        def record(device, reg, value, *_):
            require(device == self.interface and reg == self.reg, "Sortie EVO inattendue")
            self.io.append(("w", reg, value & 0xffffffff))
            return 0

        self.hook(f.STOP+0x420, record)

        def no_peers(index, out, *_):
            require(index == 0 and f.STACK < out < f.STACK + 0x100000, "Masque de pairs")
            f.wd(out, 0)
            self.io.append(("+", 0x31400))
            return 0

        self.hook(f.by_name["_nv031400rm"], no_peers)
        for i, slot in enumerate((0x298, 0x2e8, 0x1e8, 0xd68)):
            def service(gpu, obj, arg, *_, slot=slot):
                require(gpu == f.GPU and obj == self.obj, "Propriétaire synthétique")
                if slot == 0x1e8:
                    require(f.STACK < arg < f.STACK + 0x100000, "Sortie événement")
                    f.wd(arg, 0)
                else:
                    require(arg == 0, "Indice de table")
                self.io.append(("+", slot))
                return 0
            self.hook(f.STOP+0x440+i*16, service)
        return self

    def model(self, kind, instance, values, checks):
        base = self.obj
        self.reg = 0x610490 + 16 * ({3: 0, 2: 1, 4: 5}[kind] + instance)
        require(f.q(base+0x12c8) == f.by_name["_nv024052rm"] and
                f.q(base+0x12a8) == f.by_name["_nv024059rm"], "Attente préalable EVO")
        node = base+0xa000
        # _nv029329rm follows an intrusive list, kind 15. No child,
        # no pending supervisor event, no matching table release.
        f.cpu.mem_write(node, bytes(0x2000))
        f.wq(base+0x19d8, node)
        f.wd(node, 15)
        f.wq(node+8, node+0x100)
        f.wq(node+0x140, node+0x200)
        for i, slot in enumerate((0x298, 0x2e8, 0x1e8, 0xd68)):
            f.wq(base+slot, f.STOP+0x440+i*16)
        f.wq(base+0x7040, f.STOP+0x420)
        self.reads = list(values)
        self.io.clear()
        f.state["case"]["check"] = list(checks)
        f.state["checks"] = 0
        f.state["events"].clear()
        result = f.call(f.q(base+0x528), f.GPU, base, 77, kind, instance, 0, stack=(0,)) & 0xffffffff
        require(not self.reads and not f.state["case"]["check"] and f.state["checks"] == len(checks),
                "Attente ou lecture manquante")
        require(all(entry[0] == "+" or entry[1] == self.reg for entry in self.io),
                "Accès hors canal")
        calls = ",".join(f"{entry[0]}{entry[-1]:x}" for entry in self.io)
        return f"{result:x}", calls, ",".join(f.state["events"])


def check():
    construct(0, 0, 0)
    cases = rust_check("replay_surface.rs", ()).decode().splitlines()
    require(len(cases) == 768, "Matrice de tests")
    controls = 0
    counts = {kind: [0]*4 for kind in (3, 2, 4)}
    with ChannelStop(f) as display:
        for version in range(0x204, 0x20a):
            for (kind, h), reg in display.bind(version).items():
                for raw in (0, 2, 3, 5 << 16, 0x12345678, 0x80809002):
                    display.status(kind, h, reg, raw)
                    controls += 1
            for index, row in enumerate(cases):
                channel, reads, checks, rc, calls, events = row.split()
                kind = int(channel)
                for instance in range(1 if kind == 3 else 4):
                    original = display.model(kind, instance, [int(s, 16) for s in reads.split(",")],
                                             [int(s, 16) for s in checks.split(",") if s != "-"])
                    require(original == (rc, calls, events),
                            f"Divergence EVO {version:x} cas {index} {original} / {row}")
                    counts[kind][0] += 1
                    counts[kind][1] += rc == "65"
                    counts[kind][2] += rc == "0" and "cf41100" in events
                    counts[kind][3] += rc == "0" and "c971100" in events
    print(f"EVO_CONTROLES_580=PASS CAS={controls}")
    for kind, name in ((3, "CORE"), (2, "BASE"), (4, "OVERLAY")):
        count, failures, recovered, masked = counts[kind]
        require(failures and recovered and masked, "Branches de récupération absentes")
        print(f"{name}_SIMULE_580_RUST=PASS CAS={count} TIMEOUT_FINAL={failures} "
              f"RECUPERATION_FINALE={recovered} SUCCES_APRES_DEUX_DELAIS_PREALABLES={masked}")
    print("Services simulés, aucune preuve d’arrêt du balayage, aucune écriture matérielle.")


if __name__ == "__main__":
    check()
