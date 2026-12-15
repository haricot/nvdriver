"""Exercise NVIDIA's display context setup before the EVO snapshot, CPU only.

No device I/O, ROM reads or live transitions. Every table and link-specific
input is synthetic. Only an observed VGA mask of [1, 0, 0, 0] is modeled.
"""
from replay_engine_cache import require, rust_check


def supported(frame):
    return (frame[0x61c804] == 1 and
            [frame[0x619e08+16*h] & 0xffff for h in range(4)] == [1, 0, 0, 0])


def scenarios(frame):
    require(supported(frame), "Hors profil VGA SOR1")
    rows = rust_check("emulate_sor1_dcb.rs", [frame[0x619e08+16*h] for h in range(4)])
    result = []
    for row in rows.decode().splitlines():
        name, *fields, trace = row.split()
        require(len(fields) == 7, "Champs du scénario DCB")
        result.append((name, *(int(v, 16) for v in fields), trace))
    require([r[0] for r in result] == ["empty", "missing", "plain", "a", "b", "resolved", "error"],
            "Matrice DCB incomplète")
    return result


class Topology:
    def __init__(self, d, disp, ctx):
        self.f = f = d.f
        self.disp, self.ctx = disp, ctx
        self.request = None
        self.verified = 0
        self.resolved = []
        # The harness models object ownership. Never use a captured value
        # as an address, allocation size or object identifier.
        self.dcb = dcb = f.allocate(0xb58)
        f.wq(dcb+0xf8, dcb)
        f.call("_nv005958rm", dcb, f.CHIP)
        f.call("_nv005815rm", dcb, f.RM, f.CHIP)
        f.wq(f.GPU+0x20d0, dcb)
        require(f.q(dcb+0x118) == f.by_name["_nv021805rm"]
                and f.q(disp+0x10b0) == f.by_name["_nv024456rm"]
                and f.q(disp+0x10e0) == f.by_name["_nv023327rm"]
                and not f.b(f.GPU+0x921) and not f.q(disp+0x1ee0),
                "Liaisons DCB 0208")
        klass = f.by_name["_nv003093rm"]
        require((f.d(klass), f.d(klass+4)) == (0xde8, 0xdf38e6), "Classe de sortie")
        self.device = dev = f.allocate(0xde8)
        meta = f.allocate(0x20)
        f.wq(meta, klass)
        f.wq(dev, meta)
        f.wd(disp+0x1d88, 1)
        f.wq(disp+0x1b08, dev)
        f.wd(disp+0x1d0c, 0x10)
        f.wd(dev+0xa0, 1)
        f.wd(dev+0xc8, 3)

        def resolve(gpu, owner, obj, request, out, flags):
            sp = f.cpu.reg_read(f.UC_X86_REG_RSP)
            require((gpu, owner, obj, request, flags) == (f.GPU, disp, dev, self.request, 0)
                    and request == 0xabc and not self.resolved
                    and [f.q(sp+8*i) for i in (1, 2, 3)] == [0, 1, 0],
                    "Paramètres du résolveur de sortie")
            self.resolved.append(request)
            f.wd(out, 0 if self.status else 0x40)
            return self.status

        d.hook(f.by_name["_nv022969rm"], resolve)
        # Observe, without replacing, the call immediately after _nv025057rm.
        pc = f.BASES[".text"] + 0x35722c
        require(f.by_name["_nv024537rm"] + 0x63c == pc, "Retour de préparation")
        d.hooks.append(f.cpu.hook_add(f.UC_HOOK_CODE, self.verify, begin=pc, end=pc))

    def configure(self, scenario):
        self.name, entry, kind, subtype, self.status, self.request, self.selected, self.mask, trace = scenario
        f = self.f
        f.wd(self.dcb+0x188, entry)
        f.wd(self.device+0x5ac, kind)
        f.wd(self.device+0x5b0, subtype)
        self.resolved.clear()
        self.verified = 0
        self.unresolved = None
        # Poison both the IDs and their companion fields. A missed store
        # must fail even if the previous scenario expected zero.
        for h in range(4):
            for addr, _ in self.expected(h):
                f.wd(addr, 0xdead5eed)
        return trace

    def expected(self, h):
        ctx = self.ctx
        head = self.f.q(self.disp+0x19e0+8*h)
        selected = self.selected if h == 0 else 0
        yield ctx+0x2110+4*h, self.mask if h == 0 else 0
        for offset in (0x6d4, 0x6d8):
            yield head+offset, selected
        for address in (ctx+0xb70+0x120+0x178*h, ctx+0xb70+0xc54+0x100*h,
                        ctx+0x4424+12*h, ctx+0x4484+12*h):
            yield address, selected
            yield address+4, 0

    def verify(self, *_):
        require(self.resolved == ([self.request] if self.request else []), "Appel du résolveur DCB")
        for h in range(4):
            for address, expected in self.expected(h):
                require(self.f.d(address) == expected, f"Contexte DCB {self.name} tête {h} à {address:x}")
                self.verified += 1
        # A failed resolver can leave the original ID in both arrays.
        # Even with a nonzero ID, retain that failure for the Rust policy.
        self.unresolved = (not self.f.d(self.ctx+0x4424) or not self.f.d(self.ctx+0x2110)
                           or self.status != 0)


def verify_masks():
    """Unicorn vs Rust, independent of the laptop and any saved report."""
    from emulate_sor1 import Legacy, bindings, construct, f
    cases = rust_check("emulate_sor1_dcb.rs", ()).splitlines()
    require(len(cases) == 65536, "Matrice des masques VGA incomplète")
    construct(0, 0, 0)
    with Legacy(f) as d:
        disp, _, ctx = bindings(d, topology=True)
        layout = Topology(d, disp, ctx)
        ids = [1 << ((5*i+3) % 16) for i in range(16)]
        ids[3], ids[11] = 0, ids[5]
        for i, identifier in enumerate(ids):
            f.wd(layout.dcb+0x188+4*i, identifier)
        objects = sorted(set(ids[:-1]) - {0})
        f.wd(disp+0x1d88, len(objects))
        for i, identifier in enumerate(objects):
            f.wd(disp+0x1d0c+4*i, identifier)
            f.wq(disp+0x1b08+8*i, layout.device)
        f.cpu.ctl_flush_tb()
        f.state["events"].clear()
        for mask, expected in enumerate(cases):
            head = mask % 4
            word = 0x78120000 | mask
            d.io.clear()
            d.reads = [word, word]
            actual = f.call(f.q(layout.dcb+0x118), f.GPU, layout.dcb, head) & 0xffffffff
            require(actual == int(expected, 16) and not d.reads and not f.state["events"]
                    and d.io == [("r", 0x619e08+16*head, word)]*2, f"Masque VGA {mask:x}")
    print(f"DCB_MASQUES_580_RUST=PASS CAS={len(cases)} TABLE_SIMULEE=OUI")


if __name__ == "__main__":
    verify_masks()
