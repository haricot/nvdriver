"""Offline 580.178.04 GP104 display paths. No physical I/O or ROM execution."""
from collections import Counter
from itertools import product

from replay_engine_cache import require


def event_path(d, disp, pending, control):
    """From the polling fragment in _nv024937rm to the return dispatch only."""
    f = d.f
    text = f.BASES[".text"]
    require(f.by_name["_nv024937rm"] == text + 0x3579a0
            and f.by_name["_nv023682rm"] == text + 0x354790
            and f.q(disp+0x310) == f.by_name["_nv024292rm"]
            and f.q(disp+0x13c0) == f.by_name["_nv023679rm"]
            and not f.q(disp+0x1ee0), "Distribution des événements GP104")
    # The two intermediate services are simulated. Do not model the
    # effects of acknowledging an interrupt by editing the initial words.
    calls = []

    def ack(gpu, owner, event, *_):
        require((gpu, owner, event) == (f.GPU, disp, 2), "Événement inattendu")
        calls.append("ack")
        return 0

    def snapshot(gpu, owner, ptr, *_):
        require((gpu, owner) == (f.GPU, disp) and f.STACK < ptr < f.STACK+0xf0000,
                "Contexte de l’événement")
        f.cpu.mem_write(ptr, bytes(36))
        calls.append("save")
        return 0

    d.hook(f.q(disp+0x318), ack)
    d.hook(f.q(disp+0x900), snapshot)
    for offset in (0x354a2a, 0x3551f4, 0x354bf0):
        pc = text+offset
        d.hooks.append(f.cpu.hook_add(f.UC_HOOK_CODE, lambda cpu, *_: cpu.emu_stop(),
                                      begin=pc, end=pc))
    f.cpu.ctl_flush_tb()
    paths = Counter()
    require((pending, control) == (0x100, 0x803), "Entrées VGA du relevé")
    for event, gate, alt in product((pending, pending | 4), (control, control & ~3), (0, 1)):
        calls.clear()
        d.io.clear()
        f.state["events"].clear()
        f.wb(disp+0x1f10, alt)
        f.wb(disp+0x1932, 0)
        expected = [("r", 0x6100ac, event)]
        if event == pending:
            end = 0x357a30
        else:
            expected.append(("r", 0x6194e8, gate))
            end = 0x354a2a if gate & 1 else (0x3551f4 if alt else 0x354bf0)
        d.reads = [v for _, _, v in expected]
        for reg, value in ((f.UC_X86_REG_RBX, disp), (f.UC_X86_REG_R12, f.GPU),
                           (f.UC_X86_REG_RBP, f.STACK+0x80000),
                           (f.UC_X86_REG_RSP, f.STACK+0xe0000)):
            f.cpu.reg_write(reg, value)
        f.cpu.emu_start(text+0x357a08, text+0x357a30, count=500)
        require(f.cpu.reg_read(f.UC_X86_REG_RIP) == text+end
                and f.b(disp+0x1932) == int(end in (0x354bf0, 0x3551f4))
                and d.io == expected and not d.reads and not f.state["events"]
                and calls == ([] if event == pending else ["ack", "save"]), "Sélection du retour")
        if end == 0x354bf0:
            require(f.cpu.reg_read(f.UC_X86_REG_RAX) == f.q(disp+0x13c0), "Cible de retour")
        paths[end] += 1
    require(paths == {0x357a30: 4, 0x354a2a: 2, 0x3551f4: 1, 0x354bf0: 1}, "Branches du retour")
    print("VGA_APPEL_580=PASS CAS=8 POLL_AVANT_ACK=SANS_EVENEMENT_BAS "
          "APPEL_13C0_SIMULE=1 ORDRE_AVEC_PRE=NON_ETABLI")


def verify(frame, pending, control):
    from emulate_sor1 import Legacy, bindings, construct, f
    from emulate_sor1_dcb import Topology, supported
    require(supported(frame), "Masques DCB du portable")
    construct(0, 0, 0)
    with Legacy(f) as d:
        disp, _, ctx = bindings(d, topology=True)
        layout = Topology(d, disp, ctx)
        require(not f.b(layout.dcb+0x12d) and f.q(layout.dcb+0x100) == f.by_name["_nv021800rm"],
                "Choix du pointeur DCB historique")
        prepared_dp(d, disp, layout.dcb)
        event_path(d, disp, pending, control)


def prepared_dp(d, disp, dcb):
    """Prepared DP rows only. Preserve the actual factory, ID scan and full
    _nv049182rm. Model the allocator and the two class initialization services.
    """
    f = d.f
    stack, text = f.STACK+0x80000, f.BASES[".text"]
    table, indices = f.allocate(24), f.allocate(8, 0xff)
    devices = [f.allocate(0x16e0) for _ in range(2)]
    # _nv006477rm constructs the base and two subobjects. Retain the
    # original class metadata so _nv049082rm performs the actual casts.
    meta = f.BASES[".rodata"]+0x4d9fd00
    require(f.d(f.q(meta)+4) == 0x272cdd and f.d(f.q(meta+24)+4) == 0xdf38e6,
            "Classes de sortie DP")
    f.wq(f.GPU+0x2118, 0)
    require(not f.q(f.GPU+0x20e8) and f.d(disp+0x1ab8) == 4, "Profil de bus simulé")
    calls = []

    def create(out, owner, flags, *_):
        require((owner, flags) == (disp, 0) and f.STACK < out < stack, "Allocation DP")
        calls.append("new")
        if failed:
            return 0x65
        f.wq(out, dev)
        return 0

    def initialize(gpu, owner, target, ident, *_):
        require((gpu, owner, ident) == (f.GPU, disp, identifier), "Identifiant DP")
        calls.append(target-dev)
        f.wd(dev+16+0x94, ident)
        return 0

    d.hook(f.by_name["_nv006477rm"], create)
    for name in ("021624", "021625"):
        d.hook(f.by_name["_nv"+name+"rm"], initialize)
    f.cpu.ctl_flush_tb()
    counts = Counter()
    for alias, failure, route, mask in product((False, True), (False, True), (1, 2, 4, 8), range(1, 16)):
        for off in (0x1d88, 0x1d8c, 0x1ea8, 0x2cc4):
            f.wd(disp+off, 0)
        for i in range(4):
            f.wd(f.q(disp+0x1a98+8*i)+8+0x48, 0)
        for index, dev in enumerate(devices):
            f.cpu.mem_write(dev, bytes(0x16e0))
            for i in range(3):
                f.wq(dev+8*i, meta+24*i)
            f.wq(dev+0xe08, dev+8)
            f.wq(dev+8+0x580, dev+16)
            failed = failure and index == 1
            identifier = 0x100 if alias or not index else 0x200
            calls.clear()
            f.state["events"].clear()
            d.io.clear()
            f.wd(table+12*index, route << 24 | 0x100f6 | ((mask if index else 1) << 8))
            f.wd(table+12*index+8, identifier)
            for offset, value in ((0x20, table), (0x28, dcb), (0x30, disp),
                                  (0x40, indices), (0x10, f.GPU)):
                f.wq(stack+offset, value)
            f.cpu.reg_write(f.UC_X86_REG_RBP, stack)
            f.cpu.reg_write(f.UC_X86_REG_RSP, f.STACK+0xe0000)
            f.cpu.reg_write(f.UC_X86_REG_R15, index)
            f.cpu.emu_start(text+0x24fd45, text+0x24fe4f, count=2400)
            rc = f.cpu.reg_read(f.UC_X86_REG_RAX) & 0xffffffff
            events = ["e:e2b6ab2:4cf0000", "A:4cf"] if failed else []
            if failed and not alias:
                events.append("e:e2b6ab2:89f1000")
            require(f.cpu.reg_read(f.UC_X86_REG_RIP) == text+0x24fe4f and not d.io
                    and calls == (["new"] if failed else ["new", 8, 0])
                    and rc == (0xffff if failed and not alias else 0)
                    and f.state["events"] == events, "Réponse de la fabrique DP")
            n = index + int(not failed)
            require(f.d(disp+0x1d88) == f.d(disp+0x1ea8) == n
                    and all(f.q(disp+0x1b08+8*i) == devices[i]+16
                            and f.q(disp+0x1db0+8*i) == devices[i]+8
                            and f.d(disp+0x1d0c+4*i) == (0x100 if not i or alias else 0x200)
                            for i in range(n)), "Table des objets DP")
        first, second = [base+16 for base in devices]
        require(f.d(first+0xc4) == (1 | mask if alias else 1)
                and f.d(first+0xc8) == ((1 if mask & 1 else 0x7f) if alias else 0)
                and f.d(second+0xc4) == (0 if alias or failure else mask), "Premier objet correspondant")
        sor = route.bit_length()-1
        for address in [first] + ([] if alias or failure else [second]):
            require(f.d(address+0xa0) == sor and f.q(address+0x98) == f.q(disp+0x1a98+8*sor)+8
                    and f.d(address+0x1f0) == 1 << (8+2*sor), "Sélection SOR par la ligne DP")
        counts[alias, failure] += 1
    require(len(counts) == 4 and set(counts.values()) == {60}, "Couverture des créations DP")
    print("DCB_OBJETS_DP_580=PASS CAS=240 CLASSE=272cdd ALLOCATEUR_SIMULE=OUI "
          "DOUBLONS_PREMIER_OBJET=120 DONT_ECHECS_ALLOCATION_MASQUES=60")
