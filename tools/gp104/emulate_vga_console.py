"""Exercise NVIDIA's PRE and POST console handlers on a synthetic GP104.

No system console, hardware, driver file descriptors or BIOS. Offline replay
may supply a previously validated VESA register snapshot as inert data.
The register dictionary is local to this process. A mocked VBE response is
an input to the POST handler. Its return code is not an output visibility test.
"""
from contextlib import ExitStack
from itertools import product
from pathlib import Path
import struct
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nvi3_gp104_fifo_stop_oracle import construct, f
from replay_engine_cache import rust_check
from replay_vga import Legacy, require


def console(d, snapshot=None):
    d.bind_208()
    disp = f.allocate(0x60000)
    f.call("_nv005960rm", disp, d.owner, f.CHIP)
    f.call("_nv005816rm", disp, d.owner, f.CHIP)
    require(f.q(disp+0x1338) == f.by_name["_nv024085rm"]
            and f.q(disp+0x338) == f.by_name["_nv024494rm"]
            and f.q(d.vga+0x58) == f.by_name["_nv060423rm"], "Liaisons de récupération")
    f.call(f.q(d.vga+0x48), d.vga)
    f.wq(f.GPU+0x1f70, disp)
    f.wq(disp+0x1a70, d.vga)
    f.wq(disp+0x3d38, d.obj+0x5000)
    f.wd(disp+0x1a20, 4)
    sub, res, nv, priv, peer, gate = (f.allocate(n) for n in (0x200, 0x100, 0x400, 0x80, 0x400, 0x800))
    f.wq(sub+0x158, res)
    f.wq(res+0xe0, f.GPU)
    f.wq(f.GPU+0x9d8, nv)
    f.wq(nv, priv)
    f.wq(nv+0x48, nv+0x300)
    f.wb(nv+0x28b, 1)
    f.wd(f.GPU+0xcac, 0x20)
    f.wq(f.GPU+0x2068, peer)
    f.wq(f.GPU+0x2058, gate)
    f.wq(gate+0x6e0, f.STOP+0x440)
    f.wq(d.obj+0x7040, f.STOP+0x420)

    def pci(dev, offset, ptr, *_):
        require(dev == nv+0x300 and offset == 4 and f.STACK <= ptr < f.STACK+0x100000, "PCI simulé")
        f.cpu.mem_write(ptr, struct.pack("<H", 3))
        events.append("pci")
        return 0

    def read(dev, reg, *_):
        require(dev == d.interface and reg in data, f"Lecture inattendue {reg:x}")
        reads.append(reg)
        return data[reg]

    def write(dev, reg, value, *_):
        require(dev == d.interface and reg in data, f"Sortie inattendue {reg:x}")
        writes.append((reg, value))
        data[reg] = value
        return 0

    def route(gpu, obj, index, enabled, extra, *_):
        require((gpu, obj, enabled, extra) == (f.GPU, gate, 1, 0), "Service de tête")
        events.append(index)
        return 0

    def stub(name):
        def service(gpu, arg, value, *_):
            require(gpu == f.GPU, f"GPU du service {name}")
            if name in ("050953", "050339", "050952"):
                require(value == (0 if name == "050952" else 0x55), "Paramètre de rétablissement")
            events.append((name, arg) if name == "024580" else name)
            return forced if name == "054326" else 0
        return service

    def control(save, post, expected):
        events.clear()
        reads.clear()
        writes.clear()
        f.state["events"].clear()
        f.wd(d.out, save | (use << 8) | ((post and not save and vbe) << 16))
        name = "_nv057598rm" if post else "_nv057599rm"
        rc = f.call(name, sub, d.out) & 0xffffffff
        require(not rc and f.d(disp+0x43e0c) == expected and not f.state["events"],
                f"Statut {name} cas {count}")

    d.hook(f.STOP+0x400, read)
    d.hook(f.STOP+0x420, write)
    d.hook(f.STOP+0x440, route)
    # Peer, font, power and platform services are synthetic boundaries.
    for name in ("021767", "021766", "050971", "059906", "054326", "024580",
                 "050952", "050953", "050339", "050338"):
        d.hook(f.by_name["_nv"+name+"rm"], stub(name))
    d.hook(f.externals["os_pci_read_word"], pci)
    events, writes, reads = [], [], []
    count = failures = 0

    masks = range(16)
    if snapshot is not None:
        require((snapshot[0x619f00], snapshot[0x619f04]) == (9, 0x20e09), "Profil VESA différent")
        masks = [sum((snapshot[0x619e04+16*h] & 1) << h for h in range(4))]
    for mask, forced, peer_flag, (use, vbe) in product(masks, range(2), range(2), ((0, 0), (1, 0), (1, 1))):
        # The two encoded VGA bases match the shape of the VESA case.
        # All other words, including per-head DCB indices, are synthetic.
        data = {0x6100ac: 0x100, 0x619f00: 9, 0x619f04: 0x20e09, 0x61940c: 0x12345678,
                0x619480: 0x55ffffff, 0x619494: 0x5aaaaaff}
        for h in range(4):
            data[0x619e04+16*h] = mask >> h & 1
            data[0x619e08+16*h] = 0xabcd1234+h
            data[0x619e0c+16*h] = 0x1234aaaa
        if snapshot is not None:
            data = {reg: snapshot[reg] for reg in data}
        saved = data.copy()
        f.wd(peer+0x358, peer_flag)
        f.cpu.mem_write(priv, bytes(0x80))
        control(1, False, 2)
        expected_reads = [0x619e00+16*h+r for h in range(4) for r in (4, 8, 8)]
        if use:
            expected_reads.extend([0x619f00, 0x619f04])
        require(reads == expected_reads, "Ordre des lectures de sauvegarde")
        for h in range(4):
            low = data[0x619e08+16*h]
            require([f.b(disp+offset+h) for offset in (0x3d5a, 0x3d62, 0x3d6a)] ==
                    [mask >> h & 1, low & 255, low >> 8 & 255], "Champs sauvegardés")
        require(not writes and events == (["pci"] if use else []) and not f.b(f.GPU+0x96f),
                "Sauvegarde PRE")
        require((f.b(priv+0x10), f.q(priv+0x18), f.b(priv+0x24),
                 f.b(priv+0x28), f.q(priv+0x30), f.b(priv+0x3c))
                == (use, 0, use, use, 0x20e0000*use, use), "Bases sauvegardées")
        control(1, True, 3)
        require(not writes and events == ([("024580", 1)] if use else [])+["021766"], "Sauvegarde POST")
        expected = []
        for h in range(4):
            base = 0x619e00+16*h
            data[base+4] = data[base+8] = 0x55ffffff
            hi, source = saved[base+12], saved[base+8]
            expected.extend([(base+4, 0x55fffffe | (mask >> h & 1)),
                             (base+8, 0x55ffff00), (base+8, 0x55ff0000),
                             (base+12, (hi & ~255) | (source & 255)),
                             (base+12, (hi & ~65535) | (source & 65535))])
        expected.extend([(0x619480, saved[0x619480] & ~0x4000), (0x619494, saved[0x619494] & ~8)])
        control(0, False, 1)
        calls = ["021767", "050971", "059906"] + [4+h for h in range(4) if mask & 1 << h]
        if use:
            calls.append("054326")
            if forced or peer_flag:
                calls.append("050953" if forced else "050952")
        require(writes == expected and events == calls, f"Restauration PRE {count}")
        # Inject a changed CRTC word, then supply the VBE result to POST.
        data[0x61940c] = 0xaabbccdd
        control(0, True, 0)
        calls = [("024580", 0)] if vbe else []
        if use and (forced or peer_flag):
            calls.append("050338" if peer_flag else "050339")
        expected = [(0x61940c, (0xaabbccdd & ~m) | (saved[0x61940c] & m))
                    for m in (255, 65535, 0xffffff, 0xffffffff)] if vbe else []
        if use:
            expected.append((0x6100ac, 0x100))
        require(writes == expected and events == calls and f.b(f.GPU+0x96f) == 1
                and data[0x61940c] == (saved[0x61940c] if vbe else 0xaabbccdd), f"Restauration POST {count}")
        failures += int(use and not vbe)
        count += 1
    require((count, failures) == (12*len(masks), 4*len(masks)), "Matrice de récupération incomplète")
    print(f"CONSOLE_PRE_POST_580=PASS CYCLES={count} ECHECS_VBE_SIMULES_AVEC_RC_NUL={failures} "
          "RESTAURATION_PHYSIQUE=NON_ETABLIE")


def verify(snapshot=None):
    construct(0, 0, 0)
    # This fixture supplies its own closed register bank for both directions.
    with patch.dict(f.HANDLERS, {"os_pci_read_word": None}), ExitStack() as cleanup:
        console(cleanup.push(Legacy(f)), snapshot)


if __name__ == "__main__":
    require(len(sys.argv) == 1, "Scénarios synthétiques seulement")
    verify()
    print(rust_check("emulate_vga_guard.rs", ()).decode().strip())
