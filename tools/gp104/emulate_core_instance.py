"""CPU-only, GP104 580.178.04 display instance selection and publication.

Four placement inputs, 16 aligned addresses per input, plus negative cases.
The memory service returns synthetic data. Missing translations and an
allocator returning an unaligned address are deliberate faults.
No driver opens. The control packet is replayed with the original handler
below the dispatcher. It never leaves Unicorn. No policy is enabled.
"""
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nvi3_gp104_fifo_stop_oracle import construct, f
from replay_vga import Legacy, require
from emulate_vga_release import bind


def scenario(d, disp, placement, page, fault="", exercise=None):
    gpu = f.GPU
    kd, table, mm, node, ctx, user, resource = (
        f.allocate(n) for n in (0x400, 0x100, 0x500, 0x20, 0x80, 0x200, 0x100))
    f.wq(gpu+0x1f58, kd)
    f.wq(kd+0x220, table)
    f.wq(gpu+0x1ed0, mm)
    f.wq(gpu+0x1f80, f.allocate(0xb000))
    f.call("_nv005874rm", table, d.owner)
    require(f.q(table+0x48) == f.by_name["_nv037476rm"] and
            f.q(disp+0x3f8) == f.by_name["_nv025112rm"], "EVO 0208 dispatch")
    f.wq(mm+0x460, 4096)
    f.wq(mm+0x488, 0xf0000000 + (page << 16))
    f.wq(gpu+0x4298, f.STOP+0x508)
    f.wq(disp+0x19d8, node)
    f.wd(node, 15)
    f.wq(node+8, ctx)
    f.wq(user+0x158, resource)
    f.wq(resource+0xe0, gpu)
    require(not f.b(gpu+0x921) and not f.b(gpu+0xe01) and not f.b(disp+0x190a), "profile")
    f.wd(gpu+0x5300, placement << 14)
    base = 0x30000000 + (page << (12 if fault == "alignment" else 16))
    target = (base + 65535) & ~65535
    kind, cache = ((2, 2), (1, 0), (1, 1), (2, 2))[placement]
    address = target if kind == 1 else f.q(mm+0x488)
    packet = []
    calls = []

    def describe(emu, pc, size, data):
        # The shared FIFO fixture passes 2 to _nv043698rm even for a
        # system allocation. Supply the aperture actually requested in
        # _nv043694rm at this boundary, then run the original descriptor.
        obj, view, pos, extent = (emu.reg_read(reg) for reg in f.ARGS[:4])
        require((obj, view, pos, extent) ==
                ((f.q(table+0xa0), 2, base, 0x17000) if kind == 1
                 else (f.q(table+0xa8), 2, address, 0x8000)), "memory service")
        require(f.d(obj+0x70) == kind and f.d(obj+0x7c) == cache, "requested aperture")
        if kind == 1:
            emu.reg_write(f.ARGS[1], kind)
        calls.append(obj)

    def control(owner, client, device, command, data, size):
        require((owner, command, size) == (gpu+0x4260, 0x20800a49, 24), "control packet")
        packet.append(bytes(f.cpu.mem_read(data, 24)))
        return 0

    with Legacy(f) as hooks:
        # Model independent reservations, GPU lookup and translation services.
        for symbol, handler in (("044984", lambda *_: 1), ("044075", lambda *_: 0),
                                ("038606", lambda *_: 0 if fault == "translation" else resource),
                                ("038598", lambda *_: 0),
                                ("031403", lambda index, *_: gpu if index == 0 else 0)):
            hooks.hook(f.by_name["_nv"+symbol+"rm"], handler)
        entry = f.by_name["_nv043698rm"]
        hooks.hooks.append(f.cpu.hook_add(f.UC_HOOK_CODE, describe, begin=entry, end=entry))
        hooks.hook(f.STOP+0x508, control)
        f.state["case"]["buffers"] = [base]
        f.state["requests"].clear()
        f.state["events"].clear()
        d.io.clear()
        f.cpu.ctl_flush_tb()
        require(f.call("_nv044065rm", gpu, mm) == 0, "placement")
        require((f.d(table+0x88), f.d(table+0x8c), f.q(table+0x90), f.d(table+0x98)) ==
                (kind, cache, 0, 32768), "memory class")
        rc = f.call("_nv037486rm", gpu, table)
        require(f.state["requests"] == ([(94208, 65536, 1, 100)] if kind == 1 else [])
                and len(calls) == 1 and not f.state["continuations"], "allocation")
        if fault == "translation":
            require(rc == 0x57 and not packet and not d.io, "failed translation")
            require(not any(f.q(table+off) for off in (0xa0, 0xa8, 0xc0, 0xc8)), "cleanup")
            return None
        require(rc == 0, "instance")
        require(packet == [struct.pack("<QQII", address, 32768, kind, cache)], "packet bytes")
        require(f.d(table+0xb8) == 512 and f.d(table+0xbc) == 0 and
                not any(f.cpu.mem_read(f.q(table+0xc0), 8192)), "initial table")
        # Deliver the recorded 24 bytes to the Pascal RM service.
        f.cpu.mem_write(d.out, packet[0])
        require(f.call("_nv057604rm", user, d.out) == 0, "display service")
        word = (address >> 8) | (9, 11, 10, 9)[placement]
        require(d.io == [("w", 0x610010, word)], "instance register")
        if exercise is not None:
            require(not fault, "unqualified placement")
            exercise(table, word)
        else:
            # Two 16-byte units, alignment two, same request as _nv037460rm.
            arena = f.q(table+0xc8)
            f.cpu.mem_write(d.out, bytes(24))
            f.wq(d.out+16, 2)
            require(f.call(f.q(arena+8), arena, 0x696e7374, d.out, d.out+8, d.out+16, 2,
                           stack=(2, 0, 0, 0)) == 0 and f.q(d.out+8) == 0x102, "first region")
        # A misaligned parent trips the 043698 diagnostic even though
        # 037486 then carves an aligned suballocation. Do not rely on this.
        expected = ["e:e0a8aea:a2c0000", "A:a2c"] if fault == "alignment" else []
        require(f.state["events"] == expected, f"diagnostic {f.state['events']}")
        # Only the local instance destructor, not a full display shutdown.
        # It releases the software table, never writes the saved base.
        f.call("_nv037485rm", gpu, table)
        require(not any(f.q(table+off) for off in (0xa0, 0xa8, 0xc0, 0xc8)), "destructor")
        require(d.io == [("w", 0x610010, word)] and f.state["events"] == expected,
                "unexpected display service")
        return word


if __name__ == "__main__":
    construct(0, 0, 0)
    with Legacy(f) as display:
        actual = bind(display)
        heap = f.state["heap"]
        for mode in range(4):
            words = []
            for page_index in range(16):
                f.state["heap"] = heap
                words.append(scenario(display, actual, mode, page_index))
            require(len(set(words)) == 16, "distinct placements")
            print(f"PLACEMENT_SIMULE={mode} PAGES={len(words)} CIBLE={words[0] & 15:x}")
        for mode in (1, 2):
            for page_index in range(1, 16):
                f.state["heap"] = heap
                scenario(display, actual, mode, page_index, "alignment")
            f.state["heap"] = heap
            scenario(display, actual, mode, 0, "translation")
    print("DEFAUTS_ALIGNEMENT=30/30 TRADUCTIONS_REFUSEES=2/2")
    print("INSTANCE_0208=64/64 PREMIER_OFFSET=0x1020 ECRITURES_GPU=NON")
