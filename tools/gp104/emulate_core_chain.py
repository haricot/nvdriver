"""Cross-check a fresh EVO instance, a real RM allocation and a KMS packet.

CPU-only. The KMS and RM objects are emulated separately. We bridge their
names explicitly. This tests the bytes handed across that boundary, not the
RM dispatcher, GPU command parser, cache visibility or physical completion.
"""
import os
from pathlib import Path
import struct

from emulate_core_instance import Legacy, bind, construct, f, require, scenario
from emulate_core_hash import replay
from emulate_core_bind import ROOT, cycle, prepare


def resolves(packet, image, slot, bus):
    """Check the single no-peer fixture. Never dereference a bus address."""
    cmd = struct.unpack("<14I", packet)
    if cmd[8] != 0x40088 or cmd[10:] != (0x40084, 0xc0000000, 0x40080, 0):
        return False
    name, context = struct.unpack_from("<II", image, slot * 8)
    if not name or name != cmd[9] or context & 0x3fff != ROOT or context >> 27:
        return False
    offset = ((context >> 14) & 0x1fff) * 32
    if not 4096 <= offset <= len(image)-32:
        return False
    values = struct.unpack_from("<6I", image, offset)
    return values == (0x4a, bus >> 8, (bus+4095) >> 8, 0, 0, 0)


def exercise(machine, entries, base, bus, table, reg):
    # The same descriptor created by _nv037486rm, with no synthetic
    # replacement for its allocator or the first 32-byte reservation.
    instance = f.q(table+0xa8)
    require(f.call("_nv043721rm", instance, 1, 0) == ((reg & ~255) << 8), "table base")
    issued = []

    def active(image, slot):
        def answer(packet):
            require(resolves(packet, image, slot, bus), "notification destination")
            # A different object, owner, channel or address must not match.
            for off in (8*slot, 8*slot+4, 8*slot+7, 0x1024, 0x1028):
                bad = bytearray(image)
                bad[off] ^= 0x80
                require(not resolves(packet, bad, slot, bus), "unnoticed substitution")
            issued.append((packet, slot))
        cycle(machine, entries, base, resolve=answer)

    first, status, events, before, after, stale = replay(
        table, ROOT, base+1, 0, 0x102, bus, 1, 0, 0, 0, 0, "none", active=active)
    require((status, events, stale, len(issued)) == (0, "MUPC", False, 1), "publication")
    packet, slot = issued[0]
    require(slot == first and not resolves(packet, after, slot, bus), "late resolution")
    require(not any(after[:4096]) and before[4096:] == after[4096:], "teardown scope")


if __name__ == "__main__":
    path = Path(os.environ["NV_RS_580_BINARY"]).parents[1] / "nvidia-modeset/nv-modeset-kernel.o_binary"
    machine, entries = prepare(path)
    construct(0, 0, 0)
    count = 0
    with Legacy(f) as display:
        actual = bind(display)
        heap = f.state["heap"]
        for mode in (1, 2):
            for start in (0x210, 0x6104, 0xff000001):
                for reply in (0x45678000, 0xfffff000):
                    f.state["heap"] = heap
                    scenario(display, actual, mode, count, exercise=lambda table, reg:
                             exercise(machine, entries, start, reply, table, reg))
                    count += 1
    print(f"CHAINES_RM_KMS={count}/12 SUBSTITUTIONS_REFUSEES={count*5} REPONSES_SIMULEES={count}")
    print("RESOLUTION_APRES_RETRAIT=REFUSEE RETOUR_DALLE=NON_TESTE GPU=NON")
