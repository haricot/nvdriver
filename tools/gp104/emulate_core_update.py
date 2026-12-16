"""One-device direct 987d UPDATE and publication in private Unicorn RAM."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import json
import os
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_MEM_WRITE, UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn import x86_const as x

from emulate_kms_order import KMS_HASH, TEXT, DATA, STACK
from replay_engine_cache import require

HERE = Path(__file__).resolve().parent
DEV, ARGS = DATA, DATA + 0x9000
CHANNEL = DATA + 0xa000
PAGES = DATA + 0x20000
PORTS = DATA + 0x30000
END = TEXT + 0x100000
CLOCK, YIELD, DIAG, INDIRECT = (END + i for i in (0x10, 0x20, 0x30, 0x40))
TABLE, SUB, RECORDS = DATA + 0x4000, DATA + 0x5000, DATA + 0x31000


def link(path):
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == KMS_HASH, "Objet modeset inattendu")
    elf = ELFFile(BytesIO(raw))
    symbols = elf.get_section_by_name(".symtab")
    names = {s.name: s["st_value"] for s in symbols.iter_symbols()}
    ro = elf.get_section_by_name(".rodata")
    desc = struct.unpack_from("<8I", ro.data(), 0x2e380)
    require((desc[0], desc[4], desc[6]) == (0x9870, 0x987d, 4096), "Classes EVO")
    rel = {r["r_offset"]: r for r in elf.get_section_by_name(".rela.rodata").iter_relocations()}
    table = symbols.get_symbol(rel[0x2e388]["r_info_sym"])
    slot = rel[table["st_value"] + 0x40]
    entry = slot["r_addend"]
    require(table.name == "_nv002769kms" and symbols.get_symbol(slot["r_info_sym"])["st_shndx"]
            == elf.get_section_index(".text") and entry == names["_nv000385kms"] == 0xc020
            and names["_nv002731kms"] == 0x40180, "Table de méthodes Core")
    notify = rel[table["st_value"] + 0x58]
    require(notify["r_addend"] == names["_nv000331kms"] == 0xf200
            and names["_nv000332kms"] == 0xef20
            and symbols.get_symbol(notify["r_info_sym"])["st_shndx"] == elf.get_section_index(".text"),
            "Table de notification Core")
    # _nv002923kms -> _nv000386kms -> class 987d dispatch.
    functions = {}
    for offset, name in [(0xb8, "219"), (0x58, "331"), (0x40, "385"), (0xc8, "393")]:
        r = rel[table["st_value"] + offset]
        address = names[f"_nv000{name}kms"]
        require(symbols.get_symbol(r["r_info_sym"])["st_shndx"] == elf.get_section_index(".text")
                and r["r_addend"] == address and r["r_info_type"] == 1, "Méthode 987d")
        functions[TABLE + offset] = TEXT + address
    require(names["_nv002923kms"] == 0x30440 and names["_nv000386kms"] == 0x2e020
            and names["_nv000172kms"] == 0x40020 and names["_nv003285kms"] == 0x405a0
            and names["_nv002930kms"] == 0x405e0, "Séquence de notification")
    extern = {"__x86_indirect_thunk_rax": INDIRECT, "nvkms_yield": YIELD,
              "nvkms_get_usec": CLOCK, "_nv002883kms": DIAG}
    edges = {0x30454: 0x2e01c, 0x405eb: 0x4001c}
    resolved = []
    text = bytearray(elf.get_section_by_name(".text").data())
    linked = jump = 0
    for r in elf.get_section_by_name(".rela.text").iter_relocations():
        off = r["r_offset"]
        if any(lo <= off < hi for lo, hi in [(0x30440, 0x30458), (0x2e020, 0x2e197),
                (0xb770, 0xb783), (0xb7b0, 0xb7bb), (0x405e0, 0x405ef), (0x40020, 0x40180)]):
            symbol = symbols.get_symbol(r["r_info_sym"])
            if off == 0x40157:
                require(r["r_info_type"] == 11 and r["r_addend"] == 0x2a8a0
                        and ro.data()[0x2a8a0:].startswith(b"Lost display notification"), "Message KMS")
                continue  # pointer only used by the intercepted logger
            require(r["r_info_type"] == 2, "Type de déplacement")
            if off in edges:
                require(r["r_addend"] == edges[off] and symbol["st_shndx"] ==
                        elf.get_section_index(".text"), "Appel interne")
                dest = TEXT + r["r_addend"] + 4
            else:
                name = symbol.name
                require(r["r_addend"] == -4, "Destination KMS")
                if name in extern:
                    dest = extern[name]
                else:
                    require(name in ("_nv002731kms", "_nv003285kms", "_nv002930kms"), "Cible KMS")
                    dest = TEXT + names[name]
            resolved.append(dest)
            struct.pack_into("<i", text, off, dest - TEXT - off - 4)
            continue
        if off == 0xf283:
            require(r["r_info_type"] == 2 and r["r_addend"] == 0xef1c
                    and symbols.get_symbol(r["r_info_sym"])["st_shndx"] == elf.get_section_index(".text"),
                    "Appel de configuration")
            struct.pack_into("<i", text, off, 0xef1c - off)
            jump += 1
            continue
        if not (entry <= off < 0xc7a0 or 0xef20 <= off < 0xf287):
            continue
        name = symbols.get_symbol(r["r_info_sym"]).name
        require(r["r_info_type"] == 2 and r["r_addend"] == -4
                and name in ("_nv002731kms", "_nv002914kms", "_nv002887kms"), "Appel inattendu")
        target = names[name] if name == "_nv002731kms" else 0x100100
        struct.pack_into("<i", text, off, target - off - 4)
        linked += name == "_nv002731kms"
    require(linked == 3 and jump == 1, "Nombre de publications")
    cpu = Uc(UC_ARCH_X86, UC_MODE_64)
    cpu.mem_map(TEXT, 0x101000)
    cpu.mem_write(TEXT, bytes(text))
    cpu.mem_map(DATA, 0x40000)
    cpu.mem_map(STACK, 0x10000)
    require(len(resolved) == 13 and resolved.count(INDIRECT) == 5, "Liaisons appelant")
    for address, target in functions.items():
        cpu.mem_write(address, struct.pack("<Q", target))
    cpu.mem_write(INDIRECT, b"\xff\xe0")  # emulate the indirect thunk as jmp *%rax
    for target in (CLOCK, YIELD, DIAG):
        cpu.mem_write(target, b"\xc3")
    return cpu, TEXT + entry


def execute(cpu, entry, put, mask, left, short=False):
    # _nv000385kms, device+340 Core, +348 and +320 the two arrays.
    # No simulated GPU consumes the words. Observe only stores and sfence.
    def word(address, value):
        cpu.mem_write(address, struct.pack("<I", value))

    def ptr(address, value):
        cpu.mem_write(address, struct.pack("<Q", value))

    def get(address, fmt="<I"):
        return struct.unpack(fmt, cpu.mem_read(address, struct.calcsize(fmt)))[0]

    word(DEV + 0x288, 1)
    ptr(DEV + 0x608, DATA + 0x1000)
    word(DEV + 0x638, 0)
    ptr(ARGS, 1 | (mask << 41))
    ptr(ARGS + 8, 0)
    slots = [0x340] + [0x348 + 8*h for h in range(4)] + [0x320 + 8*h for h in range(4)]
    for i, offset in enumerate(slots):
        obj = CHANNEL + 0x200*i
        page = PAGES + 4096*i
        ptr(DEV + offset, obj)
        word(obj + 0x94, 1)
        ptr(obj + 0x98, PORTS + 4*i)
        ptr(obj + 0xd8, page)
        ptr(obj + 0xe0, page + (0 if i else put))
        word(obj + 0xf4, 0 if i else put)
        word(obj + 0xf8, 1024 if i else left)
        word(obj + 0xfc, 1)
        ptr(obj + 0x100, DEV)
    log = []

    def store(cpu, access, addr, size, value, user):
        if addr < PAGES + 4096 or addr >= PORTS:
            log.append((addr, size, value))

    def fence(cpu, pc, size, user):
        log.append("fence")

    hooks = [cpu.hook_add(UC_HOOK_MEM_WRITE, store, begin=PAGES, end=PORTS + 35),
             cpu.hook_add(UC_HOOK_CODE, fence, begin=TEXT+0x401bc, end=TEXT+0x401bc)]
    try:
        rsp = STACK + 0xeff8
        ptr(rsp, END)
        for reg, value in [(x.UC_X86_REG_RSP, rsp), (x.UC_X86_REG_RDI, DEV), (x.UC_X86_REG_RSI, ARGS)]:
            cpu.reg_write(reg, value)
        stop = TEXT + 0xc780 if short else END
        cpu.emu_start(entry, stop, count=5000)
        require(cpu.reg_read(x.UC_X86_REG_RIP) == stop, "Appel hors profil ou délai")
    finally:
        for hook in hooks:
            cpu.hook_del(hook)
    if short:
        require(not log and get(CHANNEL+0xf4) == put, "Publication avant MakeRoom")
        return
    require(get(DEV+0x638) == 0 and get(CHANNEL+0xf8) == left-2, "État de la file")
    end = get(CHANNEL+0xf4)
    require(get(CHANNEL+0xe0, "<Q") == PAGES+end, "Curseur KMS")
    first = PAGES+put
    require(log[:4] == [(first, 4, get(first)), (first+4, 4, get(first+4)),
                        "fence", (PORTS, 4, end)], "Ordre des écritures Core")
    ports = [0] + [h+1 for h in range(4) if mask & (16 << h)] + [
        h+5 for h in range(4) if mask & (1 << h)]
    require([a[0] for a in log if a != "fence" and a[0] >= PORTS] ==
            [PORTS + 4*i for i in ports] and log.count("fence") == len(ports),
            "Ordre de publication des canaux")
    return get(first), get(first+4), end


def notify_update(cpu, entry, mode, slot, handle):
    # Exercise two real table entries in an explicitly synthetic order.
    # No BAR, physical surface, automatic acknowledgement or active waiter.
    def word(address, value):
        cpu.mem_write(address, struct.pack("<I", value))

    def ptr(address, value):
        cpu.mem_write(address, struct.pack("<Q", value))

    def get(address):
        return struct.unpack("<I", cpu.mem_read(address, 4))[0]

    def run(start, *args):
        rsp = STACK + 0xeff8
        ptr(rsp, END)
        cpu.reg_write(x.UC_X86_REG_RSP, rsp)
        for reg, value in zip([x.UC_X86_REG_RDI, x.UC_X86_REG_RSI, x.UC_X86_REG_RDX,
                               x.UC_X86_REG_RCX, x.UC_X86_REG_R8], args):
            cpu.reg_write(reg, value)
        cpu.emu_start(start, END, count=2000)
        require(cpu.reg_read(x.UC_X86_REG_RIP) == END, "Notification hors profil")

    word(DEV + 0x288, 1)
    word(DEV + 0x638, 0)
    word(DEV + 0x610, 1)
    ptr(DEV + 0x608, DATA + 0x1000)
    ptr(DEV + 0x340, CHANNEL)
    ptr(CHANNEL, ARGS + 0x100)
    word(ARGS + 0x10c, handle)
    ptr(CHANNEL + 0x10, 1)
    word(CHANNEL + 0x94, 1)
    ptr(CHANNEL + 0x98, PORTS)
    ptr(CHANNEL + 0xd8, PAGES)
    ptr(CHANNEL + 0xe0, PAGES)
    word(CHANNEL + 0xf4, 0)
    word(CHANNEL + 0xf8, 1024)
    word(CHANNEL + 0xfc, 1)
    ptr(CHANNEL + 0x100, DEV)
    ptr(ARGS, 0)
    ptr(ARGS + 8, 0)
    cpu.mem_write(PAGES, b"\xa5" * 28)
    word(PORTS, 0)
    run(TEXT + 0xf200, DEV, mode & 1, mode >> 1, slot, ARGS)
    require(get(PORTS) == get(CHANNEL+0xf4) == get(DEV+0x638) == 0
            and get(ARGS) == 1 and get(CHANNEL+0xf8) == 1020, "Publication prématurée")
    run(entry, DEV, ARGS)
    require(get(PORTS) == get(CHANNEL+0xf4) == 24 and get(CHANNEL+0xf8) == 1018
            and get(PAGES+24) == 0xa5a5a5a5, "Taille de la commande Core")
    return struct.unpack("<6I", cpu.mem_read(PAGES, 24))


def complete(cpu, profile, scenario, handle):
    """Run the original synchronous path. Only the producer of a reply is simulated."""
    def put(at, value, fmt="<I"):
        cpu.mem_write(at, struct.pack(fmt, value))

    def ptr(at, value):
        put(at, value, "<Q")

    def get(at):
        return struct.unpack("<I", cpu.mem_read(at, 4))[0]

    cpu.mem_write(DEV, bytes(0x2000))
    cpu.mem_write(ARGS, bytes(0x200))
    cpu.mem_write(CHANNEL, bytes(0x200))
    cpu.mem_write(PAGES, b"\xa5" * 44)
    ptr(SUB + 8, DEV)
    put(SUB + 0x2940, 0)
    ptr(DEV + 0xc20, TABLE)
    put(DEV + 0x9c8, profile)
    put(DEV + 0x288, 1)
    ptr(DEV + 0x608, DATA + 0x1000)
    put(DEV + 0x610, 1)
    ptr(DEV + 0x340, CHANNEL)
    ptr(CHANNEL, ARGS + 0x400)
    put(ARGS + 0x40c, handle)
    ptr(ARGS + 0x438, RECORDS)
    ptr(CHANNEL + 0x10, 1)
    put(CHANNEL + 0x94, 1)
    ptr(CHANNEL + 0x98, PORTS)
    ptr(CHANNEL + 0xd8, PAGES)
    ptr(CHANNEL + 0xe0, PAGES)
    put(CHANNEL + 0xf8, 1024)
    put(CHANNEL + 0xfc, 1)
    ptr(CHANNEL + 0x100, DEV)
    put(PORTS, 0)
    put(PORTS + 4, 0)
    put(RECORDS, 0xffffffff)  # old notification must be cleared first
    log = []
    limit = 3_000_000 if profile in (0, 7) else 300_000_000
    ticks = iter([100, 99 if scenario == 3 else 100 + limit, 101 + limit, 102 + limit])
    clock_calls = 0

    def write(cpu, access, addr, size, value, user):
        require(size == 4, "Largeur")
        if addr == RECORDS:
            log.append("cpu" + str(value))
        elif addr == PORTS:
            log.append("put" + str(value))
            if value == 24:
                if scenario != 4:
                    put(PORTS+4, 24)
                if scenario == 0:
                    put(RECORDS, 0x81)

    def read(cpu, access, addr, size, value, user):
        log.append("get" if addr == PORTS + 4 else "read")

    def event(cpu, pc, size, user):
        nonlocal clock_calls
        if pc == DIAG:
            log.append("lost")
        elif pc == CLOCK:
            clock_calls += 1
            cpu.reg_write(x.UC_X86_REG_RAX, next(ticks))
            log.append("time")
        elif pc == YIELD:
            log.append("yield")
            if (scenario, clock_calls) in ((1, 2), (4, 3)):
                put(RECORDS, 0x81)
            else:
                put(RECORDS, 0x80)
        elif pc == TEXT + 0x401bc:
            log.append("fence")

    hooks = [cpu.hook_add(UC_HOOK_MEM_WRITE, write, begin=PORTS, end=RECORDS+3),
             cpu.hook_add(UC_HOOK_MEM_READ, read, begin=PORTS+4, end=RECORDS+3),
             cpu.hook_add(UC_HOOK_CODE, event, begin=CLOCK, end=DIAG),
             cpu.hook_add(UC_HOOK_CODE, event, begin=TEXT+0x401bc, end=TEXT+0x401bc)]
    try:
        rsp = STACK + 0xeff8
        ptr(rsp, END)
        for reg, value in [(x.UC_X86_REG_RSP, rsp), (x.UC_X86_REG_RDI, SUB), (x.UC_X86_REG_RSI, 1),
                           (x.UC_X86_REG_RDX, ARGS), (x.UC_X86_REG_RCX, 1)]:
            cpu.reg_write(reg, value)
        cpu.emu_start(TEXT + 0x30440, END, count=5000)
        require(cpu.reg_read(x.UC_X86_REG_RIP) == END, "Attente KMS interrompue")
    finally:
        for hook in hooks:
            cpu.hook_del(hook)
    require(get(PORTS) == get(CHANNEL+0xf4) == 40 and get(CHANNEL+0xf8) == 1014
            and get(PAGES+40) == 0xa5a5a5a5 and get(DEV+0x638) == 0, "Fin de la transaction")
    return log, struct.unpack("<10I", cpu.mem_read(PAGES, 40)), get(RECORDS)


def main():
    os.chdir(HERE.parents[1])
    path = Path(os.environ["NV_RS_580_BINARY"]).parents[1] / "nvidia-modeset/nv-modeset-kernel.o_binary"
    cpu, entry = link(path)
    with tempfile.TemporaryDirectory(prefix="gp104-update-") as work:
        output = subprocess.check_output(["cargo", "build", "--offline", "--quiet", "--locked",
                                          "-p", "nv-rs-core", "--lib", "--message-format=json"])
        libs = {row["target"]["name"]: Path(name) for row in map(json.loads, output.splitlines())
                for name in row.get("filenames", []) if name.endswith(".rlib")}
        program = Path(work) / "update"
        subprocess.run(["rustc", "--edition=2024", "-Dwarnings", HERE / "emulate_core_update.rs",
                        "--extern", f"nv_rs_core={libs['nv_rs_core']}", "-L",
                        f"dependency={libs['nv_rs_abi'].parent}", "-o", program], check=True)
        rows = subprocess.check_output([program], timeout=10).splitlines()
    require(len(rows) == 60 + 3*256 + 4096, "Couverture des cas UPDATE")
    from itertools import product
    cases = product((0, 1, 7, 0xffffffff), range(5), (1, 77, 0xf1234567))
    for (profile, scenario, handle), line in zip(cases, rows[:60], strict=True):
        a, b, c, verdict, events, *payload = line.decode("ascii").split()
        require((int(a), int(b), int(c)) == (profile, scenario, handle), "Ordre des attentes")
        log, words, final = complete(cpu, profile, scenario, handle)
        if scenario in (2, 3):
            # A matching GET after expiry or time reversal triggers a CPU
            # store of 1 in the original. Never admit it as hardware evidence.
            require(log[-5:] == ["get", "lost", "cpu1", "fence", "put40"] and final == 1,
                    "Repli 580 non rencontré")
            expected = "Lost" if scenario == 2 else "ClockReversed"
            log = log[:-4] if scenario == 2 else log[:-5]
            words = words[:6]
        else:
            require(final == 0x81 and "cpu1" not in log and "lost" not in log, "Réponse simulée")
            expected = "Observed"
        require(verdict == expected and events.split(",") == log and tuple(map(int, payload)) == words,
                f"Attente {profile}/{scenario}/{handle} {log} {words}")
    print("SYNCHRONE_CORE_987D=60/60 REPONSES_SIMULEES=36 REPLIS_CPU_REFUSES=24")
    rows = rows[60:]
    for i, row in enumerate(rows[:768]):
        put, mask, method, flags, end = map(int, row.split())
        require((put, mask) == ((0, 24, 4084)[i//256], i % 256), "Ordre des cas")
        actual = execute(cpu, entry, put, mask, (4096-put)//4)
        require(actual == (method, flags, end), f"UPDATE {put}/{mask} {actual} / {method} {flags} {end}")
    for left in (0, 1, 2):
        execute(cpu, entry, 0, 0, left, short=True)
    for i, row in enumerate(rows[768:]):
        mode, slot, handle, *words = map(int, row.split())
        require((mode, slot) == divmod(i, 1024), "Ordre des notifications")
        require(notify_update(cpu, entry, mode, slot, handle) == tuple(words),
                f"Notification {mode}/{slot}")
    print("NOTIFICATION_CORE_987D=4096/4096 OCTETS=24 EXECUTION_GPU=NON")
    print("UPDATE_CORE_987D=768/768 MANQUE_PLACE=3/3 PUBLICATION=RAM_UNICORN GPU=NON")


if __name__ == "__main__":
    main()
