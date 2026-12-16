"""Execute the GP104 KMS Core release tail and VT control wrapper offline.

The two KMS fragments start after preparation. RM transport and diagnostic
printing are intercepted. No device or host driver interface is used.
"""
from hashlib import sha256
from io import BytesIO
from itertools import product
from pathlib import Path
import os
import struct

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn import x86_const as x

from replay_engine_cache import require

KMS_HASH = "9a8640a8f49c88cfcc0773d728d6b2a28b877794c95ec63a5e950b2d8385a83d"
TEXT, DATA, STACK, TRANSPORT, LOG = 0x1000000, 0x2000000, 0x2100000, 0x2200000, 0x2200100
CLIENT, DEVICE, CHANNEL = 77, 12, 78


def link(path):
    data = path.read_bytes()
    require(sha256(data).hexdigest() == KMS_HASH, "Objet modeset inattendu")
    elf = ELFFile(BytesIO(data))
    text = bytearray(elf.get_section_by_name(".text").data())
    symbols = elf.get_section_by_name(".symtab")
    names = {s.name: s["st_value"] for s in symbols.iter_symbols()}
    require(names["_nv002943kms"] == 0x334a0 and names["_nv002625kms"] == 0x336c0,
            "Fonctions Core KMS")
    targets = {"nvkms_call_rm": TRANSPORT, "_nv002882kms": LOG, "_nv002836kms": DATA,
               "": DATA}  # .rodata pointer passed only to the intercepted logger
    for name in ("003174", "003177", "002953", "003220"):
        symbol = "_nv"+name+"kms"
        targets[symbol] = TEXT + names[symbol]
    for relocation in elf.get_section_by_name(".rela.text").iter_relocations():
        off = relocation["r_offset"]
        if not any(a <= off < b for a, b in ((0x33607, 0x33612), (0x33643, 0x336ba),
                   (0x33924, 0x33935), (0x63c00, 0x63c36), (0x66dc0, 0x66e07), (0x66ec0, 0x66ef5))):
            continue
        name = symbols.get_symbol(relocation["r_info_sym"]).name
        kind = relocation["r_info_type"]
        require((kind == 2 and name) or (kind == 11 and not name), "Relocation KMS")
        value = targets[name]+relocation["r_addend"] - (TEXT+off if kind == 2 else 0)
        struct.pack_into("<i", text, off, value)
    cpu = Uc(UC_ARCH_X86, UC_MODE_64)
    cpu.mem_map(TEXT, (len(text)+4095) & ~4095)
    cpu.mem_write(TEXT, bytes(text))
    for base in (DATA, STACK, TRANSPORT):
        cpu.mem_map(base, 0x10000)
    cpu.mem_write(TRANSPORT, b"\xc3")
    cpu.mem_write(LOG, b"\xc3")
    return cpu


def verify(path):
    cpu = link(path)
    obj, bitmap = DATA+0x1000, DATA+0x4000
    bit = 1 << ((CHANNEL-1) % 32)
    word = bitmap + 4*((CHANNEL-1)//32)

    def put(addr, v):
        cpu.mem_write(addr, struct.pack("<I", v))

    def get(addr):
        return int.from_bytes(cpu.mem_read(addr, 4), "little")

    def transport(cpu, pc, *_):
        if pc == LOG:
            calls.append("log")
            return
        ptr = cpu.reg_read(x.UC_X86_REG_RDI)
        require(STACK <= ptr <= STACK+0x10000-72 and get(ptr+8) == CLIENT
                and get(ptr+12) == DEVICE, "Paramètres KMS")
        if get(ptr) == 0:
            require(get(ptr+16) == get(obj+0x26c) == CHANNEL and get(word) & bit, "Objet libéré")
            calls.append("free")
            put(ptr+20, free)
            return
        require(get(ptr) == 0x36 and get(ptr+16) == 0x801e01 and get(ptr+32) == 4,
                "Commande VT_SWITCH")
        arg = int.from_bytes(cpu.mem_read(ptr+24, 8), "little")
        require(STACK <= arg <= STACK+0xfffc and not get(obj+0x26c) and not get(word) & bit,
                "La console précède la libération KMS")
        calls.append(get(arg))
        put(ptr+36, vt)

    for addr in (TRANSPORT, LOG):
        cpu.hook_add(UC_HOOK_CODE, transport, begin=addr, end=addr)

    put(DATA, CLIENT)
    put(obj+0xc0, DEVICE)
    cpu.mem_write(obj+0xa0, struct.pack("<Q", bitmap))
    cpu.reg_write(x.UC_X86_REG_R12, obj)
    cpu.reg_write(x.UC_X86_REG_R13, obj)
    stack = STACK+0xf000

    def fragment(start, end):
        cpu.reg_write(x.UC_X86_REG_RSP, stack)
        cpu.emu_start(TEXT+start, TEXT+end, count=1000)
        require(cpu.reg_read(x.UC_X86_REG_RIP) == TEXT+end and cpu.reg_read(x.UC_X86_REG_RSP) == stack,
                "Frontière de la séquence KMS")

    for vt in (0, 0x56):
        calls = []
        fragment(0x33924, 0x338ff if vt else 0x33935)
        require(calls == [1], "Sauvegarde avant allocation")

    total = errors = 0
    for present, suspend, free, vt in product((False, True), (False, True), (0, 0x65, 0xffff), (0, 0x56)):
        calls = []
        cpu.mem_write(obj+0x9a9, bytes([0xf9 | (int(suspend) << 1)]))
        put(obj+0x26c, CHANNEL if present else 0)
        put(word, 0xffffffff)
        fragment(0x33607, 0x33612)
        expected = ["free"] + (["log"] if free else []) + [3 if suspend else 2]
        require(calls == (expected if present else []) and not get(obj+0x26c)
                and get(word) == 0xffffffff ^ (bit if present else 0), f"Sortie KMS {calls}")
        total += 1
        errors += bool(present and free)
    print(f"ORDRE_KMS_580=PASS SAUVEGARDES=2 SORTIES={total} ERREURS_FREE_INJECTEES={errors} "
          "ORDRE=FREE,BITMAP,HANDLE_NUL,VT NORMAL=2 SUSPENSION=3 TRANSPORT_RM=SIMULE")


if __name__ == "__main__":
    verify(Path(os.environ["NV_RS_580_BINARY"]).parents[1]/"nvidia-modeset/nv-modeset-kernel.o_binary")
