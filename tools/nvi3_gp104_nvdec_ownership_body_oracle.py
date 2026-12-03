#!/usr/bin/env python3
"""Execute selected original RM ownership primitives in isolated Unicorn.

Synthetic FIFO and MC bit-list inputs only. No physical register access.
The MC bit-list helpers are fixture services, not qualified here.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from _falcon_acr_oracle_elf import (
    DIGEST, GPU, TEXT, OracleUnicornHarness, load_relocated_rm_object,
)

RECEIPT_SHA = "b472a5dd846f436677c51b4079c2809fd81e1b01f362aef2e1af38be9d3e58bc"
CHIPS = {"gp104": 0x1f, "gp106": 0x20, "gv100": 0x23}
OBJ = GPU + 0x1000
CHIP, RM = GPU + 0x3000, GPU + 0x4000
FIFO, TABLE, OUT = GPU + 0x7000, GPU + 0x8000, GPU + 0x9000
MC, LIST = GPU + 0xa000, GPU + 0xb000
SENTINEL = 0xaabbccdd


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_receipt(path):
    require(path.stat().st_size <= 4 * 1024 * 1024, "receipt bounds")
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == RECEIPT_SHA, "6c.1a receipt identity")
    report = json.loads(raw)
    require(report["source_sha256"] == DIGEST and report["selectors"] == CHIPS
            and len(report["rows"]) == 68 and len(report["functions"]) == 54
            and report["gv100_baseline_mismatches"] == 0
            and report["constructor_callees_stubbed"] is True
            and all(report[key] is False for key in (
                "engine_bodies_executed", "physical_gpu_access", "firmware_executed",
                "hardware_ownership_proven", "firmware_admitted")), "receipt scope")
    return report


def run(reference):
    loaded = load_relocated_rm_object(reference)
    remaining = []
    mc_queries = []

    def fixture(h, emu, name):
        x86 = h.x86
        a, b, c = (emu.reg_read(reg) for reg in (
            x86.UC_X86_REG_RDI, x86.UC_X86_REG_RSI, x86.UC_X86_REG_RDX))
        if name == "_nv017898rm":
            require(b == 0xb3, "bit-list width")
            h.ret(int(not remaining))
        elif name == "_nv017887rm":
            require(b == 0xb3 and c == LIST, "bit-list copy")
            h.ret()
        elif name == "_nv017890rm":
            require(b == 0xb3 and remaining, "bit-list select")
            h.ret(remaining[0])
        elif name == "_nv017885rm":
            require(b == 0xb3 and remaining and c == remaining[0], "bit-list clear")
            remaining.pop(0)
            h.ret()
        elif name == "_nv030608rm":
            require(a == GPU, "FIFO owner fixture")
            mc_queries.append("fifo_owner")
            h.ret(FIFO)
        else:
            return False
        return True

    h = OracleUnicornHarness(loaded, step_limit=20000, custom_handler=fixture)
    for name in ("_nv017898rm", "_nv017887rm", "_nv017890rm", "_nv017885rm",
                 "_nv030608rm"):
        h.hooks[TEXT + h.defined[name]] = name
    # The wrapper may log an error; diagnostics are not functional services.
    h.hooks[TEXT + h.defined["_nv046747rm"]] = "diagnostic_leaf"
    mem = h.uc

    def put(addr, value, width=4):
        mem.mem_write(addr, value.to_bytes(width, "little"))

    def get(addr, width=4):
        return int.from_bytes(mem.mem_read(addr, width), "little")

    data_rows = []
    for instance in (0, 1, 15):
        for fault in range(128):
            for invalid in range(4):
                raw = ((instance << 26) | (fault << 3) | 1
                       | ((invalid & 1) << 30) | (0 if invalid & 2 else 4))
                actual_instance = h.call("_nv027812rm", [GPU, 0, raw])
                require(actual_instance == instance, "instance")
                for name, mask in (("_nv028097rm", 31), ("_nv028098rm", 127)):
                    mem.mem_write(OUT, bytes([0xa5]) * 32)
                    status = h.call(name, [GPU, 0, raw, OUT])
                    expected = bytearray([0xa5] * 32)
                    if not invalid:
                        struct.pack_into("<I", expected, 16, fault & mask)
                    require(status == (0x40 if invalid else 0)
                            and mem.mem_read(OUT, 32) == expected, "DATA decode")
                    data_rows.append([name, raw, actual_instance, status, get(OUT + 16)])

    properties = []
    for chip, selector in CHIPS.items():
        put(CHIP + 0x10, selector, 2)
        put(RM + 0x10, 2, 2)
        for fill in (0, 0xa5):
            for name, offset, width in (
                ("_nv005811rm", 0x422, 2),
                ("_nv005820rm", 0x7ce, 4),
            ):
                mem.mem_write(OBJ, bytes([fill]) * 0x1000)
                h.stores.clear()
                h.call(name, [OBJ, CHIP, RM])
                value = get(OBJ + offset, width)
                stores = [[at - (OBJ - GPU), size, val] for at, size, val in h.stores
                          if at < OBJ - GPU + offset + width
                          and at + size > OBJ - GPU + offset]
                if name == "_nv005811rm":
                    require(value >> 8 == 0, "OBJBSP+423 final value")
                    if chip == "gp104":
                        require([0x422, 2, 0] in stores, "overlapping GP104 store")
                else:
                    require(value & 0xffff == 0x100, "OBJFIFO+7ce value")
                    expected_width = 4 if chip == "gp104" else 2
                    require([0x7ce, expected_width, 0x100] in stores, "FIFO store width")
                    if chip == "gp104":
                        require(value == 0x100, "GP104 full dword")
                properties.append(dict(chip=chip, fill=fill, function=name,
                                       final_value=value, stores=stores))

    # Synthetic engine records; deliberately vary the MC index and reset bit.
    def record(desc, fault, mc, reset):
        words = [0] * 21
        for index, value in ((0, desc), (4, fault), (6, reset), (8, mc), (12, 1)):
            words[index] = value
        return struct.pack("<21I", *words) + bytes(16)

    put(FIFO + 0x340, 3)
    put(FIFO + 0x348, TABLE, 8)
    put(FIFO + 0x170, TEXT + h.defined["_nv040327rm"], 8)
    require(h.call("_nv040327rm", [GPU, FIFO]) == 2, "Pascal slot 170")
    fifo_rows, mc_rows = [], []
    for reset in (0, 7, 31):
        mem.mem_write(TABLE, record(0xd334df00, 0x10, 1, 3)
                      + record(0x8f99e100, 0x11, 0x41, reset)
                      + record(0x793ceb00, 0x12, 0x15, 5))
        for name in ("_nv040255rm", "_nv040256rm"):
            for ty, value, col, status, expected in (
                (0, 0x8f99e100, 8, 0, 0x41),
                (8, 0x41, 6, 0, reset),
                (0, 0xdeadbeef, 8, 0x57, SENTINEL),
                (4, 0x11, 0, 0, 0x8f99e100 if name == "_nv040255rm" else 0xd334df00),
            ):
                put(OUT, SENTINEL)
                actual = h.call(name, [GPU, FIFO, ty, value, col, OUT])
                require((actual, get(OUT)) == (status, expected), "FIFO translation")
                fifo_rows.append([name, ty, value, col, actual, get(OUT)])
            put(FIFO + 0x1b8, TEXT + h.defined[name], 8)
            mc_name = "_nv043618rm" if name == "_nv040255rm" else "_nv043619rm"
            for index in (0x41, 0x15):
                for enable in (0, 1):
                    for initial in (0, 0xffffffff, 0xa55aa55a):
                        remaining[:] = [index]
                        mc_queries.clear()
                        put(OUT, initial)
                        # R9 is non-null, but the selected bodies do not use its value.
                        actual = h.call(mc_name, [GPU, MC, LIST, enable, OUT, OUT + 8])
                        dynamic = index == 0x41 or name == "_nv040256rm"
                        mask = (1 << (reset if index == 0x41 else 5)) if dynamic else 0
                        expected = initial | mask if enable else initial & ~mask
                        require(actual == 0 and get(OUT) == expected and not remaining
                                and len(mc_queries) == int(dynamic), "MC projection")
                        mc_rows.append([mc_name, index, enable, initial, reset,
                                        get(OUT), len(mc_queries)])

    config = []
    for fill in (0, 0xa5):
        mem.mem_write(OUT, bytes([fill]) * 32)
        h.call("_nv046934rm", [GPU, OBJ, OUT])
        expected = bytearray([fill] * 32)
        expected[0] = 1
        struct.pack_into("<I", expected, 4, 0x84000)
        struct.pack_into("<I", expected, 12, 0x84600)
        require(mem.mem_read(OUT, 32) == expected, "NVDEC config")
        config.append(list(expected))

    lsfm = []
    for mask in (0, 1, 1 << 4, 1 << 31, 0xffffffff):
        put(OBJ + 0x198, mask)
        for identifier in (0, 4, 31, 32, 36, 63, 255):
            # AL is the boolean return; higher RAX bytes are not defined.
            actual = h.call("_nv043190rm", [GPU, OBJ, identifier]) & 255
            require(actual == int(bool(mask & (1 << (identifier & 31)))), "LSFM query")
            lsfm.append([mask, identifier, actual])
    return dict(data=data_rows, properties=properties, fifo=fifo_rows, mc=mc_rows,
                config=config, lsfm=lsfm)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rm-object", type=Path, required=True)
    parser.add_argument("--ownership", type=Path, required=True)
    parser.add_argument("--json-out", type=Path, required=True)
    args = parser.parse_args()
    require(not args.json_out.exists() and args.json_out.resolve() not in
            (args.rm_object.resolve(), args.ownership.resolve()), "unsafe output")
    require(args.rm_object.stat().st_size <= 256 * 1024 * 1024, "RM bounds")
    read_receipt(args.ownership)
    vectors = run(args.rm_object)
    read_receipt(args.ownership)
    counts = {key: len(rows) for key, rows in vectors.items()}
    report = dict(source_sha256=DIGEST, ownership_sha256=RECEIPT_SHA,
                  counts=counts, vectors=vectors,
                  original_selected_bodies_executed=True,
                  synthetic_fifo=True, synthetic_mc_bitlist=True,
                  physical_gpu_access=False, firmware_executed=False,
                  hardware_ownership_proven=False, firmware_admitted=False,
                  full_mc_policy_qualified=False, native_rust_parity=False)
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    with args.json_out.open("x") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print("NVDRIVER_NVI3_0B3C4B6C1B_BODY_ORACLE=PASS "
          + " ".join(f"{key}={value}" for key, value in counts.items())
          + " hardware_ownership_proven=false firmware_admitted=false")
    print(f"REPORT={args.json_out}")


if __name__ == "__main__":
    main()
