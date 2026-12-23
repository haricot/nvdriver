#!/usr/bin/env python3
"""GP104 original ACR CPU preparation, modes 1 and 6.

No physical GPU, signature authentication, payload export or admission.
The default path stops before the final HAL call. Missing services refuse.
"""
import argparse
import json
from pathlib import Path
import struct
import sys

from nvi3_gp104_firmware_provenance import (
    ACR_ROOT, DIGEST, Image, MAX_OBJECT, Refusal, bundle, inventory, require, sha,
)
import nvi3_gp104_acr_selector_oracle as selector

PARENT = "_nv016905rm"
PARENT_OFFSET = 0xa3cd60
FINAL_CALL = 0xa3d1bd
FINAL_SYMBOL = "_nv016950rm"
FINAL_RETURN = FINAL_CALL + 5
PMU_SETTER = "_nv006035rm"
PMU_SLOT = 0x3d8
PMU_GETTER = "_nv052308rm"
PMU_GETTER_OFFSET = 0xa1b9e0
PMU_GETTER_HASH = "a980ea387d1b96913e1e2642a631f52e201a28528a3848ea137690ad714e4935"
PMU_READ = "_nv053907rm"
PMU_READ_OFFSET = 0x5dee90
PMU_READ_RETURN = 0xa1ba00
PMU_PARENT_RETURN = 0xa3cdd3
PMU_REGISTER = 0x10ac08
PMU_BIT = 20
LOOKUPS = (0x26, 0x1a, 0x23, 0x18, 0x3d, 0x39, 0x3b, 0x3a, 0x2e, 0x3c)
DEBUG_LOOKUPS = (0x24, 0x19) + LOOKUPS[2:]
PMU_VECTORS = (0, 0xffffffff, 0x55555555, 0xaaaaaaaa) + tuple(
    1 << bit for bit in range(32))
OUTPUTS = {0x23: 0x08, 0x18: 0x30, 0x3d: 0x38,
           0x39: 0x40, 0x3b: 0x48, 0x3a: 0x50}
UNLOAD_BUNDLES = (
    (0x2d0, "_nv016852rm", 0x11413c0, (0x23, 0x18)),
    (0x2e0, "_nv016843rm", 0x11410e8, (0x3d, 0x39, 0x3b, 0x3a)),
)
MAX_ALLOC = 4 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
MAX_CALLS = 4096
CONTEXT_CALLERS = {"_nv017872rm", "_nv017874rm", "_nv017881rm",
                   "_nv017871rm", "_nv017875rm", "_nv017879rm"}
# These are original CPU allocation/free boundaries from the prior unpack
# oracle. Only reached from the parent/decoder graph during a single run.
DECODER_CALLERS = CONTEXT_CALLERS | {
    "_nv012101rm", "_nv059713rm", "_nv059715rm", "_nv059716rm",
}
# Same-object historical original-unpack report: these original helper
# functions were entered during DEFLATE execution. Presence in that graph
# is not proof of each individual allocator call site; permit CPU allocation
# and free only while the original decoder is active on a known descriptor.
DEFLATE_HELPERS = frozenset({
    "_nv026764rm", "_nv028371rm", "_nv028851rm",
    "_nv035890rm", "_nv035891rm", "_nv052695rm", "_nv052705rm",
    "_nv059714rm",
})
DECODE_SYMBOL = "_nv017881rm"
DECODE_ENTRY_LABEL = 0x06179440
DECODE_RETURN_LABELS = {
    0x06bab6e2: "_nv012101rm",
    0x0617966b: "_nv017879rm",
}


def allocation_allowed(name, active):
    return name in DECODER_CALLERS or (active and name in DEFLATE_HELPERS)


def check_sequence(observed, expected):
    require(tuple(observed) == tuple(expected), "parent lookup sequence mismatch")


def contains(base, size, address, length):
    return length >= 0 and base <= address and address + length <= base + size


def validate_outputs(emu, output, records, live):
    by_tag = {int(r["tag"], 16): r for r in records}
    require(set(by_tag) == set(OUTPUTS), "unexpected descriptor set")
    result = []
    pointers = set()
    for tag, off in OUTPUTS.items():
        rec = by_tag[tag]
        ptr = emu.q(output + off)
        size = rec["decoded_size"]
        expected_alloc = (size + 255) & ~255 if tag == 0x23 else size
        require(ptr not in pointers and live.get(ptr) == expected_alloc,
                f"unexpected output allocation tag={tag:#x}")
        pointers.add(ptr)
        require(rec["produced"] == size, "partial decoded inventory not accepted")
        require(sha(emu.read(ptr, size)) == rec["decoded_prefix_sha256"],
                f"decoded output mismatch tag={tag:#x}")
        result.append({"tag": hex(tag), "output_offset": hex(off),
                       "decoded_size": size, "allocation_size": expected_alloc,
                       "decoded_sha256": rec["decoded_prefix_sha256"]})
    require(emu.d(output) == ((by_tag[0x23]["decoded_size"] + 255) & ~255),
            "primary size field mismatch")
    require(emu.d(output + 0x58) == by_tag[0x39]["decoded_size"],
            "auxiliary size field mismatch")
    require(emu.d(output + 0x5c) == 1, "absent 0x2e default mismatch")
    require(emu.read(output + 0x60, 12) == bytes(12),
            "absent 0x3c default mismatch")
    require(set(live) == pointers, "unexpected live decoder allocations")
    return result


def final_write_allowed(stack, gpu, acr, ptr, size):
    return any(contains(base, length, ptr, size) for base, length in (
        (stack, 0x100000), (gpu, 0x8000), (acr, 0x2000)))


def pmu_bit(word):
    require(type(word) is int and 0 <= word <= 0xffffffff, "invalid synthetic read word")
    return (word >> PMU_BIT) & 1


def pmu_read_contract(args, gpu):
    return tuple(args[:5]) == (gpu+0x4120, 0, 0, PMU_REGISTER, 0)


def unload_inventory(image, selector_report, emu, acr):
    gp104 = next(row for row in selector_report["pascal_selectors"] if row["chip"] == "gp104")
    methods = {row["slot"]: row for row in gp104["methods"]}
    require(all(emu.b(acr + off) == 0 for off in (0x378, 0x379, 0x383, 0x384)),
            "unexpected mode6 flags")
    records = []
    for slot, method, label, tags in UNLOAD_BUNDLES:
        binding = methods[hex(slot)]
        require(binding["method"] == method and binding.get("bundle_label") == hex(label)
                and emu.q(acr + slot) == emu.by_name[method], "unexpected mode6 getter")
        entries = bundle(image, label)
        require(len(entries) == len(tags) and {int(row["tag"], 16) for row in entries} == set(tags),
                "unexpected mode6 bundle contents")
        records.extend(entries)
    require(len({row["descriptor"] for row in records}) == len(OUTPUTS),
            "aliased mode6 descriptors")
    return records


def run(source, candidate, selector_report, *, complete=False, pmu_word=None,
        test_vectors=False, mode=1, cycle=False, resident=False):
    require(type(mode) is int and (mode == 1 or (mode == 6 and pmu_word is not None)),
            "invalid parent mode or PMU")
    require(pmu_word is None or complete, "PMU requires complete parent path")
    require(not test_vectors or pmu_word is not None, "vectors require PMU")
    expected_lookups = DEBUG_LOOKUPS if pmu_word is not None and pmu_bit(pmu_word) else LOOKUPS
    import rmapi_binary_emulator as up
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RBX,
        UC_X86_REG_RBP, UC_X86_REG_RSP, UC_X86_REG_RIP, UC_X86_REG_RFLAGS,
        UC_X86_REG_R12, UC_X86_REG_R10, UC_X86_REG_R11,
        UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15)

    require(sha(source) == DIGEST == up.DIGEST, "wrong object digest")
    actual = inventory(source, "gp104")
    selector.validate_report(actual, candidate)
    # Re-execute A.2A, rather than trusting an editable prior JSON report.
    require(selector.run(source, candidate) == selector_report,
            "selector report differs from fresh exact-object execution")
    require(selector_report["gp104_mode1_default_getter_matches_candidate"],
            "GP104 selector unresolved")
    image = Image(source)
    old = up.ORIGINAL
    try:
        up.ORIGINAL = selector.FrozenObject(source)
        emu = up.Emulator()
    finally:
        up.ORIGINAL = old
    text = up.BASES[".text"]

    def address(label):
        value = selector.translate(image, up.BASES, label, True)
        require(value is not None, "invalid data label")
        return value

    def invoke(name, *args, boundary=False, until=up.STOP):
        for reg in (*up.ARGS, UC_X86_REG_RAX, UC_X86_REG_RBX,
                    UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12,
                    UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15):
            emu.cpu.reg_write(reg, 0)
        for reg, value in zip(up.ARGS, args):
            emu.cpu.reg_write(reg, value)
        emu.cpu.reg_write(UC_X86_REG_RFLAGS, 2)
        emu.write(up.STACK, bytes(0x100000))
        emu.cpu.reg_write(UC_X86_REG_RBP, up.STACK + 0x80000)
        rsp = up.STACK + 0xefff8
        emu.cpu.reg_write(UC_X86_REG_RSP, rsp)
        emu.wq(rsp, up.STOP)
        try:
            emu.cpu.emu_start(emu.by_name[name], until,
                              timeout=30_000_000, count=80_000_000)
        except Exception as exc:
            rip = emu.cpu.reg_read(UC_X86_REG_RIP)
            raise Refusal(f"{exc} at {rip:#x} {emu.function_at(rip)} "
                          f"lookups={observed} recent={emu.calls[-12:]}") from exc
        require(emu.cpu.reg_read(UC_X86_REG_RIP) ==
                (text + FINAL_CALL if boundary else until),
                "unexpected stop or execution budget exhausted")

    observed, pending = [], {}
    emu.trace_calls()
    gpu = emu.allocate(0x8000)
    acr = emu.allocate(0x2000)
    hal = emu.allocate(0x100)
    output = acr + 0x3c0 if mode == 6 else emu.allocate(0x70)
    emu.write(hal + 0x10, struct.pack("<H", selector.CHIPS["gp104"]))
    emu.write(hal + 0x30, struct.pack("<H", 2))
    invoke("_nv005947rm", acr, hal)
    invoke("_nv005809rm", acr, hal, hal + 0x20)
    require(emu.q(acr + 0x1f0) == emu.by_name["_nv016888rm"]
            and emu.b(acr + 0x383) == emu.b(acr + 0x384) == 0,
            "unexpected mode1 HAL")
    pmu = None
    if pmu_word is not None:
        if cycle or resident:
            owner = emu.allocate(0x2008)
            invoke("_nv005744rm", owner, hal, hal + 0x20)
            pmu = owner + 8
        else:
            pmu = emu.allocate(0x2000)
        invoke(PMU_SETTER, pmu, hal)
        getter = emu.q(pmu+PMU_SLOT)
        require(getter == emu.by_name[PMU_GETTER] == text+PMU_GETTER_OFFSET
                and emu.entry_names.get(getter) == PMU_GETTER
                and sha(emu.read(getter, 43)) == PMU_GETTER_HASH,
                "GP104 PMU getter identity mismatch")
        require(emu.by_name[PMU_READ] == text+PMU_READ_OFFSET,
                "PMU read boundary identity mismatch")
        emu.wq(gpu+0x2120, pmu)
    require(emu.by_name[PARENT] == text + PARENT_OFFSET
            and emu.by_name[selector.LOOKUP_SYMBOL] == text + 0x9da0
            and emu.by_name[selector.CONTEXT_SYMBOL] == text + 0x73b40,
            "original symbol mismatch")
    if mode == 6:
        records = unload_inventory(image, selector_report, emu, acr)
        primary, auxiliary = (address(label) for _, _, label, _ in UNLOAD_BUNDLES)
        roots = [primary] * 4 + [auxiliary] * 6
    else:
        records = actual["records"]
        roots = [address(ACR_ROOT)] * len(expected_lookups)
    descriptors = {int(r["tag"], 16): address(int(r["descriptor"], 16))
                   for r in records}
    live, events, boundary_record = {}, [], {}
    final_state = {"active": False, "entered": False, "returned": False}
    final_writes = []
    final_before = {}
    pmu_scope = {"word": None, "reads": 0, "entries": 0, "parent_result": None,
                 "kind": None}
    vector_results = []
    decode_active, decoded_tags = {}, []
    decode_entry = text + DECODE_ENTRY_LABEL - selector.TEXT_LABEL
    decode_returns = {text + label - selector.TEXT_LABEL: name
                      for label, name in DECODE_RETURN_LABELS.items()}
    require(emu.by_name[DECODE_SYMBOL] == decode_entry,
            "original decoder entry mismatch")
    record_by_tag = {int(r["tag"], 16): r for r in records}
    tag_by_descriptor = {ptr: tag for tag, ptr in descriptors.items()}
    total = 0

    def caller():
        pc = emu.q(emu.cpu.reg_read(UC_X86_REG_RSP))
        return pc, emu.function_at(pc - 1)

    def direct_call(pc, target):
        op = emu.read(pc - 5, 5)
        return op[0] == 0xe8 and pc + struct.unpack("<i", op[1:])[0] == target

    def event(kind, name):
        require(not final_state["active"], "unexpected synthetic service in final HAL")
        require(len(events) < MAX_CALLS, "service event budget exhausted")
        events.append({"kind": kind, "caller": name})

    def context(_args):
        pc, name = caller()
        require(name in CONTEXT_CALLERS
                and direct_call(pc, emu.by_name[selector.CONTEXT_SYMBOL]),
                "unexpected context caller")
        if name == selector.LOOKUP_SYMBOL:
            require(pc == text + 0x9db5 and len(pending) == 1
                    and emu.cpu.reg_read(UC_X86_REG_R12) == roots[len(observed)]
                    and emu.cpu.reg_read(UC_X86_REG_RBX) & 0xffffffff ==
                    next(iter(pending.values())),
                    "lookup context does not match pending original call")
        event("synthetic_process_context", name)
        return 0

    def allocate(args):
        nonlocal total
        pc, name = caller()
        size = args[0]
        require(allocation_allowed(name, bool(decode_active)),
                f"unexpected allocation caller {name} return={pc:#x} "
                f"size={size:#x} decoder_active={bool(decode_active)}")
        require(0 < size <= MAX_ALLOC and total + size <= MAX_TOTAL,
                "CPU allocation budget exceeded")
        ptr = emu.allocate(size)
        require(ptr not in live, "duplicate allocation")
        live[ptr] = size
        total += size
        event("cpu_allocate", name)
        return ptr

    def free(args):
        pc, name = caller()
        ptr = args[0]
        require(allocation_allowed(name, bool(decode_active)),
                f"unexpected free caller {name} return={pc:#x} "
                f"pointer={ptr:#x} decoder_active={bool(decode_active)}")
        require(ptr in live or ptr == 0, "unknown or duplicate free")
        if ptr:
            del live[ptr]
        event("cpu_free", name)
        return 0

    def writable(ptr, size):
        return contains(up.STACK, 0x100000, ptr, size) or any(
            contains(base, n, ptr, size) for base, n in live.items())

    def readable(ptr, size):
        return writable(ptr, size) or any(
            contains(up.BASES[name], len(raw), ptr, size)
            for name, label in selector.LABEL_BASES.items()
            for b, raw in image.regions.values() if b == label)

    def copy(args):
        dst, src, size = args[:3]
        require(size <= MAX_ALLOC and writable(dst, size) and readable(src, size),
                "CPU copy outside modeled memory")
        emu.write(dst, emu.read(src, size))
        event("cpu_copy", caller()[1])
        return dst

    def memset(args):
        dst, value, size = args[:3]
        require(size <= MAX_ALLOC and writable(dst, size),
                "CPU memset outside modeled memory")
        emu.write(dst, bytes([value & 255]) * size)
        event("cpu_set", caller()[1])
        return dst

    def pmu_getter_entry(cpu, _pc, _size, _user):
        require(pmu_scope["word"] is not None and pmu_scope["entries"] == 0,
                "unexpected or repeated PMU getter")
        ret, _name = caller()
        args = [cpu.reg_read(reg) for reg in up.ARGS]
        require(args[0] == gpu, "unexpected PMU getter GPU object")
        if pmu_scope["kind"] == "vector":
            require(ret == up.STOP, "unexpected vector caller")
        else:
            require(ret == text+PMU_PARENT_RETURN and args[1] == pmu
                    and not observed, "unexpected parent PMU getter caller")
        pmu_scope["entries"] += 1

    def pmu_read_fixture(args):
        pc, name = caller()
        require(pmu_scope["word"] is not None and pmu_scope["entries"] == 1
                and pmu_scope["reads"] == 0 and not final_state["active"],
                "unexpected or repeated PMU read")
        require(pc == text+PMU_READ_RETURN and name == PMU_GETTER
                and direct_call(pc, emu.by_name[PMU_READ]),
                "unexpected PMU read call site")
        require(pmu_read_contract(args, gpu), "unexpected PMU read ABI")
        pmu_scope["reads"] += 1
        return pmu_scope["word"]

    def arm_pmu(word, kind):
        require(pmu_scope["word"] is None, "PMU fixture already armed")
        pmu_bit(word)
        pmu_scope.update({"word": word, "reads": 0, "entries": 0,
                          "kind": kind, "parent_result": None})

    def finish_pmu(value):
        require(pmu_scope["reads"] == pmu_scope["entries"] == 1
                and value == pmu_bit(pmu_scope["word"]),
                "original PMU getter result/coverage mismatch")
        pmu_scope["word"] = None

    def fallback_log(_args):
        pc, name = caller()
        require(name == PARENT and pc == text + 0xa3d66f
                and observed == list(expected_lookups[:2]) and not pending,
                "unexpected fallback diagnostic")
        event("fallback_diagnostic", name)
        return 0

    def decode_begin(cpu, pc, _size, _user):
        ret, name = caller()
        desc, dst, size = [cpu.reg_read(reg) for reg in up.ARGS[:3]]
        tag = tag_by_descriptor.get(desc)
        require(not decode_active and ret in decode_returns
                and decode_returns[ret] == name and direct_call(ret, pc),
                "unexpected original decoder caller")
        require(tag in OUTPUTS and tag in observed and tag not in decoded_tags,
                "unexpected original decoder descriptor")
        declared = record_by_tag[tag]["decoded_size"]
        expected = (declared + 255) & ~255 if tag == 0x23 else declared
        require(size == expected and live.get(dst) == expected,
                "unexpected original decoder destination")
        decode_active.update({"return_pc": ret, "tag": tag, "dst": dst})
        event("original_decode_begin", name)

    def decode_end(cpu, pc, _size, _user):
        require(decode_active.get("return_pc") == pc,
                "unmatched original decoder return")
        require(cpu.reg_read(UC_X86_REG_RAX) & 0xffffffff == 0,
                "original decoder returned failure")
        tag = decode_active["tag"]
        rec = record_by_tag[tag]
        require(rec["produced"] == rec["decoded_size"]
                and sha(emu.read(decode_active["dst"], rec["decoded_size"])) ==
                rec["decoded_prefix_sha256"],
                f"original decoder hash mismatch tag={tag:#x}")
        decoded_tags.append(tag)
        decode_active.clear()
        event("original_decode_end", decode_returns[pc])

    def lookup_entry(cpu, pc, _size, _user):
        ret, name = caller()
        args = [cpu.reg_read(reg) for reg in up.ARGS]
        require(name == PARENT and direct_call(ret, pc) and not pending,
                "lookup not called directly by parent")
        tag = args[1] & 0xffffffff
        require(len(observed) < len(expected_lookups) and args[0] == roots[len(observed)]
                and tag == expected_lookups[len(observed)], "unexpected parent lookup")
        pending[ret] = tag

    def parent_trace(cpu, pc, _size, _user):
        if pmu_word is not None and pc == text+PMU_PARENT_RETURN:
            require(pmu_scope["kind"] == "parent", "unexpected PMU parent return")
            value = cpu.reg_read(UC_X86_REG_RAX) & 0xffffffff
            finish_pmu(value)
            pmu_scope["parent_result"] = value
        if pc in pending:
            tag = pending.pop(pc)
            require(cpu.reg_read(UC_X86_REG_RAX) == descriptors.get(tag, 0),
                    f"parent lookup result mismatch {tag:#x}")
            observed.append(tag)
        if pc == text + FINAL_CALL:
            check_sequence(observed, expected_lookups)
            if pmu_word is not None:
                require(pmu_scope["word"] is None
                        and pmu_scope["parent_result"] == pmu_bit(pmu_word),
                        "parent PMU result not observed")
            require(not pending, "lookup still pending")
            target = cpu.reg_read(UC_X86_REG_RAX)
            require(target == emu.q(acr + 0x1c8) and target in emu.entry_names,
                    "unexpected final HAL target")
            require([cpu.reg_read(r) for r in up.ARGS[:3]] == [gpu, acr, mode],
                    "unexpected final HAL ABI")
            boundary_record.update({"slot": "0x1c8", "symbol": emu.entry_names[target],
                                    "executed": False, "parent_returned": False})
            if not complete:
                cpu.emu_stop()
                return
            require(target == emu.by_name[FINAL_SYMBOL]
                    and not final_state["active"] and not final_state["entered"],
                    "unexpected final HAL identity or repeated call")
            require(not decode_active and tuple(decoded_tags) == tuple(OUTPUTS),
                    "decoder not closed before final HAL")
            validate_outputs(emu, output, records, live)
            final_before.update({"gpu": emu.read(gpu, 0x8000),
                                 "acr": emu.read(acr, 0x2000),
                                 "output": emu.read(output, 0x70)})
            final_state["active"] = True
        if complete and pc == text + FINAL_RETURN:
            require(final_state["active"] and final_state["entered"]
                    and not final_state["returned"], "unmatched final HAL return")
            final_state["active"] = False
            final_state["returned"] = True
            boundary_record["executed"] = True
            boundary_record["method_rax"] = hex(cpu.reg_read(UC_X86_REG_RAX))

    def final_entry(cpu, pc, _size, _user):
        require(final_state["active"] and not final_state["entered"],
                "unexpected final method entry")
        require(emu.q(cpu.reg_read(UC_X86_REG_RSP)) == text + FINAL_RETURN,
                "unexpected final method caller")
        final_state["entered"] = True

    def final_write(cpu, _access, ptr, size, _value, _user):
        if not final_state["active"]:
            return
        require(final_write_allowed(up.STACK, gpu, acr, ptr, size),
                f"final HAL write outside private objects: {ptr:#x}+{size:#x}")
        for name, base, length in (("gpu", gpu, 0x8000), ("acr", acr, 0x2000)):
            if contains(base, length, ptr, size):
                require(len(final_writes) < MAX_CALLS, "final HAL write budget")
                final_writes.append({"object": name, "offset": hex(ptr-base),
                                     "size": size})

    hooks = [
        emu.install(selector.CONTEXT_SYMBOL, context),
        emu.install("_nv052687rm", allocate),
        emu.install("_nv052701rm", free),
        emu.install("os_mem_copy", copy),
        emu.install("os_mem_set", memset),
        emu.install("_nv047868rm", fallback_log),
        emu.cpu.hook_add(UC_HOOK_CODE, decode_begin,
                         begin=decode_entry, end=decode_entry),
        *[emu.cpu.hook_add(UC_HOOK_CODE, decode_end, begin=pc, end=pc)
          for pc in decode_returns],
        emu.cpu.hook_add(UC_HOOK_CODE, lookup_entry,
                         begin=text+0x9da0, end=text+0x9da0),
        emu.cpu.hook_add(UC_HOOK_CODE, parent_trace,
                         begin=text+PARENT_OFFSET, end=text+0xa3dec5),
    ]
    if complete:
        hooks.extend([
            emu.cpu.hook_add(UC_HOOK_CODE, final_entry,
                             begin=emu.by_name[FINAL_SYMBOL], end=emu.by_name[FINAL_SYMBOL]),
            emu.cpu.hook_add(UC_HOOK_MEM_WRITE, final_write),
        ])
    if pmu_word is not None:
        hooks.extend([
            emu.cpu.hook_add(UC_HOOK_CODE, pmu_getter_entry,
                             begin=text+PMU_GETTER_OFFSET, end=text+PMU_GETTER_OFFSET),
            emu.install(PMU_READ, pmu_read_fixture),
        ])
    try:
        if pmu_word is not None:
            if test_vectors:
                for word in PMU_VECTORS:
                    arm_pmu(word, "vector")
                    invoke(PMU_GETTER, gpu, pmu)
                    value = emu.cpu.reg_read(UC_X86_REG_RAX) & 0xffffffff
                    finish_pmu(value)
                    vector_results.append({"input": hex(word), "result": value})
            arm_pmu(pmu_word, "parent")
        invoke(PARENT, gpu, acr, mode, output, boundary=not complete)
        require(boundary_record, "final HAL boundary not observed")
        require(not decode_active and tuple(decoded_tags) == tuple(OUTPUTS),
                "original decoder coverage mismatch")
        outputs = validate_outputs(emu, output, records, live)
        require(sum(e["kind"] == "fallback_diagnostic" for e in events) == 1,
                "missing fallback diagnostic")
        if complete:
            require(final_state["returned"] and not final_state["active"],
                    "final HAL did not return")
            status = emu.cpu.reg_read(UC_X86_REG_RAX) & 0xffffffff
            require(status == 0, f"original parent returned {status:#x}")
            require(emu.read(output, 0x70) == final_before["output"],
                    "final HAL changed prepared output")
            boundary_record.update({
                "parent_returned": True, "parent_status": status,
                "object_writes": final_writes,
                "gpu_changed": emu.read(gpu, 0x8000) != final_before["gpu"],
                "acr_changed": emu.read(acr, 0x2000) != final_before["acr"],
                "output_unchanged": True, "synthetic_final_services": 0,
            })
    finally:
        for hook in hooks:
            emu.cpu.hook_del(hook)
    report = {"source_sha256": DIGEST, "requested_chip": "gp104", "mode": mode,
            "rm_hal": 2, "pmu_present": pmu_word is not None, "synthetic_context": True,
            "process_context_validated": False, "original_parent": PARENT,
            "lookup_sequence": [hex(tag) for tag in observed],
            "original_decoder_tags": [hex(tag) for tag in decoded_tags],
            "outputs": outputs, "final_hal_boundary": boundary_record,
            "services": events, "cpu_allocation_total": total,
            "scope": "original mode1 CPU preparation to unexecuted final HAL call; null-PMU fixture",
            "role_closure": False, "chip_selection_proven": False,
            "firmware_admitted": False, "hardware_authenticated": False,
            "physical_gpu_access": False, "payload_exported": False}
    if pmu_word is not None:
        report.update({
            "scope": f"original mode{mode} parent return with synthetic CPU-only PMU read",
            "pmu_read_fixture": {"synthetic": True, "register": hex(PMU_REGISTER),
                                 "input": hex(pmu_word), "getter": PMU_GETTER,
                                 "original_getter_result": pmu_scope["parent_result"],
                                 "read_calls": pmu_scope["reads"]},
            "pmu_getter_vectors": vector_results,
            "pmu_policy_validated": False,
        })
    if mode == 6:
        from nvi3_gp104_acr_unload_oracle import probe_unload
        def decode_resident(ptr, expected):
            size = len(expected)
            require(0 < size <= MAX_ALLOC and emu.d(ptr) == size and not decode_active,
                    "invalid resident descriptor")
            dst = emu.allocate(size + 64, fill=0xa5)
            live[dst] = size
            before = dict(live)
            decode_active["dst"] = dst
            temporary = [emu.install(symbol, callback) for symbol, callback in (
                (selector.CONTEXT_SYMBOL, context), ("_nv052687rm", allocate),
                ("_nv052701rm", free), ("os_mem_copy", copy), ("os_mem_set", memset))]
            try:
                invoke(DECODE_SYMBOL, ptr, dst, size)
                require(emu.cpu.reg_read(UC_X86_REG_RAX) & 0xffffffff == 0
                        and emu.read(dst, size) == expected
                        and emu.read(dst + size, 64) == bytes([0xa5]) * 64
                        and live == before, "resident decode mismatch or leaked allocation")
            finally:
                for hook in temporary:
                    emu.cpu.hook_del(hook)
                decode_active.clear()
                del live[dst]
            return dst

        report["unload"] = probe_unload(emu, invoke, gpu, acr, pmu, pmu_word, hal, image,
                                        cycle=cycle, resident_decoder=decode_resident if resident else None)
        validate_outputs(emu, output, records, live)
    if complete and pmu_word is None:
        # Run the original PMU setter independently for each chip. No
        # register/fuse read and no assumption that Pascal uses GV100 getter.
        bindings = []
        for chip, chip_hal in selector.CHIPS.items():
            emu.reset()
            pmu = emu.allocate(0x2000)
            sel = emu.allocate(0x100)
            emu.write(sel+0x10, struct.pack("<H", chip_hal))
            emu.write(sel+0x30, struct.pack("<H", 2))
            invoke(PMU_SETTER, pmu, sel)
            target = emu.q(pmu+PMU_SLOT)
            require(target in emu.entry_names, f"PMU slot unresolved for {chip}")
            name = emu.entry_names[target]
            size = next((n for a,n,s in emu.functions if a == target and s == name), 0)
            require(0 < size <= 0x10000, "invalid PMU getter symbol size")
            bindings.append({"chip": chip, "chip_hal": chip_hal, "rm_hal": 2,
                             "slot": hex(PMU_SLOT), "symbol": name,
                             "text_offset": hex(target-text),
                             "symbol_size": size,
                             "relocated_code_sha256": sha(emu.read(target, size)),
                             "getter_executed": False})
        require(next(r for r in bindings if r["chip"] == "gv100")["symbol"] ==
                "_nv052308rm", "GV100 PMU control mismatch")
        report.update({"scope": "original mode1 parent return with null-PMU fixture; independent original PMU setter bindings",
                       "pmu_bindings": bindings, "pmu_policy_validated": False})
    return report


def self_test():
    assert contains(0x1000, 16, 0x1000, 16)
    assert not contains(0x1000, 16, 0x1000, 17)
    assert not contains(0x1000, 16, 0xfff, 1)
    assert not contains(0x1000, 16, 0x1000, -1)
    check_sequence(LOOKUPS, LOOKUPS)
    for wrong in (LOOKUPS[:-1], LOOKUPS[::-1], (*LOOKUPS, 0x23)):
        try:
            check_sequence(wrong, LOOKUPS)
        except Refusal:
            pass
        else:
            raise AssertionError("incorrect sequence accepted")
    assert set(OUTPUTS) == selector.EXPECTED_TAGS
    assert not (DEFLATE_HELPERS & DECODER_CALLERS)
    for name in DEFLATE_HELPERS:
        assert allocation_allowed(name, True)
        assert not allocation_allowed(name, False)
    assert not allocation_allowed("_nv016905rm", True)
    assert not allocation_allowed("_nv016905rm", False)
    assert allocation_allowed("_nv012101rm", False)
    print("NVDRIVER_NVI3_0A2B1_SELF_TEST=PASS sequence_negative_cases=3 "
          "helper_negative_cases=10")
    assert final_write_allowed(0x100000, 0x400000, 0x500000, 0x400000, 8)
    assert final_write_allowed(0x100000, 0x400000, 0x500000, 0x500000, 8)
    assert not final_write_allowed(0x100000, 0x400000, 0x500000, 0x600000, 8)
    assert not final_write_allowed(0x100000, 0x400000, 0x500000, 0x407fff, 2)
    assert not final_write_allowed(0x100000, 0x400000, 0x500000, 0x4fffff, 2)
    print("NVDRIVER_NVI3_0A2B2A_SELF_TEST=PASS final_write_negative_cases=3")
    assert len(set(PMU_VECTORS)) == 36
    assert sum(pmu_bit(word) for word in PMU_VECTORS) == 3
    assert DEBUG_LOOKUPS[2:] == LOOKUPS[2:]
    good = [0x40000000+0x4120, 0, 0, PMU_REGISTER, 0, 0]
    assert pmu_read_contract(good, 0x40000000)
    for i in range(5):
        wrong = good.copy()
        wrong[i] ^= 1
        assert not pmu_read_contract(wrong, 0x40000000)
    for word in (-1, 1 << 32, True):
        try:
            pmu_bit(word)
        except Refusal:
            pass
        else:
            raise AssertionError("invalid PMU input accepted")
    print("NVDRIVER_NVI3_0A2B2B_SELF_TEST=PASS pmu_negative_cases=8 vectors=36")
    for mode, complete, word in ((True, True, 0), (2, True, 0), (6, True, None), (6, False, 0)):
        try:
            run(None, None, None, mode=mode, complete=complete, pmu_word=word)
        except Refusal:
            pass
        else:
            raise AssertionError("invalid mode or incomplete PMU path accepted")
    print("NVDRIVER_GP104_PMU_UNLOAD_SELF_TEST=PASS negative_cases=4")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--reconcile-final", action="store_true")
    modes.add_argument("--reconcile-pmu", action="store_true")
    modes.add_argument("--pmu-unload", action="store_true",
                       help="trace mode 6 with synthetic PMU inputs on GP104")
    modes.add_argument("--pmu-cycle", action="store_true",
                       help="trace GP104 mode 6 through reset and CPU-side launch with synthetic registers")
    modes.add_argument("--pmu-resident", action="store_true",
                       help="trace GP104 host LS selection, mapping, launch, wait and explicit reset offline")
    parser.add_argument("--cycle-vectors", type=Path, help="exclusive output for Rust PMU tests")
    parser.add_argument("--lifecycle-vectors", type=Path, help="GP104 LS, PMU wait and reset test rows")
    parser.add_argument("--final-json", type=Path)
    parser.add_argument("--parent-json", type=Path)
    for option in ("rm-object", "candidate-json", "selector-json", "json-out"):
        parser.add_argument("--" + option, type=Path)
    a = parser.parse_args()
    if a.self_test:
        self_test()
        return 0
    if not all((a.rm_object, a.candidate_json, a.selector_json, a.json_out)):
        parser.error("all four paths required")
    if (a.reconcile_final or a.reconcile_pmu) and not a.parent_json:
        parser.error("reconciliation requires --parent-json")
    if a.reconcile_pmu and not a.final_json:
        parser.error("--reconcile-pmu requires --final-json")
    if a.cycle_vectors and not (a.pmu_cycle or a.pmu_resident):
        parser.error("--cycle-vectors requires --pmu-cycle or --pmu-resident")
    if a.lifecycle_vectors and not a.pmu_resident:
        parser.error("--lifecycle-vectors requires --pmu-resident")
    marker = ("NVDRIVER_GP104_PMU_RESIDENT" if a.pmu_resident else
              "NVDRIVER_GP104_PMU_CYCLE" if a.pmu_cycle else
              "NVDRIVER_GP104_PMU_UNLOAD" if a.pmu_unload else
              "NVDRIVER_NVI3_0A2B2B_PMU_SELECTION" if a.reconcile_pmu else
              "NVDRIVER_NVI3_0A2B2A_FINAL_HAL" if a.reconcile_final else
              "NVDRIVER_NVI3_0A2B1_CPU_PREPARATION")
    try:
        inputs = {a.rm_object.resolve(), a.candidate_json.resolve(), a.selector_json.resolve()}
        if a.parent_json:
            inputs.add(a.parent_json.resolve())
        if a.final_json:
            inputs.add(a.final_json.resolve())
        require(not a.json_out.exists() and a.json_out.resolve() not in inputs,
            "output exists or aliases input")
        used = inputs | {a.json_out.resolve()}
        for path in (a.cycle_vectors, a.lifecycle_vectors):
            if path:
                require(not path.exists() and path.resolve() not in used, "vector output exists or aliases another path")
                used.add(path.resolve())
        with a.rm_object.open("rb") as f:
            source = f.read(MAX_OBJECT+1)
        require(len(source) <= MAX_OBJECT, "object too large")
        candidate = json.loads(a.candidate_json.read_text())
        selected = json.loads(a.selector_json.read_text())
        if a.pmu_resident:
            case = run(source, candidate, selected, complete=True, pmu_word=0, mode=6, resident=True)
            report = case["unload"]["resident"]
        elif a.pmu_cycle:
            case = run(source, candidate, selected, complete=True, pmu_word=0, mode=6, cycle=True)
            report = case["unload"]["cycle"]
        elif a.pmu_unload:
            cases = [run(source, candidate, selected, complete=True, pmu_word=word,
                         test_vectors=(word == 0), mode=6) for word in (0, 1 << PMU_BIT)]
            require(cases[0]["outputs"] == cases[1]["outputs"]
                    and len(cases[0]["pmu_getter_vectors"]) == 36,
                    "inconsistent mode6 outputs or missing PMU vectors")
            rows = [row for case in cases for row in case["unload"]["cases"]]
            require(len(rows) == 24 and sum(row["status"] == 0 for row in rows) == 10
                    and sum(len(row["launcher_inputs"]) for row in rows) == 2,
                    "incomplete GP104 unload coverage")
            mc_rows = [row for case in cases for row in case["unload"]["mc_present"]]
            prefixes = [row for case in cases for row in case["unload"]["before_reset"]]
            status_rows = cases[0]["unload"]["status_probe"]["cases"]
            require(len(mc_rows) == 28 and sum(row["status"] == 0x63 for row in mc_rows) == 12
                    and sum(row["status"] == 0x3d for row in mc_rows) == 16
                    and len(status_rows) == 522 and len(prefixes) == 40,
                    "incomplete PMU or status coverage")
            trace = sha("\n".join(row["launcher_trace"] for row in prefixes).encode("ascii"))
            outputs = sha("".join(row["decoded_sha256"] for row in cases[0]["outputs"]).encode("ascii"))
            require(outputs == "8b74b0f24274b4fdd0e7e450d1000fd29e2701154a7b144026393149865a1d1e"
                    and trace == "88c87cd9e86706d545f5c81dc7077ac0eb9e7653af9041522db933c89e354cfe"
                    and cases[0]["unload"]["status_probe"]["trace_sha256"] ==
                    "6efb63b487afaf879f093a99ef578b19fa2e240580e4ed1c691ef90c6abe571f",
                    "GP104 traces diverge from the Rust test vectors")
            report = {"source_sha256": DIGEST, "requested_chip": "gp104", "mode": 6,
                      "scope": "CPU emulation of GP104 unload, PMU preconditions and status",
                      "unload_cases": len(rows) + len(mc_rows), "wpr_release_verified": False,
                      "mc_present_cases": len(mc_rows), "separate_status_cases": len(status_rows),
                      "before_reset_cases": len(prefixes), "reset_read_executed": False,
                      "before_reset_trace_sha256": trace,
                      "decoded_outputs_sha256": outputs,
                      "bundles": [{"slot": hex(slot), "method": method, "label": hex(label),
                                   "tags": list(map(hex, tags))}
                                  for slot, method, label, tags in UNLOAD_BUNDLES],
                      "cases": cases, "synthetic_register_inputs": True,
                      "pmu_recovery_validated": False, "firmware_admitted": False,
                      "hardware_authenticated": False, "physical_gpu_access": False,
                      "payload_exported": False}
        else:
            report = run(source, candidate, selected)
        if a.reconcile_final or a.reconcile_pmu:
            require(report == json.loads(a.parent_json.read_text()),
                    "parent boundary report differs from fresh A.2B.1 execution")
            report = run(source, candidate, selected, complete=True)
        if a.reconcile_pmu:
            require(report == json.loads(a.final_json.read_text()),
                    "final report differs from fresh A.2B.2a execution")
            baseline = report
            cases = [run(source, candidate, selected, complete=True, pmu_word=word,
                         test_vectors=(word == 0))
                     for word in (0, 1 << PMU_BIT)]
            require(all(c["outputs"] == baseline["outputs"] for c in cases),
                    "PMU scenarios differ from baseline outputs")
            require(len(cases[0]["pmu_getter_vectors"]) == 36,
                    "incomplete PMU vectors")
            report = {"source_sha256": DIGEST, "requested_chip": "gp104",
                      "baseline_revalidated": True, "pmu_bindings": baseline["pmu_bindings"],
                      "pmu_getter_vectors": cases[0]["pmu_getter_vectors"],
                      "cases": cases, "synthetic_register_inputs": True,
                      "selection_logic_validated": True, "pmu_policy_validated": False,
                      "role_closure": False, "chip_selection_proven": False,
                      "firmware_admitted": False, "hardware_authenticated": False,
                      "physical_gpu_access": False, "payload_exported": False}
        a.json_out.parent.mkdir(parents=True, exist_ok=True)
        with a.json_out.open("x") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
        if a.pmu_resident:
            if a.lifecycle_vectors:
                from nvi3_gp104_pmu_lifecycle_oracle import lifecycle_bytes
                with a.lifecycle_vectors.open("xb") as stream:
                    stream.write(lifecycle_bytes(report))
            if a.cycle_vectors:
                from nvi3_gp104_pmu_resident_oracle import vector_bytes
                with a.cycle_vectors.open("xb") as stream:
                    stream.write(vector_bytes(report["cases"]))
            print(marker + f"=PASS cases={len(report['cases'])} "
                  f"ls_cases={len(report['firmware']['admission']['vectors'])} "
                  f"wait_cases={len(report['readiness']['vectors'])} "
                  f"reset_cases={len(report['recovery']['vectors'])} "
                  f"deadline_cases={len(report['timeout_policy']['vectors'])} firmware_executed=false "
                  "physical_gpu_access=false pmu_ready=false")
        elif a.pmu_cycle:
            if a.cycle_vectors:
                from nvi3_gp104_pmu_cycle_oracle import vector_bytes
                with a.cycle_vectors.open("xb") as stream:
                    stream.write(vector_bytes(report["cases"]))
            control = report["mailbox_fe_control"]
            print(f"GP104_MODE6_CONTROL=EMULATED launcher={control['launcher']} "
                  f"sec2_mailbox0=fe status={control['status']:#x} events={control['events']} "
                  f"discarded_reset_errors={len(report['discarded_reset_errors'])} "
                  "wpr_release_verified=false")
            print(marker + f"=PASS cases={len(report['cases'])} "
                  f"deadline_cases={len(report['timeout_policy']['vectors'])} firmware_executed=false "
                  "physical_gpu_access=false pmu_recovery_validated=false")
        elif a.pmu_unload:
            print(marker + "=PASS vectors=36 parent_cases=2 unload_cases=52 mc_present=28 "
                  "before_reset_cases=40 separate_status_cases=522 synthetic_register=true "
                  "pmu_recovery_validated=false")
        elif a.reconcile_pmu:
            print(marker + "=PASS vectors=36 parent_cases=2 output_matches=2 "
                  "synthetic_register=true pmu_policy_validated=false firmware_admitted=false")
        elif a.reconcile_final:
            print(marker + "=PASS parent_status=0 final_hal_executed=true "
                  "pmu_bindings=6 pmu_policy_validated=false role_closure=false firmware_admitted=false")
        else:
            print(marker + "=PASS lookups=10 outputs=6 "
                  "final_hal_executed=false role_closure=false firmware_admitted=false")
        return 0
    except Exception as exc:
        print(f"{marker}=REFUSED reason={type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
