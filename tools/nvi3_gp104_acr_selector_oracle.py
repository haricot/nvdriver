#!/usr/bin/env python3
"""NV-I3.0A.2a: original ACR HAL getter and tag-lookup oracle, CPU emulation only."""
import argparse
import io
import json
from pathlib import Path
import struct
import sys

from nvi3_gp104_firmware_provenance import (
    ACR_ROOT, BASES as LABEL_BASES, DIGEST, Image, MAX_OBJECT,
    Refusal, bundle, inventory, require, sha,
)

TEXT_LABEL = 0x0616f810
LOOKUP_LABEL = 0x061795b0
LOOKUP_SYMBOL = "_nv017872rm"
CONTEXT_SYMBOL = "_nv049765rm"
CONTEXT_OFFSET = 0x73b40
CONTEXT_RETURN_OFFSET = 0x9db5
ABSENT_TAGS = (0x26, 0x1a, 0x24, 0x19, 0x2e, 0x3c)
GV100_ROOT = 0x011430c8
SLOT = 0x1f0
EXPECTED_TAGS = {0x23, 0x18, 0x3d, 0x39, 0x3b, 0x3a}
CHIPS = {"gp102": 0x1e, "gp104": 0x1f, "gp106": 0x20,
         "gp107": 0x21, "gp108": 0x22, "gv100": 0x23}

# Only admit trivial constant-return leaves when exploring unknown slots.
# The decoded constant is NOT a substitute for executing the original leaf.
def constant_leaf(code):
    if code.startswith(b"\xf3\x0f\x1e\xfa"):
        code = code[4:]
    for prefix, width in [(b"\x48\xc7\xc0", 4), (b"\x48\xb8", 8), (b"\xb8", 4)]:
        n = len(prefix) + width
        if code.startswith(prefix) and len(code) > n and code[n] == 0xc3:
            return int.from_bytes(code[len(prefix):n], "little",
                                  signed=prefix == b"\x48\xc7\xc0") & ((1 << 64)-1)
    return None

def translate(image, bases, value, to_emulated):
    for name, label in LABEL_BASES.items():
        raw = next(data for b, data in image.regions.values() if b == label)
        a, b = (label, bases[name]) if to_emulated else (bases[name], label)
        if a <= value < a + len(raw):
            return b + value - a
    return None

class FrozenObject:
    """Supply the same verified bytes to both reads of the existing loader."""
    def __init__(self, raw):
        self.raw = raw
    def read_bytes(self):
        return self.raw
    def open(self, mode):
        require(mode == "rb", "unexpected object open mode")
        return io.BytesIO(self.raw)

def validate_report(actual, supplied):
    require(actual == supplied, "candidate report differs from fresh exact-object inventory")
    require({int(r["tag"], 16) for r in actual["records"]} == EXPECTED_TAGS,
            "GP104 six-tag set changed")
    require(len(actual["records"]) == 6, "GP104 candidate count changed")

class ScopedContext:
    """Synthetic precondition only; never supplies a descriptor or lookup result."""
    def __init__(self, root, return_pc):
        self.root = root
        self.return_pc = return_pc
        self.active = None
        self.seen = False
        self.calls = []

    def arm(self, tag):
        require(self.active is None, "context fixture already armed")
        require(0 <= tag <= 0xffffffff, "invalid fixture tag")
        self.active = tag
        self.seen = False

    def accept(self, caller, root, tag):
        require(self.active is not None, "context fixture not armed")
        require(not self.seen, "duplicate context invocation")
        require(caller == self.return_pc, "unexpected process-context caller")
        require(root == self.root, "unexpected bundle in context fixture")
        require(tag == self.active, "unexpected tag in context fixture")
        self.seen = True
        self.calls.append(tag)

    def finish(self):
        require(self.active is not None and self.seen,
                "missing process-context invocation")
        self.active = None
        self.seen = False


def run(source, candidate):
    # Imports deferred: self-tests require only the standard library.
    import rmapi_binary_emulator as upstream
    from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RBX,
        UC_X86_REG_RBP, UC_X86_REG_RSP, UC_X86_REG_RIP, UC_X86_REG_RFLAGS,
        UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R13,
        UC_X86_REG_R14, UC_X86_REG_R15)

    require(sha(source) == DIGEST and upstream.DIGEST == DIGEST, "wrong object digest")
    actual = inventory(source, "gp104")
    validate_report(actual, candidate)
    image = Image(source)

    # Reuse the original relocation loader, not its unbounded call method.
    # No external service fixtures, no GPU mappings, no host driver calls.
    class Bounded(upstream.Emulator):
        def invoke(self, target, *args):
            address = self.by_name[target] if isinstance(target, str) else target
            require(address in self.entry_names, "not an original function entry")
            require(len(args) <= 6, "unsupported calling convention")
            for reg in (*upstream.ARGS, UC_X86_REG_RAX, UC_X86_REG_RBX,
                        UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12,
                        UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15):
                self.cpu.reg_write(reg, 0)
            for reg, value in zip(upstream.ARGS, args):
                self.cpu.reg_write(reg, value)
            self.cpu.reg_write(UC_X86_REG_RFLAGS, 2)
            self.cpu.reg_write(UC_X86_REG_RBP, upstream.STACK + 0x80000)
            rsp = upstream.STACK + 0xefff8
            self.cpu.reg_write(UC_X86_REG_RSP, rsp)
            self.wq(rsp, upstream.STOP)
            self.cpu.emu_start(address, upstream.STOP, timeout=2_000_000, count=1_000_000)
            require(self.cpu.reg_read(UC_X86_REG_RIP) == upstream.STOP,
                    "original invocation did not return within budget")
            return self.cpu.reg_read(UC_X86_REG_RAX)

    old = upstream.ORIGINAL
    try:
        upstream.ORIGINAL = FrozenObject(source)
        emu = Bounded()
    finally:
        upstream.ORIGINAL = old

    def to_emu(label):
        value = translate(image, upstream.BASES, label, True)
        require(value is not None, "invalid data label")
        return value

    def label(value):
        return translate(image, upstream.BASES, value, False)

    lookup = upstream.BASES[".text"] + LOOKUP_LABEL - TEXT_LABEL
    require(emu.by_name.get(LOOKUP_SYMBOL) == lookup
            and emu.entry_names.get(lookup) == LOOKUP_SYMBOL,
            "original lookup symbol/address mismatch")
    context = upstream.BASES[".text"] + CONTEXT_OFFSET
    require(emu.by_name.get(CONTEXT_SYMBOL) == context
            and context in emu.entry_names,
            "original context symbol/address mismatch")
    context_return = upstream.BASES[".text"] + CONTEXT_RETURN_OFFSET
    call = emu.read(context_return - 5, 5)
    require(context_return == lookup + 0x15 and call[0] == 0xe8
            and context_return + struct.unpack("<i", call[1:])[0] == context,
            "unexpected original context call site")

    def selection(chip):
        emu.reset()
        acr = emu.allocate(0x2000)
        selector = emu.allocate(0x100)
        emu.write(selector + 0x10, struct.pack("<H", CHIPS[chip]))
        emu.write(selector + 0x30, struct.pack("<H", 2))
        emu.invoke("_nv005947rm", acr, selector)
        emu.invoke("_nv005809rm", acr, selector, selector + 0x20)
        flags = emu.read(acr + 0x378, 0x20)
        methods = []
        for slot in range(0x100, 0x378, 8):
            ptr = emu.q(acr + slot)
            name = emu.entry_names.get(ptr)
            row = {"slot": hex(slot), "method": name}
            if name is not None:
                # The only explored getters are original constant-return
                # function entries returning a real .data/.rodata pointer.
                expected = constant_leaf(emu.read(ptr, 16))
                if expected is not None and label(expected) is not None:
                    observed = emu.invoke(ptr, acr)
                    require(observed == expected, "constant getter disagreement")
                    row["bundle_label"] = hex(label(observed))
            methods.append(row)
        primary = next(row for row in methods if row["slot"] == hex(SLOT))
        return {"chip": chip, "chip_hal": CHIPS[chip], "rm_hal": 2,
                "flags_378_398": flags.hex(),
                "mode1_default_flags_clear": flags[0x383-0x378] == 0 and flags[0x384-0x378] == 0,
                "mode1_default_getter": primary,
                "candidate_slots": [row for row in methods if row.get("bundle_label") == hex(ACR_ROOT)],
                "methods": methods}

    # Existing upstream GV100 control: same setters and known getter.
    control = selection("gv100")
    require(control["mode1_default_getter"].get("method") == "_nv016889rm"
            and control["mode1_default_getter"].get("bundle_label") == hex(GV100_ROOT),
            "GV100 control differs from upstream evidence")
    require(control["mode1_default_flags_clear"], "GV100 default flags differ")
    rows = [selection(chip) for chip in CHIPS if chip != "gv100"]
    gp104 = next(row for row in rows if row["chip"] == "gp104")

    # Run the original tagged lookup against the independently parsed
    # candidate and compare exact descriptor pointers (not sizes alone).
    # If the selector did not select this root, this remains a lookup
    # check, NOT evidence that GP104 uses it.
    root = to_emu(ACR_ROOT)
    scope = ScopedContext(root, context_return)
    require(not (set(ABSENT_TAGS) & EXPECTED_TAGS),
            "absent tag overlaps candidate inventory")

    def process_context_fixture(_args):
        scope.accept(emu.q(emu.cpu.reg_read(UC_X86_REG_RSP)),
                     emu.cpu.reg_read(UC_X86_REG_R12),
                     emu.cpu.reg_read(UC_X86_REG_RBX) & 0xffffffff)
        # Model only the documented valid process precondition.
        # The original lookup does not consume this return value.
        return 0

    def invoke_lookup(tag):
        scope.arm(tag)
        observed = emu.invoke(lookup, root, tag)
        scope.finish()
        return observed

    lookups, absent = [], []
    hook = emu.install(CONTEXT_SYMBOL, process_context_fixture)
    try:
        for rec in actual["records"]:
            tag = int(rec["tag"], 16)
            descriptor = int(rec["descriptor"], 16)
            observed = invoke_lookup(tag)
            require(observed == to_emu(descriptor),
                    f"original tag lookup mismatch {tag:#x}")
            lookups.append({"tag": rec["tag"], "descriptor": rec["descriptor"],
                            "stored_sha256": rec["stored_sha256"],
                            "decoded_prefix_sha256": rec["decoded_prefix_sha256"]})
        for tag in ABSENT_TAGS:
            require(invoke_lookup(tag) == 0,
                    f"absent tag did not return NULL: {tag:#x}")
            absent.append({"tag": hex(tag), "returned_null": True})
    finally:
        emu.cpu.hook_del(hook)
    require(scope.calls == [int(r["tag"], 16) for r in actual["records"]]
            + list(ABSENT_TAGS), "context fixture coverage mismatch")
    selected = (gp104["mode1_default_flags_clear"]
                and gp104["mode1_default_getter"].get("bundle_label") == hex(ACR_ROOT))
    return {"source_sha256": DIGEST, "reference_version": "580.178.04",
            "requested_chip": "gp104", "candidate_root": hex(ACR_ROOT),
            "gv100_control": control, "pascal_selectors": rows,
            "original_lookup": {"analysis_address": hex(LOOKUP_LABEL),
                                "symbol": emu.entry_names[lookup], "records": lookups,
                                "absent_tags": absent},
            "process_context": {"synthetic": True, "validated": False,
                                "fixture_symbol": CONTEXT_SYMBOL,
                                "restricted_caller": LOOKUP_SYMBOL + "+0x15",
                                "invocations": len(scope.calls),
                                "tags": [hex(tag) for tag in scope.calls]},
            "shared_default_bundle_chips": [
                row["chip"] for row in rows
                if row["mode1_default_flags_clear"]
                and row["mode1_default_getter"].get("bundle_label") == hex(ACR_ROOT)],
            "gp104_mode1_default_getter_matches_candidate": selected,
            "scope": "original setter, constant getter and tag lookup under synthetic process precondition; not full mode1 parent",
            "role_closure": False, "chip_selection_proven": False,
            "firmware_admitted": False, "hardware_authenticated": False,
            "physical_gpu_access": False, "payload_exported": False}

def self_test():
    assert constant_leaf(bytes.fromhex("f30f1efa48c7c050311401c3")) == ACR_ROOT
    assert constant_leaf(bytes.fromhex("48b85031140100000000c3")) == ACR_ROOT
    assert constant_leaf(bytes.fromhex("b850311401c3")) == ACR_ROOT
    for bad in ["", "c3", "48c7c050311401", "48c7c05031140190c3", "e800000000c3"]:
        assert constant_leaf(bytes.fromhex(bad)) is None
    class Fixture:
        regions = {1:(LABEL_BASES[".data"],bytes(64)),2:(LABEL_BASES[".rodata"],bytes(64))}
    bases = {".data":0x20000000,".rodata":0x30000000}
    for name, base in LABEL_BASES.items():
        for off in [0,63]:
            assert translate(Fixture(),bases,base+off,True) == bases[name]+off
            assert translate(Fixture(),bases,bases[name]+off,False) == base+off
        assert translate(Fixture(),bases,base+64,True) is None
    record = {"records":[{"tag":hex(t)} for t in sorted(EXPECTED_TAGS)]}
    validate_report(record, record)
    for wrong in [{"records":[]}, {"records":record["records"][:-1]}]:
        try:
            validate_report(record, wrong)
        except Refusal:
            pass
        else:
            raise AssertionError("incorrect report admitted")
    assert FrozenObject(b"test").open("rb").read() == b"test"
    def rejects(fn):
        try:
            fn()
        except Refusal:
            return
        raise AssertionError("invalid fixture call accepted")

    scope = ScopedContext(0x30001000, 0x10009db5)
    rejects(lambda: scope.accept(scope.return_pc, scope.root, 0x23))
    scope.arm(0x23)
    rejects(lambda: scope.arm(0x18))
    rejects(lambda: scope.finish())
    rejects(lambda: scope.accept(scope.return_pc + 1, scope.root, 0x23))
    rejects(lambda: scope.accept(scope.return_pc, scope.root + 8, 0x23))
    rejects(lambda: scope.accept(scope.return_pc, scope.root, 0x18))
    scope.accept(scope.return_pc, scope.root, 0x23)
    rejects(lambda: scope.accept(scope.return_pc, scope.root, 0x23))
    scope.finish()
    rejects(lambda: scope.finish())
    scope.arm(0x26)
    scope.accept(scope.return_pc, scope.root, 0x26)
    scope.finish()
    assert scope.calls == [0x23, 0x26]
    assert len(set(ABSENT_TAGS)) == 6 and not (set(ABSENT_TAGS) & EXPECTED_TAGS)
    print("NVDRIVER_NVI3_0A2A_SELF_TEST=PASS context_negative_cases=8")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--rm-object", type=Path)
    p.add_argument("--candidate-json", type=Path)
    p.add_argument("--json-out", type=Path)
    a = p.parse_args()
    if a.self_test:
        self_test()
        return 0
    if not (a.rm_object and a.candidate_json and a.json_out):
        p.error("--rm-object, --candidate-json, --json-out required")
    try:
        require(not a.json_out.exists(), "output already exists")
        require(a.json_out.resolve() not in (a.rm_object.resolve(), a.candidate_json.resolve()),
                "output aliases input")
        with a.rm_object.open("rb") as f:
            raw = f.read(MAX_OBJECT+1)
        require(len(raw) <= MAX_OBJECT, "object too large")
        result = run(raw, json.loads(a.candidate_json.read_text()))
        a.json_out.parent.mkdir(parents=True, exist_ok=True)
        with a.json_out.open("x") as f:
            json.dump(result, f, indent=2)
            f.write("\n")
        selected = result["gp104_mode1_default_getter_matches_candidate"]
        print("NVDRIVER_NVI3_0A2A_ORACLE=" + ("PASS" if selected else "INCOMPLETE")
              + " gv100_control=PASS tag_lookups=6 absent_tags=6 synthetic_context=true gp104_default_getter="
              + ("MATCH" if selected else "UNRESOLVED")
              + " role_closure=false firmware_admitted=false")
        return 0 if selected else 2
    except Exception as exc:
        print(f"NVDRIVER_NVI3_0A2A_ORACLE=REFUSED reason={type(exc).__name__}: {exc}",file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
