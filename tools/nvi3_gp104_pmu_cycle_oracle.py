"""GP104 mode 6. Execute original CPU instructions against bounded memory and register models."""
import struct
from unicorn import UC_HOOK_CODE
import rmapi_binary_emulator as up
import nvi3_gp104_acr_unload_oracle as unload
from nvi3_gp104_firmware_provenance import DIGEST, require, sha


def bind(emu, invoke, gpu, pmu, hal, mc, header, code, *, resident=False):
    rodata = up.BASES[".rodata"]
    emu.wq(gpu + 0x80, hal)
    emu.wq(gpu + 0x88, hal + 0x20)
    emu.wd(gpu + 0x9e8, 0x1f)
    invoke("_nv005980rm", gpu)
    invoke("_nv005982rm", gpu)
    emu.wb(gpu + 0x915, 1)
    emu.wq(gpu + 0x1e20, gpu)
    emu.wq(gpu + 0x1ea0, mc)
    power = emu.allocate(0x200)
    emu.wq(gpu + 0x1ec8, power)
    pg, capture = emu.allocate(16), emu.allocate(16)
    emu.wq(power + 0x160, pg)
    vtable = emu.allocate(0x600)
    require(emu.q(pmu) == rodata + 0x4dc8a38, "PMU class vtable")
    emu.write(vtable, emu.read(emu.q(pmu), 0x600))
    emu.wq(vtable + 0x508, capture)
    emu.wq(pmu, vtable)
    for off, table in ((0xa00, 0x4dc9c60), (0xc20, 0x4dc9d00)):
        base = pmu + off
        emu.wq(base, rodata + table)
        emu.wq(base + 8, rodata + table + 0x18)
        emu.wq(base + 0x38, base + 8)
        emu.wq(base + 0x40, base)
    invoke("_nv006033rm", pmu + 0xc20, hal, hal + 0x20)
    emu.wd(pmu + 0xca4, 3)
    emu.wq(pmu + 0x17d0, header)
    emu.wq(pmu + 0x17d8, code)
    owner = pmu + 0xe8
    require(emu.q(owner) == rodata + 0x4dc8af0, "PMU interface vtable")
    invoke("_nv003365rm", owner, hal, until=emu.by_name["_nv028792rm"])
    falcon = emu.allocate(0x3000)
    invoke("_nv005876rm", falcon, hal, hal + 0x20)
    invoke("_nv021629rm", falcon, owner)
    emu.wq(owner + 0x18, falcon)
    emu.wq(emu.q(pmu + 0x200) + 0x18, falcon)
    emu.wq(emu.q(pmu + 0xb08) + 0x50, falcon)
    emu.wq(pmu + 0xb00, falcon)
    require(emu.q(pmu + 0x308) == emu.by_name["_nv052063rm"], "unexpected GP104 PMU configuration")
    require(not emu.b(falcon + 0x621) and not emu.d(falcon + 0x650), "dirty Falcon configuration")
    stop = 0x579072 if resident else 0x579031
    invoke("_nv052063rm", gpu, pmu, until=up.BASES[".text"] + stop)
    require(emu.b(falcon + 0x621) == 1 and emu.d(falcon + 0x650) == 1
            and emu.b(falcon + 0x581) == 1, "unexpected DMEM or register policy")
    sec2, holder, status = emu.allocate(0x600 if resident else 0x200), emu.allocate(0x20), emu.allocate(0x800)
    emu.wq(gpu + 0x2308, sec2)
    emu.wq(sec2 + 0x1b8, holder)
    emu.wq(holder + 0x18, status)
    for engine, base in ((falcon, 0x10a000), (status, 0x87000)):
        emu.wd(engine + 0x548, base)
        emu.wb(engine + 0x581, 1)
    for obj, slot, method in (
            (gpu, 0x7c0, "_nv030971rm"), (gpu, 0x5c8, "_nv030977rm"),
            (pmu, 0xa58, unload.RESET), (pmu, 0xc90, "_nv052291rm"),
            (pmu, 0xad0, "_nv052260rm"), (pmu, 0xad8, "_nv052256rm"),
            (falcon, 0x2a8, "_nv028520rm"), (falcon, 0x1a0, "_nv028785rm"),
            (emu.q(owner), 0x58, "_nv028817rm"), (emu.q(owner), 0xd0, "_nv028831rm")):
        target = emu.q(obj + slot)
        require(target == emu.by_name[method], f"binding {slot:#x} {method} got {emu.function_at(target)}")
    return falcon, pg, capture


def vector_bytes(rows):
    def values(items):
        return ",".join(f"{word:x}" for word in items)

    return "".join("|".join((row["name"], row["reads"], values(row["checks"]),
                            values(row["state"]), row["digest"], str(row["events"]),
                            f"{row['status']:x}", values(row["reset"]), row["image_sha256"] or "-"))
                   + "\n" for row in rows).encode("ascii")


def verify(row):
    label = row["name"]
    recovery = row["recovery_entry"]
    variant = label.removeprefix("reset_").removeprefix("launch_")
    hold = {"halt_timeout": 0x65, "halt_error": 0x56, "hold_denied": 0x1b,
            "hold_timeout": 0x65}.get(variant, 0)
    release = {"release_denied": 0x1b, "scrub_timeout": 0x65, "scrub_error": 0x56,
               "idle_timeout": 0x65}.get(variant, 0)
    expected = [hold] if recovery and hold else [hold, release]
    require(row["reset"] == expected, f"{label}: reset result mismatch")
    run = {"run_timeout": 0x65, "run_timeout_halted": 0x65, "run_error_halted": 0x56}.get(label, 0)
    require(row["launcher"] == (None if recovery else run), f"{label}: launch result")
    mailbox_error = label in ("mailbox_failure", "mailbox_fe")
    status = expected[-1] if recovery else 0xffff if mailbox_error else run
    require(row["status"] == status, f"{label}: final status")
    capture = label in ("run_timeout", "reset_initial_idle_timeout") or variant == "idle_timeout"
    require(row["pmu_capture_count"] == int(capture), f"{label}: diagnostic capture")
    flags = [1, 0, 0, 0, 0, 0, 1] if recovery else [int(bool(status)), 0x14, int(bool(run)), 1, 0x300, 0, 1]
    require(row["state"] == flags, f"{label}: unexpected object state")
    ops = row["operations"]
    starts = [token for token in ops if token.startswith("w:10a100:")]
    if recovery:
        require(not starts and not row["reserved"], f"{label}: unexpected restart")
    else:
        require(len(starts) == 1 and int(starts[0].split(":")[2], 16) & 2
                and row["reserved"] == [0]*5, f"{label}: CPU start or descriptor")
        require(("w:10a004:10" in ops) == (run == 0) and ("r:87040:0" in ops) == (status == 0),
                f"{label}: signal or status check")
        expected_image = ("ebc641bdf6e68c6c7003f01f964bc5022c76a9aec3dd2786aa02bbf6fdbb09f6"
                          if label == "alternate_signature" else
                          "568582987586b290685170236911ad88da6de13988435a24141ef364d1b011cc")
        require(row["image_sha256"] == expected_image, f"{label}: image signature")


def scenarios():
    yield "normal", {}, ()
    yield "alternate_signature", {0x10ac08: [0x100000]}, ()
    yield "mailbox_failure", {0x87040: [0xb], 0x87044: [0x55, 0xaa]}, ()
    yield "run_retry", {0x10a100: [0, 0, 0x10]}, (0,)
    yield "run_timeout", {0x10a100: [0]}, (0x65,)
    yield "run_timeout_halted", {0x10a100: [0, 0, 0x10]}, (0x65,)
    yield "run_error_halted", {0x10a100: [0, 0, 0x10]}, (0x56,)
    yield "run_recheck", {0x10a100: [0, 0, 0, 0x10]}, (0x56, 0)
    for label, registers, times in (
            ("clean", {}, ()),
            ("held", {0x10a3c0: [1, 0]}, ()),
            ("halt_slow", {0x10a0a4: [0, 0, 0x200]}, (0, 0)),
            ("halt_timeout", {0x10a0a4: [0]}, (0, 0x65)),
            ("halt_error", {0x10a0a4: [0]}, (0x56,)),
            ("hold_denied", {0x10a3c4: [0, 0x77]}, ()),
            ("hold_slow", {0x10a3c0: [0]*13 + [1, 0]}, (0, 0)),
            ("hold_timeout", {0x10a3c0: [0]}, (0, 0x65)),
            ("hold_timeout_ack", {0x10a3c0: [0]*12 + [1, 0]}, (0x65,)),
            ("release_denied", {0x10a3c4: [0x77, 0]}, ()),
            ("scrub_slow", {0x10a10c: [2, 4, 0]}, (0, 0)),
            ("scrub_timeout", {0x10a10c: [6]}, (0x65,)),
            ("scrub_timeout_done", {0x10a10c: [6, 0]}, (0x65,)),
            ("scrub_error", {0x10a10c: [2]}, (0x56,)),
            ("idle_slow", {0x10a04c: [1, 0]}, (0,)),
            ("idle_timeout", {0x10a04c: [1]}, (0x65,)),
            ("idle_timeout_done", {0x10a04c: [1, 0]}, (0x65,))):
        if label != "clean":
            yield "launch_" + label, registers, times
        if 0x10a04c in registers:
            registers = {0x10a04c: [0] + registers[0x10a04c]}
        yield "reset_" + label, registers, times
    yield "reset_initial_idle_timeout", {0x10a04c: [1, 1, 0]}, (0x65,)
    # Separate negative control for the reported Max-Q status. Only the
    # simulated result of the final SEC2 mailbox read differs from normal.
    yield "mailbox_fe", {0x87040: [0xfe]}, ()


def check_deadlines(emu, invoke, gpu, rows, *, resident=False):
    """Replay the observed timeout sites separately with real timeoutSet/Check.

    The OS timer configuration matches tools/generate_timeout_oracle.py. The
    thread result, clock and tick resolution are test inputs, not laptop data.
    """
    if resident:
        tokens = {t for row in rows for t in row["prefix"] + row["events"]}
        expected = [0x56, 0x72, 0x16b]
        expected_digest = "2fbb2cd98a1c6f3040465dc4f6590a709b4b1e0c2168ad31bf499a318548d9b4"
    else:
        tokens = {t for row in rows for t in row["operations"]}
        expected = [0x56, 0x5b, 0xc4, 0x101, 0x16b]
        expected_digest = "5377bbeba4ce6275835c4a8061d9faae0db2ed2b572598ce2cf412113217ea71"
    sites = sorted({int(t.split(":")[1], 16) for t in tokens if t.startswith("tc:")})
    require(sites == expected
            and {t for t in tokens if t.startswith("ts:")} == {"ts:0:0"}, "PMU timer sites")
    data = gpu + 0x1e08
    saved = emu.read(data, 32)
    record = emu.allocate(24)
    events, vectors = [], []

    def clear(args):
        require(args[:3] == [record, 0, 24], "unexpected timeout record")
        emu.write(record, bytes(24))
        return record

    def external(name, args):
        events.append(name)
        if name == "tick":
            return 100
        if name == "cpu_time":
            return now
        require(args[0] == gpu, "timeout owner")
        if name == "journal":
            require(args[2] == site, "wrong journal site")
        else:
            require(args[1] == 0, "unexpected timeout service flag")
        return thread if name == "thread" else 0

    hooks = [emu.install("os_mem_set", clear)]
    for symbol, event in (("_nv049664rm", "tick"), ("_nv049665rm", "cpu_time"),
                          ("_nv059494rm", "yield"), ("_nv059470rm", "thread"),
                          ("_nv059488rm", "journal")):
        hooks.append(emu.install(symbol, lambda args, name=event: external(name, args)))
    try:
        emu.write(data, bytes(32))
        emu.wd(data + 4, 17)
        emu.wd(data + 12, 8)
        emu.wq(data + 24, gpu)
        for site in sites:
            for thread in (0, 0x40, 0x65):
                for sample in (18099, 18100, 18101):
                    events.clear()
                    now = 1000
                    emu.write(record, b"\xa5" * 24)
                    invoke("_nv059509rm", data, record, 0, 0)
                    deadline, flags = emu.q(record), emu.d(record + 8)
                    require((deadline, flags, emu.q(record + 16)) == (18100, 10, 0),
                            "timer start mismatch")
                    now = sample
                    invoke("_nv059505rm", data, record, site)
                    status = emu.cpu.reg_read(up.UC_X86_REG_RAX) & 0xffffffff
                    after = emu.d(record + 8)
                    expired = thread == 0x65 or (thread == 0x40 and now >= deadline)
                    reason = 1 << (31 if thread == 0x65 else 30) if expired else 0
                    require(status == (0x65 if expired else 0) and after == flags | reason
                            and emu.q(record) == deadline and events.count("journal") == int(expired),
                            "timer expiry mismatch")
                    vectors.append(f"{site} {thread} {sample} {deadline} {flags} {status} {after} "
                                   + ",".join(events) + "\n")
    finally:
        emu.write(data, saved)
        for hook in hooks:
            emu.cpu.hook_del(hook)
    digest = sha("".join(vectors).encode())
    require(len(vectors) == 9 * len(expected) and digest == expected_digest,
            "timer service sequence changed")
    return {"scope": "separate emulated timeoutSet/Check, synthetic OS clock and thread service",
            "default_us": 17, "tick_ns": 100, "start_ns": 1000, "sites": sites,
            "vectors": vectors, "vectors_sha256": digest}


def run_cycles(emu, invoke, gpu, acr, pmu, hal, mc, header, code, image, size):
    falcon, pg, capture = bind(emu, invoke, gpu, pmu, hal, mc, header, code)
    descriptor, mapped = emu.allocate(0x100), emu.allocate(size + 16)
    emu.wb(acr + 0x37d, 1)
    emu.wb(falcon + 0x3aa, 1)
    snapshots = [(ptr, emu.read(ptr, count)) for ptr, count in (
        (gpu, 0x8000), (acr, 0x2000), (pmu, 0x2000), (image, size),
        (descriptor, 0x100), (mapped, size + 16), (falcon, 0x3000))]
    trace, resets, diagnostics, launches, stale = [], [], [], [], []

    def service(name, args):
        require(len(trace) < 800 and len(diagnostics) < 64, "service budget exceeded")
        low = [arg & 0xffffffff for arg in args]
        if name in (unload.READ, unload.WRITE):
            require(args[0] == gpu + 0x4120 and low[1:3] == [0, 0],
                    f"unexpected register service {low[3]:x} with {low[1]:x} {low[2]:x}")
            reg = low[3]
            if name == unload.READ:
                require(reg in reads, f"unmodelled read {reg:#x}")
                queue = reads[reg]
                value = queue.pop(0) if len(queue) > 1 else queue[0]
                trace.append(f"r:{reg:x}:{value:x}")
                return value
            trace.append(f"w:{reg:x}:{low[4]:x}")
        elif name == "os_mem_set":
            ptr, value, count = args[:3]
            require(up.STACK <= ptr <= up.STACK + 0x100000 - count
                    and count <= 0x100 and value == 0, "unexpected stack fill")
            emu.write(ptr, bytes(count))
            return ptr
        elif name == unload.CREATE:
            require(args[1:] == [gpu, size, 256, 1, 1], "unexpected image allocation")
            emu.wq(args[0], descriptor)
        elif name == unload.MAP:
            return mapped
        elif name == unload.ADDRESS:
            return unload.BUS_ADDRESS
        elif name in (unload.FREE, unload.DESTROY):
            require(args[0] == descriptor and emu.d(pmu + 0xf60) == 0x14, "bad cleanup")
            trace.append("df:123456000" if name == unload.FREE else "dd:123456000")
        elif name == unload.SECTION:
            trace.append(f"gs:{low[3]:x}")
        elif name == "_nv028817rm":
            require(args[1] == pmu + 0xe8, "wrong Falcon owner")
            return falcon
        elif name in (unload.LOG, unload.ASSERTION, unload.ERROR):
            diagnostics.append(name)
        elif name == "_nv059509rm":
            require(args[0] == gpu + 0x1e08, "timeout owner")
            trace.append(f"ts:{low[2]:x}:{low[3]:x}")
        elif name == "_nv059505rm":
            require(args[0] == gpu + 0x1e08 and checks, f"unplanned wait {low[2]:x}")
            status = checks.pop(0)
            trace.append(f"tc:{low[2]:x}:{status:x}")
            return status
        elif name == "_nv031034rm":
            trace.append(f"fs:{low[1]:x}:{low[2]:x}:0")
        elif name == "_nv031133rm":
            trace.append(f"rf:{low[1]:x}:{low[2]:x}:{low[3] & 0xff:x}")
        elif name == "_nv031415rm":
            return 1
        elif name == "_nv031481rm":
            trace.append(f"is:{low[2]:x}")
        elif name == pg:
            trace.append("pg:0")
        elif name == capture:
            require(args[:3] == [gpu, pmu, 1], "PMU diagnostic arguments")
            trace.append("pd")
        elif name == unload.DELAY:
            trace.append(f"t:{low[0]:x}")
        else:
            require(name in (unload.PRECHECK, unload.ALLOCATE, unload.UNMAP), "unknown service")
        return 0

    def reset_return(cpu, pc, _size, _user):
        resets.append(cpu.reg_read(up.UC_X86_REG_RAX) & 0xffffffff)

    def observe_launch(cpu, pc, _size, _user):
        if pc == emu.by_name[unload.LAUNCHER]:
            block = cpu.reg_read(up.ARGS[2])
            require(up.STACK <= block <= up.STACK + 0x100000 - 0x54, "descriptor address")
            stale.extend(emu.d(block + off) for off in (4, 8, 12, 0x4c, 0x50))
        else:
            launches.append(cpu.reg_read(up.UC_X86_REG_RAX) & 0xffffffff)

    extra = ("_nv028817rm", "_nv059509rm", "_nv059505rm", "_nv031034rm", "_nv031133rm",
             "_nv031415rm", "_nv031481rm", "os_mem_set", pg, capture)
    hooks = [emu.install(name, lambda args, name=name: service(name, args))
             for name in (*unload.SERVICES, *extra)]
    for offset in (0xa1b303, 0xa1b31a, 0x9fff9e, 0x9fffbd):
        pc = up.BASES[".text"] + offset
        hooks.append(emu.cpu.hook_add(UC_HOOK_CODE, reset_return, begin=pc, end=pc))
    for pc in (emu.by_name[unload.LAUNCHER], up.BASES[".text"] + 0xa3faa1):
        hooks.append(emu.cpu.hook_add(UC_HOOK_CODE, observe_launch, begin=pc, end=pc))
    rows = []
    normal_trace = None
    control = None
    try:
        for label, overrides, timers in scenarios():
            for ptr, data in snapshots:
                emu.write(ptr, data)
            emu.calls.clear()
            trace.clear()
            resets.clear()
            diagnostics.clear()
            launches.clear()
            stale.clear()
            checks = list(timers)
            recovery = label.startswith("reset_")
            reads = {0x100cd4: [0x402, 0x603, 0xc0, 0xc1], 0x10ac08: [0],
                     0x10a040: [0x300], 0x80: [0x8f], 0x20c: [0x206cd0cc],
                     0x10a3c0: [0] + [1]*11 + [0], 0x10a0a4: [0x200],
                     0x10a3c4: [0x77], 0x1221fc: [0], 0x10a10c: [0x80],
                     0x10ae24: [0x110], 0x10a108: [0x400e0100], 0x10a100: [0x20, 0x32],
                     0x87040: [0], 0x87044: [0], 0x10a268: [0x100], 0x10a04c: [0],
                     0: [0x134000a1], 0x10a048: [0]}
            reads.update({reg: list(values) for reg, values in overrides.items()})
            read_inputs = " ".join(f"{reg:x}=" + ",".join(f"{word:x}" for word in values)
                                   for reg, values in sorted(reads.items()))
            if recovery:
                invoke("_nv052253rm", gpu, pmu + 0xa00)
            else:
                invoke(unload.UNLOAD, gpu, acr)
            result = emu.cpu.reg_read(up.UC_X86_REG_RAX) & 0xffffffff
            require(not checks, f"{label}: unused time checks")
            require(len(resets) == (1 if recovery and resets and resets[0] else 2),
                    f"{label}: incomplete resets")
            writes = [token for token in trace if token.startswith("w:")]
            dmem = [int(token.split(":")[2], 16) for token in writes if token.startswith("w:10a1c4:")]
            imem = [int(token.split(":")[2], 16) for token in writes if token.startswith("w:10a184:")]
            if recovery:
                require(not launches and not dmem and not imem and result == resets[-1],
                        f"{label}: reset-only path")
            else:
                require(len(launches) == 1 and len(stale) == 5 and len(dmem) == 21 and len(imem) == 128,
                        f"{label}: missing transfer {len(dmem)} {len(imem)}")
                require(struct.pack("<128I", *imem) == emu.read(code, 512), "wrong loader bytes")
                require(dmem[8] == 4 and dmem[9] | (dmem[10] << 32) == unload.BUS_ADDRESS,
                        "wrong DMA descriptor")
                require(trace[-2:] == ["df:123456000", "dd:123456000"], "allocation not released")
                require(emu.read(mapped, size) == emu.read(image, size), "mapped image mismatch")
                trace[:] = trace[trace.index("gs:0")+1:]
            flags = [emu.b(acr + 0x37d), emu.d(pmu + 0xf60), emu.b(pmu + 0x42f),
                     emu.b(pmu + 0xf34), emu.d(pmu + 0xf38), emu.b(falcon + 0x3a7),
                     emu.b(falcon + 0x3aa)]
            rows.append({"name": label, "status": result, "recovery_entry": recovery,
                         "events": len(trace), "digest": sha(" ".join(trace).encode()),
                         "reset": list(resets), "diagnostics": len(diagnostics),
                         "launcher": launches[0] if launches else None,
                         "pmu_capture_count": trace.count("pd"), "state": flags,
                         "reads": read_inputs, "checks": list(timers), "reserved": list(stale),
                         "image_sha256": None if recovery else sha(emu.read(mapped, size)),
                         "dmem_words": len(dmem), "imem_words": len(imem),
                         "operations": [token for token in trace if not token.startswith(("w:10a1c4:", "w:10a184:"))]})
            verify(rows[-1])
            if label == "normal":
                normal_trace = tuple(trace)
            elif label == "mailbox_fe":
                # Preserve the pinned 42-vector input to the Rust replay.
                control = rows.pop()
                require(normal_trace is not None and len(normal_trace) == len(trace)
                        and normal_trace.count("r:87040:0") == 1
                        and [(a, b) for a, b in zip(normal_trace, trace) if a != b]
                        == [("r:87040:0", "r:87040:fe")],
                        "mode 6 mailbox control changed other host events")
                require(trace.index("r:10a108:400e0100") < trace.index("r:10a100:20")
                        < trace.index("r:10a100:32") < trace.index("r:87040:fe"),
                        "unexpected PMU profile or status ordering")
    finally:
        for hook in hooks:
            emu.cpu.hook_del(hook)
    require(len({row["name"] for row in rows}) == len(rows) == 42, "incomplete cycle matrix")
    require(control is not None, "missing mailbox control")
    masked = [row["name"] for row in rows if any(row["reset"]) and row["status"] == 0]
    require(len(masked) == 8, "missing discarded reset errors")
    return {"source_sha256": DIGEST, "requested_chip": "gp104", "mode": 6,
            "scope": "original CPU instructions with simulated registers, time and memory",
            "configuration_stop": ".text+0x579031", "falcon_621": emu.b(falcon + 0x621),
            "falcon_650": emu.d(falcon + 0x650),
            "launch_cases": sum(not row["recovery_entry"] for row in rows),
            "reset_only_cases": sum(row["recovery_entry"] for row in rows),
            "discarded_reset_errors": masked, "vectors_sha256": sha(vector_bytes(rows)),
            "timeout_policy": check_deadlines(emu, invoke, gpu, rows),
            "cases": rows, "mailbox_fe_control": control,
            "physical_gpu_access": False, "payload_exported": False,
            "firmware_executed": False, "pmu_recovery_validated": False,
            "wpr_release_verified": False, "hardware_authenticated": False}
