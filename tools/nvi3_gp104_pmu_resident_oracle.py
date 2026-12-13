"""GP104 resident PMU host boot in 580.178.04. No device or firmware execution.

Run LS classification and native WPR request registration for a supplied
single-client list. Exercise _nv051860rm separately through virtual mapping,
binding, argument transfer and launch, then wait and explicitly reset.
The PMU child, DMA backend, registry, clock, fuse, interrupt delivery,
register responses and timers are synthetic.
"""
import struct
from unicorn import UC_HOOK_CODE
import rmapi_binary_emulator as up
import nvi3_gp104_acr_unload_oracle as unload
from nvi3_gp104_pmu_cycle_oracle import bind, check_deadlines
from nvi3_gp104_pmu_lifecycle_oracle import check_wait, prepare_client, recovery_cases
from nvi3_gp104_firmware_provenance import BASES, DIGEST, bundle, descriptor, require, sha
from nvi3_gp104_nvdec_bundle_audit import decoded


def assets(emu, invoke, gpu, pmu, hal, falcon, source, decode, acr):
    def label(address):
        return address - up.BASES[".rodata"] + BASES[".rodata"]

    lsfm = emu.allocate(0x1000)
    invoke("_nv006000rm", lsfm, hal, hal + 0x20)
    invoke("_nv005835rm", lsfm, hal + 0x20, hal)
    emu.wq(gpu + 0x2310, lsfm)
    require(not emu.b(lsfm + 0x190) and not emu.b(falcon + 0x3a9)
            and not emu.d(pmu + 0xd90), "unsupported PMU image profile")
    invoke("_nv052119rm", gpu, pmu)
    root = emu.cpu.reg_read(up.UC_X86_REG_RAX)
    invoke("_nv052142rm", gpu, pmu)
    signature = emu.cpu.reg_read(up.UC_X86_REG_RAX)
    require(root and signature and label(root) == 0x1143768 and label(signature) == 0x114b120
            and emu.q(pmu + 0x318) == emu.by_name["_nv052098rm"]
            and emu.q(pmu + 0x378) == emu.by_name["_nv052124rm"], "missing resident image")
    group = list(bundle(source, label(root)))
    require(len(group) == 2, "unexpected PMU bundle size")
    records = {int(rec["tag"], 16): rec for rec in group}
    records[0] = descriptor(source, label(signature))
    require(set(records) == {0, 0x12, 0x23}, f"unexpected PMU records {list(records)}")
    payloads = {}
    for tag, rec in records.items():
        addr = int(rec["descriptor"], 16) - BASES[".rodata"] + up.BASES[".rodata"]
        data = decoded(source, rec)
        require(len(data) == rec["decoded_size"], "partial resident record")
        payloads[tag] = data
        decode(addr, data)
    layout = payloads[0x12]
    revision = struct.unpack_from("<I", layout, 8)[0]
    require(revision == 4 and len(layout) == 940 and len(payloads[0x23]) == 300288
            and len(payloads[0]) == 192 and struct.unpack_from("<I", layout, 0x50)[0] == 0,
            "unexpected PMU loader layout")
    require(struct.unpack_from("<I", payloads[0], 72)[0] == 0, "wrong Falcon identifier")
    image, admission = prepare_client(emu, invoke, gpu, pmu, falcon, acr, lsfm, payloads)
    return image, dict(bundle=hex(label(root)), revision=revision, admission=admission,
                       selectors=[emu.function_at(emu.q(pmu + off)) for off in (0x318, 0x378)],
                       records={hex(tag): dict(descriptor=rec["descriptor"], bytes=len(payloads[tag]),
                                               sha256=sha(payloads[tag])) for tag, rec in records.items()})


def scenarios():
    # Same synthetic placement as the end-to-end GP104 address-space oracle.
    yield "nominal", {"settings": dict(instance=0x1fdf7e000, surface=0x1fdb00000)}
    yield "cache_zero", {"settings": dict(cache=0)}
    for flags in range(16):
        yield f"flags_{flags:x}", {"settings": dict(g90c=flags & 1, g916=flags >> 1 & 1,
                                                    g6d59=flags >> 2 & 1, fuse=0, fusev=flags >> 3)}
    for label, inputs in (
            ("clock_denied", dict(clk=0x56)), ("clock_zero", dict(freq=0)),
            ("clock_wrap", dict(freq=0xffffffff)), ("fuse_error", dict(fuse=0x40)),
            ("fuse_unsupported", dict(fuse=0x56, fusev=1, g916=1)),
            ("arguments", dict(va=0x123456000, instance=0x1abcd0000, cb0=0xaaccee55)),
            ("surface_limit", dict(size=0x1fffffff))):
        yield label, {"settings": inputs}
    for label, values, statuses in (
            ("wait_done", [2], ()), ("wait_ack", [0x2000, 0x5000, 2], (0, 0)),
            ("wait_timeout", [0], (0x65,)), ("wait_error", [0x2000], (0x56,)),
            ("wait_timeout_done", [0, 2], (0x65,)), ("wait_error_ack", [0, 0x5002], (0x56,))):
        yield label, {"reads": {0x10ac0c: [0], 0x10a0dc: values}, "timers": statuses}
    yield "protected", {"reads": {0x10a268: [0xff], 0x10a1c0: [0]}}
    yield "smaller", {"reads": {0x10a108: [0x40010000]}}
    yield "other_bits", {"reads": {0x10a100: [0xa1], 0x10a130: [0x14], 0x10a048: [0x11]}}
    yield "already_set", {"reads": {0x10a100: [2], 0x10a130: [0x42]}}
    for label, reg, values, timers in (
            ("first_denied", 0x10a3c4, [0, 0x77], ()),
            ("first_scrub", 0x10a10c, [6, 6, 0], (0x65,)),
            ("first_error", 0x10a10c, [6, 0], (0x56,)),
            ("first_idle", 0x10a04c, [1, 1, 0], (0x65,)),
            ("mid_idle", 0x10a04c, [0, 1, 1, 0], (0x65,)),
            ("second_denied", 0x10a3c4, [0x77, 0], ()),
            ("second_scrub", 0x10a10c, [0, 6], (0x65,)),
            ("second_error", 0x10a10c, [0, 6], (0x56,)),
            ("second_idle", 0x10a04c, [0, 0, 1], (0x65,)),
            ("second_scrub_ack", 0x10a10c, [0, 6, 0], (0x65,)),
            ("second_idle_ack", 0x10a04c, [0, 0, 1, 0], (0x65,)),
            ("second_slow", 0x10a10c, [0, 6, 2, 0], (0, 0)),
            ("already_held", 0x10a3c0, [1, 0], ())):
        yield label, {"reads": {reg: values}, "timers": timers}
    yield "map_error", {"settings": {"mapping": 0x56}}
    yield "page_error", {"settings": {"pagesize": 0x56}}
    yield "instance_error", {"settings": {"init": 0x1a}}
    yield "cpu_map_error", {"settings": {"cpu_fail": 1}}
    for label, done, values, statuses in (
            ("pin_done", [0, 1], [2], ()),
            ("pin_timeout", [0], [0], (0x65,)),
            ("pin_denied", [0], [0x2000], (0x56,)),
            ("pin_final_ack", [0, 1], [0, 2], (0x65,)),
            ("pin_and_boot", [0, 0], [0x2000, 2, 0x5000, 2], (0, 0))):
        yield label, {"reads": {0x10ac0c: done, 0x10a0dc: values}, "timers": statuses}


def vector_bytes(rows):
    return "".join("|".join((row["name"], row["settings"], row["reads"], row["checks"],
                             f"{row['status']:x}", str(row["state"]), row["arguments_sha256"],
                             row["trace_sha256"], str(len(row["prefix"]) + len(row["events"])))) + "\n"
                   for row in rows).encode("ascii")


def verify(row, settings):
    name = row["name"]
    first = {"first_denied": 0x1b, "first_scrub": 0x65, "first_error": 0x56, "first_idle": 0x65}
    second = {"second_denied": 0x1b, "second_scrub": 0x65, "second_error": 0x56, "second_idle": 0x65}
    require(row["reset"] == [0, first.get(name, 0), 0, second.get(name, 0)], f"{name}: reset results")
    require(row["prefix"].count("dump:1") == int(name in ("first_idle", "mid_idle", "second_idle")),
            f"{name}: diagnostic capture")
    early = second.get(name, {"page_error": 0x1f, "map_error": 0x56, "instance_error": 0x1a,
                              "pin_timeout": 0x65, "pin_denied": 0x56, "cpu_map_error": 0x40}.get(name, 0))
    path = ["052610", "052346", "052341", "052399", "052304", "052296", "052272", "052277",
            "052288", "052284"]
    limit = 0 if name in second else {"page_error": 3, "map_error": 3, "instance_error": 5}.get(name, 10)
    require(row["mapping_calls"] == ["_nv" + n + "rm" for n in path[:limit]],
            f"{name}: mapping calls {row['mapping_calls']}")
    expected_index = 1 if not early or name == "cpu_map_error" else 0
    require(row["mapped_index"] == expected_index, f"{name}: transfer index")
    rc = {"clock_zero": 0x40, "clock_denied": 0x40, "fuse_error": 0x40,
          "wait_timeout": 0x65, "wait_error": 0x56}.get(name, 0)
    state = (row["status"], row["state"], row["state_84"], row["counter"], row["dmem_words"])
    if early:
        require(state == (early, 0, 0, 0, 0) and not row["calls"] and not row["events"]
                and not any(e.startswith(("w:10ae0", "w:10a104:", "w:10a100:", "w:10a130:",
                                          "w:10a1c0:", "w:10a1c4:")) for e in row["prefix"]),
                f"{name}: boot after early refusal {state}")
        return
    require(row["prefix"][-5:] == [f"w:{0x10ae00+4*i:x}:{v:x}" for i, v in enumerate([4, 0, 4, 5, 6])],
            f"{name}: transfer indices")
    require(([rc, 0x2dc] in row["diagnostics"]) == bool(rc), f"{name}: outer status")
    require(state == ((rc, 1, 0, 0, 0) if rc else (0, 2, 0x63, 1, 12)), f"{name}: PMU state")
    chain = ["051841", "052272", "052277", "052288", "052284", "051947",
             "051929", "052607", "028452", "028457", "052204", "052256"]
    if rc:
        chain = chain[:5 if name.startswith("wait_") else 6]
    require(row["calls"] == ["_nv" + n + "rm" for n in chain], f"{name}: control flow")
    events = row["events"]
    launches = [e for e in events if e.startswith(("w:10a104:", "w:10a100:", "w:10a130:", "w:10a080:"))]
    if rc:
        require(not launches and not any(e.startswith("w:10a1c0:") for e in events),
                f"{name}: start after error")
    else:
        require(len(launches) == 4 and events[-6] == f"w:10a104:{settings['vector']:x}"
                and events[-1] == f"w:10a080:{settings['os']:x}", f"{name}: boot words")
        for i, addr in ((-5, "10a100"), (-3, "10a130")):
            require(events[i].startswith(f"r:{addr}:") and
                    events[i + 1] == f"w:{addr}:{int(events[i].split(':')[2], 16) | 2:x}",
                    f"{name}: CPU control")


def run_resident(emu, invoke, gpu, pmu, hal, mc, header, code, source, decode, acr):
    invoke("_nv005852rm", pmu, hal + 0x20, hal)
    falcon, pg, capture = bind(emu, invoke, gpu, pmu, hal, mc, header, code, resident=True)
    owner = pmu - 8
    state = emu.q(pmu + 0xb08) - 8
    space = pmu + 0xc20
    require(emu.d(falcon + 0x5e8) == 1 and emu.d(emu.q(falcon + 0x5e0)) == 2,
            "unexpected default instance location")
    require(emu.q(owner + 0x1830) == pmu and emu.q(state + 0x70) == state + 8
            and emu.q(gpu + 0x2120) == pmu and emu.q(pmu + 0xb00) == falcon, "PMU links")
    for base, offset, target in (
            (emu.q(pmu), 0x3f0, "_nv004592rm"), (pmu, 0x1838, "_nv051841rm"),
            (emu.q(pmu), 0x410, "_nv004596rm"), (emu.q(owner), 0x5d0, "_nv051845rm"),
            (pmu, 0x2f8, "_nv052406rm"), (pmu, 0xa50, "_nv052190rm"),
            (pmu, 0x278, "_nv051924rm"), (pmu, 0x280, "_nv051927rm"),
            (space, 0x50, "_nv052277rm"), (space, 0x58, "_nv052288rm"),
            (space, 0x78, "_nv052296rm"), (emu.q(state), 0xc8, "_nv051828rm"),
            (space, 0x60, "_nv052284rm"), (pmu, 0xac0, "_nv052215rm"),
            (pmu, 0xa90, "_nv052204rm"), (pmu, 0xad8, "_nv052256rm"),
            (falcon, 0x1e0, "_nv028457rm")):
        require(emu.q(base + offset) == emu.by_name[target],
                f"binding {offset:#x}: {emu.function_at(emu.q(base + offset))} expected {target}")
    require(emu.d(falcon + 0x650) == 1 and not emu.b(falcon + 0x3af)
            and not emu.b(falcon + 0x3a4) and not emu.d(pmu + 0xd8c)
            and not emu.d(gpu + 0x69e4) and not emu.b(gpu + 0x998), "unsupported profile")
    image, metadata = assets(emu, invoke, gpu, pmu, hal, falcon, source, decode, acr)
    clock, fuse = emu.allocate(0x200), emu.allocate(0x200)
    clk_fn, fuse_fn, lookup_fn, next_fn, child_fn = (emu.allocate(16) for _ in range(5))
    emu.wq(pmu + 0xb10 + 0x60, child_fn)
    emu.wq(gpu + 0x2058, clock)
    emu.wq(gpu + 0x1e78, fuse)
    emu.wq(gpu + 0x1f48, emu.allocate(0x400))
    emu.wq(clock + 0x198, clk_fn)
    emu.wq(fuse + 0x150, fuse_fn)
    instance, memory = emu.allocate(0x100), emu.allocate(0x100)
    emu.wq(space + 0x88, instance)
    emu.wq(instance + 0x58, memory)
    emu.wq(instance + 0x60, 2)
    # A single mapped surface with a synthetic virtual address.
    registry, table = emu.allocate(0x200), emu.allocate(8)
    surface, mapped = emu.allocate(0x80), emu.allocate(0x100)
    emu.wq(owner + 0x18e0, registry)
    emu.wd(registry, 1)
    emu.wq(registry + 8, table)
    emu.wd(registry + 0x18, 1)
    emu.wq(registry + 0x38, lookup_fn)
    emu.wq(registry + 0x40, next_fn)
    emu.wq(table, surface)
    emu.wq(surface + 0x30, mapped)
    backing, cpu_map = emu.allocate(0x100), emu.allocate(0x10610)
    emu.wq(mapped + 0x58, backing)
    emu.wq(surface + 0x38, backing)
    emu.wq(surface + 0x40, cpu_map)
    # Virtual framebuffer mapping, one new address space. The DMA service
    # supplies the first-use callback, as in pmu_original_environment.py.
    require(not emu.b(pmu + 0x428), "physical mapping policy")
    manager, dma, gmmu, bus, vas = (emu.allocate(0x500) for _ in range(5))
    page_fn, flush_fn = emu.allocate(16), emu.allocate(16)
    for offset, obj in ((0x1ed0, manager), (0x1fb0, dma), (0x1f90, gmmu), (0x1f80, bus)):
        emu.wq(gpu + offset, obj)
    emu.wq(manager + 0x358, page_fn)
    emu.wq(bus + 0x4a8, flush_fn)
    emu.wq(pmu + 0xda8, vas)
    emu.wq(mapped + 0x48, pmu)
    snapshots = [(p, emu.read(p, n)) for p, n in (
        (gpu, 0x8000), (owner, 0x2008), (falcon, 0x3000), (state, 0x88),
        (instance, 0x100), (mapped, 0x100), (surface, 0x80), (cpu_map + 0x10600, 16))]
    events, original, dmem, prefix, resets, reports = [], [], [], [], [], []
    mapping_calls = []

    def service(name, args):
        trace = events if original else prefix
        require(len(trace) < 160, "resident service budget")
        low = [a & 0xffffffff for a in args]
        if name in (unload.READ, unload.WRITE):
            require(args[:3] == [gpu + 0x4120, 0, 0], "register service owner")
            reg = low[3]
            if name == unload.READ:
                require(reg in reads, f"unmodelled register {reg:#x}")
                queue = reads[reg]
                value = queue.pop(0) if len(queue) > 1 else queue[0]
                trace.append(f"r:{reg:x}:{value:x}")
                return value
            trace.append(f"w:{reg:x}:{low[4]:x}")
            if reg == 0x10a1c4:
                dmem.append(low[4])
        elif name == child_fn:
            require(args[:2] == [gpu, pmu + 0xb10], "PMU child")
            trace.append("child")
        elif name == page_fn:
            require(args[:5] == [gpu, manager, backing, 0, 1], "page-size request")
            trace.append(f"ps:{inputs['surface']:x}:0:1:{inputs['pagesize']:x}")
            return inputs["pagesize"]
        elif name == "_nv026096rm":
            flags = 0 if inputs["cache"] else 0x10
            require(args == [gpu, dma, vas, backing, mapped + 0x70, flags]
                    and [emu.stack_argument(i) for i in range(3)] == [0, 0, 0xffffffffffffffff]
                    and not emu.q(args[4]), "DMA mapping contract")
            trace.append(f"vm:{inputs['surface']:x}:{inputs['size']:x}:{flags:x}:0:0:ffffffffffffffff:{inputs['mapping']:x}")
            if inputs["mapping"]:
                return inputs["mapping"]
            trace.append("pin")
            emu.wq(args[4], inputs["va"])
            emu.nested("_nv052399rm", (gpu, pmu, vas, 1), lambda rc: rc & 0xffffffff)
            return None
        elif name == "_nv040832rm":
            require(args[:4] == [gmmu, memory, vas, 0xffffffff]
                    and up.STACK <= args[4] <= up.STACK + 0x100000 - 32
                    and emu.read(args[4], 32) == bytes(2) + b"\x01" + bytes(29), "instance arguments")
            trace.append(f"vi:{inputs['instance']:x}:ffffffff:{inputs['init']:x}")
            return inputs["init"]
        elif name == flush_fn:
            require(args[:3] == [gpu, bus, 1], "bus flush")
            trace.append("kb:1")
        elif name == "_nv039553rm":
            require(args[:2] == [gpu, bus], "flush owner")
            trace.append("kf")
        elif name == "_nv018651rm":
            require(inputs["cpu_fail"] and args[2] == backing, "unexpected CPU mapping")
            return 0
        elif name == unload.SECTION:
            trace.append(f"gs:{low[3]:x}")
        elif name == "_nv031034rm":
            trace.append(f"fs:{low[1]:x}:{low[2]:x}:0")
        elif name == "_nv031133rm":
            trace.append(f"rf:{low[1]:x}:{low[2]:x}:{low[3] & 0xff:x}")
        elif name == "_nv031415rm":
            require(args[0] == gpu, "GPU lock owner")
            return 1
        elif name == "_nv031481rm":
            require(low[0] == 1 and low[2] == 0 and up.STACK <= args[1] < up.STACK + 0x100000,
                    "idle interrupt service")
            trace.append("is:0")
        elif name == pg:
            trace.append("pg")
        elif name == capture:
            require(args[:3] == [gpu, pmu, 1], "diagnostic capture")
            trace.append("dump:1")
        elif name == unload.ADDRESS:
            if args[:3] == [backing, 1, 0]:
                return inputs["surface"]
            require(args[:3] == [memory, 1, 0], "instance backing")
            return inputs["instance"]
        elif name == "os_mem_set":
            if not original:
                ptr, value, count = args[:3]
                require(up.STACK <= ptr <= up.STACK + 0x100000 - count
                        and count <= 0x100 and value == 0, "unexpected stack fill")
                emu.write(ptr, bytes(count))
                return ptr
            require(args[:3] == [pmu + 0xd30, 0, 48], "argument clear")
            emu.write(args[0], bytes(48))
            return args[0]
        elif name == clk_fn:
            require(args[:3] == [gpu, clock, 0x13] and up.STACK <= args[3] < up.STACK + 0x100000,
                    "clock domain")
            trace.append(f"ck:13:{inputs['clk']:x}:{inputs['freq']:x}")
            if not inputs["clk"]:
                emu.wd(args[3], inputs["freq"])
            return inputs["clk"]
        elif name == fuse_fn:
            require(args[:2] == [gpu, fuse] and up.STACK <= args[2] < up.STACK + 0x100000, "fuse")
            trace.append(f"fu:{inputs['fuse']:x}:{inputs['fusev']:x}")
            emu.wb(args[2], inputs["fusev"])
            return inputs["fuse"]
        elif name == lookup_fn:
            require(args[:2] == [registry, 0], "surface index")
            return surface
        elif name == next_fn:
            require(args[0] == registry and up.STACK <= args[1] < up.STACK + 0xfffff,
                    "surface iterator")
            index = struct.unpack("<H", emu.read(args[1], 2))[0]
            require(index in (0xffff, 0), "invalid surface index")
            if index == 0:
                return 0
            emu.write(args[1], bytes(2))
            return surface
        elif name == "_nv059509rm":
            require(args[0] == gpu + 0x1e08 and low[2:4] == [0, 0], "timeout setup")
            trace.append("ts:0:0")
        elif name == "_nv059505rm":
            require(args[0] == gpu + 0x1e08 and timers, f"unplanned wait {low[2]:x}")
            result = timers.pop(0)
            trace.append(f"tc:{low[2]:x}:{result:x}")
            return result
        elif name == "_nv028817rm":
            require(args[1] == pmu + 0xe8, "wrong Falcon owner")
            return falcon
        else:
            require(name in (unload.LOG, unload.ASSERTION, unload.ERROR), "unknown service")
            if name == unload.ERROR:
                reports.append([low[0], low[1]])
        return 0

    def record(_cpu, pc, _size, _user):
        target = emu.function_at(pc)
        if target == "_nv051841rm" or original:
            original.append(target)
        else:
            mapping_calls.append(target)

    def observe_surface(cpu, pc, _size, _user):
        args = [cpu.reg_read(reg) for reg in up.ARGS]
        address = inputs["surface"]
        if pc == emu.by_name["_nv052575rm"]:
            require(args[:2] == [gpu, surface + 0x38] and args[3] == 0, "CPU mapping")
            suffix = ":fail" if inputs["cpu_fail"] else ""
            prefix.append(f"m:{address:x}:{inputs['size']:x}:0{suffix}")
        else:
            require(args[:5] == [gpu, surface, 0x10600, 0x10, 0]
                    and emu.q(cpu_map + 0x10600) == address, "surface store")
            prefix.append(f"s:{address+0x10600:x}+8")

    services = (unload.READ, unload.WRITE, unload.ADDRESS, unload.LOG,
                          unload.ASSERTION, unload.ERROR, "os_mem_set", "_nv028817rm",
                          "_nv059509rm", "_nv059505rm", clk_fn, fuse_fn, lookup_fn,
                          child_fn, page_fn, flush_fn, "_nv026096rm", "_nv040832rm",
                          "_nv039553rm", "_nv018651rm", next_fn, unload.SECTION,
                          "_nv031034rm", "_nv031133rm", "_nv031415rm", "_nv031481rm", pg, capture)

    def install_services():
        return [emu.install(name, lambda args, name=name: service(name, args)) for name in services]

    hooks = install_services()

    def reset_return(cpu, _pc, _size, _user):
        resets.append(cpu.reg_read(up.UC_X86_REG_RAX) & 0xffffffff)

    for offset in (0x9f5ed6, 0x9f5eed, 0x9fff9e, 0x9fffbd):
        pc = up.BASES[".text"] + offset
        hooks.append(emu.cpu.hook_add(UC_HOOK_CODE, reset_return, begin=pc, end=pc))
    for symbol in ("_nv052575rm", "_nv052565rm"):
        pc = emu.by_name[symbol]
        hooks.append(emu.cpu.hook_add(UC_HOOK_CODE, observe_surface, begin=pc, end=pc))
    for symbol in ("052610", "052346", "052341", "052399", "052304", "052296",
                   "051841", "052272", "052277", "052288", "052284", "051947",
                   "051929", "052607", "028452", "028457", "052204", "052256"):
        pc = emu.by_name["_nv" + symbol + "rm"]
        hooks.append(emu.cpu.hook_add(UC_HOOK_CODE, record, begin=pc, end=pc))
    rows = []
    post_load = []
    try:
        for label, config in scenarios():
            for ptr, saved in snapshots:
                emu.write(ptr, saved)
            events.clear()
            resets.clear()
            reports.clear()
            prefix.clear()
            mapping_calls.clear()
            dmem.clear()
            original.clear()
            inputs = dict(instance=0x12345000, va=0x4000000, size=0x207a00, vector=emu.d(image + 0x60),
                          os=emu.d(image + 0xc), clk=0, freq=540000, fuse=0x56, fusev=0,
                          g90c=0, g916=0, g6d59=0, cb0=0, fs13=0, fs7=0,
                          surface=0x1234abc000, mapping=0, init=0, pagesize=0, cpu_fail=0, cache=1)
            inputs.update(config.get("settings", {}))
            for offset in (0x90c, 0x916, 0x6d59):
                emu.wb(gpu + offset, inputs[f"g{offset:x}"])
            emu.wd(pmu + 0xcb0, inputs["cb0"])
            # _nv052522rm at .text+0xa0b3de, then _nv052601rm. The cache
            # attribute reaches backing+7c, tested by _nv052341rm.
            require(not emu.b(gpu + 0x914) and not emu.b(gpu + 0x52fc), "non-VID profile")
            emu.wd(mapped + 0x60, 2)
            emu.wd(mapped + 0x64, inputs["cache"])
            emu.wd(backing + 0x7c, inputs["cache"])
            emu.wq(mapped + 0x50, inputs["size"])
            if inputs["cpu_fail"]:
                emu.wq(surface + 0x40, 0)
            reads = {0x10a108: [0x400e0100], 0x10a048: [4], 0x10a090: [0x40],
                     0x10ac0c: [1], 0x10a268: [0x100], 0x10a100: [0x20], 0x10a130: [0x80]}
            reads.update({0x10a3c0: [0], 0x1221fc: [0], 0x10a3c4: [0x77],
                          0x10a040: [0x300], 0x10a10c: [0x80], 0x10a04c: [0], 0: [0x134000a1]})
            reads.update({reg: list(vals) for reg, vals in config.get("reads", {}).items()})
            if label.startswith("wait_"):
                reads[0x10ac0c].insert(0, 1)
            read_inputs = " ".join(f"{r:x}=" + ",".join(f"{x:x}" for x in vals)
                                   for r, vals in sorted(reads.items()))
            timers = list(config.get("timers", ()))
            checks = ",".join(f"{x:x}" for x in timers)
            invoke("_nv051860rm", gpu, owner)
            status = emu.cpu.reg_read(up.UC_X86_REG_RAX) & 0xffffffff
            arguments = emu.read(pmu + 0xd30, 48)
            require(not timers and not emu.continuations, "unused timer or nested callback")
            require(emu.q(cpu_map + 0x10600) == (inputs["surface"] if original else 0)
                    and emu.q(cpu_map + 0x10608) == 0, f"{label}: surface address")
            if dmem:
                require(len(dmem) == 12 and struct.pack("<12I", *dmem) == arguments, "DMEM bytes")
            rows.append(dict(name=label, status=status, state=emu.d(state + 0x80),
                             state_84=emu.d(state + 0x84), counter=emu.d(state + 0x60),
                             settings=" ".join(f"{k}={v:x}" for k, v in inputs.items()),
                             reads=read_inputs, checks=checks, dmem_words=len(dmem),
                             arguments_sha256=sha(arguments), trace_sha256=sha(" ".join(prefix + events).encode()),
                             events=list(events), calls=list(original), prefix=list(prefix),
                             reset=list(resets), diagnostics=list(reports), mapping_calls=list(mapping_calls),
                             mapped_index=emu.b(mapped + 0x78)))
            verify(rows[-1], inputs)
            if label == "nominal":
                post_load = [(ptr, emu.read(ptr, len(data))) for ptr, data in snapshots]
    finally:
        for hook in hooks:
            emu.cpu.hook_del(hook)
    require(len({row["name"] for row in rows}) == len(rows) == 57, "incomplete matrix")
    require(all(row["status"] or row["state"] == 2 for row in rows)
            and sum(row["status"] == 0 for row in rows) == 42, "unexpected start count")
    require(post_load, "missing nominal Load")
    for ptr, saved in post_load:
        emu.write(ptr, saved)
    expired, readiness = check_wait(emu, invoke, gpu, pmu, falcon, post_load)
    # A separate explicit entry on the expired snapshot. The wait itself
    # does not invoke this reset. It is not proof of recovery on a card.
    hooks = install_services()
    recovery = []
    try:
        for label, overrides, checks, expected in recovery_cases():
            for ptr, saved in expired:
                emu.write(ptr, saved)
            original.clear()
            prefix.clear()
            dmem.clear()
            reports.clear()
            reads = {0x10a3c0: [0], 0x1221fc: [0], 0x10a3c4: [0x77], 0x10a040: [0x300],
                     0x10a10c: [0x80], 0x10a04c: [0], 0: [0x134000a1], **overrides}
            timers = list(checks)
            read_inputs = " ".join(f"{reg:x}=" + ",".join(f"{x:x}" for x in values)
                                   for reg, values in sorted(reads.items()))
            invoke("_nv052253rm", gpu, pmu + 0xa00)
            result = emu.cpu.reg_read(up.UC_X86_REG_RAX) & 0xffffffff
            require(result == expected and not timers and not dmem and not emu.b(falcon + 0x583)
                    and not any(op.startswith(("w:10a104:", "w:10a100:", "w:10a130:", "w:10a080:"))
                                for op in prefix), f"{label}: unexpected recovery result {result}")
            require(prefix.count("dump:1") == int(label in ("initial_timeout", "idle_timeout")),
                    f"{label}: unexpected reset diagnostics")
            recovery.append("|".join((label, "fs13=0 fs7=0", read_inputs,
                                      ",".join(f"{x:x}" for x in checks), f"{result:x}",
                                      " ".join(prefix))) + "\n")
    finally:
        for hook in hooks:
            emu.cpu.hook_del(hook)
    return dict(source_sha256=DIGEST, requested_chip="gp104", physical_gpu_access=False,
                firmware_executed=False, pmu_ready=False, light_secure_state_supplied=False,
                single_pmu_list_supplied=True, wpr_placement_executed=False,
                pmu_recovery_validated=False, firmware_authenticated=False,
                start_requested=42, early_returns=15,
                mapping_scope="virtual single surface, DMA mapping and first pin notification supplied",
                recovery=dict(scope="explicit _nv052253rm on a copy of the no-INIT timeout state",
                              vectors=recovery, vectors_sha256=sha("".join(recovery).encode())),
                scope="resident _nv051860rm through _nv051841rm, synthetic memory and register services",
                configuration_stop=".text+0x579072", payload_exported=False,
                timeout_policy=check_deadlines(emu, invoke, gpu, rows, resident=True),
                firmware=metadata, readiness=readiness, vectors_sha256=sha(vector_bytes(rows)), cases=rows)
