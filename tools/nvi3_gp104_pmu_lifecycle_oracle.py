"""GP104 host-side LS selection and readiness. No GPU or Falcon execution."""
import struct

from unicorn import UC_HOOK_CODE
import rmapi_binary_emulator as up
import nvi3_gp104_acr_unload_oracle as unload
from nvi3_gp104_firmware_provenance import require, sha


def prepare_client(emu, invoke, gpu, pmu, falcon, acr, lsfm, payloads):
    """Run image preparation and single-PMU WPR registration, without a grant."""
    require(not emu.b(falcon + 0x3a7) and not emu.b(falcon + 0x408)
            and not emu.d(lsfm + 0x198) and not emu.q(lsfm + 0x1a0)
            and not emu.d(gpu + 0x3e00) and not emu.b(gpu + 0x4de4)
            and not emu.b(acr + 0x37b) and not emu.b(acr + 0x392)
            and not emu.q(acr + 0x3a8) and not emu.q(lsfm + 0x1a8),
            "dirty LS input")
    for base, slot, symbol in ((emu.q(pmu), 0x3a8, "_nv052184rm"), (lsfm, 0x118, "_nv043233rm"),
                               (pmu, 0x3d8, "_nv052308rm"), (acr, 0x1a8, "_nv016941rm")):
        require(emu.q(base + slot) == emu.by_name[symbol], f"LS binding {symbol}")
    emu.wq(gpu + 0x2318, acr)
    emu.wq(gpu + 0x3bc8, falcon)
    emu.wd(gpu + 0x3e00, 1)
    live, guard, reads, requests = {}, bytes([0xa5]) * 32, [], []
    debug = 0

    def writable(address, length):
        return (up.STACK <= address <= up.STACK + 0x100000 - length or
                any(p <= address <= p + n - length for p, n in live.items()))

    def service(name, args):
        if name == "_nv052687rm":
            size = args[0]
            require(0 < size <= 0x80000 and sum(live.values()) + size <= 0x200000, "LS heap")
            address = emu.allocate(size + len(guard), fill=0xa5)
            live[address] = size
            return address
        if name == "_nv052701rm":
            if args[0]:
                size = live.pop(args[0])
                require(emu.read(args[0] + size, len(guard)) == guard, "LS free bounds")
        if name in ("os_mem_set", "os_mem_copy"):
            dst, src, count = args[:3]
            require(count <= 0x80000 and writable(dst, count), f"LS write {name} {count}")
            data = emu.read(src, count) if name == "os_mem_copy" else bytes([src & 255]) * count
            emu.write(dst, data)
            return dst
        if name == unload.READ:
            require(args[:4] == [gpu + 0x4120, 0, 0, 0x10ac08], "LS mode register")
            reads.append(debug)
            return debug << 20
        return 0

    def observe_request(cpu, pc, size, unused):
        args = [cpu.reg_read(reg) for reg in up.ARGS[:4]]
        require(args[:2] == [gpu, acr] and args[3] == lsfm + 0x1a8
                and up.STACK <= args[2] <= up.STACK + 0x100000 - 24, "region request")
        requests.append(struct.unpack("<5IB", emu.read(args[2], 21)))

    hooks = [emu.install(symbol, lambda args, n=symbol: service(n, args)) for symbol in
             ("_nv052687rm", "_nv052701rm", "os_mem_copy", "os_mem_set", "_nv049765rm",
              unload.READ, unload.LOG, unload.ASSERTION, unload.ERROR)]
    pc = emu.by_name["_nv016949rm"]
    hooks.append(emu.cpu.hook_add(UC_HOOK_CODE, observe_request, begin=pc, end=pc))
    vectors, registrations = [], []
    try:
        invoke("_nv028614rm", gpu, falcon)
        image = emu.q(falcon + 0x3e8)
        code = emu.q(falcon + 0x3e0)
        sig = emu.q(falcon + 0x3f0)
        require(not emu.cpu.reg_read(up.UC_X86_REG_RAX) & 0xffffffff and emu.b(falcon + 0x408)
                and live.get(code) == len(payloads[0x23]) and live.get(image) == len(payloads[0x12])
                and live.get(sig) == 0x8c8 and emu.d(falcon + 0x608) == 0
                and emu.read(image, 940) == payloads[0x12] and emu.read(code, 300288) == payloads[0x23]
                and emu.read(sig + 8, 192) == payloads[0], "native PMU preparation")
        alternate = emu.allocate(8)
        emu.wd(alternate, 1)
        saved = [(p, emu.read(p, n)) for p, n in ((falcon, 0x3000), (lsfm, 0x1000),
                 (acr, 0x2000), (sig, 0x8c8))]
        # Each row starts with a new LS manager. Only the final, unmodified
        # production record is retained for the independent Load scenarios.
        for mask, disabled, first, debug, record in (
                (1, 0, 2, 0, 0), (0x80, 0, 2, 0, 0), (0, 1, 2, 0, 0), (0, 0, 1, 0, 0),
                (0, 0, 2, 0, 1), (0, 0, 2, 0, 2), (0, 0, 2, 1, 3), (0, 0, 2, 0, 3),
                (0, 0, 2, 1, 2), (0, 0, 2, 1, 0), (0, 0, 2, 0, 0)):
            for p, data in saved:
                emu.write(p, data)
            reads.clear()
            requests.clear()
            emu.wd(lsfm + 0x198, mask)
            emu.wb(acr + 0x37b, disabled)
            if first == 1:
                emu.wq(falcon + 0x5e0, alternate)
            if record == 1:
                emu.wq(falcon + 0x3f0, 0)
            elif record in (2, 3):
                # Negative fixture in emulator RAM only. Never edit the source.
                emu.write(sig + 8 + (record - 2) * 32, bytes(32))
            invoke("_nv043236rm", gpu, lsfm)
            count = struct.unpack("<H", emu.read(lsfm + 0x192, 2))[0]
            node = emu.q(lsfm + 0x1a0)
            require(count in (0, 1) and bool(count) == bool(node) and len(requests) <= 1,
                    "LS client count")
            if node:
                require(live.get(node) == 0x1518 and emu.q(node + 0x1510) == falcon
                        and not emu.q(node) and emu.read(node + 0x30, 192) == emu.read(sig + 8, 192),
                        "LS record copy")
            status = emu.cpu.reg_read(up.UC_X86_REG_RAX) & 0xffffffff
            entry, record_out = emu.q(acr + 0x3a8), emu.q(lsfm + 0x1a8)
            if requests:
                region, used, align, attr0, attr1, external = requests[0]
                require(used == emu.d(lsfm + 0x194) > 0 and align == 0x20000
                        and record_out == entry + 0x20 and live.get(entry) == 0x38
                        and not emu.q(entry) and not emu.d(record_out)
                        and not emu.q(record_out + 8) and not emu.d(record_out + 16),
                        f"LS registration {requests[0]} status={status:#x}")
                registered = struct.unpack("<5IB", emu.read(entry + 8, 21))
                require(registered == (region, (used + align - 1) & -align, align, attr0,
                                        attr1, external), "ACR registration mismatch")
                registrations.append(dict(row=len(vectors), request=requests[0],
                                          registered=registered, descriptor=0))
            else:
                require(not entry and not record_out, "unexpected ACR registration")
            if mask & 1 or disabled or first == 1 or record == 1:
                require(status == 0 and not count and not emu.b(falcon + 0x3a7), "LS exclusion")
            elif record == 2 + debug:
                require(status == 0x57 and count and emu.b(falcon + 0x3a7)
                        and emu.b(falcon + 0x3a8), "LS empty selected slot")
            else:
                require(status == 0 and requests and count and emu.b(falcon + 0x3a7)
                        and not emu.b(falcon + 0x3a8), "LS region request")
            cols = [mask, disabled, first, debug, record, emu.d(lsfm + 0x198), count,
                    emu.b(falcon + 0x3a7), emu.b(falcon + 0x3a8), emu.b(falcon + 0x3aa),
                    len(reads), int(bool(requests)), status]
            vectors.append(" ".join(f"{word:x}" for word in cols) + "\n")
        require(requests and len(registrations) == 5 and emu.b(falcon + 0x3a7) and not emu.b(falcon + 0x3a8)
                and emu.read(sig + 8, 192) == payloads[0], "normal LS request absent")
        require(all(emu.read(p + n, len(guard)) == guard for p, n in live.items()), "LS bounds")
        return image, dict(scope="single PMU list, native registration, no WPR grant",
                           registrations=registrations,
                           authentication_executed=False, vectors=vectors,
                           vectors_sha256=sha("".join(vectors).encode()))
    finally:
        for hook in hooks:
            emu.cpu.hook_del(hook)


def check_wait(emu, invoke, gpu, pmu, falcon, snapshot):
    """Start with the exact host state at return from the nominal Load."""
    provider = emu.q(pmu + 0xb08)
    require(emu.q(provider + 0x50) == falcon and emu.d(provider - 8 + 0x80) == 2
            and not emu.b(falcon + 0x583) and not emu.b(provider + 0x48)
            and not emu.b(gpu + 0x4de2) and not emu.b(gpu + 0x90e), "post-Load lifecycle")
    vectors, events = [], []

    def observe(_cpu, _address, _size, _user):
        require(len(events) < 64, "readiness budget")
        events.append("ready")

    def service(name, args):
        require(len(events) < 64, "wait service budget")
        if name == "_nv037739rm":
            require(args[0] == gpu and args[1] == emu.q(gpu + 0x2110) and args[3] == 0
                    and up.STACK <= args[2] <= up.STACK + 0x100000 - 24
                    and struct.unpack("<3Q", emu.read(args[2], 24)) == (0x4086, 0, 0),
                    "PMU interrupt service")
            events.append("service")
            if events.count("service") == ready_on:
                # Only this synthetic notification can advance the two fields.
                emu.wb(falcon + 0x583, 1)
                emu.wb(provider + 0x48, 0)
        elif name == "_nv049674rm":
            require(up.STACK <= args[0] <= up.STACK + 0x100000 - 8, "clock output")
            events.append("clock")
            emu.wq(args[0], events.count("clock") * 100)
        elif name == "_nv059509rm":
            require(args[0] == gpu + 0x1e08 and args[2:4] == [0, 0], "wait timer")
            events.append("begin")
        elif name == "_nv059505rm":
            require(args[0] == gpu + 0x1e08 and args[2] == 0x74b, "wait timeout site")
            events.append("check")
            return 0x65 if events.count("service") == expires_on else 0
        elif name == "os_mem_set":
            ptr, value, count = args[:3]
            require(up.STACK <= ptr <= up.STACK + 0x100000 - count
                    and count <= 0x100 and value == 0, "interrupt mask")
            emu.write(ptr, bytes(count))
            return ptr
        elif name == unload.LOG and args[1] in (0xd672000, 0x7532000):
            events.append(f"log:{args[2]:x}")
        return 0

    hooks = [emu.install(symbol, lambda args, n=symbol: service(n, args)) for symbol in
             ("_nv037739rm", "_nv049674rm", "_nv059509rm", "_nv059505rm",
              "os_mem_set", unload.LOG, unload.ASSERTION, unload.ERROR)]
    pc = emu.by_name["_nv015256rm"]
    hooks.append(emu.cpu.hook_add(UC_HOOK_CODE, observe, begin=pc, end=pc))
    try:
        # First row leaves the return state untouched, with no supplied INIT.
        cases = [(1, 0, 0, 0, 0, 2)]
        for finite in (0, 1):
            for mode in range(4):
                for case in ((1, 0, 0, 2), (0, 0, 1, 2), (1, 1, 2, 2),
                             (0, 0, 3, 2), (0, 0, 4, 2), (0, 1, 4, 3)):
                    cases.append((finite, mode, *case))
        counts = {0: 0, 0x3f: 0, 0x65: 0}
        for i, (finite, mode, initialized, faulted, ready_on, expires_on) in enumerate(cases):
            if i:
                for ptr, saved in snapshot:
                    emu.write(ptr, saved)
                emu.wb(gpu + 0x4de2, mode & 1)
                emu.wb(gpu + 0x90e, mode >> 1)
                emu.wb(falcon + 0x583, initialized)
                emu.wb(provider + 0x48, faulted)
            events.clear()
            invoke("_nv051854rm", gpu, pmu - 8, finite)
            rc = emu.cpu.reg_read(up.UC_X86_REG_RAX) & 0xffffffff
            ready = emu.b(falcon + 0x583) and not emu.b(provider + 0x48)
            require((rc == 0) == bool(ready) and rc in counts, f"wait {i} status {rc}")
            counts[rc] += 1
            if not i:
                require(rc == 0x65 and events.count("service") == 3, "missing INIT accepted")
                expired = [(ptr, emu.read(ptr, len(saved))) for ptr, saved in snapshot]
            row = (finite, mode, initialized, faulted, ready_on, expires_on, rc)
            vectors.append(" ".join(f"{word:x}" for word in row) + ";" + " ".join(events) + "\n")
    finally:
        for hook in hooks:
            emu.cpu.hook_del(hook)
    require(counts == {0: 39, 0x3f: 5, 0x65: 5}, "incomplete readiness coverage")
    return expired, dict(scope="post-Load host wait, synthetic interrupt delivery and clock",
                         without_init=0x65, vectors=vectors, vectors_sha256=sha("".join(vectors).encode()))


def recovery_cases():
    yield "reset", {}, (), 0
    yield "initial_timeout", {0x10a04c: [1, 1, 0]}, (0x65,), 0
    yield "denied", {0x10a3c4: [0]}, (), 0x1b
    yield "scrub_timeout", {0x10a10c: [6]}, (0x65,), 0x65
    yield "scrub_late_ack", {0x10a10c: [6, 0]}, (0x65,), 0
    yield "scrub_error", {0x10a10c: [2]}, (0x56,), 0x56
    yield "idle_timeout", {0x10a04c: [0, 1]}, (0x65,), 0x65
    yield "idle_late_ack", {0x10a04c: [0, 1, 0]}, (0x65,), 0


def lifecycle_bytes(report):
    groups = (("ls", report["firmware"]["admission"]), ("wait", report["readiness"]),
              ("reset", report["recovery"]))
    return "".join(f"{key} {row}" for key, group in groups for row in group["vectors"]).encode("ascii")
