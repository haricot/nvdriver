"""Original GP104 unload entry and PMU launcher preconditions.

Called after the original mode 6 decoder. All register and descriptor services
are synthetic. No DMA, physical PMU operation or image export.
"""
import struct

from unicorn import UC_HOOK_CODE
import rmapi_binary_emulator as up
from nvi3_gp104_firmware_provenance import bundle, require, sha
from nvi3_gp104_nvdec_bundle_audit import decoded

UNLOAD = "_nv016962rm"
BODY = "_nv016972rm"
GATE = "_nv016925rm"
REGION = "_nv016745rm"
COUNT = "_nv016916rm"
PRECHECK = "_nv031156rm"
READ = "_nv053907rm"
WRITE = "_nv053912rm"
SELECT = "_nv016965rm"
GETTER = "_nv052308rm"
VERSION = "_nv016945rm"
CREATE = "_nv043694rm"
ALLOCATE = "_nv043691rm"
SECTION = "_nv031478rm"
MAP = "_nv043739rm"
UNMAP = "_nv043773rm"
ADDRESS = "_nv043721rm"
LAUNCHER = "_nv052043rm"
BUSY_THUNK = "_nv004583rm"
BUSY = "_nv051835rm"
AVAILABLE = "_nv052224rm"
SAVE_MAILBOX = "_nv052261rm"
LOADER_BUNDLE = "_nv052066rm"
MC_GATE = "_nv043581rm"
MC_DEVICE = "_nv043589rm"
DELAY = "_nv049598rm"
RESET = "_nv052192rm"
RESET_STATE = "_nv052223rm"
RESET_CALL = 0xa1cb6b
RUN_STATUS = "_nv016730rm"
SECONDARY = "_nv016938rm"
FALCON_READ = "_nv028672rm"
FREE = "_nv043704rm"
DESTROY = "_nv043699rm"
LOG = "_nv047869rm"
ERROR = "_nv046747rm"
ASSERTION = "_nv046745rm"
SERVICES = (PRECHECK, WRITE, READ, DELAY, CREATE, ALLOCATE, SECTION, MAP, UNMAP,
            ADDRESS, FREE, DESTROY, LOG, ERROR, ASSERTION)
BUS_ADDRESS = 0x1_2345_6000
WPR_INDEX = 0x100cd4
PMU_REGISTER = 0x10ac08
PMU_MAILBOX = 0x10a040
SAVED_VALUE = 0x12345678
CACHED_VALUE = 0xabcdef01


def probe_status(emu, invoke, gpu, acr, pmu):
    require(emu.q(acr + 0x158) == emu.by_name[RUN_STATUS]
            and emu.q(acr + 0x1a0) == emu.by_name[SECONDARY]
            and emu.b(acr + 0x37f) == 1, "unexpected GP104 status binding")
    sec2, holder, falcon = emu.allocate(0x200), emu.allocate(0x20), emu.allocate(0x800)
    emu.wq(sec2 + 0x1b8, holder)
    emu.wq(holder + 0x18, falcon)
    previous = emu.q(gpu + 0x2308)
    emu.wq(gpu + 0x2308, sec2)
    pmu_falcon = emu.q(emu.q(pmu + 0x200) + 0x18)
    for engine, base in ((falcon, 0x87000), (pmu_falcon, 0x10a000)):
        emu.wd(engine + 0x548, base)
        emu.wb(engine + 0x581, 1)
    reads, diagnostics = [], []

    def read(args):
        require(args[:3] == [gpu + 0x4120, 0, 0] and args[4] == 0 and len(reads) < 3,
                "unexpected status register service")
        reads.append(args[3])
        return words[len(reads) - 1]

    def log(args):
        require(args[0] == 0xe5f295a and len(diagnostics) < 8, "unexpected status log")
        diagnostics.append(args[1])
        return 0

    rows = []
    hooks = [emu.install(READ, read), emu.install(LOG, log)]
    try:
        for use_sec2, base in ((1, 0x87000), (0, 0x10a000)):
            emu.wb(acr + 0x37f, use_sec2)
            for first in (*range(256), 0x100, 0x80000000, 0xbad00002, 0xcafebeef, 0xffffffff):
                reads.clear()
                diagnostics.clear()
                emu.calls.clear()
                words = (first, first ^ 0x55, first ^ 0xaa)
                invoke(RUN_STATUS, gpu, acr, 6)
                result = emu.cpu.reg_read(up.UC_X86_REG_RAX) & 0xffffffff
                expected = [RUN_STATUS, FALCON_READ, READ, FALCON_READ, READ]
                offsets = [base + 0x40, base + 0x44]
                if first == 0xb:
                    expected.extend([SECONDARY, FALCON_READ, READ])
                    offsets.append(base + 0x44)
                require([method for method in emu.calls if method != LOG] == expected
                        and reads == offsets, f"status access mismatch {first:#x}")
                require(result == (0xffff if first else 0)
                        and (diagnostics[:1] == [0x53b0000] if first else not diagnostics),
                        f"status result mismatch {first:#x}")
                rows.append({"acr_37f": use_sec2, "status": result,
                             "reads": [[reg, word] for reg, word in zip(reads, words)]})
    finally:
        for hook in hooks:
            emu.cpu.hook_del(hook)
        emu.wb(acr + 0x37f, 1)
        emu.wq(gpu + 0x2308, previous)
    trace = b"".join(struct.pack("<III", row["acr_37f"], row["status"], len(row["reads"]))
                     + b"".join(struct.pack("<II", *pair) for pair in row["reads"])
                     for row in rows)
    return {"entry": RUN_STATUS, "invoked_separately": True, "image_type": 6,
            "trace_sha256": sha(trace),
            "synthetic_falcon_bases": True, "default_acr_37f": 1, "cases": rows}


def bind_launcher(emu, invoke, pmu, hal, source):
    rodata = up.BASES[".rodata"]
    implementation = emu.allocate(0x88)
    for index, offset in enumerate((0x4dc9ea0, 0x4dc9eb8, 0x4dc9ed0)):
        emu.wq(implementation + 8 * index, rodata + offset)
    for offset, base in ((0x68, 0x10), (0x70, 8), (0x78, 0)):
        emu.wq(implementation + offset, implementation + base)
    require(emu.q(emu.by_name["_nv003201rm"] + 0x10) == emu.by_name["_nv006348rm"]
            and emu.q(emu.q(implementation + 8) + 0x60) == emu.by_name[BUSY_THUNK]
            and emu.q(emu.q(implementation) + 0xd0) == emu.by_name[BUSY],
            "unexpected PMU state dispatch")
    invoke("_nv005245rm", implementation, emu.by_name["_nv003215rm"])
    interface = emu.cpu.reg_read(up.UC_X86_REG_RAX)
    require(interface == implementation + 8, "unexpected PMU state cast")
    emu.wq(pmu + 0xb08, interface)
    holder, falcon = emu.allocate(0x20), emu.allocate(0x800)
    emu.wq(pmu + 0x200, holder)
    emu.wq(holder + 0x18, falcon)
    emu.wq(interface + 0x50, falcon)
    engine = pmu + 0xa00
    invoke("_nv006032rm", engine, hal)
    invoke("_nv005854rm", engine, hal)
    emu.wq(engine + 0x100, falcon)
    require(emu.q(engine + 0x60) == emu.by_name[AVAILABLE]
            and emu.q(pmu + 0x2d0) == emu.by_name[SAVE_MAILBOX]
            and emu.q(pmu + 0x370) == emu.by_name[LOADER_BUNDLE],
            "unexpected GP104 PMU engine binding")
    invoke(LOADER_BUNDLE, pmu)
    require(emu.cpu.reg_read(up.UC_X86_REG_RAX) == rodata + 0x25c80,
            "unexpected GP104 PMU loader bundle")
    records = {int(row["tag"], 16): row for row in bundle(source, 0x11432e0)}
    require(set(records) == {0x12, 0x23} and records[0x12]["descriptor"] == "0x114fb00"
            and records[0x23]["descriptor"] == "0x114fb18", "unexpected PMU loader records")
    header = records[0x12]
    require(header["decoded_size"] == header["stored_bytes"] == 24
            and not int(header["flags"], 16) & 1, "unexpected loader header encoding")
    raw, code = decoded(source, header), decoded(source, records[0x23])
    require(len(code) == records[0x23]["decoded_size"] == 768
            and struct.unpack_from("<I", raw, 12)[0] == 512,
            "unexpected GP104 loader code length")
    header_ptr, code_ptr = emu.allocate(len(raw)), emu.allocate(len(code))
    emu.write(header_ptr, raw)
    emu.write(code_ptr, code)
    return implementation + 0x80, header_ptr, code_ptr, falcon


def probe_unload(emu, invoke, gpu, acr, pmu, parent_word, hal, source, *, cycle=False,
                 resident_decoder=None):
    for slot, method in ((0x130, BODY), (0x148, COUNT), (0x150, REGION), (0x370, VERSION)):
        require(emu.q(acr + slot) == emu.by_name[method], f"unexpected unload HAL {slot:#x}")
    require(emu.q(pmu + 0x2e0) == emu.by_name[LAUNCHER]
            and emu.q(pmu + 0x3d8) == emu.by_name[GETTER]
            and emu.q(gpu + 0x2120) == pmu, "unexpected unload PMU")
    flags = (0x37b, 0x37f, 0x380, 0x38a, 0x38b, 0x390, 0x391)
    require([emu.b(acr + off) for off in flags] == [0, 1, 0, 0, 0, 0, 0],
            "unexpected GP104 unload flags")
    emu.wd(gpu + 0xcac, 0x20)
    emu.wq(gpu + 0x1e70, emu.allocate(0x110))
    emu.wq(gpu + 0x1ec0, emu.allocate(0x9000))
    require(emu.q(gpu + 0x1ea0) == 0, "missing-MC fixture required")
    emu.wq(gpu + 0x20c8, emu.allocate(0x300))
    lpwr = emu.allocate(0x1200)
    emu.wq(gpu + 0x22c8, lpwr)
    emu.wq(lpwr + 0x11b8, emu.allocate(0x180))
    output = acr + 0x3c0
    image = emu.q(output + 8)
    size = emu.d(output)
    original = emu.read(image, size)
    offset = emu.d(emu.q(output + 0x48))
    require(size == 5376 and emu.d(output + 0x58) == 16 and offset % 4 == 0
            and offset + 16 <= size and emu.d(emu.q(output + 0x50)) == 0,
            "unexpected GP104 mode6 image layout")
    require(emu.d(pmu + 0xf60) == 0, "unexpected initial PMU fixture state")
    signatures = {tag: emu.read(emu.q(output + field), 16)
                  for tag, field in ((0x3d, 0x38), (0x39, 0x40))}
    require(len(set(signatures.values())) == 2, "indistinguishable signature sources")
    descriptor = emu.allocate(0x100)
    mapped = emu.allocate(size + 16, fill=0xa5)
    state, header, code, falcon = bind_launcher(emu, invoke, pmu, hal, source)
    mc = emu.allocate(0x1000)
    invoke("_nv006001rm", mc, hal)
    require(emu.q(mc + 0x198) == emu.by_name[MC_GATE]
            and emu.q(mc + 0x1a8) == emu.by_name[MC_DEVICE]
            and emu.q(pmu + 0xa58) == emu.by_name[RESET]
            and emu.q(pmu + 0xa68) == emu.by_name[RESET_STATE]
            and emu.by_name[RESET_STATE] + 0x1b == up.BASES[".text"] + RESET_CALL,
            "unexpected GP104 MC or reset binding")
    require(not any(emu.q(pmu + field) for field in (0x17d0, 0x17d8))
            and not emu.b(pmu + 0xf34), "unexpected initial PMU loader state")
    if resident_decoder is not None:
        from nvi3_gp104_pmu_resident_oracle import run_resident
        # Share the GP104 class construction only. No ACR unload or mode 6 launch.
        return {"resident": run_resident(emu, invoke, gpu, pmu, hal, mc, header, code,
                                         source, resident_decoder, acr)}
    snapshots = [(ptr, emu.read(ptr, length)) for ptr, length in
                 ((gpu, 0x8000), (acr, 0x2000), (pmu, 0x2000), (image, size),
                  (descriptor, 0x100), (mapped, size + 16), (state, 4), (falcon, 0x800))]

    image_digests = {}

    def case(name, *, gpu_skip=0, pmu_skip=0, acr_skip=0, check=0,
             words=(), selection=None, failure="create", pmu_state=None, cached=False, gate=None):
        for ptr, data in snapshots:
            emu.write(ptr, data)
        emu.wb(gpu + 0x91d, gpu_skip)
        emu.wb(pmu + 0x9a2, pmu_skip)
        emu.wb(acr + 0x37b, acr_skip)
        emu.wb(acr + 0x37d, 1)
        if pmu_state is not None:
            emu.wq(gpu + 0x1ea0, mc)
            emu.wd(state, pmu_state)
            if cached:
                emu.wb(pmu + 0xf34, 1)
                emu.wd(pmu + 0xf38, CACHED_VALUE)
            if failure == "no_code" or gate is not None:
                emu.wq(pmu + 0x17d0, header)
            if gate is not None:
                device, gpu_997, pmc_20c = gate
                emu.wq(pmu + 0x17d8, code)
                emu.wb(gpu + 0x915, 1)
                emu.wb(gpu + 0x918, 0)
                emu.wb(gpu + 0x997, gpu_997)
                emu.wb(falcon + 0x3a7, 1)
                emu.wb(falcon + 0x3aa, 1)
        emu.calls.clear()
        services = []
        trace = []
        expected = [UNLOAD]
        status_expected = 0

        def expect(symbol, prefix, result=0):
            expected.append(symbol)
            services.append((symbol, prefix, result))

        if not gpu_skip:
            expected.append(BODY)
            if not pmu_skip:
                expected.append(GATE)
                if not acr_skip:
                    expected.append(REGION)
                    expect(PRECHECK, (gpu, 0, 0), check)
        if words:
            require(len(words) == 4 and not check, "invalid WPR fixture")
            expected.append(COUNT)
            for index, value in zip((2, 3, 0, 1), words):
                expect(WRITE, (gpu + 0x4120, 0, 0, WPR_INDEX, index))
                expect(READ, (gpu + 0x4120, 0, 0, WPR_INDEX, 0), value)
        if selection is not None:
            status_expected = {"create": 0x51, "allocate": 0x1a, "map": 0x1a, "no_mc": 0x56,
                               "busy": 0x63, "no_header": 0x3d, "no_code": 0x3d, None: None}[failure]
            enters_launcher = failure == "no_mc" or pmu_state is not None
            expected.extend([SELECT, GETTER])
            expect(READ, (gpu + 0x4120, 0, 0, PMU_REGISTER, 0), selection)
            expected.append(VERSION)
            expect(CREATE, (gpu, size, 256, 1, 1), status_expected if failure == "create" else 0)
            if failure == "create":
                expect(LOG, (0xe5f295a, 0xb51000, status_expected))
                expect(ERROR, (status_expected, 0xb5))
            else:
                expect(ALLOCATE, (descriptor,), status_expected if failure == "allocate" else 0)
                if failure == "map" or enters_launcher:
                    expect(SECTION, (gpu, 0, 0, 1))
                    expect(MAP, (gpu, descriptor, 0), mapped if enters_launcher else 0)
                    if enters_launcher:
                        expect(UNMAP, (gpu, descriptor, 0))
                    expect(SECTION, (gpu, 0, 0, 0))
                if enters_launcher:
                    expect(ADDRESS, (descriptor, 1, 0), BUS_ADDRESS)
                    expected.append(LAUNCHER)
                    if pmu_state is not None:
                        expected.extend([BUSY_THUNK, BUSY])
                    if failure in ("no_header", "no_code") or gate is not None:
                        expected.extend([AVAILABLE, SAVE_MAILBOX])
                        if not cached:
                            expect(READ, (gpu + 0x4120, 0, 0, PMU_MAILBOX, 0), SAVED_VALUE)
                    if gate is not None:
                        expected.extend([MC_GATE, MC_DEVICE])
                        expect(READ, (gpu + 0x4120, 0, 0, 0x80, 0), device)
                        if device & 0x70 == 0x70 or not gpu_997:
                            expect(READ, (gpu + 0x4120, 0, 0, 0x20c, 0), pmc_20c)
                        if device & 0x70 == 0x70:
                            expect(WRITE, (gpu + 0x4120, 0, 0, 0x20c, pmc_20c | 0x2000000c, 0))
                            expect(DELAY, (2,))
                        elif not gpu_997 and not pmc_20c & 0x20000000:
                            expect(LOG, (0xe3598f4, 0x20a0000))
                            expect(ASSERTION, (0x20a,))
                        expected.extend([RESET, RESET_STATE])
                    else:
                        line = {"no_mc": 0x9a, "busy": 0xa8, "no_header": 0xc4, "no_code": 0xc7}[failure]
                        expect(LOG, (0xec99ee9, line << 16))
                        if failure != "busy":
                            expect(ASSERTION, (line,))
                        expect(LOG, (0xe5f295a, 0x11d0000))
                        expect(LOG, (0xe5f295a, 0x11e0000))
                        expect(ASSERTION, (0x11e,))
                if gate is None:
                    expect(FREE, (descriptor,))
                    expect(DESTROY, (descriptor,))
            if gate is None:
                expect(LOG, (0xea2b1fa, 0x2ce1000, status_expected))

        def service(symbol, args):
            require(services, f"{name}: unexpected {symbol}")
            target, prefix, result = services.pop(0)
            require(symbol == target, f"{name}: {symbol} instead of {target}")
            if symbol == CREATE:
                require(up.STACK <= args[0] <= up.STACK + 0x100000 - 8
                        and emu.q(args[0]) == 0 and emu.stack_argument(0) == 1
                        and emu.stack_argument(1) == 0, "unexpected descriptor request")
                if not result:
                    emu.wq(args[0], descriptor)
                args = args[1:]
            if symbol == ALLOCATE:
                require(emu.d(descriptor + 0xa0) == 0xa7, "unexpected allocation tag")
            if symbol == FREE:
                require(emu.d(pmu + 0xf60) == 0x14, "PMU state not restored before release")
            require(tuple(args[:len(prefix)]) == prefix, f"{name}: unexpected {symbol} ABI")
            if symbol == READ and args[3] in (PMU_MAILBOX, 0x80, 0x20c):
                trace.append(f"r:{args[3]:x}:{result:x}")
            if symbol == WRITE and args[3] == 0x20c:
                trace.append(f"w:20c:{args[4]:x}")
            if symbol == DELAY:
                trace.append(f"t:{args[0]:x}")
            return result

        region_results = []
        launcher_inputs = []

        def observe_region(cpu, _pc, _size, _user):
            frame = cpu.reg_read(up.UC_X86_REG_RBP)
            require(up.STACK <= frame <= up.STACK + 0x100000 - 0x20, "invalid WPR frame")
            result = cpu.reg_read(up.UC_X86_REG_RAX) & 0xffffffff
            start, end = emu.q(frame + 0x10), emu.q(frame + 0x18)
            require(result == check and (not result or (start, end) == (0, 0)),
                    "unexpected WPR result")
            require((end != 0 and start <= end) == (selection is not None),
                    "WPR bounds disagree with expected unload path")
            region_results.append({"status": result, "start": hex(start), "end": hex(end)})

        def observe_launcher(cpu, _pc, _size, _user):
            args = [cpu.reg_read(reg) for reg in up.ARGS]
            require(args[:2] == [gpu, pmu] and args[3:] == [4, 1, 1]
                    and [emu.stack_argument(i) for i in range(5)] == [0, 1, 6, 0, 0],
                    "unexpected PMU launcher ABI")
            block = args[2]
            require(up.STACK <= block <= up.STACK + 0x100000 - 0x54
                    and emu.q(cpu.reg_read(up.UC_X86_REG_RSP)) == up.BASES[".text"] + 0xa3faa1,
                    "unexpected launcher caller or descriptor")
            layout = emu.q(output + 0x30)
            require(emu.d(block + 0x20) == 4 and emu.q(block + 0x24) == BUS_ADDRESS
                    and emu.q(block + 0x2c) == emu.q(layout)
                    and emu.q(block + 0x34) == emu.q(layout + 0x14)
                    and emu.q(block + 0x40) == BUS_ADDRESS + emu.d(layout + 8)
                    and emu.d(block + 0x48) == emu.d(layout + 12), "PMU descriptor mismatch")
            launcher_inputs.append({"dma_index": emu.d(block + 0x20),
                                    "image_type": emu.stack_argument(2)})

        hooks = [emu.install(symbol, lambda args, symbol=symbol: service(symbol, args))
                 for symbol in SERVICES]
        region_return = up.BASES[".text"] + 0xa3c6d0
        hooks.append(emu.cpu.hook_add(UC_HOOK_CODE, observe_region,
                                      begin=region_return, end=region_return))
        launcher = emu.by_name[LAUNCHER]
        hooks.append(emu.cpu.hook_add(UC_HOOK_CODE, observe_launcher, begin=launcher, end=launcher))
        try:
            stop = up.BASES[".text"] + RESET_CALL if gate is not None else up.STOP
            invoke(UNLOAD, gpu, acr, until=stop)
        finally:
            for hook in hooks:
                emu.cpu.hook_del(hook)
        require(not services and emu.calls == expected, f"{name}: unload path {emu.calls}")
        status = None if gate is not None else emu.cpu.reg_read(up.UC_X86_REG_RAX) & 0xffffffff
        flag = emu.b(acr + 0x37d)
        require((status, flag) == (status_expected, int(selection is not None)),
                f"{name}: unexpected unload status or flag")
        require(len(launcher_inputs) == expected.count(LAUNCHER), f"{name}: launcher coverage")
        require(len(region_results) == expected.count(REGION), f"{name}: WPR coverage")
        require(emu.d(pmu + 0xf60) == (0x14 if FREE in expected else 0),
                f"{name}: PMU state after return")
        expected_image = original
        tag = None
        if selection is not None:
            tag = 0x39 if selection & 0x100000 else 0x3d
            expected_image = original[:offset] + signatures[tag] + original[offset + 16:]
        require(emu.read(image, size) == expected_image, f"{name}: unexpected image bytes")
        copied = expected_image if launcher_inputs else bytes([0xa5]) * size
        require(emu.read(mapped, size + 16) == copied + bytes([0xa5]) * 16,
                f"{name}: unexpected mapped buffer contents")
        if launcher_inputs:
            digest = sha(emu.read(mapped, size))
            require(image_digests.setdefault(hex(tag), digest) == digest,
                    f"{name}: inconsistent image digest")
        row = {"case": name, "wpr_words": list(map(hex, words)), "region": region_results,
                "fault": failure if selection is not None else None,
                "launcher_inputs": launcher_inputs, "pmu_f60_after": hex(emu.d(pmu + 0xf60)),
                "pmu_input": hex(selection) if selection is not None else None,
                "selected_tag": hex(tag) if tag is not None else None,
                "calls": list(emu.calls), "status": status, "acr_37d_after": flag}
        if pmu_state is not None:
            saved = CACHED_VALUE if cached else SAVED_VALUE if SAVE_MAILBOX in expected else 0
            require(emu.d(state) == pmu_state and emu.b(pmu + 0xf34) == int(bool(saved))
                    and emu.d(pmu + 0xf38) == saved, f"{name}: saved PMU mailbox mismatch")
            row.update(pmu_state=hex(pmu_state), cached=cached, saved_mailbox=hex(saved))
        if gate is not None:
            require([emu.cpu.reg_read(reg) for reg in up.ARGS[:5]]
                    == [gpu + 0x4120, 0, 0, 0x10a3c0, 0]
                    and not emu.b(falcon + 0x3a7) and not emu.b(falcon + 0x3aa),
                    f"{name}: unexpected reset read arguments or flags")
            row.update(returned=False, stopped_before_read="0x10a3c0", gpu_997=gpu_997,
                       device=hex(device), pmc_20c=hex(pmc_20c),
                       launcher_trace=" ".join(trace))
        return row

    ordered = (0x402, 0x603, 0xc0, 0xc1)
    rows = [
        case("gpu_skip", gpu_skip=1),
        case("pmu_skip", pmu_skip=1),
        case("acr_skip", acr_skip=1),
        case("wpr_check_refused", check=0x56),
        case("reversed_zero_end", words=(0x1ffffe02, 3, 0xc0, 0xc1)),
        case("zero_data", words=(2, 3, 0xc0, 0xc1), selection=parent_word),
        case("reversed_nonzero_end", words=(0x602, 0x403, 0xc0, 0xc1), selection=parent_word),
        case("ordered", words=ordered, selection=parent_word),
        case("ordered_other_pmu_input", words=ordered, selection=parent_word ^ 0x100000),
        case("allocation_failed", words=ordered, selection=parent_word, failure="allocate"),
        case("mapping_failed", words=ordered, selection=parent_word, failure="map"),
        case("missing_mc", words=ordered, selection=parent_word, failure="no_mc"),
    ]
    mc_cases = [
        case(f"{failure}_{value:x}_{int(cached)}", words=ordered, selection=parent_word,
             failure=failure, pmu_state=value, cached=cached)
        for value in (0, 1, 2, 0x80000000, 0xffffffff)
        for cached in (False, True)
        for failure in (("busy",) if value > 1 else ("no_header", "no_code"))
    ]
    before_reset = [
        case(f"before_reset_{value}_{int(cached)}_{index}", words=ordered, selection=parent_word,
             failure=None, pmu_state=value, cached=cached, gate=gate)
        for value in (0, 1)
        for cached in (False, True)
        for index, gate in enumerate(((0x8f, 0, 0x206cd0cc), (0, 1, 0), (0x70, 0, 0x13572468),
                                      (0xffffffff, 1, 0xffffffff), (0x60, 0, 0)))
    ]
    for ptr, data in snapshots:
        emu.write(ptr, data)
    result = {"entry": UNLOAD, "synthetic_services": list(SERVICES), "acr_37d_before": 1,
              "requested_bytes": size, "launcher": LAUNCHER, "synthetic_bus_address": True,
              "pmu_launched": False, "wpr_release_verified": False, "cases": rows,
              "mapped_image_sha256": image_digests, "mc_present": mc_cases,
              "before_reset": before_reset, "loader_code_sha256": sha(emu.read(code, 768)),
              "loader_decoded_bytes": 768, "loader_imem_bytes": emu.d(header + 12)}
    if parent_word == 0:
        result["status_probe"] = probe_status(emu, invoke, gpu, acr, pmu)
    if cycle:
        from nvi3_gp104_pmu_cycle_oracle import run_cycles
        result["cycle"] = run_cycles(emu, invoke, gpu, acr, pmu, hal, mc, header, code, image, size)
        emu.write(image, original)
    return result
