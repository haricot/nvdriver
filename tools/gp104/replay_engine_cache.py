"""Cross-check the full GP104 cache on a saved FIFO capture, entirely offline.

The reference constructor consumes only the captured register values. No
InitLocked, runlist submission, MC write, DMA or Falcon operation is used.
"""
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from unittest.mock import patch


def require(ok, message):
    if not ok:
        raise ValueError(message)


def rust_check(source, values):
    source = Path(__file__).with_name(source)
    output = subprocess.check_output(["cargo", "build", "--quiet", "--offline", "--locked",
                                      "-p", "nv-rs-core", "--lib", "--message-format=json"])
    libs = {row["target"]["name"]: Path(name) for row in map(json.loads, output.splitlines())
            for name in row.get("filenames", []) if name.endswith(".rlib")}
    with tempfile.TemporaryDirectory(prefix="gp104-cache-") as directory:
        program = Path(directory) / "cache"
        subprocess.run(["rustc", "--edition=2024", "-Dwarnings", source, "--extern",
                        f"nv_rs_core={libs['nv_rs_core']}", "-L", f"dependency={libs['nv_rs_abi'].parent}",
                        "-o", program], check=True)
        return subprocess.check_output([program, *(f"{v:x}" for v in values)])


def rust_table(boot, cfg, masks, words):
    return rust_check("replay_dma.rs", (boot, cfg, *masks, *words))


def reference(f, mmio, num_engines, num_lists, num_lanes):
    """Reuse the 580 ELF harness, replacing the default V100 snapshot in full."""
    f.cpu.mem_write(f.OBJ, bytes(f.OBJ_SIZE))
    for section, contents in f.PRISTINE.items():
        f.cpu.mem_write(f.BASES[section], contents)
    f.cpu.mem_write(f.CHIP + 16, struct.pack("<H", 0x1f))
    f.cpu.mem_write(f.RM + 16, struct.pack("<H", 2))
    case = f.default_case()
    case.update(reads={}, default_read=mmio.__getitem__)
    f.state.update(heap=f.HEAP, events=[], continuations=[], case=case, requests=[],
                   keys=[], phase="table", records={})
    for binder, target in f.BINDERS:
        f.call(binder, target, f.CHIP, f.RM)
    f.wq(f.GPU + 0x80, f.CHIP)
    f.wq(f.GPU + 0x88, f.RM)
    for binder in f.GPU_BINDERS:
        f.call(binder, f.GPU)
    for off, target in ((0x22d0, f.KFIFO), (0x22d8, f.OFIFO), (0x1ea0, f.MC),
                        (0x1f50, f.GPU + 0xf000)):
        f.wq(f.GPU + off, target)
    f.wb(f.GPU + 0x915, 1)
    f.wb(f.GPU + 0x911, 1)
    f.wd(f.GPU + 0x1e0c, 500000)
    for table, bindings in (
        (f.KFIFO, {0x1a8: "040242", 0x1b8: "040255"}),
        (f.OFIFO, {0x2f0: "027760", 0x4f8: "028097", 0x700: "027812", 0x408: "028037",
                   0x410: "028057", 0x3e8: "027923", 0x400: "027859"}),
        (f.MC, {0x138: "043605"}),
    ):
        for slot, function in bindings.items():
            require(f.q(table + slot) == f.by_name["_nv" + function + "rm"], f"HAL {slot:x}")
    require(f.b(f.KFIFO + 0x7c1) == 0, "Politique GP104 inattendue")
    # Match the zero-filled OS allocation of the engine-cache oracle. Keep
    # all stack scratch values left by the original instructions.
    allocate = f.allocate
    with patch.object(f, "DEVICE_INFO", {}), patch.object(f, "allocate", lambda size, fill=0: allocate(size)):
        rc = f.call(f.q(f.KFIFO + 0x1a8), f.GPU, f.KFIFO) & 0xffffffff
    expected = [f"r:{reg:x}:{mmio[reg]:x}" for reg in (*mmio, 0x2004)]
    require(not rc and f.state["events"] == expected, "Lecture PTOP 580 inattendue")
    count, engines, lists, lanes = (f.d(f.KFIFO + off) for off in (0x340, 0x33c, 0x338, 0x2f0))
    require((count, engines, lists, lanes) == (num_engines + 1, num_engines, num_lists, num_lanes),
            "Dimensions de la table 580")
    ptr = f.q(f.KFIFO + 0x348)
    require(f.HEAP <= ptr and ptr + count * 100 <= f.state["heap"], "Adresse de la table simulée")
    f.state["phase"] = "load"
    f.state["events"].clear()
    return ptr, bytes(f.cpu.mem_read(ptr, count * 100))


def compare(native, original, routes):
    """Reject every difference except inactive lane storage. Report those bytes too."""
    require(len(native) == len(original) == 100 * (len(routes) + 1), "Taille de la table")
    rows, inactive = {}, 0
    for i in range(len(routes) + 1):
        a, b = (table[i*100:(i+1)*100] for table in (native, original))
        count = struct.unpack_from("<I", b, 80)[0]
        require(1 <= count <= 2, "Nombre de voies")
        inactive_bytes = {68, 69, 70, 71, 76, 77, 78, 79} if count == 1 else set()
        delta = {j for j in range(100) if a[j] != b[j]}
        require(delta <= inactive_bytes, f"Divergence active dans la ligne {i}")
        inactive += len(delta)
        descriptor, tag, _, runlist, _, _, bit, _, mc = struct.unpack_from("<9I", b)
        if i == len(routes):
            require(descriptor == 0x95a6f500 and tag == 0xffffffff, "Terminaison logicielle")
            continue
        lanes = struct.unpack_from(f"<{count}I", b, 64)
        require(tag not in rows and tag in routes and routes[tag][0] == runlist
                and all(p in routes[tag][1] for p in lanes) and len(set(lanes)) == count
                and bit < 32 and mc < 0xb3, "Routage PTOP et table incompatibles")
        name = b[84:].partition(b"\0")[0].decode("ascii")
        rows[tag] = (name, descriptor, runlist, lanes, bit, mc)
    return rows, inactive


def probe_consumers(f, rows, word):
    """Only emulated getters. A synthetic match is a positive control for each tag."""
    arg = f.OBJ + f.OBJ_SIZE - 0x2000
    output = arg + 0x1800
    f.wq(arg + 0x470, arg + 0x800)
    f.wq(arg + 0x398, arg + 0x1000)
    events = f.state["events"]
    reads = f.state["case"]["reads"]
    observations = []
    for tag, (_, descriptor, _, lanes, _, _) in rows.items():
        dma_reg, engine_reg = 0x3080 + 4*lanes[0], 0x2640 + 8*tag
        for base in (0x490, 0x4d0):
            dma, engine = word[base + 16 + lanes[0]], word[base + 32 + tag]
            reads.update({dma_reg: [dma], engine_reg: [engine]})
            f.cpu.mem_write(output, b"\xaa\xaa")
            events.clear()
            rc = f.call("_nv027871rm", f.GPU, f.OFIFO, descriptor, output, output + 1, 0,
                        stack=(0,)) & 0xffffffff
            pair = [f"r:{dma_reg:x}:{dma:x}", f"r:{engine_reg:x}:{engine:x}"]
            require(not rc and events == pair and list(f.cpu.mem_read(output, 2)) ==
                    [engine >> 31, engine >> 15 & 1], "Adresse ou bits moteur 580")
            # _nv028037rm returns false before comparing IDs when bits 15:13
            # are zero. Otherwise do not infer anything about channel owners.
            for control, sample in enumerate((engine, 0x3007)):
                f.wd(arg + 0x800 + 0x274, sample & 0xfff)
                f.wd(arg + 0x1000 + 0x128, sample & 0xfff)
                reads[engine_reg] = [sample]
                events.clear()
                referenced = f.call(f.q(f.OFIFO + 0x408), f.GPU, f.OFIFO, descriptor, arg, 0) & 255
                require(events == [f"r:{engine_reg:x}:{sample:x}"], "Lecture moteur 580")
                if not sample & 0xe000:
                    require(not referenced, "Référence moteur inattendue")
                if control:
                    require(referenced == 1, "Témoin positif moteur manquant")
                else:
                    observations.append((tag, base, (engine >> 13) & 7, referenced))
    # GP104 OBJFIFO+410 selects _nv028057rm, NOT the V100 +410 predicate.
    # It logs a diagnostic and returns 0 without a PBDMA read.
    events.clear()
    response = f.call(f.q(f.OFIFO + 0x410), f.GPU, f.OFIFO, 0, arg) & 255
    require(not response and events == ["A:120c"], "Projection PBDMA 580 inattendue")
    return observations


def replay(notes, routes):
    from nvi3_gp104_fifo_stop_oracle import f
    word = dict(notes)
    cfg = word[0x40a]
    masks = [word[0x410+i] for i in range(cfg & 255)]
    table = [word[0x440+i] for i in range(64)]
    mmio = {0x200: word[0x408], 0x2004: cfg}
    mmio.update((0x2390 + 4*i, m) for i, m in enumerate(masks))
    mmio.update((0x22700 + 4*i, v) for i, v in enumerate(table))
    native = rust_table(word[0x409], cfg, masks, table)
    lists = 1 + max(run for run, _ in routes.values())
    ptr, original = reference(f, mmio, len(routes), lists, len(masks))
    rows, inactive = compare(native, original, routes)
    observed = probe_consumers(f, rows, word)
    # Exercise the exact same getters with the Rust bytes substituted in RAM.
    try:
        f.cpu.mem_write(ptr, native)
        require(probe_consumers(f, rows, word) == observed, "Divergence des consommateurs FIFO")
    finally:
        f.cpu.mem_write(ptr, original)
    print(f"CACHE_CHAMPS_ACTIFS=PASS MOTEURS={len(rows)} LISTES={lists} VOIES={len(masks)} "
          f"OCTETS_INACTIFS_DIFFERENTS={inactive}")
    print("CACHE_VOIES=" + " ".join(
        f"{name}/T{tag}/R{run}/P{','.join(map(str, lanes))}"
        for tag, (name, _, run, lanes, _, _) in sorted(rows.items())))
    # This intersection is an observation only. The MC policy varies by engine.
    reset_fields = 0
    for _, _, _, _, bit, _ in rows.values():
        reset_fields |= 1 << bit
    print(f"CHAMPS_RESET_PTOP={reset_fields:08x} INTERSECTION_PMC={word[0x408] & reset_fields:08x}")
    print(f"CHAMPS_ETAT_15_13_NULS={sum(not state for _, _, state, _ in observed)}/{len(observed)} "
          "PREDICAT_PBDMA_410=SANS_LECTURE")
