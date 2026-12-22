"""Recheck one GP104 DMA report against its own kernel sampler and NVIDIA 580.

Offline only. Reconstruct the stable PTOP reads. For each captured tag/lane
pair, check addressing and bits on a synthetic single-engine record. Then
reconstruct the full table from the captured PTOP and check the consumers
against the original records and the Rust records.
"""
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(HERE.parent)]
import gates
import report


def require(ok, message):
    if not ok:
        raise ValueError(message)


def parse(text, receipt, boot, *, scan=None, surface=False, window=False, nvdec=False, capacity=False, qualify=False, contract="v1"):
    head, kernel, digest = receipt.split()
    require(re.fullmatch("[0-9a-f]{40}", head) and re.fullmatch("[0-9a-f]{64}", digest),
            "Reçu incorrect")
    require(re.fullmatch("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot), "Démarrage invalide")
    rows = text.splitlines()
    require(rows and re.fullmatch(r"REPORT=/var/log/nvdriver-gp104/" + boot +
                                  r"/handoff-[a-zA-Z0-9]{6}", rows[0]), "Rapport d'un autre démarrage")
    require(rows[-1] == "LAB_EXIT=0 PHASE=after", "Essai incomplet ou refusé")

    def get(key):
        matches = [line.partition("=")[2] for line in rows if line.startswith(key + "=")]
        require(len(matches) == 1, f"Champ absent ou dupliqué {key}")
        return matches[0]

    live_expected, _ = gates.expected_lines(contract)
    expected = dict(LIVE=live_expected, DMA_BUILD=head, DMA_KERNEL=kernel,
                    DMA_MODULE_SHA256=digest, DISPLAY_HANDOFF="PASS", HOST_APERTURES="PASS",
                    RUNLIST_OWNERSHIP="NON_ETABLIE", VRAM_OWNERSHIP="NON_ETABLIE",
                    LAB_EXIT="0 PHASE=after")
    for field in [*report.FIELDS[3:], "PMU_RESET", "PMU_START", "FIRMWARE_AUTH", "DISPLAY_ENGINE_STOP"]:
        expected[field] = "NON_ATTEINT"
    require(not qualify or capacity, "Qualification sans capacités")
    require(not capacity or nvdec, "Capacité sans collecte NVDEC")
    if nvdec:
        require(window, "Collecte NVDEC sans suspension des listes")
        expected.update(NVDEC_START="NON_ATTEINT", NVDEC_CAPACITE="VERIFIEE" if capacity else "NON_LUE",
                        NVDEC_OWNERSHIP="NON_ETABLIE", NVDEC_RELEVES="2/2")
    if window:
        require(scan is None and not surface, "Modes de collecte incompatibles")
        expected.update(WPR_VPR_CAPTURE="PASS", VRAM_REUSE="REFUSEE")
    else:
        require(not any(s.startswith("LISTES_") for s in rows), "Suspension inattendue")
    for key, value in expected.items():
        require(get(key) == value, f"Rapport incompatible {key}")

    def words(key, count, width=8):
        items = get(key).split()
        require(len(items) == count and all(re.fullmatch(f"[0-9a-f]{{{width}}}", s) for s in items),
                f"Registres incorrects {key}")
        return [int(value, 16) for value in items]

    def pci(stage):
        command = words("PCI_COMMAND_" + stage, 1, 4)[0]
        status = words("PCI_DEVSTA_" + stage, 1, 4)[0]
        return command | (status << 16)

    cap, chip, cfg, pmc = (words(field, 1)[0] for field in
                           ("VRAM_CAPACITY_RAW", "FIFO_BOOT0", "FIFO_CFG", "FIFO_PMC"))
    count = cfg & 255
    require(1 <= count <= 16, "Nombre de PBDMA")
    masks, table = words("FIFO_MASKS", count), words("FIFO_PTOP", 64)
    routes = report.fifo_routes(table, masks)
    notes = [(0x400, 1), (0x401, pci("BEFORE")), (0x402, 0), (0x403, pci("AFTER")),
             (0x407, cap), (0x409, chip), (0x40a, cfg), (0x408, pmc),
             *enumerate(masks, 0x410), *enumerate(table, 0x440)]
    for i, base in enumerate((0x490, 0x4d0), 1):
        notes.extend(enumerate(words(f"FIFO_SCHED_PREEMPT_{i}", 2), base))
        notes.extend(enumerate(words(f"FIFO_PBDMA_{i}", count), base + 16))
        engines = words(f"FIFO_ENGINE_{i}", len(routes))
        notes.extend((base + 32 + tag, raw) for tag, raw in zip(routes, engines))
    notes += [(0x482, cap), (0x481, 0), (0x404, pci("END")), (0x405, 0)]
    findings = {}
    if window:
        items = get("LISTES_BRUT").split()
        require(0 < len(items) <= (220 if qualify else 198 if capacity else 182 if nvdec else 160) and
                all(re.fullmatch("[0-9a-f]{2}=[0-9a-f]{8}", s) for s in items),
                "Notes des listes invalides")
        tail = [(0xd00 + int(s[:2], 16), int(s[3:], 16)) for s in items]
        require(report.window_findings(notes + tail, findings,
                                       lambda name: get("NVDEC_LSFM_ETAT" if name == "lsfm" else name.upper() + "_FB"),
                                       nvdec=nvdec, capacity=capacity, qualify=qualify),
                "Suspension, protections ou restitution incohérentes")
    else:
        require(report.dma_findings(notes, findings), "Vidange ou relevé incohérent")
    if scan is not None:
        items = get("SCAN_RAW").split()
        require(0 < len(items) <= 300 and all(re.fullmatch("[56][0-9a-f]{2}=[0-9a-f]{8}", s)
                                              for s in items), "Notes écran invalides")
        rows_scan = [(int(s[:3], 16), int(s[4:], 16)) for s in items]
        details, samples = report.scan_details(rows_scan, dict(notes))
        findings.update(details)
        scan.update(rows=rows_scan, samples=samples, missing=details["CHANNEL_UNPRINTED"])
    else:
        require(not any(s.startswith("SCAN_") for s in rows), "Rapport d'un autre mode")
    if surface:
        require(scan is not None, "Relevé de canaux absent")
        items = get("SURFACE_RAW").split()
        require(0 < len(items) <= 980 and all(re.fullmatch("[789abc][0-9a-f]{2}=[0-9a-f]{8}", s)
                                              for s in items), "Notes des surfaces invalides")
        extra = [(int(s[:3], 16), int(s[4:], 16)) for s in items]
        findings.update(report.surface_details(extra, dict(rows_scan), dict(notes)[0x404],
                                                get("FB_APERTURE"), get("FB_GEOMETRY")))
        findings.update(report.console_platform(get("FB_BOOT_INFO"), get("VGA_ROM_FLAGS"), pci("AFTER"),
                                                get("FB_APERTURE"), get("FB_GEOMETRY")))
        require(all(line.partition("=")[0] in findings for line in rows
                    if line.startswith(("VGA_", "ROUTES_", "SOR1_", "EVO_", "FB_BOOT_", "FB_MODELE_"))), "Champ EVO inattendu")
        scan.update(surface=extra, moving=findings["SURFACE_MOVING_MASK"])
    else:
        require(not any(s.startswith(("SURFACE_", "EVO_", "FB_APERTURE=", "FB_GEOMETRY=",
                                      "VGA_", "ROUTES_", "SOR1_", "FB_BOOT_", "FB_MODELE_",
                                      "DISPLAY_STOP_DECISION=")) for s in rows), "Surfaces inattendues")
    require(all(line.partition("=")[0] in findings or line.partition("=")[0] in expected
                for line in rows if line.startswith(("NVDEC_", "WPR_NVDEC_", "WPR_DEBUG_"))),
            "Champ NVDEC inattendu")
    for key, value in findings.items():
        require(get(key) == str(value), f"Divergence {key}")
    return notes[4:-3], routes


def original(notes, routes):
    from nvi3_gp104_fifo_stop_oracle import DESCRIPTOR, construct, f
    word = dict(notes)
    target = f.OBJ + f.OBJ_SIZE - 64
    calls = 0
    for tag, (runlist, lanes) in routes.items():
        for lane in lanes:
            case = construct(runlist, tag, lane)
            for base in (0x490, 0x4d0):
                dma, engine = word[base + 16 + lane], word[base + 32 + tag]
                case["reads"] = {0x3080 + 4*lane: [dma], 0x2640 + 8*tag: [engine]}
                f.cpu.mem_write(target, bytes([0xaa]) * 3)
                f.state["events"].clear()
                rc = f.call("_nv027871rm", f.GPU, f.OFIFO, DESCRIPTOR,
                            target, target + 1, 0, stack=(0,)) & 0xffffffff
                f.call("_nv027923rm", f.GPU, f.OFIFO, lane, target + 2, 0, 0, stack=(0,))
                pair = [f"r:{0x3080+4*lane:x}:{dma:x}", f"r:{0x2640+8*tag:x}:{engine:x}"]
                require(not rc and f.state["events"] == pair + pair[:1], "Adresse ou ordre FIFO")
                require(list(f.cpu.mem_read(target, 3)) == [engine >> 31, engine >> 15 & 1, dma >> 15 & 1],
                        "Bits FIFO incompatibles avec 580.178.04")
                calls += 1
    return calls


def saved():
    state = ROOT / "target/gp104-laboratory"
    path = (state / "last").resolve(strict=True)
    require(path.parent == state and re.fullmatch("run-[a-zA-Z0-9]{8}", path.name), "Répertoire incorrect")
    receipt = (state / "receipt").read_text()
    head, _, digest = receipt.split()
    contract = gates.offline(state, digest)["version"]
    _, offline_ratio = gates.expected_lines(contract)
    launch = (path / "launch.log").read_text().splitlines()
    surface = "MODE=surface-observe" in launch
    qualify = "MODE=nvdec-qualification" in launch
    capacity = qualify or "MODE=nvdec-capacity" in launch
    nvdec = capacity or "MODE=nvdec-observe" in launch
    window = nvdec or "MODE=window-observe" in launch
    scan = {} if surface or "MODE=scan-observe" in launch else None
    if window:
        mode, token = ("nvdec-observe", "NVDEC") if nvdec else ("window-observe", "LISTES")
        if capacity:
            mode, token = "nvdec-capacity", "CAPACITE"
        if qualify:
            mode, token = "nvdec-qualification", "QUALIFICATION"
        require([line for line in launch if line.startswith("CONFIRMATION_") and
                 line.endswith("=ACCEPTEE")] == [f"CONFIRMATION_{token}=ACCEPTEE"],
                "Confirmation locale ambiguë")
        require(launch[-4:] == ["ETAT_FINAL=PROGRAMMATION_RETABLIE", "RELECTURE_SIGNAL_FIN=OUI",
                               "LAB_EXIT=0 PHASE=after", "LAUNCH_EXIT=0"],
                "Fin de collecte des listes incomplète")
    elif surface:
        mode, token = "surface-observe", "EVO"
    else:
        mode, token = ("scan-observe", "ECRAN") if scan is not None else ("dma-observe", "DMA")
    require([line for line in launch if line.startswith("MODE=")] == [f"MODE={mode}"],
            "Mode ambigu")
    for line in (f"CONFIRMATION_{token}=ACCEPTEE", f"HORS_LIGNE={offline_ratio} BUILD={head}"):
        require(launch.count(line) == 1, "Confirmation locale ou reçu absent")
    text = (path / "result.log").read_text()
    notes, routes = parse(text, receipt,
                          (path / "boot").read_text().strip(), scan=scan, surface=surface,
                          window=window, nvdec=nvdec, capacity=capacity, qualify=qualify,
                          contract=contract)
    require(not subprocess.check_output(["git", "status", "--porcelain"]), "Sources locales modifiées")
    subprocess.run(["git", "merge-base", "--is-ancestor", head, "HEAD"], check=True)
    subprocess.run(["git", "diff", "--quiet", head, "HEAD", "--", ".", ":(exclude)tools/gp104/",
                    ":(exclude)docs/GP104_MAXQ_LAB.md"], check=True)
    from emulate_dma import Sampler, verify
    trace = verify(Sampler(state / "nvidia_rs.ko"), notes)
    pairs = original(notes, routes)
    print(f"REJEU_MODULE=PASS LECTURES={len(trace)} SORTIES_FIFO_580=PASS PAIRES={pairs}")
    from replay_engine_cache import replay
    replay(notes, routes)
    if window:
        print("RELECTURE_LISTES=PASS SOURCE=RAPPORT SUSPENDUES=7/7 RESTITUEES=7/7 VRAM_REUSE=REFUSEE")
    if nvdec:
        print("RELECTURE_NVDEC=PASS SOURCE=RAPPORT RELEVES=2/2 NVDEC_START=NON_ATTEINT")
    if capacity:
        print("RELECTURE_CAPACITE=PASS SOURCE=RAPPORT PMC_RETOUR=CONFIRME")
    if qualify:
        print("RELECTURE_QUALIFICATION=PASS SOURCE=RAPPORT RETOUR=SANS_DEMARRAGE "
              "NVDEC_FALCON_AUTH=NON_ATTEINTE NVDEC_AUTORISATION_START=REFUSEE")
    if scan is not None:
        from replay_engine_cache import rust_check
        require(not scan["missing"], "Canaux non imprimés, rejeu intégral impossible")
        bindings = sorted({inst for _, _, entries in scan["samples"]
                           for inst, _ in entries.values() if inst >> 31})
        print(rust_check("replay_exclusions.rs", (dict(notes)[0x407], *bindings)).decode().strip())
        import replay_scan
        from nvi3_gp104_fifo_stop_oracle import f
        cpu = Sampler(state / "nvidia_rs.ko", scan=True, surface=surface)
        reads = replay_scan.verify(state / "nvidia_rs.ko", scan["rows"], scan["samples"], cpu=cpu)
        checked = replay_scan.original(f, scan["rows"], scan["samples"])
        print(f"REJEU_ECRAN_CANAL=PASS LECTURES={reads} CONTROLES_CANAL_580={checked}")
        import replay_display
        if surface:
            import replay_surface
            import replay_vga
            print(replay_vga.origin(text))
            replay_surface.replay(f, cpu, scan)
            replay_vga.replay(f, scan["surface"])
            import emulate_sor1
            emulate_sor1.replay(scan["surface"])
            import emulate_evo
            emulate_evo.replay(scan["surface"])
        else:
            replay_display.replay(f, scan["rows"], scan["samples"])
    print("Rejeu hors ligne. Propriété des listes, arrêt physique et propriété VRAM non établis.")


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 1, "Seul le rapport local est accepté")
        saved()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"STOP {error}")
