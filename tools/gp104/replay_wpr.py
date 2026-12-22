"""Compare Rust and NVIDIA 580.178.04 offline using one saved PMU observation."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(HERE.parent)]
import gates
import report
from _binary_path import resolve_580_binary

EXPECTED = ("3d4852f79f3e3f4407bdcf9131359d6fb6fd28c3105d250e3bceabb0f4688c9c",
            "ec0e271d5c73f7d218e1281d4d6d4870726b589b08da9b9e1c043969a580367e")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def parse(text, receipt, boot, *, contract="v1"):
    head, kernel, digest = receipt.split()
    require(re.fullmatch(r"[a-f0-9]{40}", head) and re.fullmatch(r"[a-f0-9]{64}", digest),
            "Reçu invalide")
    require(re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot), "Boot invalide")
    rows = text.splitlines()
    require(rows and re.fullmatch(r"REPORT=/var/log/nvdriver-gp104/" + boot +
                                  r"/handoff-[a-zA-Z0-9]{6}", rows[0]), "Rapport d'un autre démarrage")
    require(rows[-1] == "LAB_EXIT=0 PHASE=after", "Essai incomplet ou en échec")

    def get(key):
        matches = [line.partition("=")[2] for line in rows if line.startswith(key + "=")]
        require(len(matches) == 1, f"Champ absent ou dupliqué {key}")
        return matches[0]

    live_expected, _ = gates.expected_lines(contract)
    for key, value in dict(LIVE=live_expected, PMU_BUILD=head, PMU_KERNEL=kernel,
                           PMU_MODULE_SHA256=digest, DISPLAY_HANDOFF="PASS", HOST_APERTURES="PASS",
                           PMU_OBSERVATION="PASS", LAB_EXIT="0 PHASE=after", PMU_RESET="NON_ATTEINT",
                           PMU_START="NON_ATTEINT", WPR_VPR_CAPTURE="NON_ATTEINT").items():
        require(get(key) == value, f"Champ incompatible {key}")

    def read(prefix, fields):
        words = [get(prefix + name.upper()) for name in fields]
        require(all(re.fullmatch("[0-9a-f]{8}", w) for w in words), "Format de registre invalide")
        return tuple(int(w, 16) for w in words)

    config = read("WPR_RAW_", report.CONFIG_FIELDS)
    evidence = report.pmu_findings(read("PMU_RAW_", report.PMU_FIELDS), config,
                                   read("PMU_END_", report.PMU_FIELDS[2:]))
    require(evidence and evidence["WPR_INPUTS"] != "INVALID", "Registres ou DMEM non exploitables")
    for key, value in evidence.items():
        require(get(key) == str(value), f"Incohérence de calcul {key}")
    return config


def saved():
    state = ROOT / "target/gp104-laboratory"
    path = (state / "last").resolve(strict=True)
    require(path.parent == state and re.fullmatch("run-[a-zA-Z0-9]{8}", path.name),
            "Répertoire du dernier essai incorrect")
    receipt = (state / "receipt").read_text()
    head, _, digest = receipt.split()
    contract = gates.offline(state, digest)["version"]
    config = parse((path / "result.log").read_text(), receipt, (path / "boot").read_text().strip(),
                   contract=contract)
    require(not subprocess.check_output(["git", "status", "--porcelain"]), "Sources locales modifiées")
    subprocess.run(["git", "merge-base", "--is-ancestor", head, "HEAD"], check=True)
    subprocess.run(["git", "diff", "--quiet", head, "HEAD", "--", ".", ":(exclude)tools/gp104/",
                    ":(exclude)docs/GP104_MAXQ_LAB.md"], check=True)
    return config


def original(config, base):
    boot0, boot42, pmu, debug, nvdec, sec2, _ = config
    # Same setup boundary as check_gpu_acr_load_binary.py. The GP104 HAL,
    # object hash, expected constructor results and call bounds remain active.
    source = HERE.parent / "check_gpu_wpr_blob_binary.py"
    ns = dict(__file__=str(source), GP104_INIT=True, GP104_BOOT_WORDS=(boot0, boot42))
    marker = "# ------------------------------------------------- the traced V100 case"
    code, sep, _ = source.read_text().partition(marker)
    require(sep, "Point de séparation de l'oracle absent")
    exec(compile(code, str(source), "exec", optimize=0), ns)
    row = ns["run"]("R", base=base, r10ac08=debug, r21644=nvdec, r10a108=pmu, r87108=sec2)
    require(row["status"] == [0, 0, 0] and not row["inputs"]["pre"],
            f"Échec du pilote de référence {row['status']}")
    names = [entry.partition(":")[0] for entry in row["clients"]]
    require(tuple(names) == ns["CLIENTS"], f"Profil cinq clients non confirmé {names}")
    # _nv028607rm places argc and argv in the last eight bytes.
    for name, hwcfg, size in (("PMU", pmu, 0x30), ("SEC2", sec2, 0x78)):
        descriptor = bytes.fromhex(row["clients"][names.index(name)].split(":")[3])
        offset = ((hwcfg >> 1) & 0x1ff00) - size
        require(len(descriptor) == 84 and struct.unpack_from("<II", descriptor, 0x4c) == (1, offset),
                f"Arguments DMEM divergents pour {name}")
    require(row["request"] == (1, (len(row["blob"]) + 0x1ffff) & ~0x1ffff, 0x20000, 12, 12),
            "Demande de région inattendue")
    return row


def build(directory):
    firmware = [directory / (family + ".fw") for family in ("gp104-runtime", "gp104-pmu")]
    for path in firmware:
        subprocess.run([sys.executable, "-EBs", "tools/extract_gv100_firmware.py", "--rm-object",
                        resolve_580_binary(), "--family", path.stem, "--out", path],
                       check=True, stdout=subprocess.DEVNULL)
    output = subprocess.check_output(["cargo", "build", "--quiet", "--offline", "--locked",
                                      "-p", "nv-rs-core", "--lib", "--message-format=json"])
    libs = {row["target"]["name"]: Path(name) for row in map(json.loads, output.splitlines())
            for name in row.get("filenames", []) if name.endswith(".rlib")}
    program = directory / "replay"
    subprocess.run(["rustc", "--edition=2024", "-Dwarnings", HERE / "replay_wpr.rs", "--extern",
                    f"nv_rs_core={libs['nv_rs_core']}", "-L", f"dependency={libs['nv_rs_abi'].parent}",
                    "-o", program], check=True)
    return program, firmware


def decode_layout(result):
    capacity, base, shadow, instance, root, surface, end = struct.unpack_from("<7Q", result, 20)
    require(end == capacity - 0x100000 and end >= 0x2000000, "Marge VBIOS incorrecte")
    require(base == ((end - 0x16000) & ~0x1ffff) - 0xe0000 and shadow == base - 0xe0000,
            "Placement WPR incorrect")
    require(instance == shadow - 4096 and root == instance - 4096
            and surface == instance - 6 * 4096 - 0x208000 and surface > end - 0x1000000,
            "Placement PMU incorrect")
    return capacity, base, shadow, instance, root, surface, end


def compare(config, program, firmware):
    result = subprocess.check_output([program, *firmware, *map(str, config[2:])], timeout=15)
    capacity, base, shadow, instance, root, surface, end = decode_layout(result)
    row = original(config, base)
    require(struct.unpack_from("<5I", result) == row["request"], "Demandes de région différentes")
    ours, theirs = result[struct.calcsize("<5I7Q"):], row["blob"]
    require(len(ours) == len(theirs), f"Tailles divergentes {len(ours)} et {len(theirs)}")
    if ours != theirs:
        offset = next(i for i, words in enumerate(zip(ours, theirs)) if words[0] != words[1])
        raise ValueError(f"Première différence à l'octet {offset:#x}")
    digest = hashlib.sha256(ours).hexdigest()
    print(f"BASE_SIMULEE={base:#x} OMBRE={shadow:#x} INSTANCE={instance:#x} "
          f"RACINE={root:#x} SURFACE={surface:#x} FIN_EXCLUE={end:#x}", flush=True)
    print(f"COMPARAISON_WPR=PASS IMAGE_PMU=PASS ARGUMENTS_DMEM=PASS "
          f"OCTETS={len(ours)} REGION_SIMULEE={row['request'][1]} "
          f"CAPACITE_DECODEE={capacity} NVDEC={config[4] & 1} SHA256={digest}", flush=True)
    return digest


def main():
    os.chdir(ROOT)
    require(__debug__ and sys.argv[1:] in ([], ["--self-test"]), "Usage sans optimisation [--self-test]")
    if sys.argv[1:]:
        print("SOURCE=SIMULATION", flush=True)
        profiles = [(0x134000a1, 0x134a1000, 0x400e0100, 0, i, 0x20420100, 0x208) for i in (0, 1)]
        profiles.append((0x134000a1, 0x134a1000, 0x400d0100, 0, 3, 0x20410100, 0x208))
    else:
        profiles = [saved()]
        print("SOURCE=RAPPORT_PMU", flush=True)
    print("EMULATION=580.178.04 INVENTAIRE=SIMULATION ALLOCATION_MATERIELLE=AUCUNE", flush=True)
    with tempfile.TemporaryDirectory(prefix="gp104-replay-") as directory:
        args = build(Path(directory))
        for index, config in enumerate(profiles):
            digest = compare(config, *args)
            if sys.argv[1:]:
                require(digest == EXPECTED[index] if index < 2 else digest not in EXPECTED,
                        "Écart par rapport aux profils témoins")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, AssertionError, subprocess.SubprocessError) as error:
        sys.exit(f"STOP comparaison hors ligne {type(error).__name__} {error}")
