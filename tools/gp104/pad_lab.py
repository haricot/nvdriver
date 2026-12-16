"""One manual, read-only GP104 Lab observation. No driver loading or handoff."""
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dcb_lab
import gates
import replay_dma
from pad_capture import parse_links, parse_return, PROFILE, PADS, RETURN_REGS
from dcb_lab import PCI, STATE, require

READER = STATE / "evidence/retour/pad-links"
ARCHIVE = Path.home() / ".local/share/nvdriver-gp104/liens"
REPORTS = ARCHIVE.parent / "retour"
BOOT = Path("/proc/sys/kernel/random/boot_id")
# No shell, no user-supplied address or output path. The privileged part
# opens one fixed resource read-only. Drop all groups and all three IDs
# before executing the Rust reader. It checks the FD, owner and size again.
BROKER = """
import os, sys
uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
if not uid or not gid or os.getuid() != 0:
    sys.exit('Identité inattendue')
fd = os.open('/sys/bus/pci/devices/0000:01:00.0/resource0', os.O_RDONLY | os.O_NOFOLLOW)
os.setgroups([])
os.setresgid(gid, gid, gid)
os.setresuid(uid, uid, uid)
if os.getresuid() != (uid,)*3 or os.getresgid() != (gid,)*3 or os.getgroups():
    sys.exit('Abandon des privilèges impossible')
if fd != 3:
    os.dup2(fd, 3)
    os.close(fd)
os.set_inheritable(3, True)
os.execve(sys.argv[1], [sys.argv[1], '--retour-fd3'], {'PATH':'/usr/bin', 'LC_ALL':'C'})
"""


def verify_profile(surface, profile):
    # Independent mapping from the EVO kernel sampler in gp104_scan_observe.rs.
    # Tags +0, +5 and +4 are BOOT0, HW_SYS_CAP and SYS_CAP respectively.
    words = dict(surface)
    for base in (0x700, 0x800):
        expected = [f"{reg:06x}={words[base+offset]:08x}"
                    for reg, offset in ((0, 0), (0x610018, 5), (0x612004, 4))]
        require(profile == expected, "Profil du lecteur différent du relevé EVO archivé")


def offline():
    # Historical 36/36 for the unchanged EVO module only. No live command.
    receipt = (STATE / "receipt").read_text()
    head, kernel, digest = receipt.split()
    require(kernel == "7.3.8-1-MANJARO", "Reçu hors profil")
    gates.offline(STATE, digest)
    evo = STATE / "last"
    scan = {}
    replay_dma.parse((evo / "result.log").read_text(), receipt,
                     (evo / "boot").read_text().strip(), scan=scan, surface=True)
    profile = subprocess.check_output([READER, "--profile"], timeout=5, text=True)
    verify_profile(scan["surface"], profile.splitlines())
    launch = (evo / "launch.log").read_text().splitlines()
    for line in (f"HORS_LIGNE=35/35 BUILD={head}", "CONFIRMATION_EVO=ACCEPTEE", "LAUNCH_EXIT=0"):
        require(launch.count(line) == 1, "Reçu EVO manquant")
    vectors = subprocess.check_output([READER, "--vectors"], timeout=5).splitlines()
    require(len(vectors) == 448, "Lecteur incomplet")
    archived = max(ARCHIVE.glob("run-*/result.log"), key=lambda p: p.stat().st_mtime_ns, default=None)
    require(archived is not None, "Rapport liens v2 absent")
    links = parse_links(archived.read_text())
    require([links[0][r] for r in PADS] == PROFILE, "Mots des liens hors profil")
    rows = subprocess.check_output([READER, "--return-vectors"], timeout=5, text=True).splitlines()
    require(len(rows) == 17 and rows[0] == "[" + ", ".join(f"{r:06x}" for r in RETURN_REGS) + "]",
            "Adresses du contrôle SOR1")
    return "CONTROLE_EVO_ARCHIVE=36/36 PROFIL_EVO=2/2 LIENS_V2=2/2 LECTEUR_RETOUR=OK"


def check_bar(resource, config):
    require(resource.strip(), "BAR0 absent")
    base, end, flags = (int(v, 16) for v in resource.splitlines()[0].split())
    require(base > 0 and base % 0x1000000 == 0 and end-base+1 == 0x1000000
            and flags & 0x1f00 == 0x200, "BAR0 mémoire hors profil")
    require(len(config) == 64 and config[:4] == bytes.fromhex("de10e01b")
            and config[44:48] == bytes.fromhex("4310f01b")
            and int.from_bytes(config[16:20], "little") == base
            and int.from_bytes(config[4:6], "little") in (2, 3, 6, 7),
            "Identité, BAR0 ou accès mémoire PCI non conforme")
    return base, config[4]


def guard():
    dcb_lab.guard(pad_return=True)
    require((PCI / "power_state").read_text().strip() == "D0", "Carte hors D0")
    fb = Path("/sys/class/graphics/fb0")
    require((fb / "name").read_text().strip() == "simpledrmdrmfb"
            and (fb / "device").resolve(strict=True).parent == PCI.resolve(strict=True)
            and (fb / "device").resolve(strict=True).name.startswith("simple-framebuffer."),
            "Console simpledrm du GP104 non retrouvée")
    with (PCI / "config").open("rb", buffering=0) as cfg:
        return check_bar((PCI / "resource").read_text(), cfg.read(64))


def capture(log):
    command = [*dcb_lab.SUDO, "/usr/bin/python3", "-ISB", "-c", BROKER, str(READER)]
    try:
        result = subprocess.run(command, timeout=8, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    except subprocess.TimeoutExpired as exc:
        if exc.stdout:
            log(exc.stdout.decode(errors="replace").rstrip())
        raise ValueError("Délai dépassé. Ne pas relancer.") from exc
    text = result.stdout.decode(errors="replace").rstrip()
    if text:
        log(text)
    require(result.returncode == 0, f"Lecture interrompue (code {result.returncode}). Ne pas relancer.")
    parse_return(text)


def attempt():
    dcb_lab.guard(pad_return=True)
    receipt = offline()
    with (STATE / "prepare.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        boot = BOOT.read_text().strip()
        require(boot and not any(p.read_text().strip() == boot for p in REPORTS.glob("run-*/boot")),
                "Essai déjà enregistré pour ce démarrage. Utilisez ~/tmp/gp104-retour bilan")
        print("GP104, contrôle du retour SOR1. Deux relevés de BAR0 en lecture seule.")
        print("Aucun arrêt, aucune restauration, aucun retrait de console ni chargement de module.")
        print("Une lecture matérielle peut bloquer la machine et imposer un redémarrage manuel qui peut aussi se bloquer.")
        print("Aucun redémarrage automatique. Aucun clignotement attendu. Ne pas relancer si blocage ou refus.")
        if input("Tapez OUI RETOUR pour accepter ou Entrée pour annuler. ") != "OUI RETOUR":
            print("Annulé avant ouverture de BAR0.")
            return
        subprocess.run(["/usr/bin/sudo", "-v"], check=True)
        before = guard()
        REPORTS.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory = Path(tempfile.mkdtemp(prefix="run-", dir=REPORTS))
        print(f"RAPPORT={directory}", flush=True)
        (directory / "boot").write_text(boot+"\n")
        with (directory / "result.log").open("x") as stream:
            def log(msg):
                print(msg, file=stream, flush=True)
                os.fsync(stream.fileno())
                print(msg, flush=True)
            log("MODE=retour KERNEL="+os.uname().release)
            log(receipt)
            log("ARRET_AFFICHAGE=NON_TENTE PROPRIETE_SORTIE=NON_ETABLIE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT")
            log("CONFIRMATION_RETOUR=ACCEPTEE")
            try:
                capture(log)
                require(guard() == before, "Configuration PCI modifiée")
            except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
                log(f"RETOUR_EXIT=1 STOP {exc or 'Interruption'}")
                raise SystemExit(1) from None
            log("RETOUR_EXIT=0")


def main():
    os.umask(0o077)
    require(os.geteuid() != 0, "Lancez sans sudo")
    if sys.argv[1:] in (["status"], ["bilan"], ["bilan-liens"]):
        directory = ARCHIVE if sys.argv[1] == "bilan-liens" else REPORTS
        result = max(directory.glob("run-*/result.log"), key=lambda p: p.stat().st_mtime_ns, default=None)
        if result is None:
            print("Aucun rapport enregistré.")
        else:
            print(f"RAPPORT={result.parent}")
            print(result.read_text(), end="")
    elif sys.argv[1:] == ["check"]:
        print(offline())
    elif sys.argv[1:] == ["essai-retour"]:
        attempt()
    else:
        sys.exit("Utilisez ~/tmp/gp104-retour avec check, essai-retour ou bilan")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, IndexError, EOFError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        sys.exit(f"STOP {error or 'Interruption'}")
