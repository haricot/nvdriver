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
REPLI_READER = STATE / "evidence/repli/reader"
REPLI_REPORTS = ARCHIVE.parent / "repli"
IRQ_READER = STATE / "evidence/irq/reader"
IRQ_REPORTS = ARCHIVE.parent / "irq"
PMC_READER = STATE / "evidence/pmc/reader"
PMC_REPORTS = ARCHIVE.parent / "pmc"
CORE_READER = STATE / "evidence/core/reader"
CORE_REPORTS = ARCHIVE.parent / "core"
CLASSE_READER = STATE / "evidence/classe/reader"
CLASSE_REPORTS = ARCHIVE.parent / "classe"
CYCLE_READER = STATE / "evidence/cycle/reader"
CYCLE_REPORTS = ARCHIVE.parent / "cycle"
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


REPLI_BROKER = BROKER.replace("--retour-fd3", "--repli-fd3")
CYCLE_BROKER = BROKER.replace("--retour-fd3", "--cycle-fd3")
CLASSE_BROKER = BROKER.replace("--retour-fd3", "--classe-fd3")
CORE_BROKER = BROKER.replace("--retour-fd3", "--core-fd3")
PMC_BROKER = BROKER.replace("--retour-fd3", "--pmc-fd3")
IRQ_BROKER = BROKER.replace("--retour-fd3", "--irq-fd3")


def verify_profile(surface, profile):
    # Independent mapping from the EVO kernel sampler in gp104_scan_observe.rs.
    # Tags +0, +5 and +4 are BOOT0, HW_SYS_CAP and SYS_CAP respectively.
    words = dict(surface)
    for base in (0x700, 0x800):
        expected = [f"{reg:06x}={words[base+offset]:08x}"
                    for reg, offset in ((0, 0), (0x610018, 5), (0x612004, 4))]
        require(profile == expected, "Profil du lecteur différent du relevé EVO archivé")


def offline(repli=False, *, irq=False, pmc=False, core=False, classe=False, cycle=False):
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
    receipt = "CONTROLE_EVO_ARCHIVE=36/36 PROFIL_EVO=2/2 LIENS_V2=2/2 LECTEUR_RETOUR=OK"
    if repli or irq or pmc or core or classe or cycle:
        from repli_capture import check_inputs
        last = max(REPORTS.glob("run-*/result.log"), key=lambda p: p.stat().st_mtime_ns, default=None)
        require(last is not None, "Rapport de retour absent")
        require(subprocess.check_output([REPLI_READER, "--profile"], timeout=5, text=True) == profile,
                "Profil repli différent du lecteur de retour")
        layout = subprocess.check_output([REPLI_READER, "--repli-layout"], timeout=5, text=True)
        check_inputs(layout, scan["surface"], links, last.read_text())
        receipt += " RETOUR=2/2 LECTEUR_REPLI=OK"
    if irq or pmc or core or classe or cycle:
        from irq_capture import vectors, RECEIPT
        from repli_capture import parse_report, MASKS, DETAIL
        last = max(REPLI_REPORTS.glob("run-*/result.log"), key=lambda p: p.stat().st_mtime_ns, default=None)
        require(last is not None, "Rapport repli absent")
        inputs = parse_report(last.read_text())
        require([inputs[r] for r in MASKS + DETAIL] == [0]*6+[0x80000000]+[0]*7, "Profil repli différent")
        words = dict(scan["surface"])
        require(all(words[b+i] == 0x0f100000 for b in (0x700, 0x800) for i in (0xbf, 0xcf)),
                "Résumé IRQ EVO différent")
        require(subprocess.check_output([IRQ_READER, "--profile"], timeout=5, text=True) == profile,
                "Profil IRQ différent")
        vectors(subprocess.check_output([IRQ_READER, "--irq-vectors"], timeout=5, text=True))
        receipt += " REPLI=2/2 LECTEUR_IRQ=OK"
        require(receipt == RECEIPT, "Reçu de la collecte IRQ")
    if pmc or core or classe or cycle:
        import pmc_capture
        last = max(IRQ_REPORTS.glob("run-*/result.log"), key=lambda p: p.stat().st_mtime_ns, default=None)
        require(last is not None, "Rapport IRQ absent")
        heads = pmc_capture.archive(last.read_text())
        require(subprocess.check_output([PMC_READER, "--profile"], timeout=5, text=True) == profile,
                "Profil PMC différent")
        vectors(subprocess.check_output([PMC_READER, "--irq-vectors"], timeout=5, text=True))
        pmc_capture.vectors(subprocess.check_output([PMC_READER, "--pmc-vectors"], timeout=5, text=True))
        receipt += " IRQ=2/2 LECTEUR_PMC=OK"
        require(receipt == pmc_capture.RECEIPT, "Reçu de la collecte PMC")
    if core or classe or cycle:
        import core_capture
        from joint_pmc import joint
        last = max(PMC_REPORTS.glob("run-*/result.log"), key=lambda p: p.stat().st_mtime_ns, default=None)
        require(last is not None, "Rapport PMC absent")
        joint(last.read_text(), heads)
        require(subprocess.check_output([CORE_READER, "--profile"], timeout=5, text=True) == profile,
                "Profil Core différent")
        core_capture.vectors(subprocess.check_output([CORE_READER, "--core-vectors"], timeout=5, text=True))
        receipt += " PMC=2/2 LECTEUR_CORE=OK"
        require(receipt == core_capture.RECEIPT, "Reçu de la collecte Core")
    if classe or cycle:
        import classe_capture
        last = max(CORE_REPORTS.glob("run-*/result.log"), key=lambda p: p.stat().st_mtime_ns, default=None)
        require(last is not None and core_capture.parse_report(last.read_text()) == classe_capture.CORE,
                "Relevé Core absent ou différent")
        require(subprocess.check_output([CLASSE_READER, "--profile"], timeout=5, text=True) == profile,
                "Profil de classe différent")
        classe_capture.vectors(subprocess.check_output([CLASSE_READER, "--classe-vectors"], timeout=5, text=True))
        receipt += " CORE=2/2 LECTEUR_CLASSE=OK"
        require(receipt == classe_capture.RECEIPT, "Reçu de la collecte de classe")
    if cycle:
        import cycle_capture
        last = max(CLASSE_REPORTS.glob("run-*/result.log"), key=lambda p: p.stat().st_mtime_ns, default=None)
        require(last is not None and tuple(classe_capture.parse_report(last.read_text()).values()) == cycle_capture.CLASSE,
                "Relevé de classe absent ou différent")
        require(subprocess.check_output([CYCLE_READER, "--profile"], timeout=5, text=True) == profile,
                "Profil du cycle différent")
        cycle_capture.vectors(subprocess.check_output([CYCLE_READER, "--cycle-vectors"], timeout=5, text=True))
        receipt += " CLASSE=2/2 LECTEUR_CYCLE=OK"
        require(receipt == cycle_capture.RECEIPT, "Reçu de la collecte du cycle")
    return receipt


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


def capture(log, repli=False, *, irq=False, pmc=False, core=False, classe=False, cycle=False):
    if cycle:
        broker, reader = CYCLE_BROKER, CYCLE_READER
    elif classe:
        broker, reader = CLASSE_BROKER, CLASSE_READER
    elif core:
        broker, reader = CORE_BROKER, CORE_READER
    elif pmc:
        broker, reader = PMC_BROKER, PMC_READER
    elif irq:
        broker, reader = IRQ_BROKER, IRQ_READER
    else:
        broker, reader = (REPLI_BROKER, REPLI_READER) if repli else (BROKER, READER)
    command = [*dcb_lab.SUDO, "/usr/bin/python3", "-ISB", "-c", broker, str(reader)]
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
    if cycle:
        from cycle_capture import parse_cycle
        parse_cycle(text)
    elif classe:
        from classe_capture import parse_classe
        parse_classe(text)
    elif core:
        from core_capture import parse_core
        parse_core(text)
    elif pmc:
        from pmc_capture import parse_pmc
        parse_pmc(text)
    elif irq:
        from irq_capture import parse_irq
        parse_irq(text)
    elif repli:
        from repli_capture import parse_repli
        parse_repli(text)
    else:
        parse_return(text)


def attempt(repli=False, *, irq=False, pmc=False, core=False, classe=False, cycle=False):
    mode, directory, title = (("repli", REPLI_REPORTS, "masques de fermeture du canal Core")
                              if repli else ("retour", REPORTS, "contrôle du retour SOR1"))
    if cycle:
        mode, directory, title = "cycle", CYCLE_REPORTS, "21 mots du superviseur avant toute transition"
    elif classe:
        mode, directory, title = "classe", CLASSE_REPORTS, "liste des classes et méthodes des quatre têtes"
    elif core:
        mode, directory, title = "core", CORE_REPORTS, "quatre mots lus avant modification du canal Core"
    elif pmc:
        mode, directory, title = "pmc", PMC_REPORTS, "interruption globale avant et après le résumé d’affichage"
    elif irq:
        mode, directory, title = "irq", IRQ_REPORTS, "interruptions des quatre têtes avant acquittement"
    token = mode.upper()
    dcb_lab.guard(pad_return=True)
    receipt = offline(repli, irq=irq, pmc=pmc, core=core, classe=classe, cycle=cycle)
    with (STATE / "prepare.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        boot = BOOT.read_text().strip()
        require(boot and not any(p.read_text().strip() == boot for p in directory.glob("run-*/boot")),
                f"Essai déjà enregistré pour ce démarrage. Utilisez ~/tmp/gp104-{mode} bilan")
        print(f"GP104, {title}. Deux relevés de BAR0 en lecture seule.")
        print("Aucun arrêt, aucune restauration, aucun retrait de console ni chargement de module.")
        print("Une lecture matérielle peut bloquer la machine et imposer un redémarrage manuel qui peut aussi se bloquer.")
        print("Aucun redémarrage automatique. Aucun clignotement attendu. Ne pas relancer si blocage ou refus.")
        if input(f"Tapez OUI {token} pour accepter ou Entrée pour annuler. ") != f"OUI {token}":
            print("Annulé avant ouverture de BAR0.")
            return
        subprocess.run(["/usr/bin/sudo", "-v"], check=True)
        before = guard()
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory = Path(tempfile.mkdtemp(prefix="run-", dir=directory))
        print(f"RAPPORT={directory}", flush=True)
        (directory / "boot").write_text(boot+"\n")
        with (directory / "result.log").open("x") as stream:
            def log(msg):
                print(msg, file=stream, flush=True)
                os.fsync(stream.fileno())
                print(msg, flush=True)
            log(f"MODE={mode} KERNEL="+os.uname().release)
            log(receipt)
            log("ARRET_AFFICHAGE=NON_TENTE PROPRIETE_SORTIE=NON_ETABLIE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT")
            log(f"CONFIRMATION_{token}=ACCEPTEE")
            try:
                capture(log, repli, irq=irq, pmc=pmc, core=core, classe=classe, cycle=cycle)
                require(guard() == before, "Configuration PCI modifiée")
            except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
                log(f"{token}_EXIT=1 STOP {exc or 'Interruption'}")
                raise SystemExit(1) from None
            log(f"{token}_EXIT=0")


def main():
    os.umask(0o077)
    require(os.geteuid() != 0, "Lancez sans sudo")
    reports = {"status": REPORTS, "bilan": REPORTS, "bilan-cycle": CYCLE_REPORTS,
               "bilan-classe": CLASSE_REPORTS,
               "bilan-core": CORE_REPORTS, "bilan-pmc": PMC_REPORTS, "bilan-irq": IRQ_REPORTS,
               "bilan-liens": ARCHIVE, "bilan-repli": REPLI_REPORTS}
    if len(sys.argv) == 2 and sys.argv[1] in reports:
        directory = reports[sys.argv[1]]
        result = max(directory.glob("run-*/result.log"), key=lambda p: p.stat().st_mtime_ns, default=None)
        if result is None:
            print("Aucun rapport enregistré.")
        else:
            print(f"RAPPORT={result.parent}")
            print(result.read_text(), end="")
    elif sys.argv[1:] == ["check"]:
        print(offline())
    elif sys.argv[1:] == ["check-cycle"]:
        print(offline(cycle=True))
    elif sys.argv[1:] == ["essai-cycle"]:
        attempt(cycle=True)
    elif sys.argv[1:] == ["check-classe"]:
        print(offline(classe=True))
    elif sys.argv[1:] == ["essai-classe"]:
        attempt(classe=True)
    elif sys.argv[1:] == ["check-core"]:
        print(offline(core=True))
    elif sys.argv[1:] == ["essai-core"]:
        attempt(core=True)
    elif sys.argv[1:] == ["check-pmc"]:
        print(offline(pmc=True))
    elif sys.argv[1:] == ["essai-pmc"]:
        attempt(pmc=True)
    elif sys.argv[1:] == ["check-irq"]:
        print(offline(irq=True))
    elif sys.argv[1:] == ["essai-irq"]:
        attempt(irq=True)
    elif sys.argv[1:] == ["check-repli"]:
        print(offline(True))
    elif sys.argv[1:] == ["essai-repli"]:
        attempt(True)
    elif sys.argv[1:] == ["essai-retour"]:
        attempt()
    else:
        sys.exit("Utilisez ~/tmp/gp104-cycle avec check, essai ou bilan")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, IndexError, EOFError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        sys.exit(f"STOP {error or 'Interruption'}")
