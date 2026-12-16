"""User-run GP104 Video ROM shadow capture. Never load a driver or detach a VT."""
import fcntl
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / "target/gp104-laboratory"
DECODER = STATE / "evidence/dcb/dcb-shadow"
REPORTS = Path.home() / ".local/share/nvdriver-gp104/dcb"
PCI = Path("/sys/bus/pci/devices/0000:01:00.0")
SHADOW = (0xc0000, 0xdffff, 0x212)
SUDO = ["/usr/bin/sudo", "-n", "--", "/usr/bin/timeout", "--foreground", "5s"]
LAB = """
set -eu
fail() { echo "STOP $*" >&2; exit 1; }
pci=/sys/bus/pci/devices/0000:01:00.0
source tools/gp104/session.sh
lab_boot
"""


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify_resource(resource):
    rows = resource.splitlines()
    require(len(rows) >= 7 and len(rows[6].split()) == 3
            and tuple(int(x, 16) for x in rows[6].split()) == SHADOW,
            "Ressource 6 différente de la copie vidéo attendue")


def video_size(iomem):
    # pci_fixup_video marks a 128 KiB container. Only the typically smaller
    # Video ROM resource registered by probe_roms may be read.
    video = []
    others = []
    for line in iomem.splitlines():
        match = re.fullmatch(r"\s*([0-9a-fA-F]+)-([0-9a-fA-F]+) : (.*)", line)
        require(match, "Format de /proc/iomem inconnu")
        lo, hi = (int(x, 16) for x in match.groups()[:2])
        name = match[3].strip()
        if name == "Video ROM":
            video.append((lo, hi))
        else:
            others.append((lo, hi))
    require(len(video) == 1, "Plage Video ROM absente ou ambiguë")
    lo, hi = video[0]
    size = hi + 1 - lo
    require(lo == SHADOW[0] and hi <= SHADOW[1] and size >= 512 and size % 512 == 0
            and not any(a <= hi and b >= lo for a, b in others),
            "Plage Video ROM hors profil ou en conflit")
    return size


def guard(*, pad_return=False):
    require(os.geteuid() != 0 and not any(os.environ.get(key) for key in
            ("SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT", "DISPLAY", "WAYLAND_DISPLAY"))
            and all(os.isatty(fd) for fd in range(3)),
            "Utilisez votre compte habituel en console texte locale Laboratory")
    vt = os.ttyname(0)
    require(re.fullmatch(r"/dev/tty[1-9][0-9]*", vt) and os.ttyname(1) == os.ttyname(2) == vt
            and os.tcgetpgrp(0) == os.getpgrp()
            and Path("/sys/class/tty/tty0/active").read_text().strip() == Path(vt).name,
            "Console locale active obligatoire")
    # Only the standalone SOR1 reader has also been exercised on 7.3.9.
    kernel = os.uname().release
    require(kernel == "7.3.8-1-MANJARO" or (pad_return and kernel == "7.3.9-1-MANJARO"),
            "Noyau hors profil")
    check = subprocess.run(["/usr/bin/bash", "--noprofile", "--norc", "-c", LAB],
                           cwd=ROOT, timeout=8, env={"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"})
    require(check.returncode == 0, "Session Laboratory ou état du pilote non conforme")
    verify_resource((PCI / "resource").read_text())
    require((PCI / "boot_vga").read_text().strip() == "1", "Carte VGA secondaire")


def get_map():
    return subprocess.check_output([*SUDO, "/usr/bin/cat", "/proc/iomem"], timeout=8).decode()


def capture(size):
    require(512 <= size <= 0x20000 and size % 512 == 0, "Limite de lecture vidéo")
    # Only stock executables run as root. No user-supplied path, offset,
    # output file, kernel parameter or sysfs write in the privileged command.
    try:
        data = subprocess.check_output([*SUDO, "/usr/bin/dd", "if=/dev/mem", "bs=512",
                                        "skip=1536", f"count={size // 512}", "status=none"], timeout=8)
    except subprocess.CalledProcessError as error:
        raise ValueError(f"Lecture de la copie refusée ou interrompue (code {error.returncode}). "
                         "Conservez les protections du noyau.") from error
    require(len(data) == size, "Lecture vidéo incomplète")
    return data


def decode(data):
    return subprocess.run([DECODER], input=data, stdout=subprocess.PIPE, timeout=5)


def nvidia_image(data):
    # Do not keep arbitrary system memory even when a firmware label is wrong.
    if len(data) < 512 or data[:2] != b"\x55\xaa":
        return None
    size = data[2]*512
    off = int.from_bytes(data[0x18:0x1a], "little")
    if (0x1a <= off and off+22 <= size <= len(data) <= 0x20000
            and data[off:off+6] == b"PCIR\xde\x10" and data[off+15] == 3 and data[off+20] == 0):
        return data[:size]
    return None


def collect(directory, log):
    size = video_size(get_map())
    log(f"VIDEO_ROM=000c0000-{0xbffff+size:08x} OCTETS={size}")
    guard()
    data = capture(size)
    guard()
    require(size == video_size(get_map()), "Plage vidéo modifiée pendant la collecte")
    image = nvidia_image(data)
    if image is not None:
        (directory / "video.rom").write_bytes(image)
        log("ROM_PRIVEE_SHA256=" + hashlib.sha256(image).hexdigest())
    result = decode(data)
    log(result.stdout.decode().rstrip())
    require(image is not None and result.returncode == 0, "Copie vidéo ou table DCB inexploitable")


def last():
    runs = sorted(REPORTS.glob("run-*/result.log"), key=lambda p: p.stat().st_mtime_ns)
    if not runs:
        print("Aucun essai DCB enregistré.")
        return
    print(f"RAPPORT={runs[-1].parent}")
    print(runs[-1].read_text(), end="")


def attempt():
    guard()
    with (STATE / "prepare.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        print("DCB du GP104. La console reste attachée. Aucun module chargé par cet outil.")
        print("Lecture seule de la zone Video ROM via /dev/mem avec sudo, 128 Kio maximum.")
        print("La copie vidéo NVIDIA sera conservée en privé avec le bilan. Aucun envoi.")
        print("Après le bilan, ne relancez pas la collecte, même en cas de refus.")
        if input("Tapez OUI DCB pour accepter ou Entrée pour annuler. ") != "OUI DCB":
            print("Annulé avant lecture.")
            return
        subprocess.run(["/usr/bin/sudo", "-v"], check=True)
        guard()
        REPORTS.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory = Path(tempfile.mkdtemp(prefix="run-", dir=REPORTS))
        print(f"RAPPORT={directory}", flush=True)
        with (directory / "result.log").open("x") as stream:
            def log(msg):
                print(msg, file=stream, flush=True)
                os.fsync(stream.fileno())
                print(msg, flush=True)
            (directory / "boot").write_text(Path("/proc/sys/kernel/random/boot_id").read_text())
            log("MODE=dcb-shadow KERNEL=" + os.uname().release)
            log("ARRET_AFFICHAGE=NON_TENTE PROPRIETE_SORTIE=NON_ETABLIE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT")
            try:
                collect(directory, log)
            except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
                log(f"DCB_EXIT=1 STOP {exc or 'Interruption'}")
                raise SystemExit(1) from None
            log("DCB_EXIT=0")


def main():
    os.umask(0o077)
    require(os.geteuid() != 0, "Lancez sans sudo")
    if sys.argv[1:] in (["status"], ["bilan"]):
        last()
    elif sys.argv[1:] == ["essai"]:
        attempt()
    elif sys.argv[1:] == ["check"]:
        result = decode(b"")
        require(result.returncode == 1 and b"DCB_LECTURE=REFUSEE MOTIF=FORMAT_ROM" in result.stdout,
                "Décodeur Rust indisponible")
        print("DCB_HORS_LIGNE=OK")
    else:
        print("Utilisation de ~/tmp/gp104-dcb avec check, essai ou bilan")
        if sys.argv[1:]:
            raise SystemExit(2)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, EOFError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        sys.exit(f"STOP {error or 'Interruption'}")
