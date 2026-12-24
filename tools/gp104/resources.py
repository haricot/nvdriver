"""Correlate the firmware platform device and Linux CPU resource claims."""
import re
import sys
from pathlib import Path

BDF = "0000:01:00.0"
CLAIM = "nvidia_rs_gp104_fb"
NVDEC_CLAIM = "nvidia_rs_gp104_nvdec"
RESOURCE = re.compile(r"\s*([0-9a-f]+)-([0-9a-f]+) : (.+)")
FRAMEBUFFER = re.compile(
    r"/sys/class/graphics/fb\d+ simpledrmdrmfb "
    r"(?P<device>/sys/devices/.+/" + re.escape(BDF) + r"/(?P<name>simple-framebuffer\.\d+))"
)


def snapshot(directory, phase, *, qualify=False):
    lines = (directory / f"{phase}.resource").read_text().splitlines()
    bars = {}
    for bar in ((0, 1, 3) if qualify else (1, 3)):
        start, end, flags = (int(x, 16) for x in lines[bar].split())
        if not (0 < start <= end and flags & 0x200) or (qualify and flags & 0x20000000):
            raise ValueError(f"Unusable BAR{bar}")
        if any(start <= hi and lo <= end for lo, hi in bars.values()):
            raise ValueError(f"Overlapping BAR{bar}")
        bars[bar] = (start, end)
    owners = []
    for line in (directory / f"{phase}.iomem").read_text().splitlines():
        if match := RESOURCE.fullmatch(line):
            lo, hi = int(match[1], 16), int(match[2], 16)
            name = match[3]
            for bar, (start, end) in bars.items():
                if hi < start or lo > end:
                    continue
                # The PCI bridge window and the device's BAR are containers.
                if lo <= start and hi >= end and re.fullmatch(r"PCI Bus [0-9a-f]{4}:[0-9a-f]{2}", name):
                    continue
                if name == BDF and (lo, hi) == (start, end):
                    continue
                if not start <= lo <= hi <= end:
                    raise ValueError(f"Resource crosses BAR{bar}: {line}")
                owners.append((bar, lo, hi, name))
    return bars, owners


def check(directory, phase, *, retained=False, qualify=False):
    if phase not in ("before", "after"):
        raise ValueError("Expected before or after")
    # A failed recheck must not leave the previous derived verdict in force.
    for marker in ("claims", "detached", "console"):
        (directory / marker).unlink(missing_ok=True)
    if phase == "before":
        (directory / "fb.aperture").unlink(missing_ok=True)
    before, initial = snapshot(directory, "before", qualify=qualify)
    if qualify and (not retained or any(bar == 0 for bar, *_ in initial)):
        raise ValueError("Qualification requires retained console and unclaimed BAR0")
    fb = (directory / "before.fb").read_text().splitlines()
    if len(fb) != 1 or not (match := FRAMEBUFFER.fullmatch(fb[0])):
        raise ValueError("Expected the target's simpledrm console only")
    platform = (directory / "before.platform").read_text().splitlines()
    link = f"/sys/bus/pci/devices/{BDF}/{match['name']}"
    if len(platform) != 1 or platform[0] not in (match["device"], link):
        raise ValueError("Expected only the framebuffer's platform device")
    for bar, lo, hi, name in initial:
        print(f"BEFORE_BAR{bar}={lo:#x}-{hi:#x} {name}")
    # sysfb_simplefb.c names the platform range BOOTFB. simpledrm.c can
    # also request that exact range as a child, or use the platform range
    # directly. Neither form authorizes a second range or another owner.
    ranges = {(bar, lo, hi) for bar, lo, hi, _ in initial}
    names = {name for _, _, _, name in initial}
    if not initial:
        raise ValueError("No matching firmware resource in /proc/iomem")
    if (len(ranges) != 1 or len(names) != len(initial)
            or not names <= {"BOOTFB", "simpledrm", "simple-framebuffer", match["name"]}):
        raise ValueError("Ambiguous firmware range or competing BAR owner")
    bar, lo, hi = ranges.pop()
    if retained and ((before[1], before[3]) != ((0xb0000000, 0xbfffffff), (0xc0000000, 0xc1ffffff))
                     or (bar, lo, hi) != (3, 0xc1000000, 0xc17e8fff) or "BOOTFB" not in names):
        raise ValueError("Unexpected retained BOOTFB or BAR geometry")
    extent = f"{bar} {lo} {hi}\n"
    aperture = directory / "fb.aperture"
    if phase == "before":
        aperture.write_text(extent)
        return
    if aperture.exists() and aperture.read_text() != extent:
        raise ValueError("Inconsistent firmware extent")
    after, owners = snapshot(directory, "after", qualify=qualify)
    for bar, lo, hi, name in owners:
        print(f"AFTER_BAR{bar}={lo:#x}-{hi:#x} {name}")
    if before != after:
        raise ValueError("BAR addresses changed")
    fb = (directory / "after.fb").read_text().splitlines()
    if retained:
        parent = str(Path(match["device"]).parent)
        if len(fb) != 1 or not re.fullmatch(r"/sys/class/graphics/fb[0-9]+ nvrs-gp104 " +
                                           re.escape(parent), fb[0]):
            raise ValueError("Expected the retained PCI text console only")
    if (fb and not retained) or (directory / "after.platform").read_text().strip():
        raise ValueError("Linux framebuffer or platform device remains")
    if any(name != (NVDEC_CLAIM if bar == 0 else CLAIM) for bar, _, _, name in owners):
        raise ValueError("Residual framebuffer resource or competing BAR owner")
    (directory / "detached").write_text(BDF)
    claims = [(bar, lo, hi) for bar, lo, hi, _ in owners]
    if sorted(claims) != [(bar, *after[bar]) for bar in sorted(after)]:
        raise ValueError("Complete exclusive resource claims required")
    (directory / "claims").write_text("0 1 3" if qualify else "1 3")
    if retained:
        (directory / "console").write_text("nvrs-gp104")


if __name__ == "__main__":
    try:
        check(Path(sys.argv[1]), sys.argv[2],
              retained=sys.argv[3:] in (["mire-observe"], ["window-observe"], ["nvdec-observe"],
                                        ["nvdec-capacity"], ["nvdec-qualification"],
                                        ["nvdec-scrub-trial"], ["gp104-vram-check"],
                                        ["gp104-acr-check"], ["gp104-fecs-check"],
                                        ["gp104-golden-check"], ["gp104-residency-check"]),
              qualify=sys.argv[3:] in (["nvdec-qualification"], ["nvdec-scrub-trial"],
                                       ["gp104-vram-check"], ["gp104-acr-check"],
                                       ["gp104-fecs-check"], ["gp104-golden-check"], ["gp104-residency-check"]))
    except (OSError, ValueError, IndexError) as error:
        sys.exit(str(error))
