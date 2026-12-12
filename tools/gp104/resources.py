"""Correlate the firmware platform device and Linux CPU resource claims."""
import re
import sys
from pathlib import Path

BDF = "0000:01:00.0"
RESOURCE = re.compile(r"\s*([0-9a-f]+)-([0-9a-f]+) : (.+)")


def snapshot(directory, phase):
    lines = (directory / f"{phase}.resource").read_text().splitlines()
    bars = {}
    for bar in (1, 3):
        start, end, flags = (int(x, 16) for x in lines[bar].split())
        if not (0 < start <= end and flags & 0x200):
            raise ValueError(f"Unusable BAR{bar}")
        bars[bar] = (start, end)
    owners = []
    for line in (directory / f"{phase}.iomem").read_text().splitlines():
        if match := RESOURCE.fullmatch(line):
            lo, hi = int(match[1], 16), int(match[2], 16)
            for bar, (start, end) in bars.items():
                if start <= lo <= hi <= end:
                    owners.append((bar, lo, hi, match[3]))
    return bars, owners


def check(directory, phase):
    before, initial = snapshot(directory, "before")
    fb = (directory / "before.fb").read_text().splitlines()
    if len(fb) != 1 or not re.fullmatch(
            r"/sys/class/graphics/fb\d+ simpledrmdrmfb /sys/devices/.+/"
            + re.escape(BDF) + r"/simple-framebuffer\.\d+", fb[0]):
        raise ValueError("Expected the target's simpledrm console only")
    for bar, lo, hi, name in initial:
        print(f"BEFORE_BAR{bar}={lo:#x}-{hi:#x} {name}")
    if not any(name in ("simpledrm", "simple-framebuffer") for _, _, _, name in initial):
        raise ValueError("No matching firmware resource in /proc/iomem")
    if phase == "before":
        return
    after, owners = snapshot(directory, "after")
    for bar, lo, hi, name in owners:
        print(f"AFTER_BAR{bar}={lo:#x}-{hi:#x} {name}")
    if before != after:
        raise ValueError("BAR addresses changed")
    if (directory / "after.fb").read_text().strip() or (directory / "after.platform").read_text().strip():
        raise ValueError("Linux framebuffer or platform device remains")
    (directory / "detached").write_text(BDF)
    claims = [(bar, lo, hi) for bar, lo, hi, name in owners if name == "nvidia_rs_gp104_fb"]
    if sorted(claims) != [(bar, *after[bar]) for bar in (1, 3)]:
        raise ValueError("Both complete exclusive resource claims required")
    (directory / "claims").write_text("1 3")


if __name__ == "__main__":
    try:
        check(Path(sys.argv[1]), sys.argv[2])
    except (OSError, ValueError, IndexError) as error:
        sys.exit(str(error))
