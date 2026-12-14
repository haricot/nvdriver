"""Local GX501VIK indicators only. No driver, PCI, display or input-node operations."""
from dataclasses import dataclass
import fcntl
import os
from pathlib import Path
import re
import signal
import sys
import time

STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def read(path):
    return path.read_text(encoding="ascii").strip()


def write(path, value):
    with path.open("w", encoding="ascii") as output:
        output.write(f"{value}\n")


def active(path):
    names = re.findall(r"\[([^]]+)\]", read(path / "trigger"))
    if len(names) != 1:
        raise ValueError("trigger")
    return names[0]


@dataclass(frozen=True)
class Indicator:
    path: Path
    initial: int
    maximum: int
    trigger: str

    def set(self, level):
        write(self.path / "brightness", level)

    def restore(self):
        # Linux can detach the active trigger on a zero brightness write.
        # Restore it even when the previous brightness could not be written.
        try:
            self.set(self.initial)
        finally:
            if active(self.path) != self.trigger:
                write(self.path / "trigger", self.trigger)
        time.sleep(0.25)
        if active(self.path) != self.trigger or int(read(self.path / "brightness")) != self.initial:
            raise ValueError("restauration")


def indicators(root):
    # Input numbers change across boots. Match the two keyboard paths on
    # this laptop rather than driving arbitrary USB or other attached LEDs.
    for link in sorted(root.glob("*::capslock")) + [root / "asus::kbd_backlight"]:
        try:
            if not link.exists():
                continue
            path = link.resolve(strict=True)
            if link.name == "asus::kbd_backlight":
                if path.parent.parent.name != "asus-nb-wmi":
                    continue
                maximum, permitted = 3, ("none",)
            else:
                if not re.fullmatch(r"input[0-9]+::capslock", link.name):
                    continue
                dev = path / "device"
                ident = (read(dev / "name"), read(dev / "phys"))
                if ident == ("Asus Keyboard", "usb-0000:00:14.0-8/input0"):
                    if (read(dev / "id/vendor"), read(dev / "id/product")) != ("0b05", "1837"):
                        continue
                elif ident != ("AT Translated Set 2 keyboard", "isa0060/serio0/input0"):
                    continue
                maximum, permitted = 1, ("none", "kbd-capslock")
            level = int(read(path / "brightness"))
            trigger = active(path)
            if (trigger not in permitted or not 0 <= level <= maximum
                    or int(read(path / "max_brightness")) != maximum):
                raise ValueError("configuration non prise en charge")
            yield Indicator(path, level, maximum, trigger)
        except (OSError, ValueError) as error:
            print(f"VOYANT_IGNORE={link.name} {error}", flush=True)


def flash(lights, count):
    if count not in (2, 4) or not lights:
        print("STOP Aucun voyant compatible.")
        return False
    working, touched, unconfirmed = list(lights), [], set()
    restored = True
    try:
        # Keep both the on and off states long enough to see. Read back
        # after settling. The user still has to confirm actual visibility.
        for n in range(1, count + 1):
            print(f"SIGNAL={n}/{count}", flush=True)
            for on in (False, True):
                for lamp in working.copy():
                    if lamp not in touched:
                        touched.append(lamp)
                    try:
                        lamp.set(lamp.maximum if on else 0)
                    except OSError as error:
                        print(f"ECRITURE_REFUSEE={lamp.path.name} {error}", flush=True)
                        working.remove(lamp)
                if not working:
                    break
                # Check the ASUS lamp early as well. If the high state
                # disappears, keep it in the log without certifying it.
                time.sleep(0.35)
                for lamp in working.copy():
                    if lamp.path.name != "asus::kbd_backlight":
                        continue
                    try:
                        early = read(lamp.path / "brightness")
                        print(f"ASUS_350MS={early}", flush=True)
                    except OSError as error:
                        print(f"LECTURE_REFUSEE={lamp.path.name} {error}", flush=True)
                        working.remove(lamp)
                time.sleep(1.65)
                if count == 4 and n == 3 and not on:
                    # Two pairs at the end of collection. The middle dark
                    # interval lasts four seconds instead of two.
                    time.sleep(2.0)
                for lamp in working.copy():
                    expected = lamp.maximum if on else 0
                    try:
                        seen = read(lamp.path / "brightness")
                        print(f"RELECTURE={lamp.path.name} attendu={expected} lu={seen}", flush=True)
                        if lamp.path.name == "asus::kbd_backlight" and on and seen == "0":
                            # A successful write followed by zero was observed
                            # on the GX501VIK. Finish the bounded pattern so
                            # this lamp also gets each off/on edge. Never
                            # count it as evidence, even if a later read passes.
                            unconfirmed.add(lamp)
                        elif seen != str(expected):
                            working.remove(lamp)
                    except OSError as error:
                        print(f"LECTURE_REFUSEE={lamp.path.name} {error}", flush=True)
                        working.remove(lamp)
            if not working:
                break
    finally:
        # A second Ctrl+C must not leave the Caps Lock indicator detached.
        old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)
        try:
            for lamp in touched:
                try:
                    lamp.restore()
                except (OSError, ValueError) as error:
                    restored = False
                    print(f"RESTAURATION_REFUSEE={lamp.path.name} {error}", flush=True)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
    verified = [lamp.path.name for lamp in working if lamp not in unconfirmed]
    if unconfirmed:
        print("RELECTURE_ASUS=NON_CONFIRMEE", flush=True)
    print("VOYANTS_VERIFIES=" + ",".join(verified), flush=True)
    return bool(verified) and restored


def interrupted(sig, _frame):
    raise SystemExit(128 + sig)


def main():
    if os.geteuid() != 0 or sys.argv[1:] not in (["2"], ["4"]):
        sys.exit("Utiliser le lanceur GP104.")
    if read(Path("/sys/class/dmi/id/product_name")) != "GX501VIK":
        sys.exit("Modele incompatible.")
    with open(__file__, "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for sig in STOP_SIGNALS:
            signal.signal(sig, interrupted)
        lights = list(indicators(Path("/sys/class/leds")))
        if not flash(lights, int(sys.argv[1])):
            sys.exit("STOP Signal non verifie. Ne pas poursuivre.")


if __name__ == "__main__":
    main()
