"""Synthetic LED class attributes only. Never invoke the privileged entry point."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import keyboard_signal as ks


class Keyboard(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.root = base / "leds"
        self.root.mkdir()
        self.asus = base / "asus-nb-wmi/leds/asus::kbd_backlight"
        self.asus.mkdir(parents=True)
        (self.root / self.asus.name).symlink_to(self.asus)
        self.led(self.asus, 2, 3, "none")
        self.caps = self.keyboard(27, "AT Translated Set 2 keyboard", "isa0060/serio0/input0")
        self.writes = []
        self.saved_write = ks.write

    def led(self, path, level, maximum, trigger):
        (path / "brightness").write_text(str(level))
        (path / "max_brightness").write_text(str(maximum))
        (path / "trigger").write_text(f"[{trigger}]")

    def keyboard(self, number, name, phys):
        path = self.root / f"input{number}::capslock"
        (path / "device/id").mkdir(parents=True)
        self.led(path, 0, 1, "kbd-capslock")
        for key, value in (("name", name), ("phys", phys), ("id/vendor", "0b05"), ("id/product", "1837")):
            (path / "device" / key).write_text(value)
        return path

    def simulate(self, path, value):
        self.assertTrue(path.is_relative_to(self.root.parent))
        self.writes.append((path, value))
        if path.name == "brightness" and value == 0:
            (path.parent / "trigger").write_text("[none]")
        self.saved_write(path, f"[{value}]" if path.name == "trigger" else value)

    def signal(self, count=2, writer=None, delay=None):
        output = io.StringIO()
        with patch.object(ks, "write", writer or self.simulate), \
                patch.object(ks.time, "sleep", delay or (lambda _: None)), \
                contextlib.redirect_stdout(output):
            ok = ks.flash(list(ks.indicators(self.root)), count)
        return ok, output.getvalue()

    def restored(self):
        self.assertEqual(ks.read(self.asus / "brightness"), "2")
        self.assertEqual(ks.read(self.caps / "brightness"), "0")
        self.assertEqual(ks.active(self.caps), "kbd-capslock")

    def test_pulses_and_restoration(self):
        for count in (2, 4):
            self.writes.clear()
            samples = []

            def record(delay):
                samples.append((ks.read(self.caps / "brightness"), delay))

            ok, text = self.signal(count, delay=record)
            self.assertTrue(ok)
            pattern = [("0", 0.35), ("0", 1.65), ("1", 0.35), ("1", 1.65)] * count
            if count == 4:
                pattern.insert(10, ("0", 2.0))
            self.assertEqual(samples, pattern + [("0", 0.25)] * 2)
            self.assertEqual(text.count("RELECTURE="), 4 * count)
            for lamp, high, old in ((self.asus, 3, 2), (self.caps, 1, 0)):
                self.assertEqual([v for p, v in self.writes if p == lamp / "brightness"],
                                 [0, high] * count + [old])
            self.restored()

    def test_only_known_keyboards_and_triggers(self):
        usb = self.keyboard(1, "Asus Keyboard", "usb-0000:00:14.0-8/input0")
        foreign = self.keyboard(88, "USB Keyboard", "other")
        self.assertEqual({lamp.path for lamp in ks.indicators(self.root)}, {usb, self.asus, self.caps})
        (usb / "device/id/product").write_text("ffff")
        (self.caps / "trigger").write_text("[timer]")
        ok, log = self.signal()
        self.assertTrue(ok)
        self.assertIn("VOYANT_IGNORE=input27::capslock", log)
        self.assertFalse(any(p.parent in (usb, foreign, self.caps) for p, _ in self.writes))

    def test_stuck_backlight_leaves_verified_lock_led(self):
        def stuck(path, level):
            if path != self.asus / "brightness" or level != 3:
                self.simulate(path, level)
        ok, text = self.signal(writer=stuck)
        self.assertTrue(ok)
        self.assertIn("attendu=3 lu=0", text)
        self.assertIn("VOYANTS_VERIFIES=input27::capslock\n", text)
        self.restored()

    def test_asus_zero_at_first_high_finishes_pattern_but_never_certifies(self):
        # Reproduce the failed ATqw9kl2 transcript, then allow subsequent
        # high levels to succeed. Its first mismatch must stay visible.
        for count in (2, 4):
            self.writes.clear()
            high = 0

            def drop_first(path, value):
                nonlocal high
                self.simulate(path, value)
                if path == self.asus / "brightness" and value == 3:
                    high += 1
                    if high == 1:
                        self.saved_write(path, 0)

            ok, text = self.signal(count, writer=drop_first)
            self.assertTrue(ok)
            self.assertEqual(high, count)
            levels = [v for path, v in self.writes if path == self.asus / "brightness"]
            self.assertEqual(levels, [0, 3] * count + [2])
            self.assertEqual(text.count("ASUS_350MS="), 2 * count)
            self.assertIn("RELECTURE_ASUS=NON_CONFIRMEE", text)
            self.assertIn("VOYANTS_VERIFIES=input27::capslock\n", text)
            self.restored()

    def test_zero_on_asus_only_never_passes_even_after_all_pulses(self):
        (self.caps / "trigger").write_text("[timer]")

        def stuck(path, value):
            self.simulate(path, value)
            if value == 3:
                self.saved_write(path, 0)

        ok, text = self.signal(writer=stuck)
        self.assertFalse(ok)
        self.assertEqual(text.count("attendu=3 lu=0"), 2)
        self.assertIn("VOYANTS_VERIFIES=\n", text)
        self.assertEqual(ks.read(self.asus / "brightness"), "2")

    def test_asus_write_error_does_not_repeat_failed_command(self):
        attempts = []

        def refused(path, value):
            if path == self.asus / "brightness" and value == 3:
                attempts.append(value)
                raise OSError("ASUS")
            self.simulate(path, value)

        ok, text = self.signal(4, writer=refused)
        self.assertTrue(ok)
        self.assertEqual(attempts, [3])
        self.assertIn("ECRITURE_REFUSEE=asus::kbd_backlight", text)
        self.assertIn("VOYANTS_VERIFIES=input27::capslock\n", text)
        self.restored()

    def test_no_working_light_or_failed_restore_rejected(self):
        ok, _ = self.signal(writer=lambda *_: None)
        self.assertFalse(ok)
        self.restored()

        def refused(path, value):
            if path == self.caps / "trigger":
                raise OSError("trigger")
            self.simulate(path, value)
        ok, text = self.signal(writer=refused)
        self.assertFalse(ok)
        self.assertIn("RESTAURATION_REFUSEE", text)
        self.assertEqual(ks.read(self.asus / "brightness"), "2")

    def test_interruption_restores_both(self):
        def interrupt(duration):
            if duration > 1:
                ks.interrupted(ks.signal.SIGINT, None)
        with self.assertRaises(SystemExit) as stopped:
            self.signal(delay=interrupt)
        self.assertEqual(stopped.exception.code, 130)
        self.restored()

    def test_no_unexpected_count_or_absent_devices(self):
        self.assertFalse(self.signal(1)[0])
        (self.root / self.asus.name).unlink()
        (self.caps / "max_brightness").unlink()
        self.assertFalse(self.signal()[0])
        self.assertEqual(self.writes, [])
