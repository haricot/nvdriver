"""Synthetic CPU resources and cached x86 screen_info. No device input."""
import struct
import unittest

import report
from replay_vga import candidate_heads, origin


def saved(bar=3, lo=0xc1000000):
    hi = lo + 8294400 - 1
    same = f"BEFORE_BAR{bar}={lo:#x}-{hi:#x}"
    before = f"{same} BOOTFB\n{same} simpledrm\n"
    return (before + "BEFORE_INSMOD\n" + before +
            "AFTER_BAR1=0xb0000000-0xbfffffff nvidia_rs_gp104_fb\n"
            "AFTER_BAR3=0xc0000000-0xc1ffffff nvidia_rs_gp104_fb\n"
            f"FB_APERTURE={bar} {lo} {hi}\n")


class Console(unittest.TestCase):
    def test_head_selection_is_conditional_on_the_pre_ack_samples(self):
        sample = (0x100, 0x803, 9, 0x20e09, 0xf30008, 0x02000300, 0x02003d00, 0, 0, 0)
        core = (0x48070088,)*2
        self.assertEqual(candidate_heads([sample]*4, core), "0")
        for i, mask in ((0, 1), (1, 2), (4, 0x80)):
            other = sample[:i]+(sample[i] ^ mask,)+sample[i+1:]
            self.assertEqual(candidate_heads([other]*4, core), "INDETERMINEES")
            self.assertEqual(candidate_heads([sample]*3+[other], core), "INDETERMINEES")
        for bad in ((), core[:1], (core[0], 0), (1, 1)):
            self.assertEqual(candidate_heads([sample]*4, bad), "INDETERMINEES")
        for flags, result in (((8, 16, 24, 0), "AUCUNE"), ((1, 8, 4, 64), "0,2,3")):
            row = sample[:6]+tuple(flag << 8 for flag in flags)
            self.assertEqual(candidate_heads([row]*4, core), result)

    def test_exact_address_required_even_when_claim_name_ends_with_fb(self):
        self.assertIn("CONSOLE_580=VBIOS", origin(saved()))
        self.assertIn("CONSOLE_580=GOP", origin(saved(1, 0xb0000000)))
        self.assertIn("CONSOLE_580=INDETERMINEE", origin(saved(3, 0xc0000000)))
        self.assertIn("CONSOLE_580=INDETERMINEE", origin(saved(3, 0xc1001000)))
        self.assertIn("CONSOLE_580=INDETERMINEE", origin(saved(1, 0xb1000000)))

    def test_no_inference_from_inconsistent_or_unbounded_claims(self):
        log = saved()
        for bad in (log*2, log.replace("BOOTFB", "other"), log.replace("BOOTFB", "simpledrm"),
                    log.replace("BEFORE_INSMOD", ""), log.replace("AFTER_BAR1=", "AFTER_BAR3="),
                    log.replace("0xbfffffff", "0xc0000fff"), log.replace("0xc1000000", "0xc1000001", 1),
                    log.replace("AFTER_BAR3", "LOST"), saved(3, 0xc1fff000), saved(1, 0xc1000000)):
            with self.assertRaises(ValueError):
                origin(bad)

    def test_cached_geometry_and_resource_flag_are_independent(self):
        data = bytearray(64)
        data[15] = 0x23
        struct.pack_into("<HHHI", data, 0x12, 1920, 1080, 32, 0xc1000000)
        struct.pack_into("<H", data, 0x24, 7680)
        struct.pack_into("<II", data, 0x36, 0, 1)
        info = report.boot_info(data)
        self.assertEqual(info, "23 1920 1080 32 7680 00000000c1000000")
        flags = report.rom_flags("0x0 0x0 0x0\n"*6+"0x0000 0x0000 0x00000202\n")
        self.assertEqual(flags, "0000000000000202")
        fb = "3 3238002688 3246297087", "1920,1080 32 7680"
        state = report.console_platform(info, flags, 3, *fb)
        self.assertEqual(state["FB_BOOT_TYPE"], "VESA")
        self.assertEqual(state["FB_BOOT_MATCH"], "OUI")
        self.assertEqual(state["FB_MODELE_580_OCTETS"], 8323072)
        self.assertEqual(report.console_bytes(0x10000), 0x10000)
        self.assertEqual(report.console_bytes(0x10001), 0x20000)
        for n in (0, -1, 2**64-1):
            with self.assertRaises(ValueError):
                report.console_bytes(n)
        self.assertEqual(state["VGA_PRIMARY_580"], "OUI")
        self.assertEqual(state["VGA_IO_580"], "OUI")
        data[0x36] = 2
        data[15] = 0x70
        state = report.console_platform(report.boot_info(data), "0"*16, 2, *fb)
        self.assertEqual(state["FB_BOOT_TYPE"], "EFI")
        self.assertEqual(state["FB_BOOT_MATCH"], "NON")
        self.assertEqual(state["VGA_PRIMARY_580"], "NON")
        self.assertEqual(state["VGA_IO_580"], "NON")
        self.assertEqual(report.rom_flags(""), "-")
        self.assertEqual(report.boot_info(data[:63]), "-")
        state = report.console_platform("-", "-", 3, *fb)
        self.assertEqual(state["FB_BOOT_MATCH"], "INDETERMINE")
        self.assertEqual(state["VGA_PRIMARY_580"], "INDETERMINE")
        for args in [(info+"0", flags), (info, "2"), ("1", "-")]:
            with self.assertRaises(ValueError):
                report.console_platform(*args, 3, *fb)
