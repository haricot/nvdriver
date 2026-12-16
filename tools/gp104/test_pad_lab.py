"""Fake PCI and fake privilege boundary only. No driver, sudo or sysfs."""
from contextlib import redirect_stdout, ExitStack
from io import StringIO
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

import pad_lab as lab
from pad_capture import PADS, PROFILE, check_pads, parse_links, parse_return


def sample(capture=True):
    # Synthetic words. No host paths or command outside the reader contract.
    out = []
    for n in (1, 2):
        out.extend([f"PASSE_LIENS={n}",
                    f"LIENS_BRUTS_{n}=["+", ".join(f"{v:08x}" for v in PROFILE)+"]",
                    f"SOR_660_{n}=[00000000, 00000901, 00000000, 00000000] "
                    f"SOR_640_{n}=[00000000, 00000901, 00000000, 00000000]",
                    f"VGA_{n}=[00000001, 00000000, 00000000, 00000000] SOR1_POWER_{n}=00000001",
                    f"SOR1_B_61C984_{n}=00000000"])
        if capture:
            out.append(f"RETOUR_BRUT_{n}=[00010000, 00010000, 30700f0f, 01000000" + ", 00000000"*10 + "]")
    out.extend(f"LIEN_{c}="+("SOR1_B" if c == "D" else "NON_ROUTE") for c in "ABCDEFG")
    out.append("ROUTAGE=D_VERS_SOR1_B_TETE0")
    if capture:
        out.extend(["SOR1_612B00=00010000 SOR1_61C800=01000000",
                    "HYPOTHESE_025068=SANS_ASSERTION VGA_2E=00000000 VGA_17=00000000",
                    "RETOUR_PHYSIQUE=NON_TENTE"])
    else:
        out = ["MODE=liens KERNEL=7.3.8-1-MANJARO",
               "CONTROLE_EVO_ARCHIVE=36/36 LECTEUR_LIENS=OK REVISION=2 PROFIL_EVO=2/2",
               "ARRET_AFFICHAGE=NON_TENTE PROPRIETE_SORTIE=NON_ETABLIE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT",
               "CONFIRMATION_LIENS=ACCEPTEE", *out, "LIENS_EXIT=0"]
    return "\n".join(out)


class Offline(unittest.TestCase):
    def test_kernel_scope(self):
        for version, pad_return, reaches_session in (("7.3.8", False, True), ("7.3.9", False, False),
                                                     ("7.3.9", True, True), ("7.3.10", True, False)):
            with ExitStack() as context:
                def mock(name, value):
                    context.enter_context(patch.object(lab.os, name, return_value=value))
                context.enter_context(patch.dict(lab.os.environ, {}, clear=True))
                mock("geteuid", 1000)
                mock("isatty", True)
                mock("ttyname", "/dev/tty1")
                mock("tcgetpgrp", 1)
                mock("getpgrp", 1)
                mock("uname", Mock(release=version+"-1-MANJARO"))
                context.enter_context(patch.object(Path, "read_text", return_value="tty1"))
                run = context.enter_context(patch.object(subprocess, "run", return_value=Mock(returncode=1)))
                with self.assertRaisesRegex(ValueError, "Session" if reaches_session else "Noyau"):
                    lab.dcb_lab.guard(pad_return=pad_return)
                self.assertEqual(run.called, reaches_session)

    def test_strict_archive_and_new_reader(self):
        for parse, text in ((parse_links, sample(False)), (parse_return, sample())):
            parse(text)
            lines = text.splitlines()
            for i, line in enumerate(lines):
                for replacement in ([], [line, line]):
                    with self.assertRaises(ValueError):
                        parse("\n".join(lines[:i] + replacement + lines[i+1:]))
            for existing, bad in (("00000732", "00000012"), ("61C984_1=00000000", "61C984_1=00000001"),
                                  ("00000901", "00000801"), ("LIEN_D=SOR1_B", "LIEN_D=NON_ROUTE")):
                with self.assertRaises(ValueError):
                    parse(text.replace(existing, bad, 1))
        for key, bad in (("SANS_ASSERTION", "ASSERTION_60"), ("01000000", "00000000"),
                         ("00010000", "00030000"), ("30700f0f", "ffffffff")):
            with self.assertRaises(ValueError):
                parse_return(sample().replace(key, bad, 1))

    def test_every_pad_bit_and_partial_transfers(self):
        saved = dict(zip(PADS, PROFILE, strict=True))
        good = [[(op, r, saved[r]) for r in PADS] for op in ("w", "r")]
        check_pads(saved, *good)
        for side in range(2):
            for i, reg in enumerate(PADS):
                pair = good.copy()
                pair[side] = good[side][:i]
                with self.assertRaises(ValueError):
                    check_pads(saved, *pair)
                pair[side] = good[side].copy()
                for bit in range(32):
                    pair[side][i] = (good[side][i][0], reg, saved[reg] ^ (1 << bit))
                    with self.assertRaises(ValueError):
                        check_pads(saved, *pair)



class Guards(unittest.TestCase):
    def test_reader_profile_must_match_both_evo_frames(self):
        surface = [(base+tag, word) for base in (0x700, 0x800)
                   for tag, word in ((0, 0x134000a1), (4, 0x30700f0f), (5, 0x02080000))]
        profile = ["000000=134000a1", "610018=02080000", "612004=30700f0f"]
        lab.verify_profile(surface, profile)
        for wrong in [profile[:-1], profile[::-1], profile+profile[:1],
                      [profile[0], "61000c=02080000", profile[2]]]:
            with self.assertRaises(ValueError):
                lab.verify_profile(surface, wrong)
        for i, (tag, value) in enumerate(surface):
            with self.assertRaises(ValueError):
                lab.verify_profile(surface[:i]+[(tag, value ^ 1)]+surface[i+1:], profile)

    def test_retired_command_never_launches(self):
        for name in ("essai", "essai-v2"):
            with patch.object(sys, "argv", ["pad_lab.py", name]), self.assertRaises(SystemExit):
                lab.main()
        self.run.assert_not_called()
        self.guard.assert_not_called()

    def test_bar(self):
        bar = "0xc2000000 0xc2ffffff 0x40200"
        data = bytearray(64)
        data[:6] = bytes.fromhex("de10e01b0700")
        data[16:20] = bytes.fromhex("000000c2")
        data[44:48] = bytes.fromhex("4310f01b")
        self.assertEqual(lab.check_bar(bar, data), (0xc2000000, 7))
        for at in (0, 2, 4, 16, 19, 44, 46):
            other = data.copy()
            other[at] ^= 2
            with self.assertRaises(ValueError):
                lab.check_bar(bar, other)
        for invalid in ("", bar.replace("0200", "0100"), bar.replace("ffffff", "ffefff")):
            with self.assertRaises(ValueError):
                lab.check_bar(invalid, data)

    def test_broker_order(self):
        fake = Mock(environ={"SUDO_UID": "501", "SUDO_GID": "502"},
                    O_RDONLY=0, O_NOFOLLOW=131072)
        fake.getuid.return_value = 0
        fake.open.return_value = 4
        fake.getresuid.return_value = (501,)*3
        fake.getresgid.return_value = (502,)*3
        fake.getgroups.return_value = []
        with patch.dict(sys.modules, {"os": fake}), patch.object(sys, "argv", ["-c", "/fake"]):
            exec(lab.BROKER, {})
        self.assertEqual(fake.method_calls, [
            call.getuid(), call.open("/sys/bus/pci/devices/0000:01:00.0/resource0", 131072),
            call.setgroups([]), call.setresgid(502, 502, 502), call.setresuid(501, 501, 501),
            call.getresuid(), call.getresgid(), call.getgroups(), call.dup2(4, 3), call.close(4),
            call.set_inheritable(3, True),
            call.execve("/fake", ["/fake", "--retour-fd3"], {"PATH": "/usr/bin", "LC_ALL": "C"})])
        fake.reset_mock()
        fake.getresuid.return_value = (501, 501, 0)
        with patch.dict(sys.modules, {"os": fake}), self.assertRaises(SystemExit):
            exec(lab.BROKER, {})
        fake.execve.assert_not_called()

    def setUp(self):
        ctx = self.enterContext(ExitStack())
        root = Path(ctx.enter_context(tempfile.TemporaryDirectory()))
        (root / "boot").write_text("démarrage1")
        self.reports = root / "liens"
        self.run = ctx.enter_context(patch.object(subprocess, "run"))
        ctx.enter_context(patch.multiple(lab, STATE=root, BOOT=root / "boot", REPORTS=self.reports))
        ctx.enter_context(patch.object(lab, "offline", return_value="archive"))
        self.guard = ctx.enter_context(patch.object(lab.dcb_lab, "guard"))
        self.pci = ctx.enter_context(patch.object(lab, "guard", return_value=(0xc2000000, 7)))
        self.answer = ctx.enter_context(patch("builtins.input", return_value="OUI RETOUR"))
        ctx.enter_context(redirect_stdout(StringIO()))

    def test_no_session_no_sudo(self):
        self.guard.side_effect = ValueError("session")
        with self.assertRaises(ValueError):
            lab.attempt()
        self.run.assert_not_called()
        self.pci.assert_not_called()

    def test_old_confirmation_never_opens_bar(self):
        self.answer.return_value = "OUI LIENS"
        lab.attempt()
        self.run.assert_not_called()
        self.pci.assert_not_called()
        self.assertFalse(self.reports.exists())

    def test_cancel_before_config(self):
        self.answer.return_value = ""
        lab.attempt()
        self.run.assert_not_called()
        self.pci.assert_not_called()
        self.assertFalse(self.reports.exists())

    def test_no_retry_or_fallback(self):
        self.run.side_effect = [None, subprocess.CompletedProcess([], 1, b"refus")]
        with self.assertRaises(SystemExit):
            lab.attempt()
        result, = self.reports.glob("run-*/result.log")
        self.assertIn("RETOUR_EXIT=1", result.read_text())
        with self.assertRaisesRegex(ValueError, "déjà enregistré"):
            lab.attempt()
        self.assertEqual(self.run.call_count, 2)
        self.assertEqual(self.run.call_args.args[0],
                         [*lab.dcb_lab.SUDO, "/usr/bin/python3", "-ISB", "-c", lab.BROKER, str(lab.READER)])

    def test_timeout_keeps_first_read(self):
        self.run.side_effect = [None, subprocess.TimeoutExpired([], 8, b"LIENS_BRUTS_1=[]")]
        with self.assertRaises(SystemExit):
            lab.attempt()
        result, = self.reports.glob("run-*/result.log")
        self.assertIn("LIENS_BRUTS_1=[]\nRETOUR_EXIT=1", result.read_text())
        self.assertEqual(self.run.call_count, 2)

    def test_missing_or_duplicate_frame(self):
        fields = sample().encode()
        for text in (fields.split(b"\n", 1)[1], fields+b"\nROUTAGE=x"):
            self.run.return_value = subprocess.CompletedProcess([], 0, text)
            with self.assertRaises(ValueError):
                lab.capture(lambda msg: None)
        self.run.return_value = subprocess.CompletedProcess([], 0, fields)
        lab.attempt()
        result, = self.reports.glob("run-*/result.log")
        self.assertIn("RETOUR_PHYSIQUE=NON_TENTE\nRETOUR_EXIT=0", result.read_text())
        self.assertEqual(self.pci.call_count, 2)

    def test_cycle_confirmation_timeout_and_no_retry(self):
        self.answer.return_value = "OUI CLASSE"
        with patch.object(lab, "CYCLE_REPORTS", self.reports):
            lab.attempt(cycle=True)
            self.run.assert_not_called()
            self.pci.assert_not_called()
            self.answer.return_value = "OUI CYCLE"
            self.run.side_effect = [None, subprocess.TimeoutExpired([], 8, b"PASSE_CYCLE=1")]
            with self.assertRaises(SystemExit):
                lab.attempt(cycle=True)
            with self.assertRaisesRegex(ValueError, "déjà enregistré"):
                lab.attempt(cycle=True)
        result, = self.reports.glob("run-*/result.log")
        self.assertIn("PASSE_CYCLE=1\nCYCLE_EXIT=1 STOP", result.read_text())
        self.assertEqual(self.run.call_count, 2)
        self.assertEqual(self.run.call_args.args[0][-2:], [lab.CYCLE_BROKER, str(lab.CYCLE_READER)])
        self.assertIn("--cycle-fd3", lab.CYCLE_BROKER)

    def test_cycle_broker_and_report(self):
        import cycle_capture as c
        lab.offline.return_value = c.RECEIPT
        self.answer.return_value = "OUI CYCLE"
        words = [r ^ 0x3555aaaa for r in c.REGS]
        lines = [c.HEADER]
        for n in (1, 2):
            lines += [f"PASSE_CYCLE={n}", f"CYCLE_BRUT_{n}={c.render(words)}"]
        lines += ["XOR_SIMULE_BASE="+c.render(c.delta(words, False)),
                  "XOR_SIMULE_SEUIL63="+c.render(c.delta(words, True)), c.DENIAL]
        self.run.side_effect = [None, subprocess.CompletedProcess([], 0, stdout="\n".join(lines).encode())]
        with patch.object(lab, "CYCLE_REPORTS", self.reports), patch.object(lab.os, "uname",
                return_value=Mock(release="7.3.9-1-MANJARO")):
            lab.attempt(cycle=True)
        result, = self.reports.glob("run-*/result.log")
        text = result.read_text()
        self.assertEqual(list(c.parse_report(text).values()), words)
        self.assertEqual(self.pci.call_count, 2)
        for old, new in (("CYCLE_EXIT=0", "CYCLE_EXIT=1"), ("62c03c", "62c064"), ("XOR_SIMULE_BASE", "BASE"),
                         ("XOR_SIMULE_SEUIL63", "SEUIL63"), ("CYCLE_BRUT_2", "CYCLE_BRUT_1"),
                         ("ACCEPTEE", "EN_ATTENTE"), (f"{words[-1]:08x}", "00000000"),
                         ("7.3.9", "7.4.0"), ("ECRITURES_MATERIELLES=NON", "ECRITURES_MATERIELLES=OUI")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                c.parse_report(text.replace(old, new, 1))
        for bad in ("ffffffff", "badf0041"):
            with self.assertRaisesRegex(ValueError, "invalide"):
                c.parse_report(text.replace(f"{words[-1]:08x}", bad))
        for n in range(len(text.splitlines())):
            with self.assertRaises(ValueError):
                c.parse_report("\n".join(text.splitlines()[:n]))

    def test_cycle_vectors(self):
        import cycle_capture as c
        self.assertEqual(len(set(c.REGS)), 21)
        self.assertEqual(c.delta([0]*21, False), (0,)*8+(15,15)+(0,)*11)
        self.assertEqual(c.delta([0x8000003f]*21, True)[4:8], (0,)*4)
        self.assertEqual(c.delta([0x80000000]*21, True)[4:8], (0x8000003f,)*4)
        with self.assertRaises(ValueError):
            c.vectors(c.HEADER)

    def test_classe_confirmation_timeout_and_no_retry(self):
        self.answer.return_value = "OUI CORE"
        with patch.object(lab, "CLASSE_REPORTS", self.reports):
            lab.attempt(classe=True)
            self.run.assert_not_called()
            self.pci.assert_not_called()
            self.answer.return_value = "OUI CLASSE"
            self.run.side_effect = [None, subprocess.TimeoutExpired([], 8, b"PASSE_CLASSE=1")]
            with self.assertRaises(SystemExit):
                lab.attempt(classe=True)
            with self.assertRaisesRegex(ValueError, "déjà enregistré"):
                lab.attempt(classe=True)
        result, = self.reports.glob("run-*/result.log")
        self.assertIn("PASSE_CLASSE=1\nCLASSE_EXIT=1 STOP", result.read_text())
        self.assertEqual(self.run.call_count, 2)
        self.assertEqual(self.run.call_args.args[0][-2:], [lab.CLASSE_BROKER, str(lab.CLASSE_READER)])
        self.assertIn("--classe-fd3", lab.CLASSE_BROKER)

    def test_classe_broker_and_report(self):
        import classe_capture as c
        lab.offline.return_value = c.RECEIPT
        self.answer.return_value = "OUI CLASSE"
        words = [0x12340000, 0x270, 0x43210280, *c.METHODS]
        lines = [c.HEADER]
        for n in (1, 2):
            lines += [f"PASSE_CLASSE={n}", f"CLASSE_BRUT_{n}={c.render(words)}"]
        lines += ["LISTE_16=[0270, 0280] PRESENT_0280=1", c.DENIAL]
        self.run.side_effect = [None, subprocess.CompletedProcess([], 0, stdout="\n".join(lines).encode())]
        with patch.object(lab, "CLASSE_REPORTS", self.reports), patch.object(lab.os, "uname",
                return_value=Mock(release="7.3.9-1-MANJARO")):
            lab.attempt(classe=True)
        result, = self.reports.glob("run-*/result.log")
        text = result.read_text()
        self.assertEqual(list(c.parse_report(text).values()), words)
        self.assertEqual(self.pci.call_count, 2)
        for old, new in (("CLASSE_EXIT=0", "CLASSE_EXIT=1"), ("610004", "61000c"), ("PRESENT_0280=1", "PRESENT_0280=0"),
                         ("00640e30", "00640e31"), ("CLASSE_BRUT_2", "CLASSE_BRUT_1"), ("ACCEPTEE", "EN_ATTENTE"),
                         ("7.3.9", "7.4.0"), ("ECRITURES_MATERIELLES=NON", "ECRITURES_MATERIELLES=OUI")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                c.parse_report(text.replace(old, new, 1))
        for bad in ("ffffffff", "badf0041"):
            with self.assertRaisesRegex(ValueError, "invalide"):
                c.parse_report(text.replace("00640e30", bad))
        for n in range(len(text.splitlines())):
            with self.assertRaises(ValueError):
                c.parse_report("\n".join(text.splitlines()[:n]))
        missing = text.replace("43210280", "43210271").replace("0280]", "0271]").replace("PRESENT_0280=1", "PRESENT_0280=0")
        self.assertEqual(c.parse_report(missing)[0x610008], 0x43210271)

    def test_classe_vectors(self):
        import classe_capture as c
        self.assertEqual(len(set(c.REGS)), 19)
        self.assertEqual(c.ids([0x2800000, 0x80000280, 0x280]), [0x280, 0x280])
        self.assertEqual(c.summary([0, 0, 0, 0x280]), "LISTE_16=[] PRESENT_0280=0")
        with self.assertRaises(ValueError):
            c.vectors(c.HEADER)

    def test_core_confirmation_timeout_and_no_retry(self):
        self.answer.return_value = "OUI PMC"
        with patch.object(lab, "CORE_REPORTS", self.reports):
            lab.attempt(core=True)
            self.run.assert_not_called()
            self.pci.assert_not_called()
            self.answer.return_value = "OUI CORE"
            self.run.side_effect = [None, subprocess.TimeoutExpired([], 8, b"PASSE_CORE=1")]
            with self.assertRaises(SystemExit):
                lab.attempt(core=True)
            with self.assertRaisesRegex(ValueError, "déjà enregistré"):
                lab.attempt(core=True)
        result, = self.reports.glob("run-*/result.log")
        self.assertIn("PASSE_CORE=1\nCORE_EXIT=1 STOP", result.read_text())
        self.assertEqual(self.run.call_count, 2)
        self.assertEqual(self.run.call_args.args[0][-2:], [lab.CORE_BROKER, str(lab.CORE_READER)])
        self.assertIn("--core-fd3", lab.CORE_BROKER)

    def test_core_broker_and_report(self):
        import core_capture as c
        lab.offline.return_value = c.RECEIPT
        self.answer.return_value = "OUI CORE"
        lines = [c.HEADER]
        for n in (1, 2):
            lines += [f"PASSE_CORE={n}", f"CORE_BRUT_{n}=[89abcdef, 07ff0020, 08000040, aabbccdd]"]
        lines += ["ECART_XOR_MODELE_SIMULE=[00000df4, 0f000040, 00000000, 00a000c0]", c.DENIAL]
        self.run.side_effect = [None, subprocess.CompletedProcess([], 0, stdout="\n".join(lines).encode())]
        with patch.object(lab, "CORE_REPORTS", self.reports), patch.object(lab.os, "uname",
                return_value=Mock(release="7.3.9-1-MANJARO")):
            lab.attempt(core=True)
        result, = self.reports.glob("run-*/result.log")
        text = result.read_text()
        self.assertEqual(c.parse_report(text), (0x89abcdef, 0x07ff0020, 0x08000040, 0xaabbccdd))
        self.assertEqual(self.pci.call_count, 2)
        for old, new in (("CORE_EXIT=0", "CORE_EXIT=1"), ("00e2f0", "00e2f4"), ("aabbccdd", "aabbccde"),
                         ("00000df4", "00000df5"), ("CORE_BRUT_2", "CORE_BRUT_1"), ("ACCEPTEE", "EN_ATTENTE"),
                         ("7.3.9", "7.4.0"), ("ECRITURES_MATERIELLES=NON", "ECRITURES_MATERIELLES=OUI")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                c.parse_report(text.replace(old, new, 1))
        for bad in ("ffffffff", "badf0041"):
            with self.assertRaisesRegex(ValueError, "invalide"):
                c.parse_report(text.replace("89abcdef", bad))
        for n in range(len(text.splitlines())):
            with self.assertRaises(ValueError):
                c.parse_report("\n".join(text.splitlines()[:n]))

    def test_pmc_refuses_old_confirmation_and_repeat(self):
        self.answer.return_value = "OUI IRQ"
        with patch.object(lab, "PMC_REPORTS", self.reports):
            lab.attempt(pmc=True)
            self.run.assert_not_called()
            self.pci.assert_not_called()
            self.answer.return_value = "OUI PMC"
            self.run.side_effect = [None, subprocess.TimeoutExpired([], 8, b"PASSE_PMC=1")]
            with self.assertRaises(SystemExit):
                lab.attempt(pmc=True)
            with self.assertRaisesRegex(ValueError, "déjà enregistré"):
                lab.attempt(pmc=True)
        result, = self.reports.glob("run-*/result.log")
        self.assertIn("PASSE_PMC=1\nPMC_EXIT=1 STOP", result.read_text())
        self.assertEqual(self.run.call_count, 2)
        self.assertEqual(self.run.call_args.args[0][-2:], [lab.PMC_BROKER, str(lab.PMC_READER)])
        self.assertIn("--pmc-fd3", lab.PMC_BROKER)

    def test_pmc_keeps_transitions_and_checks_both_passes(self):
        from irq_capture import DENIAL
        from pmc_capture import RECEIPT, parse_report
        lab.offline.return_value = RECEIPT
        self.answer.return_value = "OUI PMC"
        lines = []
        for n in (1, 2):
            values = "04000000, 00000001" if n == 1 else "04000004, 04000000"
            selected = "1, 0" if n == 1 else "1, 1"
            lines += [f"PASSE_PMC={n}", f"GLOBAL_{n}=[{values}] DISP_SI_KDISP_NUL_{n}=[{selected}]",
                      f"RESUME_{n}=0f100000 MASQUE_B8_{n}=b0000307",
                      f"PAIRES_{n}=[02000001, 02000001, 00000001, 00000001, 00000001, 00000001, 00000001, 00000001]",
                      f"DRAPEAUX_SI_KDISP_NUL_{n}=[00000009, 00000001, 00000001, 00000001]"]
        lines += ["BITS_AJOUTES_SI_OUVERTURE_B8=00000000", "DRAPEAUX_ENTRE_PASSES=IDENTIQUES", DENIAL]
        self.run.side_effect = [None, subprocess.CompletedProcess([], 0, stdout="\n".join(lines).encode())]
        with patch.object(lab, "PMC_REPORTS", self.reports), patch.object(lab.os, "uname",
                return_value=Mock(release="7.3.9-1-MANJARO")):
            lab.attempt(pmc=True)
        result, = self.reports.glob("run-*/result.log")
        text = result.read_text()
        self.assertEqual([row[0] for row in parse_report(text)], [(1 << 26, 1), (0x4000004, 1 << 26)])
        from joint_pmc import joint
        heads = [row for _, row in parse_report(text)]
        with self.assertRaisesRegex(ValueError, "globale différente"):
            joint(text, heads)
        stable = text.replace("04000000, 00000001", "00000000, 00000000").replace(
            "04000004, 04000000", "00000000, 00000000").replace("[1, 0]", "[0, 0]").replace("[1, 1]", "[0, 0]")
        self.assertEqual(joint(stable, heads), [(0, 0)]*2)
        for other in (stable.replace("b0000307", "a0000307"), stable.replace("02000001", "02000081")):
            with self.assertRaisesRegex(ValueError, "diffèrent"):
                joint(other, heads)
            with self.assertRaisesRegex(ValueError, "hors scénario"):
                joint(other, [row for _, row in parse_report(other)])
        self.assertEqual(self.pci.call_count, 2)
        for old, new in (("PMC_EXIT=0", "PMC_EXIT=1"), ("0f100000", "00100000"), ("b0000307", "00000307"),
                         ("00000009", "00000001"), ("[1, 0]", "[1, 1]"), ("GLOBAL_2", "GLOBAL_1"),
                         ("04000000", "00000001"), ("04000004", "ffffffff"), ("00000001", "badf0001"),
                         ("PASSE_PMC=1", "PASSE_IRQ=1"), ("ACCEPTEE", "EN_ATTENTE"), ("IRQ=2/2", "IRQ=0/2")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                parse_report(text.replace(old, new, 1))

    def test_irq_distinct_confirmation(self):
        self.answer.return_value = "OUI REPLI"
        with patch.object(lab, "IRQ_REPORTS", self.reports):
            lab.attempt(irq=True)
        self.run.assert_not_called()
        self.pci.assert_not_called()
        self.assertFalse(self.reports.exists())

    def test_irq_aborted_pass_blocks_retry(self):
        self.answer.return_value = "OUI IRQ"
        self.run.side_effect = [None, subprocess.TimeoutExpired([], 8, b"PASSE_IRQ=1")]
        with patch.object(lab, "IRQ_REPORTS", self.reports):
            with self.assertRaises(SystemExit):
                lab.attempt(irq=True)
            with self.assertRaisesRegex(ValueError, "déjà enregistré"):
                lab.attempt(irq=True)
        result, = self.reports.glob("run-*/result.log")
        self.assertIn("PASSE_IRQ=1\nIRQ_EXIT=1 STOP", result.read_text())
        self.assertEqual(self.run.call_count, 2)
        self.assertEqual(self.run.call_args.args[0][-2:], [lab.IRQ_BROKER, str(lab.IRQ_READER)])
        self.assertIn("--irq-fd3", lab.IRQ_BROKER)

    def test_irq_broker_and_report(self):
        from irq_capture import DENIAL, RECEIPT, parse_report
        self.answer.return_value = "OUI IRQ"
        lab.offline.return_value = RECEIPT
        lines = []
        for n in (1, 2):
            first = "80000001" if n == 1 else "00000000"
            computed = "00000241" if n == 1 else "00000040"
            lines += [f"PASSE_IRQ={n}", f"RESUME_{n}=0f100000 MASQUE_B8_{n}=00000005",
                      f"PAIRES_{n}=[{first}, 04000000, 00000000, 00000000, 00000000, 00000000, 00000000, 00000000]",
                      f"DRAPEAUX_SI_KDISP_NUL_{n}=[{computed}, 00000000, 00000000, 00000000]"]
        lines += ["BITS_AJOUTES_SI_OUVERTURE_B8=00000002", "DRAPEAUX_ENTRE_PASSES=VARIABLES", DENIAL]
        self.run.side_effect = [None, subprocess.CompletedProcess([], 0, stdout="\n".join(lines).encode())]
        with patch.object(lab, "IRQ_REPORTS", self.reports), patch.object(lab.os, "uname",
                return_value=Mock(release="7.3.9-1-MANJARO")):
            lab.attempt(irq=True)
        result, = self.reports.glob("run-*/result.log")
        text = result.read_text()
        self.assertEqual(parse_report(text)[1][2], [64, 0, 0, 0])
        self.assertEqual(self.pci.call_count, 2)
        for old, new in (("IRQ_EXIT=0", "IRQ_EXIT=1"), ("0f100000", "00100000"), ("VARIABLES", "IDENTIQUES"),
                         ("00000241", "00000040"), ("80000001", "badf0000"), ("00000005", "00000000"),
                         ("00000002", "00000007"), ("PASSE_IRQ=1", "PASSE_IRQ=2"),
                         ("ACCEPTEE", "EN_ATTENTE"), ("04000000", "ffffffff")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                parse_report(text.replace(old, new, 1))

    def test_repli_requires_distinct_confirmation(self):
        with patch.object(lab, "REPLI_REPORTS", self.reports):
            lab.attempt(True)
        self.run.assert_not_called()
        self.pci.assert_not_called()
        self.assertFalse(self.reports.exists())

    def test_repli_timeout_persists_and_blocks_retry(self):
        self.answer.return_value = "OUI REPLI"
        self.run.side_effect = [None, subprocess.TimeoutExpired([], 8, b"PASSE_REPLI=1")]
        with patch.object(lab, "REPLI_REPORTS", self.reports):
            with self.assertRaises(SystemExit):
                lab.attempt(True)
            with self.assertRaisesRegex(ValueError, "déjà enregistré"):
                lab.attempt(True)
        result, = self.reports.glob("run-*/result.log")
        self.assertIn("PASSE_REPLI=1\nREPLI_EXIT=1 STOP", result.read_text())
        self.assertEqual(self.run.call_count, 2)

    def test_repli_report_and_corruptions(self):
        from repli_capture import parse_report, DENIAL, MASKS, DETAIL
        masks = "[00000081, 00000000, 00000041, 00000041, 00000040, 00000001, 00000307, 000f00ff]"
        detail = "[00000000, 00000000, 00000000, 00000010, 00000000, 00000110]"
        lost = "[00000001, 00000000, 00000041, 00000041, 00000040, 00000001, 00000307, 0007000f]"
        lines = [f"PASSE_REPLI={n}\nMASQUES_{n}={masks}\nDETAIL_{n}={detail}" for n in (1, 2)]
        lines.extend(["BITS_EFFACES_SI_FERMETURE="+lost, "TETE0_BIT4=1 DETAIL_NON_NUL=1", DENIAL])
        self.answer.return_value = "OUI REPLI"
        self.run.side_effect = [None, subprocess.CompletedProcess([], 0, "\n".join(lines).encode())]
        lab.offline.return_value = ("CONTROLE_EVO_ARCHIVE=36/36 PROFIL_EVO=2/2 LIENS_V2=2/2 "
                                    "LECTEUR_RETOUR=OK RETOUR=2/2 LECTEUR_REPLI=OK")
        with patch.object(lab, "REPLI_REPORTS", self.reports), patch.object(lab.os, "uname") as uname:
            uname.return_value.release = "7.3.9-1-MANJARO"
            lab.attempt(True)
        result, = self.reports.glob("run-*/result.log")
        self.assertEqual(self.run.call_args.args[0],
                         [*lab.dcb_lab.SUDO, "/usr/bin/python3", "-ISB", "-c", lab.REPLI_BROKER,
                          str(lab.REPLI_READER)])
        self.assertEqual(self.pci.call_count, 2)
        text = result.read_text()
        data = parse_report(text)
        self.assertEqual(list(data), list(MASKS+DETAIL))
        self.assertEqual(data[0x6100d0], 0xf00ff)
        self.assertEqual(data[0x616308], 0x110)
        for before, after in (("REPLI_EXIT=0", "REPLI_EXIT=1"), ("7.3.9", "7.4.0"),
                              ("PASSE_REPLI=2", "PASSE_REPLI=1"), ("00000081", "00000080"),
                              ("0007000f", "000f00ff"), ("TETE0_BIT4=1", "TETE0_BIT4=0"),
                              ("DETAIL_NON_NUL=1", "DETAIL_NON_NUL=0"), ("00000110", "00000000"),
                              ("VRAM_REUSE=REFUSEE", "VRAM_REUSE=OK")):
            with self.subTest(before=before), self.assertRaises(ValueError):
                parse_report(text.replace(before, after, 1))
        for bad in ("ffffffff", "badf0041"):
            with self.assertRaises(ValueError):
                parse_report(text.replace("00000110", bad))
        for n in range(len(text.splitlines())):
            with self.assertRaises(ValueError):
                parse_report("\n".join(text.splitlines()[:n]))


if __name__ == "__main__":
    unittest.main()
