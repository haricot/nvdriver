"""Private reports are not required for these cross-boot consistency tests."""
import unittest

from pad_capture import PADS, parse_links, parse_return
from return_report import compare_report
from test_pad_lab import sample


class ReturnReport(unittest.TestCase):
    def setUp(self):
        self.text = "\n".join([
            "MODE=retour KERNEL=7.3.9-1-MANJARO",
            "CONTROLE_EVO_ARCHIVE=36/36 PROFIL_EVO=2/2 LIENS_V2=2/2 LECTEUR_RETOUR=OK",
            "ARRET_AFFICHAGE=NON_TENTE PROPRIETE_SORTIE=NON_ETABLIE VRAM_REUSE=REFUSEE PMU_START=NON_ATTEINT",
            "CONFIRMATION_RETOUR=ACCEPTEE", sample(), "RETOUR_EXIT=0"])
        self.frame = parse_return(sample())
        self.links = parse_links(sample(False))
        self.evo = {r: v for r, v in self.frame.items() if r not in (*PADS, 0x61c984, 0x612b00, 0x61c800)}

    def test_supported_kernels(self):
        self.assertEqual((len(self.links[0]), len(self.evo)), (21, 24))
        for version in ("7.3.8", "7.3.9"):
            self.assertEqual(compare_report(self.text.replace("7.3.9", version), self.links, self.evo),
                             self.frame)

    def test_reject_incomplete_or_contradictory_receipt(self):
        for old, new in (("7.3.9", "7.3.10"), ("ACCEPTEE", "REFUSEE"), ("36/36", "35/36"),
                         ("RETOUR_EXIT=0", "RETOUR_EXIT=1"), ("NON_TENTE", "PASS"),
                         ("RETOUR_BRUT_1", "RETOUR_BRUT_2"), ("00010000", "00010001"),
                         ("SANS_ASSERTION", "ASSERTION_72")):
            with self.subTest(field=old), self.assertRaises(ValueError):
                compare_report(self.text.replace(old, new, 1), self.links, self.evo)

    def test_assertion_is_not_a_valid_connected_scenario(self):
        text = self.text.replace("00010000", "00020000").replace("SANS_ASSERTION", "ASSERTION_60")
        with self.assertRaisesRegex(ValueError, "Comparaison SOR1"):
            compare_report(text, self.links, self.evo)

    def test_every_shared_address_is_required(self):
        for frame in [*self.links, self.evo]:
            for reg, value in list(frame.items()):
                with self.subTest(address=hex(reg)):
                    frame[reg] ^= 1
                    with self.assertRaises(ValueError):
                        compare_report(self.text, self.links, self.evo)
                    del frame[reg]
                    with self.assertRaises(ValueError):
                        compare_report(self.text, self.links, self.evo)
                    frame[reg] = value
