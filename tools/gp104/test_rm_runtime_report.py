"""Replay the private control session with synthetic words, without device access."""
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import report
import test_rm_runtime_client as client

PREFIX = "nvidia_rs 0000:01:00.0: "
VPR_BOOT = (0x001d3000, 0x01eff001, 0x3a)
VPR_CLEAR = (0x00ff0000, 1, 0x2a)


def transcript():
    # Independent GX501 values for the reservation, inclusive WPR1,
    # FECS main size and the two USERD echoes, in kernel emission order.
    log = [
        "gp104 handoff rc=0", "gp104 aperture BAR1 rc=0", "gp104 aperture BAR3 rc=0",
        "gp104 rm initial admission rc=0",
        "Rust PCI/DMA preparation complete; runtime engines armed for first open",
    ]
    log.extend(f"bringup note {n} {v}" for n, v in [
        ("4c520000", "00000000"), ("4c520001", "00000000"), ("4c520002", "00000000"),
        ("4c470320", "fee40000"), ("4c470321", "00000001"),
        ("4c470322", "fef00000"), ("4c470323", "00000001"),
        ("4c470324", "fee80000"), ("4c470325", "00000001"),
        ("4c470326", "feec0000"), ("4c470327", "00000001"),
        ("4c520003", "00000000"), ("4c470328", "00000000"), ("4c470310", "00000000"),
        ("4c470312", "fee80000"), ("4c470313", "00000001"),
        ("4c470314", "feebffff"), ("4c470315", "00000001"),
        ("4c520004", "000eb100"), ("4c47007a", "00000001"), ("4c47007b", "00000000"),
        ("4c470072", "73c10001"), ("4c470072", "73c10002"),
        ("4c470073", "8c3efffe"), ("4c470073", "8c3efffd"), ("4c470075", "10000200"),
        ("4c520005", "00000000"), ("4c520006", "00000000"), ("4c520007", "00000000"),
    ])
    return [PREFIX + m for m in log] + ["nvidia_rs: gp104 rm runtime stop generation=0 rc=0"]


def sample(n, value):
    return PREFIX + f"bringup note 4c47{n:04x} {value:08x}"


def block(base, *words):
    return [sample(base + i, value) for i, value in enumerate(words)]


def scrub_window(*, witnesses, before=VPR_BOOT, after=VPR_CLEAR, pmc_echo=0x50):
    capture = [*block(0xd18, 0x08000000, 3), *block(0xdb0, *range(1, 16), 0),
               *block(0xdc0, 0, 1, 2, 3)]
    return [
        *capture, *capture, *block(0xd10, 1, 0x21, 0x23, 0x2b, 0x2f, 0x3f, 0x7f, 0x7f),
        sample(0xd1a, 4096), sample(0xdf0, 1),
        *([*block(0xd28, *before), *block(0xd38, *before)] if witnesses else []),
        sample(0xd4d, 4096), sample(0xd4c, 127),
        sample(0xd65, 0x40002121), *block(0xd6c, 0x40002121, 0x40002121, 0, 0),
        sample(0xd7c, 0x40002121), sample(0xe00, 1),
        *([sample(0xeb0, 0x6f), sample(0xeb2, 0), sample(0xeb1, pmc_echo), sample(0xeb3, 0),
           *block(0xed1, *after, *after)]
          if witnesses else []),
        *block(0xe01, 0, 0, 0, 0, 0x10, 0x10, 0x3002, after[2], 0x1ffffe04, 5, 0x40002121, 0,
               0x1e00, 0x206001d3, 0x1e00, 0x686001d3),
        *block(0xd50, 0x3f, 0x2f, 0x2b, 0x23, 0x21, 1, 0, 0, 0, 0, 0),
        sample(0xdf1, 0x35), sample(0xd5b, 1),
        # A later read can have different high bits at the restored position.
        *block(0xd18, pmc_echo if witnesses else 0x6f, 3),
        *([sample(0xeb4, 1)] if witnesses else []),
    ]


def quarantine(phase=0, reason=None):
    window = scrub_window(witnesses=True)
    count = 2 * phase + {1: 0, 2: 1}.get(reason, 2)
    prefix = window[:window.index(sample(0xeb0, 0x6f)) + count]
    detail = []
    if reason:
        detail = block(0xec0, phase, reason, 0xfffffffb if reason in (1, 3) else 0xffffff8c)
        ca8 = (0, 0xffffffff) if reason == 6 else (0x1e00, 0x686001d3)
        if reason >= 2:
            detail += block(0xec3, *ca8)
        if reason >= 4:
            detail += block(0xec5, *((0x1e00, 0x206001d3) if reason == 4 else ca8))
        if reason >= 3:
            detail += block(0xec7, 0x08000000 if reason == 8 else 0x08000100, 0x08000001, 0x1ffffe02, 3,
                            0x1ffffe04, 5, 0x1d3000, 0x1eff001, 0x2a)
        if reason == 7:
            detail += [sample(0xed0, 0x10)]
    missing = 0xffffffff
    falcon = (0, 0x10, 0x10, 0x3002) if phase else (missing if reason else 0xbadf1201,) * 4
    return [*transcript()[:7], *prefix, *detail,
            *block(0xe01, 0 if phase else 0xfffffffb, 0 if phase else 7, 0, *falcon,
                   missing, missing, missing, 0x40002121, 1, 0x1e00, 0x206001d3, missing, missing),
            sample(0xd76, 2), *block(0xd58, 0xffffff8c, 7, 0), PREFIX + "gp104 rm first open rc=-116"]


def teardown_failure(rc=-116):
    log = transcript()
    return [*log[:7], *scrub_window(witnesses=True, pmc_echo=0x08000000), *log[7:-2],
            PREFIX + f"nvidia_rs: runtime worker teardown failed ({rc}); GPU session quarantined",
            f"nvidia_rs: gp104 rm runtime stop generation=0 rc={rc}"]


def restore_note(key, value):
    return PREFIX + f"bringup note 4c52{key:04x} {value & 0xffffffff:08x}"


def fifo_observations(config=(0xb000000c, 0, 0x7f, 0x10000200), count=17, elapsed=10101):
    words = [*config,
             0x11000001, 0, 0, 0, 2,
             0x13000001, 0x3000, 0x8000, 0x8000a000, 2,
             1, 0, 0, 0, 2,
             count, elapsed,
             0x1000, 0, 0, 0x4000, 0, 0,
             0x7000, 0, 0, 0xa000, 0, 0]
    return [restore_note(0x670 + j, value) for j, value in enumerate(words)]


def engine_observations():
    # Synthetic and lane-specific. These masks do not come from a board.
    words = [0x40007121, 0x400071e1, 0x01000021, 0x80, 0, 0, 0x01000021, 0x80,
             0x1b021080, 0x08040400, 0x40007121, 0x40007121, 0, 0, 0, 0]
    return [restore_note(0x691 + j, value) for j, value in enumerate(words)]


def userd_observations(samples, last, signal, pramin, bar1, elapsed, before, via_bar1, after, transitions):
    words = (samples, last, signal, pramin, bar1, elapsed, before, via_bar1, after, transitions)
    return [restore_note(0x6a1 + j, value) for j, value in enumerate(words)]


def bar1_observations(get=0x402030, put=0x402030, gaps=0, first=-1, converged=-1, pending=0,
                      first_window=-1, window=0):
    words = (get, put, gaps, first, converged, pending, first_window, window)
    return [restore_note(0x6ab + j, value) for j, value in enumerate(words)]


def l2_observations(poll=0, phase=0, ltc=0):
    return [restore_note(0x6b3 + j, value) for j, value in enumerate((poll, phase, ltc))]


END_WORDS = (1, 1, 0x00402030, 0x00402030)
END_VIEWS = (END_WORDS,) * 3


def userd_views(*, gaps=0, transitions=0, active=END_VIEWS, state=1, suspended=None):
    if suspended is None:
        suspended = END_VIEWS if state == 1 else ((0, 0, 0, 0),) * 3
    words = [gaps, transitions, *active[0], *active[1], *active[2],
             state, *suspended[0], *suspended[1], *suspended[2]]
    return [restore_note(0x6b6 + j, value) for j, value in enumerate(words)]


def retirement_observations(token, *, park=4, eligible=1, retired=4, views=END_VIEWS):
    words = [token, park, token if park >= 2 else 0, token if park == 4 else 0, eligible,
             retired, token if retired >= 3 else 0]
    words.extend([word for view in views for word in view] if retired >= 2 else [0] * 12)
    return [restore_note(0x6d1 + j, value) for j, value in enumerate(words)]


LANE0 = (0x801fe21c, 0x10003000, 0x2000, 0x08040480, 0x42)
LANE1 = (0x801fe21c, 0x08040480, 0x42, 0x10003000, 0x2000)
END_COUNTERS = (1, 0x402030, 0x402030)
RESIDENT_VIEWS = ((0, 1, 0, 0), END_WORDS, (0, 1, 0, 0))


def internal_observations(poll, *, base=0x700, before=LANE0, after=None, lane0=END_COUNTERS,
                          lane1=(0x11, 0x22, 0x33), ramfc=(0, 0, 0)):
    # Synthetic PBDMA registers and RAMFC, independently of the two USERD views.
    words = (poll, *before, *lane0, *lane1, *ramfc, *(before if after is None else after))
    return [restore_note(base + j, value) for j, value in enumerate(words)]


def resident_observations(token, *, eviction=(0, 0, 0), final=END_COUNTERS):
    words = [4, 230000, token]
    for readback in (eviction, final):
        words.extend((int(readback is not None), *(readback or (0, 0, 0))))
    return [restore_note(0x728 + j, value) for j, value in enumerate(words)]


def target_observations(*words):
    return [restore_note(0x733 + j, value) for j, value in enumerate(words)]


def ce_copy_observations(token=0x513da229, pce_map=0x00000007, pce2lce=0x00000210, grce=0x00000000,
                         applied=None, dst0_words=1024, dst0_crc=None, dst1_words=1024, dst1_crc=None,
                         launcherr=(0, 0), intr=(0, 0)):
    exp0, exp1 = report._ce_copy_expected_checksums(token)
    if applied is None:
        applied = int((pce2lce, grce) != (report._ce_expected_pce2lce(pce_map), 0x00000009))
    if dst0_crc is None:
        dst0_crc = exp0
    if dst1_crc is None:
        dst1_crc = exp1
    words = (pce_map, pce2lce, grce, applied, dst0_words, dst0_crc, dst1_words, dst1_crc,
             launcherr[0], launcherr[1], intr[0], intr[1])
    return [restore_note(0x740 + j, value) for j, value in enumerate(words)]


def image_error(zone, kind, offset=0, address=0, expected=0, actual=0):
    words = [zone, kind, offset]
    for pair in (address, expected, actual):
        words.extend((pair & 0xffffffff, pair >> 32))
    return [restore_note(0x647 + j, value) for j, value in enumerate(words)]


def resident_samples(token, *, state=1, suspended=RESIDENT_VIEWS, engines=16, **retirement):
    fifo = fifo_observations(count=8, elapsed=380000)
    for offset in (9, 14):
        for i, word in enumerate((3, LANE0[1], LANE0[3])):
            fifo[offset + i] = restore_note(0x670 + offset + i, word)
    return [*fifo, *engine_observations()[:engines],
            *userd_observations(4, 8, 60000, -1, 92000, 373000, 0, 1, 0, 0),
            *bar1_observations(gaps=4, first=120000, first_window=0), *l2_observations(2, 7, 8),
            *userd_views(gaps=0xd, active=RESIDENT_VIEWS, state=state,
                         suspended=suspended if state == 1 else None),
            *retirement_observations(token, **retirement),
            *internal_observations(8),
            *(internal_observations(8, base=0x714, lane1=(0x33, 0x22, 0x11)) if state == 1 else [])]


class RuntimeReport(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory()))
        trial = client.RuntimeClient()
        trial.setUp()
        self.addCleanup(trial.doCleanups)
        self.data = trial.run_client(deepcopy(client.SAMPLES))
        self.files = {"identity": "verified", "rm-closed": "verified", "rm-apertures": "runtime",
                      "claims": "0 1 3", "detached": "0000:01:00.0",
                      "fb.aperture": "3 3238002688 3246297087",
                      "rm-runtime.json": json.dumps(self.data)}

    def verdict(self, lines, *, live=False, reserve_compute=False, test_extension=False, hold_gr=False,
                pfifo=False, execute=False, **override):
        files = {**self.files, **override}
        return report.rm_runtime_verdict(lambda k: files.get(k, ""), lines, live=live,
                                         reserve_compute=reserve_compute, test_extension=test_extension,
                                         hold_gr=hold_gr, pfifo=pfifo, execute=execute)

    def reserve_log(self):
        boot = transcript()
        begin = boot.index(restore_note(3, 0))
        pair = [restore_note(0x601, 0x001fe200), restore_note(0x602, 0x001fef00)]
        return [*boot[:7], *scrub_window(witnesses=True, pmc_echo=0x08000000),
                *boot[7:begin], *pair, *boot[begin:-2],
                restore_note(0x500, 0x00fffe02), restore_note(0x501, 0), *boot[-2:]]

    def gr_log(self):
        lines = self.reserve_log()
        for stage, key, words in [
                (restore_note(4, 0xeb100), 0x616, (0x40f800, 0x1fe22c)),
                (restore_note(5, 0), 0x620, (0x1fe74d, 0x1fe31a, 0x1fe221, 0x801fe221)),
                (restore_note(5, 0), 0x629, (0x40007121,)),
                (restore_note(6, 0), 0x624, (0x801fe221, 13732, 0x052984b3, 0x001fe221, 0)),
                (restore_note(6, 0), 0x62a, (0x40007121,))]:
            i = lines.index(stage)
            lines[i:i] = [restore_note(key + j, value) for j, value in enumerate(words)]
        return lines

    def gr_verdict(self, lines, **override):
        files = {"rm-runtime.json": "", "rm-gr.json": json.dumps(dict(self.data, profile="gp104-rm-gr"))}
        result, ok = self.verdict(lines, reserve_compute=True, hold_gr=True, **{**files, **override})
        self.assertEqual(result["COHERENCE_CUDA"], "NON_MESUREE")
        self.assertFalse(any(k.startswith("RM_EXTENSION_") for k in result))
        if not ok:
            self.assertEqual(result["RM_GR_RESIDENCE"], "NON_ETABLIE")
            self.assertEqual(result["RM_RESERVATION_13MIO"], "NON_CONFIRMEE")
            self.assertEqual(result["RM_RUNTIME_ACTIVATION"], "NON_DEMONTREE")
            for key in ("RM_GR_TAMPONS", "RM_GR_SAUVEGARDE", "RM_GR_RETRAIT", "LISTES_RESTITUEES",
                        "RM_GR_PMC_AVANT", "RM_GR_PMC_APRES", "RM_CE"):
                self.assertNotIn(key, result)
        return result, ok

    def pfifo_log(self, events=3):
        lines = self.gr_log()
        i = lines.index(restore_note(5, 0)) + 1
        # Page numbers from the 13 MiB fixture. List 0 changes from its
        # initial state to two entries and then points to a new empty buffer.
        words = [0x1fe21c, 0x1fe229, 0x1fe22a, 0x1fe22c, 0, 0, 0x1fec20, 2, 0x1fec10, 0,
                 0, 0, 0x7f, 0, events]
        lines[i:i] = [restore_note(0x630 + j, value) for j, value in enumerate(words)]
        return lines

    def execute_log(self, token=0x513da229, events=0, **observed):
        lines = self.pfifo_log(events)
        i = lines.index(restore_note(0x624, 0x801fe221))
        observations = [0x1fe21a, 0x1fe21b, 0, 0, 0, token, 1, 0x7e, 1, token, 0x7f, token]
        # Synthetic success. Both events are first seen on the last poll.
        polls, elapsed = observed.get("count", 17), observed.get("elapsed", 10101)
        samples = len({polls, *(1 << i for i in range(polls.bit_length()))})
        userd = userd_observations(samples, polls, elapsed, elapsed, elapsed, elapsed, 1, 1, 1, 0)
        lines[i:i] = [*fifo_observations(**observed), *engine_observations(), *userd,
                      *bar1_observations(), *l2_observations(), *userd_views(), *retirement_observations(token),
                      *internal_observations(polls), *internal_observations(polls, base=0x714)]
        lines[i:i] = [restore_note(0x650 + j, value) for j, value in enumerate(observations)]
        return lines

    def resident_log(self, token=0x513da229, **readback):
        lines = self.execute_log(token)
        i = lines.index(restore_note(0x658, 1))
        lines[i] = restore_note(0x658, 0)
        start = lines.index(restore_note(0x670, 0xb000000c))
        end = lines.index(restore_note(0x624, 0x801fe221))
        lines[start:end] = resident_samples(token) + resident_observations(token, **readback)
        return lines

    def pfifo_verdict(self, lines, *, execute=False, **override):
        mode = "rm-execute" if execute else "rm-pfifo"
        files = {"rm-runtime.json": "", mode + ".json": json.dumps(dict(self.data, profile="gp104-" + mode))}
        result, ok = self.verdict(lines, reserve_compute=True, hold_gr=True, pfifo=True, execute=execute,
                                  **{**files, **override})
        self.assertEqual(result["COHERENCE_CUDA"], "NON_MESUREE")
        if not ok:
            self.assertEqual(result["RM_PFIFO_TRANSITIONS"], "NON_CONFIRMEES")
            self.assertEqual(result["RM_PFIFO_RETRAIT"], "NON_CONFIRME")
            self.assertEqual(result["RM_GR_RESIDENCE"], "NON_ETABLIE")
            self.assertEqual(result["RM_RUNTIME_ACTIVATION"], "NON_DEMONTREE")
            for key in ("RM_PFIFO_EVENEMENTS", "RM_PFIFO_CANAL", "RM_GR_RETRAIT", "LISTES_RESTITUEES"):
                self.assertNotIn(key, result)
            if execute:
                self.assertEqual(result["RM_PFIFO_LECTURE_DESCRIPTEURS"], "NON_DEMONTREE")
                self.assertEqual(result["RM_PFIFO_EXECUTION"], "NON_DEMONTREE")
                for key in ("RM_PFIFO_GP_GET", "RM_PFIFO_GP_PUT", "RM_PFIFO_ORDONNANCEMENT",
                            "RM_PFIFO_SIGNAL", "RM_PFIFO_SIGNAL_APRES_DRAINAGE", "RM_CE"):
                    self.assertNotIn(key, result)
        return result, ok

    def test_execute_needs_gp_get_and_an_independent_signal_through_drain(self):
        for token, events in ((0x513da229, 0), (1, 1), (0x7fffffff, 2), (0x78ded2f1, 3)):
            result, ok = self.pfifo_verdict(self.execute_log(token, events), execute=True)
            self.assertTrue(ok)
            for key, value in {
                "RM_PFIFO_TRANSITIONS": "2/2", "RM_PFIFO_RETRAIT": "PASS",
                "RM_PFIFO_LECTURE_DESCRIPTEURS": "PASS", "RM_PFIFO_EXECUTION": "PASS",
                "RM_PFIFO_ORDONNANCEMENT": "LISTE_0_ACTIVE_PUIS_SUSPENDUE",
                "RM_PFIFO_RESTITUTION": "MASQUE_DE_SUSPENSION_7/7",
                "RM_PFIFO_BASE_INITIALE": "RESTITUTION_NON_DEMONTREE",
                "RM_PFIFO_PUSH_PHYS": "0x1fe21a000", "RM_PFIFO_SIGNAL_PHYS": "0x1fe21b000",
                "RM_PFIFO_GP_GET_AVANT": 0, "RM_PFIFO_GP_PUT_AVANT": 0, "RM_PFIFO_SIGNAL_AVANT": "00000000",
                "RM_PFIFO_JETON": f"{token:08x}", "RM_PFIFO_GP_PUT": 1, "RM_PFIFO_MASQUE_ACTIF": "0x7e",
                "RM_PFIFO_GP_GET": 1, "RM_PFIFO_SIGNAL": f"{token:08x}", "RM_PFIFO_MASQUE_SUSPENDU": "0x7f",
                "RM_PFIFO_SIGNAL_APRES_DRAINAGE": f"{token:08x}", "RM_CE": "ACTIVES_SANS_COPIE_PUIS_ARRETES",
                "RM_GR_RETRAIT": "PASS", "PCI_DMA_DRAIN": "PASS", "RM_RUNTIME_STOP": "PASS",
            }.items():
                self.assertEqual(result[key], value)

    def test_fifo_observations_keep_raw_states_separate_from_completion(self):
        for low, count, elapsed in ((0xb0000000, 1, 0), (0xb000000c, 50000, 49999999)):
            config = (low, 0, 0x7f, 0x10000200)
            lines = self.execute_log(config=config, count=count, elapsed=elapsed)
            result, ok = self.pfifo_verdict(lines, execute=True)
            self.assertTrue(ok)
            for name, value in {
                "BAR1_BAS": f"{low:08x}", "BAR1_HAUT": "00000000", "MASQUE_INITIAL": "0000007f",
                "BIF_ATTENDU": "0000002c", "BIF_LU": "NON_MESURE", "USERD_LU": "10000200",
                "CCSR_AVANT": "11000001", "CCSR_ACTIF": "13000001", "CCSR_APRES": "00000001",
                "PBDMA0_ACTIF": "00003000", "PBDMA1_ACTIF": "00008000", "GR_ACTIF": "8000a000",
                "LISTE_AVANT": "00000002", "LISTE_ACTIF": "00000002", "LISTE_APRES": "00000002",
                "ECHANTILLONS": count, "DUREE_NS": elapsed,
                "PBDMA0_BASE_AVANT": "00001000", "PBDMA1_BASE_AVANT": "00004000",
                "PBDMA0_BASE_APRES": "00007000", "PBDMA1_BASE_APRES": "0000a000",
                "PMC_AVANT": "40007121", "PMC_ACTIF": "400071e1", "PMC_ARRET": "40007121",
                "PMC_CONFIRME": "40007121", "CE0_RETRAIT": "1b021080", "CE1_RETRAIT": "08040400",
            }.items():
                self.assertEqual(result["RM_PFIFO_" + name], value)
            for lane, mask in enumerate(("01000021", "00000080")):
                prefix = f"RM_PFIFO_PBDMA{lane}_"
                for phase in ("AVANT", "APRES"):
                    self.assertEqual(result[prefix + "INTR_EN0_" + phase], mask)
                for kind, phases in (("INTR0", ("ACTIF", "ACTIVEES", "AVANT", "APRES", "FINAL")),
                                     ("INTR1", ("AVANT", "APRES", "FINAL"))):
                    for phase in phases:
                        self.assertEqual(result[f"{prefix}{kind}_{phase}"], "00000000")

    def test_execution_requires_all_ordered_fifo_groups_and_bounded_completion(self):
        lines = self.execute_log()
        start = lines.index(restore_note(0x670, 0xb000000c))
        invalid = {0x670: 0xb400000c, 0x671: 1, 0x672: 0x7e, 0x673: 0x10000201,
                   0x678: 0, 0x67d: 1, 0x682: 3, 0x683: 50001, 0x684: 50000000}
        for i in range(start, start + 59):
            key = 0x670 + i - start
            row = lines[i]
            with self.subTest(key=hex(key)):
                replacements = [[], [row, row], [row + "0"], [row, sample(0x123, 0)],
                                [restore_note(key, -1)], [restore_note(key, 0xbad01234)]]
                if key in invalid:
                    replacements.append([restore_note(key, invalid[key])])
                for replacement in replacements:
                    self.assertFalse(self.pfifo_verdict(lines[:i] + replacement + lines[i+1:], execute=True)[1])
                self.assertFalse(self.pfifo_verdict(lines[:i] + [lines[i+1], row] + lines[i+2:], execute=True)[1])
        self.assertFalse(self.pfifo_verdict(self.execute_log(count=0), execute=True)[1])
        for count in (0, 21):
            self.assertFalse(self.pfifo_verdict(lines[:start+count] + lines[start+33:], execute=True)[1])

    def test_userd_success_requires_independent_times_and_a_final_stable_comparison(self):
        lines = self.execute_log()
        end = lines.index(restore_note(0x6ab, 0x402030))

        def verdict(*words):
            ext = userd_views(transitions=int(bool(words[-1])))
            return self.pfifo_verdict(lines[:end-10] + userd_observations(*words) + lines[end:end+11]
                                      + ext + lines[end+38:], execute=True)

        # First signal on a non-periodic poll, then the regular PRAMIN
        # and BAR1 readings on the final poll.
        samples = [7, 17, 0, 10000, 10090, 10100, 1, 1, 1, 0]
        result, ok = verdict(*samples)
        self.assertTrue(ok)
        for key, value in zip(("USERD_COMPARAISONS", "USERD_DERNIER_TOUR", "PREMIER_SIGNAL_NS",
                               "PREMIER_GET_PRAMIN_NS", "PREMIER_GET_BAR1_NS", "USERD_DERNIERE_COMPARAISON_NS",
                               "USERD_GET_PRAMIN_AVANT", "USERD_GET_BAR1", "USERD_GET_PRAMIN_APRES",
                               "USERD_TRANSITIONS"), samples):
            self.assertEqual(result["RM_PFIFO_" + key], value)
        # One earlier bracket may straddle the transition.
        self.assertTrue(verdict(6, 17, 10000, 8000, 7000, 10100, 1, 1, 1, 1)[1])
        self.assertFalse(self.pfifo_verdict(lines[:end-10] + lines[end:], execute=True)[1])
        for index, wrong in enumerate((5, 16, 10101, 10101, 10101, 10102, 0, 0, 0, 2)):
            with self.subTest(index=index):
                self.assertFalse(verdict(*samples[:index], wrong, *samples[index+1:])[1])
        self.assertFalse(verdict(8, *samples[1:])[1])
        one = self.execute_log(count=1, elapsed=0)
        i = one.index(restore_note(0x6aa, 0))
        self.assertFalse(self.pfifo_verdict(one[:i] + [restore_note(0x6aa, 1)] + one[i+1:], execute=True)[1])

    def test_bar1_pair_required_on_success_with_or_without_a_transient_gap(self):
        lines = self.execute_log()
        start = lines.index(restore_note(0x6ab, 0x402030))
        end = start + 8
        result, ok = self.pfifo_verdict(lines, execute=True)
        self.assertTrue(ok)
        self.assertEqual(result["RM_PFIFO_USERD_DIVERGENCE"], "AUCUNE_OBSERVEE")
        self.assertEqual(result["RM_PFIFO_USERD_PREMIER_ECART_NS"], "NON_OBSERVE")
        self.assertEqual(result["RM_PFIFO_PRAMIN_FENETRE_PREMIER_ECART"], "NON_OBSERVE")
        self.assertEqual(result["RM_PFIFO_PRAMIN_FENETRE_DERNIERE"], "00000000")
        self.assertFalse(self.pfifo_verdict(lines[:start] + lines[end:], execute=True)[1])
        # A matching pair at an unrelated address cannot grant success.
        pair = bar1_observations(0xbad00000, 0xbad00000)
        self.assertFalse(self.pfifo_verdict(lines[:start] + pair + lines[end:], execute=True)[1])
        for i in range(start, end):
            row = lines[i]
            with self.subTest(key=hex(0x6ab + i - start)):
                for replacement in ([], [row + "0"], [row, row]):
                    self.assertFalse(self.pfifo_verdict(lines[:i] + replacement + lines[i+1:], execute=True)[1])
                self.assertFalse(self.pfifo_verdict(lines[:i] + [lines[i+1], row] + lines[i+2:], execute=True)[1])
        for invalid in (dict(get=4), dict(put=4), dict(get=-1, put=-1), dict(first=0), dict(converged=0),
                        dict(first_window=0), dict(window=-1), dict(window=0xbadf1234), dict(pending=6)):
            self.assertFalse(self.pfifo_verdict(lines[:start] + bar1_observations(**invalid) + lines[end:],
                                                execute=True)[1])
        # A first 010, then another 010, then stable 111. Get and Put
        # initially differ but agree before retirement and the PCI drain.
        prefix = lines[:start-10] + userd_observations(6, 17, 10010, 5000, 100, 10100, 1, 1, 1, 0)
        words = [0x402030, 0x402030, 2, 101, 5100, 3, 0xa0000000, 0x1fec4]

        def verdict(values):
            return self.pfifo_verdict(prefix + bar1_observations(*values) + l2_observations()
                                      + userd_views(gaps=1) + lines[end+30:], execute=True)

        result, ok = verdict(words)
        self.assertTrue(ok)
        for name, value in dict(BAR1_GET="00402030", BAR1_PUT="00402030", USERD_ECARTS_010=2,
                                USERD_PREMIER_ECART_NS=101, USERD_CONVERGENCE_NS=5100,
                                BAR1_ATTENTES_GET_PUT=3, PRAMIN_FENETRE_PREMIER_ECART="a0000000",
                                PRAMIN_FENETRE_DERNIERE="0001fec4", USERD_DIVERGENCE="TRANSITOIRE").items():
            self.assertEqual(result["RM_PFIFO_" + name], value)
        for i, bad in ((0, 0), (1, -1), (2, 0), (2, 6), (3, 99), (3, -1), (4, 4999), (4, 10101),
                       (4, -1), (5, 6), (6, -1), (6, 0xbad01000), (7, -1)):
            with self.subTest(key=hex(0x6ab + i), value=bad):
                self.assertFalse(verdict(words[:i] + [bad] + words[i+1:])[1])

    def test_l2_group_is_mandatory_even_without_an_attempt(self):
        lines = self.execute_log()
        start = lines.index(restore_note(0x6b3, 0))
        result, ok = self.pfifo_verdict(lines, execute=True)
        self.assertTrue(ok)
        self.assertEqual(result["RM_PFIFO_L2_ETAPE"], "NON_TENTEE")
        self.assertEqual(result["RM_PFIFO_L2_TOUR"], 0)
        self.assertEqual(result["RM_PFIFO_L2_LTC"], 0)
        for invalid in ([], l2_observations(2), l2_observations(0, 0, 8), l2_observations(2, 7, 8)):
            self.assertFalse(self.pfifo_verdict(lines[:start] + invalid + lines[start+3:], execute=True)[1])

    def test_l2_success_requires_fresh_convergence_and_retirement(self):
        lines = self.execute_log(count=3, elapsed=420000)
        start = lines.index(restore_note(0x6a1, 3))
        # Two complete 0/1/0 comparisons with matching signal and final
        # pointers. A new, non-periodic comparison sees the first PRAMIN 1.
        lines[start:start+48] = [
            *userd_observations(3, 3, 60238, 320000, 102927, 410000, 1, 1, 1, 0),
            *bar1_observations(0x402030, 0x402030, 2, 114505, 410000, 0, 0x200, 0x200),
            *l2_observations(2, 7, 8), *userd_views(gaps=1)]
        result, ok = self.pfifo_verdict(lines, execute=True)
        self.assertTrue(ok)
        self.assertEqual(result["RM_PFIFO_L2_ETAPE"], "TERMINEE")
        self.assertEqual(result["RM_PFIFO_L2_TOUR"], 2)
        self.assertEqual(result["RM_PFIFO_L2_LTC"], 8)
        self.assertEqual(result["RM_PFIFO_USERD_DIVERGENCE"], "TRANSITOIRE")
        self.assertEqual(result["RM_PFIFO_RETRAIT"], "PASS")
        for key, bad in ((0x6a3, -1), (0x6a3, 114506), (0x6a3, 400000), (0x6a7, 0), (0x6a9, 0),
                         (0x6ad, 1), (0x6af, 400000), (0x6b0, 1), (0x6b3, 0), (0x6b3, 1),
                         (0x6b3, 3), (0x6b3, 4), (0x6b4, 6), (0x6b4, 8), (0x6b5, 7)):
            i = start + key - 0x6a1
            with self.subTest(key=hex(key), bad=bad):
                self.assertFalse(self.pfifo_verdict(lines[:i] + [restore_note(key, bad)] + lines[i+1:],
                                                    execute=True)[1])
        for i in range(start+18, start+21):
            for replacement in ([], [lines[i], lines[i]]):
                self.assertFalse(self.pfifo_verdict(lines[:i] + replacement + lines[i+1:], execute=True)[1])
        wrong_pair = [restore_note(0x6ab, 4), restore_note(0x6ac, 4)]
        self.assertFalse(self.pfifo_verdict(lines[:start+10] + wrong_pair + lines[start+12:], execute=True)[1])

    def test_l2_poll_two_requires_signal_before_first_bar1_even_with_later_gaps(self):
        # Polls 1, 2 and 4 see 0/1/0. Poll 5 sees the first PRAMIN 1.
        # A first signal on poll 2 can authorize L2 only on poll 4.
        for poll, signal, expected in ((2, 102927, True), (2, 102928, False),
                                       (2, 114506, False), (4, 114506, True)):
            with self.subTest(poll=poll, signal=signal):
                lines = self.execute_log(count=5, elapsed=420000)
                start = lines.index(restore_note(0x6a1, 4))
                lines[start:start+48] = [
                    *userd_observations(4, 5, signal, 320000, 102927, 410000, 1, 1, 1, 0),
                    *bar1_observations(0x402030, 0x402030, 3, 114505, 410000, 0, 0x200, 0x200),
                    *l2_observations(poll, 7, 8), *userd_views(gaps=1)]
                self.assertEqual(self.pfifo_verdict(lines, execute=True)[1], expected)

    def test_l2_refusals_preserve_the_failed_operation_and_quarantine(self):
        token = 0x0d5fd3bb
        progress = [restore_note(0x660 + i, value) for i, value in enumerate((0, 1, token, token))]
        prefix = progress + fifo_observations()[:14] + engine_observations()[:6]
        pair = bar1_observations(0x402030, 0x402030, 2, 114505, -1, 0, 0, 0)
        trigger = userd_observations(2, 2, 60238, -1, 102927, 200000, 0, 1, 0, 0) + pair
        steps = ("VERIFICATION_TRADUCTION", "BARRIERE", "TOPOLOGIE", "NETTOYAGE",
                 "INVALIDATION", "RELECTURE_TRADUCTION", "TERMINEE")
        for phase, name in enumerate(steps, 1):
            count = 8 if phase >= 4 else 0
            group = l2_observations(2, phase, count)
            for stage in (48, 49, 55):
                result = self.fifo_refusal(prefix + trigger + group, stage=stage, rc=-116)
                self.assertEqual(result["RM_PFIFO_L2_ETAPE"], name)
                self.assertEqual(result["RM_PFIFO_L2_LTC"], count)
                self.assertEqual(result["RM_QUARANTAINE"], "OUI")
            for bad in (group[:-1], group[::-1], group * 2, l2_observations(2, phase, 8 - count)):
                self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + trigger + bad))
        # A lost token cannot authorize L2. A later fault may report it
        # after a complete operation, even before the next comparison.
        lost = prefix[:2] + [restore_note(0x662, 0)] + prefix[3:] + trigger
        self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(lost + l2_observations(2, 5, 8)))
        result = self.fifo_refusal(lost + l2_observations(2, 7, 8), rc=-116)
        self.assertEqual(result["RM_PFIFO_SIGNAL_LU"], "00000000")
        # A later change of pointers must remain diagnosable on refusal.
        changed = userd_observations(3, 4, 60238, -1, 102927, 400000, 0, 1, 0, 0)
        changed += bar1_observations(4, 8, 3, 114505, -1, 1, 0, 0)
        self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + changed + l2_observations(2, 6, 8)))
        result = self.fifo_refusal(prefix + changed + l2_observations(2, 7, 8), rc=-116)
        self.assertEqual(result["RM_PFIFO_BAR1_GET"], "00000004")
        self.assertEqual(result["RM_PFIFO_BAR1_PUT"], "00000008")

    def test_l2_completed_without_convergence_never_releases_the_channel(self):
        # V8OOFnm9 ended with ten 0/1/0 comparisons and no L2 receipt.
        token = 0x0d5fd3bb
        progress = [restore_note(0x660 + i, value) for i, value in enumerate((0, 1, token, token))]
        prefix = progress + fifo_observations(count=955, elapsed=50_021_600) + engine_observations()[:8]
        repeated = userd_observations(10, 512, 60238, -1, 102927, 27_051_672, 0, 1, 0, 0)
        repeated += bar1_observations(0x402030, 0x402030, 10, 114505, -1, 0, 0x200, 0x200)
        old = self.fifo_refusal(prefix + repeated)
        self.assertNotIn("RM_PFIFO_L2_ETAPE", old)
        self.assertEqual(old["RM_PFIFO_USERD_DIVERGENCE"], "PERSISTANTE_AUX_SONDAGES")
        # Synthetic alternatives distinguish a later timeout from an
        # interruption inside L2 itself at the last comparison.
        for group, expected in ((l2_observations(2, 7, 8), "PERSISTANTE_AUX_SONDAGES"),
                                (l2_observations(512, 5, 8), "INDETERMINEE")):
            result = self.fifo_refusal(prefix + repeated + group)
            self.assertEqual(result["RM_PFIFO_USERD_DIVERGENCE"], expected)
            self.assertEqual(result["RM_QUARANTAINE"], "OUI")

    def test_bar1_persistence_requires_repeated_samples_and_a_bounded_timeout(self):
        token = 0x76b6207b
        progress = [restore_note(0x660 + i, value) for i, value in enumerate((0, 1, token, token))]
        partial = progress + fifo_observations()[:14] + engine_observations()[:6]
        first = userd_observations(1, 1, 59815, -1, 100697, 112211, 0, 1, 0, 0)
        # The previous archive stops immediately and never sampled Get and Put.
        old = self.fifo_refusal(partial + first, rc=-116)
        self.assertEqual(old["RM_PFIFO_PREMIER_GET_BAR1_NS"], 100697)
        self.assertNotIn("RM_PFIFO_BAR1_GET", old)
        self.assertNotIn("RM_PFIFO_USERD_DIVERGENCE", old)
        # Simulated continuations after the same first comparison.
        single = bar1_observations(gaps=1, first=112211, first_window=0)
        interrupted = self.fifo_refusal(partial + first + single, rc=-5)
        self.assertEqual(interrupted["RM_PFIFO_USERD_DIVERGENCE"], "INDETERMINEE")
        self.assertEqual(interrupted["RM_PFIFO_USERD_CONVERGENCE_NS"], "NON_OBSERVE")
        for i, row in enumerate(single):
            for replacement in ([], [row, row], [row + "0"]):
                bad = single[:i] + replacement + single[i+1:]
                self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(partial + first + bad))
        full = progress + fifo_observations(count=963, elapsed=50_007_062) + engine_observations()[:8]
        repeated = userd_observations(10, 512, 59815, -1, 100697, 24_000_000, 0, 1, 0, 0)
        trailing = bar1_observations(4, 8, 10, 112211, -1, 10, 0, 0)
        result = self.fifo_refusal(full + repeated + trailing)
        self.assertEqual(result["RM_PFIFO_USERD_DIVERGENCE"], "PERSISTANTE_AUX_SONDAGES")
        self.assertEqual(result["RM_PFIFO_BAR1_ATTENTES_GET_PUT"], 10)
        self.assertEqual(result["RM_PFIFO_BAR1_GET"], "00000004")
        self.assertEqual(result["RM_PFIFO_BAR1_PUT"], "00000008")
        self.assertEqual(result["RM_QUARANTAINE"], "OUI")
        for early in (self.fifo_refusal(full + repeated + trailing, rc=-5),
                      self.fifo_refusal(partial + repeated + trailing),
                      self.fifo_refusal(full + first + single)):
            self.assertEqual(early["RM_PFIFO_USERD_DIVERGENCE"], "INDETERMINEE")

    def test_bar1_unread_pair_and_pending_ordinary_get_never_grant_retirement(self):
        prefix = fifo_observations(count=1, elapsed=50_000_000) + engine_observations()[:8]
        unread = prefix + userd_observations(1, 1, 0, -1, -1, 100, 0, 0, 0, 0)
        result = self.fifo_refusal(unread + bar1_observations(-1, -1))
        self.assertEqual(result["RM_PFIFO_BAR1_GET"], "NON_OBSERVE")
        self.assertEqual(result["RM_PFIFO_BAR1_PUT"], "NON_OBSERVE")
        self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(unread + bar1_observations()))
        seen = prefix + userd_observations(1, 1, 0, 0, 0, 100, 1, 1, 1, 0)
        result = self.fifo_refusal(seen + bar1_observations(0, 4, pending=1))
        self.assertEqual(result["RM_PFIFO_BAR1_ATTENTES_GET_PUT"], 1)
        for invalid in (bar1_observations(-1, -1), bar1_observations(4, 0), bar1_observations(pending=1)):
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(seen + invalid))

    def test_execution_requires_quiet_lanes_and_both_ce_stopped_before_gr_retirement(self):
        lines = self.execute_log()
        start = lines.index(restore_note(0x670, 0xb000000c))
        # A complete older receipt has no shared-engine stop observations.
        self.assertFalse(self.pfifo_verdict(lines[:start+33] + lines[start+49:], execute=True)[1])
        interrupts = (0x686, 0x687, 0x689, 0x68a, 0x68c, 0x68d, 0x68f, 0x690,
                      0x695, 0x696, 0x69d, 0x69e, 0x69f, 0x6a0)
        cases = dict.fromkeys(interrupts, (1, 1 << 24))
        cases.update(dict.fromkeys((0x691, 0x692, 0x69b, 0x69c), (1, 0x40, 0x80, 0xc0)))
        cases.update(dict.fromkeys((0x693, 0x694, 0x697, 0x698), (1 << 24,)))
        cases.update(dict.fromkeys((0x699, 0x69a), (0x80000000, 0x8000, 0x4000, 0x2000)))
        for key, bits in cases.items():
            i = start + key - 0x670
            for bit in bits:
                with self.subTest(key=hex(key), bit=hex(bit)):
                    value = int(lines[i].split()[-1], 16) ^ bit
                    changed = lines[:i] + [restore_note(key, value)] + lines[i+1:]
                    self.assertFalse(self.pfifo_verdict(changed, execute=True)[1])

    def fifo_refusal(self, notes, *, stage=48, rc=-110, execute=True):
        log = self.gr_log()
        prefix = log[:log.index(restore_note(5, 0)) + 1]
        lines = [*prefix, restore_note(0x643, stage), *notes, restore_note(0x63f, rc), *teardown_failure()[-2:]]
        result, ok = self.pfifo_verdict(lines, execute=execute)
        self.assertFalse(ok)
        self.assertNotIn("PASS", result.values())
        return result

    def test_resident_preemption_keeps_the_stale_active_pramin_read_separate(self):
        for eviction in ((0, 0, 0), END_COUNTERS):
            result, ok = self.pfifo_verdict(self.resident_log(eviction=eviction), execute=True)
            self.assertTrue(ok)
            self.assertEqual(result["RM_PFIFO_MODE_PREEMPTION"], "PBDMA0_BAR1_RESIDENT")
            self.assertEqual(result["RM_PFIFO_PREUVE_RESIDENTE_TOUR"], 4)
            self.assertEqual(result["RM_PFIFO_PREUVE_RESIDENTE_NS"], 230000)
            self.assertEqual(result["RM_PFIFO_PREUVE_RESIDENTE_JETON"], result["RM_PFIFO_JETON"])
            self.assertEqual(result["RM_PFIFO_SIGNAL"], result["RM_PFIFO_JETON"])
            self.assertEqual(result["RM_PFIFO_GP_GET"], 0)
            self.assertEqual(result["RM_PFIFO_PREMIER_GET_PRAMIN_NS"], "NON_OBSERVE")
            self.assertEqual(result["RM_PFIFO_USERD_CONVERGENCE_NS"], "NON_OBSERVE")
            self.assertEqual(result["RM_PFIFO_USERD_DIVERGENCE"], "PERSISTANTE_AUX_SONDAGES")
            self.assertEqual(result["RM_PFIFO_USERD_SUSPENDU_ECARTS"], "d")
            self.assertEqual(result["RM_PFIFO_USERD_RETIRE_ECARTS"], "0")
            self.assertEqual(result["RM_PFIFO_RAMFC_APRES_EVICTION"], " ".join(f"{n:08x}" for n in eviction))
            self.assertEqual(result["RM_PFIFO_RAMFC_APRES_DRAINAGE"], "00000001 00402030 00402030")
            self.assertEqual(result["RM_PFIFO_PREEMPTION_AUTORISEE"], "OUI")
            self.assertEqual(result["RM_PFIFO_RETRAIT"], "PASS")
            self.assertEqual(result["RM_PFIFO_EXECUTION"], "PASS")
            self.assertEqual(result["RM_RUNTIME_STOP"], "PASS")
            self.assertEqual(result["LISTES_RESTITUEES"], "7/7")

    def test_resident_extension_is_atomic_ordered_and_exclusive_to_the_split_path(self):
        token = 0x513da229
        lines, group = self.resident_log(), resident_observations(token)
        i = lines.index(group[0])
        for malformed in ([], group * 2, group[::-1]):
            self.assertFalse(self.pfifo_verdict(lines[:i] + malformed + lines[i+len(group):], execute=True)[1])
        for j in range(i, i + len(group)):
            for replaced in ([], [lines[j]] * 2, [lines[j+1]]):
                with self.subTest(index=j, replaced=replaced):
                    self.assertFalse(self.pfifo_verdict(lines[:j] + replaced + lines[j+1:], execute=True)[1])
            self.assertFalse(self.pfifo_verdict(lines[:j] + [lines[j+1], lines[j]] + lines[j+2:], execute=True)[1])
        legacy = self.execute_log()
        j = legacy.index(restore_note(0x624, 0x801fe221))
        self.assertFalse(self.pfifo_verdict(legacy[:j] + group + legacy[j:], execute=True)[1])
        self.assertFalse(self.pfifo_verdict(lines[:i] + lines[i+len(group):] + group, execute=True)[1])

    def test_resident_proof_requires_active_suspended_and_post_drain_witnesses(self):
        lines = self.resident_log()
        # A changed PBDMA1 triplet is admissible, a changed identity is not.
        bad = {0x658: 1, 0x659: 0, 0x65b: 0, 0x679: 2, 0x67a: 0x3000, 0x67b: 0, 0x67e: 1,
               0x67f: 0x3000, 0x680: 0, 0x683: 9, 0x684: 50000000,
               0x6a1: 5, 0x6a2: 4, 0x6a3: 92001, 0x6a4: 211000, 0x6a5: 120001,
               0x6a6: 380001, 0x6aa: 1, 0x6ab: 0x40202c, 0x6ac: 0x40202c, 0x6ad: 3,
               0x6ae: 230001, 0x6af: 370000, 0x6b0: 1, 0x6b1: 0x200, 0x6b2: 0x200,
               0x6b3: 4, 0x6b4: 6, 0x6b5: 0,
               0x6b6: 1, 0x6b7: 4, 0x6ba: 0x402030, 0x6c5: 1, 0x6ca: 0, 0x6ce: 2,
               0x6d3: 0, 0x6d4: 0, 0x6d5: 0, 0x6d6: 3, 0x6d7: 0, 0x6d8: 0, 0x6df: 0, 0x6e3: 0,
               0x728: 2, 0x729: 119999, 0x72a: 0x513da22b, 0x72b: 0, 0x72c: 1, 0x72d: 2, 0x72e: 3,
               0x72f: 0, 0x730: 0, 0x731: 0, 0x732: 0}
        for base in (0x700, 0x714):
            for j in (0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 13, 14, 15, 16, 17, 18, 19):
                bad[base + j] = 123
        for key, value in (*bad.items(), (0x729, 373001), (0x72b, 2), (0x72f, 2)):
            with self.subTest(key=hex(key), value=value):
                i = next(i for i, row in enumerate(lines) if f"4c52{key:04x} " in row)
                self.assertFalse(self.pfifo_verdict(lines[:i] + [restore_note(key, value)] + lines[i+1:],
                                                    execute=True)[1])
        for witness in (LANE1, (LANE0[0], LANE0[1], 0x2001, *LANE0[3:]),
                        (*LANE0[:3], 0x2000, LANE0[4]), (*LANE0[:4], 0x43)):
            changed = lines.copy()
            i = lines.index(restore_note(0x714, 8))
            changed[i:i+20] = internal_observations(8, base=0x714, before=witness)
            self.assertFalse(self.pfifo_verdict(changed, execute=True)[1])
        for invalid in (dict(eviction=None), dict(final=None), dict(final=(0, 0, 0))):
            self.assertFalse(self.pfifo_verdict(self.resident_log(**invalid), execute=True)[1])

    def test_resident_proof_cannot_remove_the_channel_if_suspension_fails(self):
        token = 0x513da229
        prefix = [restore_note(0x660 + i, value) for i, value in enumerate((0, 1, token, token))]
        extension = resident_observations(token, eviction=None, final=None)
        for kwargs in (dict(park=2, state=0), dict(state=2), dict(suspended=END_VIEWS)):
            observations = resident_samples(token, eligible=0, retired=0, engines=8, **kwargs)
            notes = prefix + observations + extension
            result = self.fifo_refusal(notes, stage=49, rc=-116)
            self.assertEqual(result["RM_PFIFO_PREEMPTION_AUTORISEE"], "NON")
            self.assertEqual(result["RM_PFIFO_RAMFC_APRES_EVICTION"], "NON_OBSERVE")
            self.assertEqual(result["RM_PFIFO_RAMFC_APRES_DRAINAGE"], "NON_OBSERVE")
            self.assertEqual(result["RM_QUARANTAINE"], "OUI")
            for invalid in (extension[:3], extension * 2, extension[::-1], extension[1:],
                            resident_observations(token ^ 2, eviction=None, final=None),
                            resident_observations(token, final=None), resident_observations(token, eviction=None)):
                self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + observations + invalid, stage=49))
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(notes, stage=48))
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(notes, stage=24))

        # The mask can fail before the FIFO reread. The engine check
        # requires the post-suspension FIFO capture to have completed.
        samples = resident_samples(token, state=0, engines=6, eligible=0, retired=0)
        i = samples.index(restore_note(0x6d1, token))
        del samples[i:i+19]
        for stage in (49, 55):
            for fifo in (samples, samples[:14] + samples[33:]):
                result = self.fifo_refusal(prefix + fifo + extension, stage=stage, rc=-5)
                if stage == 55 and fifo != samples:
                    self.assertNotIn("RM_PFIFO_RC", result)
                    continue
                self.assertEqual(result["RM_PFIFO_PREUVE_RESIDENTE_TOUR"], 4)
                self.assertNotIn("RM_PFIFO_PREEMPTION_AUTORISEE", result)
                self.assertEqual(result["RM_QUARANTAINE"], "OUI")
                wrong = resident_observations(token ^ 2, eviction=None, final=None)
                self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + fifo + wrong, stage=stage, rc=-5))
                for bad in ([], [restore_note(0x660, 1), *prefix[1:]],
                            [*prefix[:2], restore_note(0x662, 0), prefix[3]]):
                    self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(bad + fifo + extension, stage=stage, rc=-5))

    def test_resident_ramfc_readbacks_follow_the_eviction_and_drain_stages(self):
        token = 0x513da229
        for stage, engines in ((24, 8), (29, 8), (30, 8), (31, 8), (34, 16), (56, 8), (57, 10), (58, 12)):
            prefix = resident_samples(token, engines=engines, retired=0)
            for eviction in (None, (0, 0, 0), (1, 0, 0), END_COUNTERS):
                group = resident_observations(token, eviction=eviction, final=None)
                expected = stage == 30 or (stage < 30 and eviction is None) or (
                    stage > 30 and eviction in ((0, 0, 0), END_COUNTERS))
                result = self.fifo_refusal(prefix + group, stage=stage, rc=-116)
                self.assertEqual("RM_PFIFO_RC" in result, expected, (stage, eviction))
                if expected:
                    self.assertEqual(result["RM_PFIFO_PREEMPTION_AUTORISEE"], "OUI")
                    self.assertEqual(result["RM_PFIFO_RAMFC_APRES_DRAINAGE"], "NON_OBSERVE")
                    self.assertEqual(result["RM_QUARANTAINE"], "OUI")
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + resident_observations(token), stage=stage))
        progress = [restore_note(0x660 + i, value) for i, value in enumerate((1, 1, token, token))]
        for phase in (1, 2, 3):
            samples = resident_samples(token, retired=phase)
            prefix = progress + samples if phase == 3 else samples
            malformed = samples if phase == 3 else progress + samples
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(malformed + resident_observations(token), stage=50))
            for final in (None, (0, 0, 0), END_COUNTERS):
                group = resident_observations(token, final=final)
                result = self.fifo_refusal(prefix + group, stage=50, rc=-116)
                self.assertEqual("RM_PFIFO_RC" in result, phase == 1 or final is not None, (phase, final))
                if "RM_PFIFO_RC" in result:
                    self.assertEqual(result["RM_QUARANTAINE"], "OUI")
                    self.assertEqual(result["RM_PFIFO_IMAGE_APRES_DRAINAGE"], "NON_CONFIRMEE")
                self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + group, stage=51))
        # A post-drain discrepancy is reportable only when both copies
        # of the last signal agree, even when it is a measured zero.
        notes = progress + resident_samples(token, retired=3) + resident_observations(token)
        notes[2] = restore_note(0x662, 0)
        self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(notes, stage=50, rc=-116))
        notes[notes.index(restore_note(0x6d7, token))] = restore_note(0x6d7, 0)
        result = self.fifo_refusal(notes, stage=50, rc=-116)
        self.assertEqual(result["RM_PFIFO_SIGNAL_RELU_APRES_DRAINAGE"], "00000000")
        self.assertEqual(result["RM_QUARANTAINE"], "OUI")
        for stage in (35, 42, 51):
            for final in (None, (0, 0, 0), END_COUNTERS):
                group = resident_observations(token, final=final)
                result = self.fifo_refusal(resident_samples(token) + group, stage=stage, rc=-116)
                self.assertEqual("RM_PFIFO_RC" in result, final == END_COUNTERS, (stage, final))
        # An absent triplet cannot contain even one stale word.
        group = resident_observations(token, eviction=None, final=None)
        for i in (4, 5, 6, 8, 9, 10):
            changed = group.copy()
            changed[i] = restore_note(0x728 + i, 1)
            result = self.fifo_refusal(resident_samples(token, engines=8, retired=0) + changed, stage=30)
            self.assertNotIn("RM_PFIFO_RC", result)

    def test_resident_target_samples_preserve_the_independent_image_verdict(self):
        # Reproduce the final INSTANCE mismatch with synthetic earlier
        # reads. The point of change is unknown in pre-TARGET archives.
        token = 0x5a2becd3
        samples = resident_samples(token) + resident_observations(token, eviction=END_COUNTERS)
        mismatch = image_error(8, 1, 0xac, 0x1fe21c0ac, 0, 0x03000000)
        baseline = self.fifo_refusal(mismatch + samples, stage=35, rc=-116)
        self.assertEqual(baseline["RM_PFIFO_IMAGE_LU"], "03000000")
        self.assertEqual(baseline["RM_QUARANTAINE"], "OUI")
        self.assertEqual(baseline["RM_RESTITUTION"], "NON_CONFIRMEE")
        phases = ("SUSPENDU", "APRES_PREEMPTION", "APRES_EVICTION", "AVANT_DRAINAGE", "APRES_DRAINAGE")
        for words in ((0, 0, 0x03000000, 0x03000000, 0x03000000), (0,) * 5,
                      (0, 1, 0x1234, 0x89abcdef, 0xfffffffe)):
            result = self.fifo_refusal(mismatch + samples + target_observations(*words), stage=35, rc=-116)
            for name, value in zip(phases, words):
                self.assertEqual(result.pop("RM_PFIFO_TARGET_" + name), f"{value:08x}")
            self.assertEqual(result, baseline)

    def test_resident_target_trace_requires_all_readings_and_the_complete_drain(self):
        token = 0x513da229
        trace = target_observations(0, 0, 0, 0, 0)
        lines = self.resident_log(token)
        end = lines.index(restore_note(0x624, 0x801fe221))
        archived, ok = self.pfifo_verdict(lines, execute=True)
        self.assertTrue(ok)
        expected = dict(archived)
        for name in ("SUSPENDU", "APRES_PREEMPTION", "APRES_EVICTION", "AVANT_DRAINAGE", "APRES_DRAINAGE"):
            expected["RM_PFIFO_TARGET_" + name] = "00000000"
        self.assertEqual(self.pfifo_verdict(lines[:end] + trace + lines[end:], execute=True), (expected, True))
        samples = resident_samples(token) + resident_observations(token)
        for j, row in enumerate(trace):
            for replacement in ([], [row, row], [trace[(j + 1) % 5]], [restore_note(0x733 + j, -1)]):
                bad = trace[:j] + replacement + trace[j+1:]
                with self.subTest(index=j, replacement=replacement):
                    self.assertFalse(self.pfifo_verdict(lines[:end] + bad + lines[end:], execute=True)[1])
                    self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(samples + bad, stage=35, rc=-116))
        for log in (self.execute_log(), self.resident_log(final=None), self.resident_log(final=(1, 0, 0))):
            i = log.index(restore_note(0x624, 0x801fe221))
            self.assertFalse(self.pfifo_verdict(log[:i] + trace + log[i:], execute=True)[1])
        for i in (end - 1, end + 1, len(lines)):
            self.assertFalse(self.pfifo_verdict(lines[:i] + trace + lines[i:], execute=True)[1])
        for stage, group in ((34, resident_samples(token, retired=0) + resident_observations(token, final=None)),
                             (51, samples), (35, resident_samples(token))):
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(group + trace, stage=stage, rc=-116))

    def test_ce_copy_report_accepts_dual_4k_and_rejects_bad_fields(self):
        token = 0x513da229
        exp0, exp1 = report._ce_copy_expected_checksums(token)
        self.assertEqual((exp0, exp1), (0x898756fb, 0x34919f58))
        ce_end = (1, 1, 0x0040209c, 0x0040209c)
        ce_counters = (1, 0x0040209c, 0x0040209c)
        ce_views = ((0, 1, 0, 0), ce_end, (0, 1, 0, 0))
        fifo = fifo_observations(count=8, elapsed=380000)
        for offset in (9, 14):
            for i, word in enumerate((3, LANE0[1], LANE0[3])):
                fifo[offset + i] = restore_note(0x670 + offset + i, word)
        samples = [
            *fifo, *engine_observations(),
            *userd_observations(4, 8, 60000, -1, 92000, 373000, 0, 1, 0, 0),
            *bar1_observations(get=0x0040209c, put=0x0040209c, gaps=4, first=120000, first_window=0),
            *l2_observations(2, 7, 8),
            *userd_views(gaps=0xd, active=ce_views, state=1, suspended=ce_views),
            *retirement_observations(token, views=(ce_end,) * 3),
            *internal_observations(8, lane0=ce_counters),
            *internal_observations(8, base=0x714, lane0=ce_counters),
            *resident_observations(token, final=ce_counters),
            *target_observations(0, 0x03000000, 0x03000000, 0x03000000, 0x03000000),
        ]

        def build(ce_notes, *, push=0x1fe216, signal=0x1fe217, body=samples, resident=True):
            lines = self.pfifo_log(0)
            i = lines.index(restore_note(0x624, 0x801fe221))
            execution = [push, signal, 0, 0, 0, token, 1, 0x7e, 0 if resident else 1, token, 0x7f, token]
            lines[i:i] = [*body, *ce_notes]
            lines[i:i] = [restore_note(0x650 + j, value) for j, value in enumerate(execution)]
            return lines

        for pce_map, pce2lce, grce, applied in (
            (0x00000007, 0x00000321, 0x00000009, 0),
            (0x00000007, 0x00000210, 0x00000000, 1),
            (0x0000000f, 0x00007321, 0x00000009, 0),
            (0x000000ff, 0x77777321, 0x00000009, 0),
        ):
            ce_notes = ce_copy_observations(token=token, pce_map=pce_map, pce2lce=pce2lce, grce=grce, applied=applied)
            result, ok = self.pfifo_verdict(build(ce_notes), execute=True)
            self.assertTrue(ok)
            self.assertEqual(result["RM_CE"], "COPIE_VRAM_PUIS_ARRETES")
            self.assertEqual(result["RM_CE_COPY"], "PASS")
            self.assertEqual(result["RM_CE_PCE_MAP"], f"{pce_map:08x}")
            self.assertEqual(result["RM_CE_PCE2LCE_INITIAL"], f"{pce2lce:08x}")
            self.assertEqual(result["RM_CE_GRCE_INITIAL"], f"{grce:08x}")
            self.assertEqual(result["RM_CE_MAPPING_APPLIQUE"], applied)
            self.assertEqual(result["RM_CE_COPY_DST0_MOTS"], 1024)
            self.assertEqual(result["RM_CE_COPY_DST0_CHECKSUM"], f"{exp0:08x}")
            self.assertEqual(result["RM_CE_COPY_DST1_MOTS"], 1024)
            self.assertEqual(result["RM_CE_COPY_DST1_CHECKSUM"], f"{exp1:08x}")
            self.assertEqual(result["RM_CE_LAUNCHERR"], "00000000 00000000")
            self.assertEqual(result["RM_CE_INTR_FINAL"], "00000000 00000000")

        # Immediate GP_GET=1 convergence path (no resident proof, no target trace).
        immediate = [
            *fifo_observations(count=17, elapsed=10101), *engine_observations(),
            *userd_observations(6, 17, 10101, 10101, 10101, 10101, 1, 1, 1, 0),
            *bar1_observations(get=0x0040209c, put=0x0040209c), *l2_observations(),
            *userd_views(active=(ce_end,) * 3, suspended=(ce_end,) * 3),
            *retirement_observations(token, views=(ce_end,) * 3),
            *internal_observations(17, lane0=ce_counters),
            *internal_observations(17, base=0x714, lane0=ce_counters),
        ]
        for pce2lce, grce, applied in ((0x00000321, 0x00000009, 0), (0x00000210, 0x00000000, 1)):
            ce_notes = ce_copy_observations(token=token, pce_map=0x00000007, pce2lce=pce2lce, grce=grce, applied=applied)
            result, ok = self.pfifo_verdict(build(ce_notes, body=immediate, resident=False), execute=True)
            self.assertTrue(ok)
            self.assertEqual(result["RM_CE"], "COPIE_VRAM_PUIS_ARRETES")
            self.assertEqual(result["RM_CE_COPY"], "PASS")
            self.assertNotIn("RM_PFIFO_MODE_PREEMPTION", result)
            self.assertNotIn("RM_PFIFO_TARGET_SUSPENDU", result)
            self.assertEqual(result["RM_CE_MAPPING_APPLIQUE"], applied)
            self.assertEqual(result["RM_CE_COPY_DST0_CHECKSUM"], f"{exp0:08x}")
            self.assertEqual(result["RM_CE_COPY_DST1_CHECKSUM"], f"{exp1:08x}")

        # Negative field checks including 1-bit checksum flips, swapped digests, and routing incoherence.
        bad_ce = (
            ce_copy_observations(token=token, pce_map=0x0000000e),
            ce_copy_observations(token=token, pce_map=0x00000107),
            ce_copy_observations(token=token, pce_map=0xbadf1201),
            ce_copy_observations(token=token, pce2lce=0xffffffff),
            ce_copy_observations(token=token, grce=0xbadf0000),
            ce_copy_observations(token=token, applied=2),
            ce_copy_observations(token=token, pce_map=0x07, pce2lce=0x00000210, grce=0x00000000, applied=0),
            ce_copy_observations(token=token, pce_map=0x07, pce2lce=0x00000321, grce=0x00000009, applied=1),
            ce_copy_observations(token=token, pce_map=0x07, pce2lce=0x77777321, grce=0x00000009, applied=0),
            ce_copy_observations(token=token, pce_map=0x07, pce2lce=0x00000321, grce=0x00000000, applied=0),
            ce_copy_observations(token=token, dst0_words=1023),
            ce_copy_observations(token=token, dst1_words=1025),
            ce_copy_observations(token=token, dst0_crc=exp0 ^ 1),
            ce_copy_observations(token=token, dst1_crc=exp1 ^ 1),
            ce_copy_observations(token=token, dst0_crc=exp1, dst1_crc=exp0),
            ce_copy_observations(token=token, launcherr=(1, 0)),
            ce_copy_observations(token=token, launcherr=(0, 2)),
            ce_copy_observations(token=token, intr=(1, 0)),
            ce_copy_observations(token=token, intr=(0, 4)),
            ce_copy_observations(token=token)[:-1],
            ce_copy_observations(token=token) + [restore_note(0x74c, 0)],
        )
        for bad in bad_ce:
            with self.subTest(bad=bad):
                self.assertFalse(self.pfifo_verdict(build(bad), execute=True)[1])
                self.assertFalse(self.pfifo_verdict(build(bad, body=immediate, resident=False), execute=True)[1])

        # Reject pairing ce_copy notes with non-ce_copy push/signal pages or 0x00402030 end offset.
        valid_ce = ce_copy_observations(token=token)
        self.assertFalse(self.pfifo_verdict(build(valid_ce, push=0x1fe21a, signal=0x1fe21b), execute=True)[1])
        self.assertFalse(self.pfifo_verdict(build(valid_ce, push=0x1fe21a), execute=True)[1])
        self.assertFalse(self.pfifo_verdict(build(valid_ce, signal=0x1fe21b), execute=True)[1])
        old_body = resident_samples(token) + resident_observations(token) + target_observations(0, 0, 0, 0, 0)
        self.assertFalse(self.pfifo_verdict(build(valid_ce, body=old_body), execute=True)[1])
        # Reject half-states: resident without target, or target without resident.
        self.assertFalse(self.pfifo_verdict(build(valid_ce, body=samples[:-5]), execute=True)[1])
        target_only = [*immediate, *target_observations(0, 0, 0, 0, 0)]
        self.assertFalse(self.pfifo_verdict(build(valid_ce, body=target_only, resident=False), execute=True)[1])
        # Reject 0x0040209c / 0x1fe216 without ce_copy notes on either path.
        self.assertFalse(self.pfifo_verdict(build([]), execute=True)[1])
        self.assertFalse(self.pfifo_verdict(build([], body=immediate, resident=False), execute=True)[1])

    def test_ce_copy_phase60_refusal_and_post_put_stages_decode_completely(self):
        # 1. CE refusal sequence (stage=48, L2=1, rc=-16).
        phase60_notes = [
            (0x660, 0x00000000), (0x661, 0x00000001), (0x662, 0x2ed096a7), (0x663, 0x2ed096a7),
            (0x670, 0xb000000c), (0x671, 0x00000000), (0x672, 0x0000007f), (0x673, 0x10000200),
            (0x674, 0x11000001), (0x675, 0x00000000), (0x676, 0x08040480), (0x677, 0x10001180),
            (0x678, 0x00000002), (0x679, 0x00000003), (0x67a, 0x10003000), (0x67b, 0x08040480),
            (0x67c, 0x10001180), (0x67d, 0x00000002),
            (0x691, 0x40007121), (0x692, 0x400071e1), (0x693, 0x00000000), (0x694, 0x00000000),
            (0x695, 0x00000000), (0x696, 0x00000000),
            (0x6a1, 0x00000002), (0x6a2, 0x00000002), (0x6a3, 0x0000ea9f), (0x6a4, 0xffffffff),
            (0x6a5, 0x0006f88e), (0x6a6, 0x001701d5), (0x6a7, 0x00000000), (0x6a8, 0x00000001),
            (0x6a9, 0x00000000), (0x6aa, 0x00000000), (0x6ab, 0x0040209c), (0x6ac, 0x0040209c),
            (0x6ad, 0x00000002), (0x6ae, 0x000b9e26), (0x6af, 0xffffffff), (0x6b0, 0x00000000),
            (0x6b1, 0x00000200), (0x6b2, 0x00000200), (0x6b3, 0x00000002), (0x6b4, 0x00000001),
            (0x6b5, 0x00000000), (0x6b6, 0x0000000d), (0x6b7, 0x00000000),
            (0x6b8, 0x00000000), (0x6b9, 0x00000001), (0x6ba, 0x00000000), (0x6bb, 0x00000000),
            (0x6bc, 0x00000001), (0x6bd, 0x00000001), (0x6be, 0x0040209c), (0x6bf, 0x0040209c),
            (0x6c0, 0x00000000), (0x6c1, 0x00000001), (0x6c2, 0x00000000), (0x6c3, 0x00000000),
            (0x6c4, 0x00000000), (0x6c5, 0x00000000), (0x6c6, 0x00000000), (0x6c7, 0x00000000),
            (0x6c8, 0x00000000), (0x6c9, 0x00000000), (0x6ca, 0x00000000), (0x6cb, 0x00000000),
            (0x6cc, 0x00000000), (0x6cd, 0x00000000), (0x6ce, 0x00000000), (0x6cf, 0x00000000),
            (0x6d0, 0x00000000),
            (0x700, 0x00000002), (0x701, 0x801fe21c), (0x702, 0x10003000), (0x703, 0x00002000),
            (0x704, 0x08040480), (0x705, 0x00000000), (0x706, 0x00000001), (0x707, 0x0040209c),
            (0x708, 0x0040209c), (0x709, 0x08000000), (0x70a, 0x00c00000), (0x70b, 0x01002100),
            (0x70c, 0x00000000), (0x70d, 0x00000000), (0x70e, 0x00000000), (0x70f, 0x801fe21c),
            (0x710, 0x10003000), (0x711, 0x00002000), (0x712, 0x08040480), (0x713, 0x00000000),
            (0x74c, 0x00000007), (0x74d, 0x00000321), (0x74e, 0x00000009), (0x74f, 0x00000000),
        ]
        res60 = self.fifo_refusal([restore_note(k, v) for k, v in phase60_notes], stage=48, rc=-16)
        for key, value in {
            "RM_ETAPE": "FERMETURE_PFIFO",
            "RM_PFIFO_ETAPE": "EXEC_ATTENTE",
            "RM_PFIFO_RC": -16,
            "RM_PFIFO_L2_ETAPE": "VERIFICATION_TRADUCTION",
            "RM_PFIFO_BAR1_GET": "0040209c",
            "RM_PFIFO_BAR1_PUT": "0040209c",
            "RM_PFIFO_JETON": "2ed096a7",
            "RM_CE_PCE_MAP_LU": "00000007",
            "RM_CE_PCE2LCE_LU": "00000321",
            "RM_CE_GRCE_LU": "00000009",
            "RM_CE_MAPPING_APPLIQUE_LU": 0,
            "RM_QUARANTAINE": "OUI",
        }.items():
            self.assertEqual(res60[key], value, key)
        self.assertNotIn("RM_CE_COPY", res60)

        # 2. EXEC_SUSPENSION (stage=49) and EXEC_RELECTURE (stage=50) refusals in CE-copy mode.
        token = 0x513da229
        ce_end = 0x0040209c
        ce_userd = (1, 1, ce_end, ce_end)
        ce_counters = (1, ce_end, ce_end)
        ce_views = ((0, 1, 0, 0), ce_userd, (0, 1, 0, 0))
        ce_init = [restore_note(0x74c + i, w) for i, w in enumerate((7, 0x321, 9, 0))]

        fifo = fifo_observations(count=8, elapsed=380000)
        for offset in (9, 14):
            for i, word in enumerate((3, LANE0[1], LANE0[3])):
                fifo[offset + i] = restore_note(0x670 + offset + i, word)

        susp = [
            restore_note(0x660, 0), restore_note(0x661, 1),
            restore_note(0x662, token), restore_note(0x663, token),
            *fifo, *engine_observations()[:8],
            *userd_observations(4, 8, 60000, -1, 92000, 373000, 0, 1, 0, 0),
            *bar1_observations(get=ce_end, put=ce_end, gaps=4, first=120000, first_window=0),
            *l2_observations(2, 7, 8),
            *userd_views(gaps=0xd, active=ce_views, state=0, suspended=None),
            *retirement_observations(token, park=2, eligible=0, retired=0),
            *internal_observations(8, lane0=ce_counters),
            *resident_observations(token, eviction=None, final=None),
            *ce_init,
        ]
        res49 = self.fifo_refusal(susp, stage=49, rc=-116)
        self.assertEqual(res49["RM_PFIFO_ETAPE"], "EXEC_SUSPENSION")
        self.assertEqual(res49["RM_PFIFO_BAR1_GET"], "0040209c")
        self.assertEqual(res49["RM_CE_PCE_MAP_LU"], "00000007")
        self.assertNotIn("RM_CE_COPY", res49)

        relect = [
            *fifo, *engine_observations()[:16],
            *userd_observations(4, 8, 60000, -1, 92000, 373000, 0, 1, 0, 0),
            *bar1_observations(get=ce_end, put=ce_end, gaps=4, first=120000, first_window=0),
            *l2_observations(2, 7, 8),
            *userd_views(gaps=0xd, active=ce_views, state=1, suspended=ce_views),
            *retirement_observations(token, park=4, eligible=1, retired=2, views=(ce_userd,) * 3),
            *internal_observations(8, lane0=ce_counters),
            *internal_observations(8, base=0x714, lane0=ce_counters, lane1=(0x33, 0x22, 0x11)),
            *resident_observations(token, eviction=ce_counters, final=ce_counters),
            *ce_init,
        ]
        res50 = self.fifo_refusal(relect, stage=50, rc=-116)
        self.assertEqual(res50["RM_PFIFO_ETAPE"], "EXEC_RELECTURE")
        self.assertEqual(res50["RM_PFIFO_BAR1_GET"], "0040209c")
        self.assertEqual(res50["RM_CE_PCE_MAP_LU"], "00000007")
        self.assertNotIn("RM_CE_COPY", res50)

    def test_private_image_first_failure_is_separate_from_the_verified_packet(self):
        token = 0x513da229
        samples = resident_samples(token) + resident_observations(token, eviction=END_COUNTERS)
        old = self.fifo_refusal(samples, stage=35, rc=-116)
        self.assertEqual(old["RM_PFIFO_ETAPE"], "IMAGE_APRES")
        self.assertNotIn("RM_PFIFO_IMAGE_ZONE", old)
        # Five failures with the same step, errno and execution transcript.
        instance = 0x1fe21c000
        for zone, label, base, offset, expected in (
                (5, "COPIE_GR", 0x1fe22c000, 0xeb0fc, 0x12345678), (8, "INSTANCE", instance, 0xac, 0),
                (8, "INSTANCE", instance, 0x210, 4), (12, "RAMFC", instance, 0x9c, 0x100),
                (12, "RAMFC", instance, 0xf4, 0)):
            group = image_error(zone, 1, offset, base + offset, expected, expected ^ 1)
            result = self.fifo_refusal(group + samples, stage=35, rc=-116)
            self.assertEqual(result.pop("RM_PFIFO_IMAGE_ZONE"), label)
            self.assertEqual(result.pop("RM_PFIFO_IMAGE_TYPE"), "DIFFERENCE")
            self.assertEqual(result.pop("RM_PFIFO_IMAGE_DECALAGE"), hex(offset))
            self.assertEqual(result.pop("RM_PFIFO_IMAGE_VRAM"), hex(base + offset))
            self.assertEqual(result.pop("RM_PFIFO_IMAGE_ATTENDU"), f"{expected:08x}")
            self.assertEqual(result.pop("RM_PFIFO_IMAGE_LU"), f"{expected ^ 1:08x}")
            self.assertEqual(result, old)
            self.assertEqual(result["RM_PFIFO_IMAGE_APRES_DRAINAGE"], "VERIFIEE")
            self.assertEqual(result["RM_QUARANTAINE"], "OUI")
            self.assertEqual(result["RM_RESTITUTION"], "NON_CONFIRMEE")

    def test_private_image_metadata_reference_and_missing_read_never_report_fictitious_words(self):
        # The converged path also reaches verify_image without resident-only notes.
        lines = self.execute_log()
        start = lines.index(restore_note(0x670, 0xb000000c))
        samples = lines[start:lines.index(restore_note(0x624, 0x801fe221))]

        def refusal(*args):
            return self.fifo_refusal(image_error(*args) + samples, stage=35, rc=-116)

        for zone, label in enumerate(("CANAL_TSG", "LIAISON_GR", "GEOMETRIE_GR"), 1):
            result = refusal(zone, 3)
            self.assertEqual(result["RM_PFIFO_IMAGE_ZONE"], label)
            self.assertEqual(result["RM_PFIFO_IMAGE_TYPE"], "METADONNEE")
            for name in ("LU", "ATTENDU", "VRAM", "VA", "DECALAGE"):
                self.assertNotIn("RM_PFIFO_IMAGE_" + name, result)
        main = refusal(4, 4, 4, 0x1fe74d004)
        self.assertEqual(main["RM_PFIFO_IMAGE_TYPE"], "REFERENCE_INDISPONIBLE")
        self.assertNotIn("RM_PFIFO_IMAGE_ATTENDU", main)
        self.assertEqual(main["RM_PFIFO_IMAGE_LU"], "NON_OBSERVE")
        missing = refusal(5, 2, 4, 0x1fe22c004, 0)
        self.assertEqual(missing["RM_PFIFO_IMAGE_TYPE"], "LECTURE_INDISPONIBLE")
        self.assertEqual(missing["RM_PFIFO_IMAGE_ATTENDU"], "00000000")
        self.assertEqual(missing["RM_PFIFO_IMAGE_LU"], "NON_OBSERVE")
        self.assertEqual(refusal(5, 1, 4, 0x1fe22c004, 1, 0)["RM_PFIFO_IMAGE_LU"], "00000000")
        for zone, expected, actual in ((6, 13732, 13733), (7, 0x12345678, 0), (15, 64, 63)):
            result = refusal(zone, 1, 0, 0, expected, actual)
            self.assertEqual(result["RM_PFIFO_IMAGE_LU"], f"{actual:08x}")
            for name in ("VRAM", "VA", "DECALAGE"):
                self.assertNotIn("RM_PFIFO_IMAGE_" + name, result)
        for zone, address, offset in ((13, 0x1fec401fc, 0x1fc), (14, 0x1fe22bffc, 0x1ffc)):
            result = refusal(zone, 1, offset, address, 0, 0xbad00001)
            self.assertEqual(result["RM_PFIFO_IMAGE_LU"], "bad00001")

    def test_private_image_static_slots_are_bound_to_the_executed_channel(self):
        token = 0x513da229
        samples = resident_samples(token) + resident_observations(token)
        for zone, slots, expected in (
                (8, (0x200, 0x204, 0x210, 0x214, 0xac), (0xfe229000 | 0xc00, 1, 4, 1, 0)),
                (12, (8, 12, 0x48, 0x4c, 0x84, 0x94, 0x9c, 0xe4, 0xe8, 0xf4, 0xf8),
                 (0xfec40000, 1, 0x400000, 10 << 16 | 2, 0x20400000, 0x30000001, 0x100, 0, 0, 0, 0x10003080))):
            for offset, word in zip(slots, expected):
                group = image_error(zone, 1, offset, 0x1fe21c000 + offset, word, 0xffffffff)
                result = self.fifo_refusal(group + samples, stage=35, rc=-116)
                self.assertEqual(result["RM_PFIFO_IMAGE_LU"], "ffffffff")
                self.assertEqual(result["RM_PFIFO_IMAGE_ATTENDU"], f"{word:08x}")
                group[5] = restore_note(0x64c, word ^ 1)
                self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(group + samples, stage=35, rc=-116))

    def test_private_image_pte_is_a_full_entry_at_a_gpu_virtual_address(self):
        token = 0x513da229
        samples = resident_samples(token) + resident_observations(token)
        for zone, va, offset, expected in (
                (9, 0x100202000, 0x2000, 0x1fe74c01), (9, 0x10022f000, 0x1f000, 0x1fe74901),
                (9, 0x10080f000, 0x40f000, 0x1fe72901), (10, 0x1000eb000, 0xeb000, 0x1fe31701),
                (11, 0x200401000, 0x1000, 0x1fe22b01)):
            group = image_error(zone, 1, offset, va, expected, 0x1234567800000000 | expected)
            result = self.fifo_refusal(group + samples, stage=35, rc=-116)
            self.assertEqual(result["RM_PFIFO_IMAGE_VA"], hex(va))
            self.assertNotIn("RM_PFIFO_IMAGE_VRAM", result)
            self.assertEqual(result["RM_PFIFO_IMAGE_ATTENDU"], f"{expected:016x}")
            self.assertEqual(result["RM_PFIFO_IMAGE_LU"], f"12345678{expected:08x}")
            absent = image_error(zone, 2, offset, va, expected)
            result = self.fifo_refusal(absent + samples, stage=35, rc=-116)
            self.assertEqual(result["RM_PFIFO_IMAGE_LU"], "NON_OBSERVE")

    def test_private_image_rejects_impossible_values_and_addresses(self):
        token = 0x513da229
        samples = resident_samples(token) + resident_observations(token)
        for args in (
                (0, 3), (16, 3), (1, 4), (2, 3, 0, 1), (3, 3, 4), (3, 3, 0, 0, 0, 1),
                (4, 2, 0, 0x1fe74d000), (4, 4, 0, 0x1fe74d000, 1),
                (5, 1, 0, 0x1fe22c000, 1, 1), (5, 2, 0, 0x1fe22c000, 1, 2),
                (5, 1, 0xeb100, 0x1fe317100, 0, 1), (5, 1, 1, 0x1fe22c001, 0, 1),
                (5, 1, 0, 0x1fe22c000, 1 << 32), (5, 4, 0, 0x1fe22c000),
                (6, 1, 0, 0, 65, 63), (6, 1, 0, 0, 65, 0xeb100 // 4 + 1), (7, 1, 4, 0, 1),
                (8, 1, 0x210, 0x1fe21c210, 0, 1), (8, 1, 0x208, 0x1fe21c208, 0, 1),
                (9, 1, 0x3000, 0x100203000, 0x1fe74d01), (10, 1, 4, 0x100000004, 0x1fe22c01),
                (11, 1, 0, 0x200400000, 0x1fe22b01), (11, 1, 0x1000, 0x200400000, 0x1fe22b01),
                (12, 1, 0x44, 0x1fe21c044, 0, 1), (12, 1, 0x9c, 0x1fe21c09c, 0x100, 1 << 32),
                (13, 1, 0x200, 0x1fec40200, 0, 1), (13, 1, 0, 0x1fec40000, 1),
                (14, 1, 0, 0x1fe22b000, 0, 1), (14, 1, 0x2000, 0x1fe22c000, 0, 1),
                (15, 1, 0, 0, 64, 65), (15, 1, 0, 0, 63, 62)):
            result = self.fifo_refusal(image_error(*args) + samples, stage=35, rc=-116)
            self.assertNotIn("RM_PFIFO_RC", result, args)
            self.assertNotIn("RM_PFIFO_IMAGE_ZONE", result, args)

    def test_private_image_diagnostic_is_atomic_and_exclusive_to_post_execution_failure(self):
        token = 0x513da229
        samples = resident_samples(token) + resident_observations(token)
        group = image_error(12, 1, 0x9c, 0x1fe21c09c, 0x100, 0x101)
        for i, row in enumerate(group):
            for replacement in ([], [row, row], [row + "0"]):
                bad = group[:i] + replacement + group[i+1:]
                self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(bad + samples, stage=35, rc=-116))
            if i:
                swapped = group[:i-1] + [row, group[i-1]] + group[i+1:]
                self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(swapped + samples, stage=35, rc=-116))
        for stage, rc, notes in ((35, -5, group + samples), (36, -116, group + samples),
                                 (15, -116, group + samples[:4]), (35, -116, samples + group),
                                 (35, -116, group), (35, -116, group + samples[:116])):
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(notes, stage=stage, rc=rc))
        self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(group, stage=35, rc=-116, execute=False))
        passed = self.resident_log()
        for key in (restore_note(0x630, 0x1fe21c), restore_note(0x624, 0x801fe221)):
            i = passed.index(key)
            result, ok = self.pfifo_verdict(passed[:i] + group + passed[i:], execute=True)
            self.assertFalse(ok)
            self.assertNotIn("RM_PFIFO_IMAGE_ZONE", result)

    def test_resident_empty_list_mismatch_on_either_side_of_eviction(self):
        token = 0x513da229
        log = self.gr_log()
        prefix = log[:log.index(restore_note(5, 0)) + 1]

        def mismatch(observations):
            notes = [restore_note(0x640, 3), restore_note(0x641, 0x1fec20), restore_note(0x642, 2),
                     restore_note(0x643, 30), *observations, restore_note(0x63f, -116)]
            result, ok = self.pfifo_verdict([*prefix, *notes, *teardown_failure()[-2:]], execute=True)
            self.assertFalse(ok)
            return result

        for eviction in (None, (0, 0, 0), END_COUNTERS):
            group = resident_observations(token, eviction=eviction, final=None)
            result = mismatch(resident_samples(token, engines=8, retired=0) + group)
            self.assertEqual(result["RM_PFIFO_ETAPE"], "REPOS_PBDMA")
            self.assertEqual(result["RM_PFIFO_PHASE_LISTE"], "LISTE_VIDE")
            self.assertEqual(result["RM_QUARANTAINE"], "OUI")
        # A legacy module never performed this particular check.
        self.assertNotIn("RM_PFIFO_RC", mismatch(fifo_observations() + engine_observations()[:8]))

    def test_internal_counters_follow_the_attributed_lane_in_each_bracket(self):
        lines = self.execute_log()
        start = lines.index(restore_note(0x700, 17))
        lines[start+20:start+40] = internal_observations(
            17, base=0x714, before=LANE1, lane0=(0, 0, 0), lane1=END_COUNTERS,
            ramfc=(1, 0x40202c, 0x402030))
        result, ok = self.pfifo_verdict(lines, execute=True)
        self.assertTrue(ok)
        for phase, channel, gaps in (("ACTIF", "PBDMA0", "d"), ("SUSPENDU", "PBDMA1", "4")):
            prefix = f"RM_PFIFO_INTERNE_{phase}_"
            self.assertEqual(result[prefix + "TOUR"], 17)
            self.assertEqual(result[prefix + "CANAL_0"], channel)
            self.assertEqual(result[prefix + channel], "00000001 00402030 00402030")
            for when in ("AVANT", "APRES"):
                self.assertEqual(result[prefix + "INST_" + when], "801fe21c")
                self.assertEqual(result[prefix + channel + "_STATUT_" + when], "10003000")
                self.assertEqual(result[prefix + channel + "_CHID_" + when], "00002000")
            self.assertEqual(result[prefix + "ECARTS_PBDMA_BAR1"], "0")
            self.assertEqual(result[prefix + "ECARTS_PBDMA_RAMFC"], gaps)
            self.assertEqual(result[prefix + "ECARTS_PBDMA_PRAMIN"], "0")
            self.assertEqual(result[prefix + "ECARTS_RAMFC_PRAMIN"], gaps)
        self.assertEqual(result["RM_PFIFO_INTERNE_ACTIF_PBDMA1"], "00000011 00000022 00000033")
        self.assertEqual(result["RM_PFIFO_INTERNE_SUSPENDU_RAMFC"], "00000001 0040202c 00402030")

    def test_internal_counters_never_identify_a_channel_from_tsg_or_counters_alone(self):
        lines = self.execute_log()
        start = lines.index(restore_note(0x700, 17))
        prefix = "RM_PFIFO_INTERNE_ACTIF_"
        # A valid complete retirement can lack a stable resident lane.
        # Keep the raw values but withhold attribution and derived gaps.
        for before, after in (
                (LANE0, LANE1),
                (LANE0, (*LANE0[:4], 0x43)),
                ((LANE0[0], 0x10003001, *LANE0[2:]), None),
                ((LANE0[0], 0x10002000, *LANE0[2:]), None),
                ((LANE0[0], 0x1000d000, *LANE0[2:]), None),
                ((LANE0[0], 0x10003000, 0, *LANE0[3:]), None),
                ((LANE0[0], 0x10003000, 0x2001, *LANE0[3:]), None),
                ((*LANE0[:3], 0x10003000, 0x2000), None),
                ((*LANE0[:3], 0x10003001, 0x2001), None),
                ((LANE0[0], 0, 0, 0, 0), None)):
            with self.subTest(before=before, after=after):
                group = internal_observations(17, before=before, after=after)
                result, ok = self.pfifo_verdict(lines[:start] + group + lines[start+20:], execute=True)
                self.assertTrue(ok)
                self.assertEqual(result[prefix + "CANAL_0"], "NON_DEMONTRE")
                self.assertIn(prefix + "PBDMA0", result)
                self.assertFalse(any(k.startswith(prefix + "ECARTS_") for k in result))
                self.assertEqual(result["RM_PFIFO_INTERNE_SUSPENDU_CANAL_0"], "PBDMA0")

    def test_internal_groups_are_complete_ordered_and_bound_to_the_same_last_poll(self):
        lines = self.execute_log()
        start = lines.index(restore_note(0x700, 17))
        for offset, length in ((0, 40), (0, 20), (20, 20)):
            i = start + offset
            self.assertFalse(self.pfifo_verdict(lines[:i] + lines[i+length:], execute=True)[1])
        for j in range(40):
            i, key, slot = start+j, 0x700+j, j % 20
            row = lines[i]
            with self.subTest(key=hex(key)):
                replacements = [[], [row, row], [row + "0"], [row, sample(0x123, 0)], [restore_note(key, -1)]]
                if slot not in (12, 13, 14):
                    replacements.append([restore_note(key, 0xbad00000)])
                if slot in (0, 1, 15):
                    replacements.append([restore_note(key, 16 if not slot else 0x801fe21d)])
                for replacement in replacements:
                    self.assertFalse(self.pfifo_verdict(lines[:i] + replacement + lines[i+1:], execute=True)[1])
                self.assertFalse(self.pfifo_verdict(lines[:i] + [lines[i+1], row] + lines[i+2:], execute=True)[1])
        # Unlike PRI status and counters, ordinary RAMFC words may start with 0xbad.
        memory = internal_observations(17, ramfc=(1, 0xbad01234, 0x402030))
        result, ok = self.pfifo_verdict(lines[:start] + memory + lines[start+20:], execute=True)
        self.assertTrue(ok)
        self.assertEqual(result["RM_PFIFO_INTERNE_ACTIF_ECARTS_PBDMA_RAMFC"], "4")

    def test_internal_counter_agreement_cannot_promote_an_expired_wait(self):
        token = 0x513da229
        prefix = [restore_note(0x660 + i, value) for i, value in enumerate((0, 1, token, token))]
        prefix += fifo_observations(count=937, elapsed=50_050_000) + engine_observations()[:8]
        prefix += userd_observations(10, 512, 60000, -1, 125000, 28_000_000, 0, 1, 0, 0)
        prefix += bar1_observations(0x402030, 0x402030, 10, 170000, -1, 0, 0x200, 0x200)
        prefix += l2_observations(2, 7, 8)
        stale = (0, 1, 0, 0)
        split = (stale, END_WORDS, stale)
        group = retirement_observations(token, eligible=0, retired=0)
        active = internal_observations(512)
        parked = internal_observations(512, base=0x714, ramfc=END_COUNTERS)
        for suspended, difference in ((split, "d"), (END_VIEWS, "0")):
            views = userd_views(gaps=0xd, active=split, suspended=suspended)
            older = self.fifo_refusal(prefix + views + group)
            self.assertFalse(any(k.startswith("RM_PFIFO_INTERNE_") for k in older))
            result = self.fifo_refusal(prefix + views + group + active + parked)
            self.assertEqual(result["RM_PFIFO_RC"], -110)
            self.assertEqual(result["RM_PFIFO_PREEMPTION_AUTORISEE"], "NON")
            self.assertEqual(result["RM_QUARANTAINE"], "OUI")
            self.assertEqual(result["RM_RESTITUTION"], "NON_CONFIRMEE")
            self.assertEqual(result["RM_PFIFO_INTERNE_ACTIF_ECARTS_PBDMA_RAMFC"], "d")
            self.assertEqual(result["RM_PFIFO_INTERNE_ACTIF_ECARTS_PBDMA_BAR1"], "0")
            self.assertEqual(result["RM_PFIFO_INTERNE_ACTIF_ECARTS_RAMFC_PRAMIN"], "0")
            self.assertEqual(result["RM_PFIFO_INTERNE_SUSPENDU_ECARTS_RAMFC_PRAMIN"], difference)
            self.assertEqual(result["RM_PFIFO_INTERNE_SUSPENDU_ECARTS_PBDMA_PRAMIN"], difference)
            for wrong in (active, parked, parked + active, active + parked[:-1], active + parked + parked,
                          internal_observations(937) + parked, active + internal_observations(937, base=0x714)):
                self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + views + group + wrong))
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + views + active + parked))
        # A complete active bracket remains available on a suspended read fault.
        for state in (0, 2):
            recorded = prefix + userd_views(gaps=0xd, active=split, state=state) + group + active
            result = self.fifo_refusal(recorded)
            self.assertEqual(result["RM_PFIFO_INTERNE_ACTIF_CANAL_0"], "PBDMA0")
            self.assertFalse(any(k.startswith("RM_PFIFO_INTERNE_SUSPENDU_") for k in result))
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(recorded + parked))
        self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + active))
        self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + userd_views(
            gaps=0xd, active=split, suspended=split) + group + active + parked, execute=False))

    def test_internal_counters_do_not_assign_a_pramin_gap_across_a_transition(self):
        prefix = fifo_observations()[:14] + engine_observations()[:6]
        prefix += userd_observations(1, 1, 10, 5, 15, 75, 1, 1, 1, 0)
        prefix += bar1_observations() + l2_observations()
        moving = (END_WORDS, END_WORDS, (1, 1, 0x40202c, 0x402030))
        prefix += userd_views(transitions=4, active=moving, state=0)
        result = self.fifo_refusal(prefix + internal_observations(1, lane0=(0, 0x402030, 0)), rc=-116)
        self.assertEqual(result["RM_PFIFO_INTERNE_ACTIF_ECARTS_PBDMA_BAR1"], "9")
        self.assertEqual(result["RM_PFIFO_INTERNE_ACTIF_ECARTS_PBDMA_RAMFC"], "4")
        self.assertNotIn("RM_PFIFO_INTERNE_ACTIF_ECARTS_PBDMA_PRAMIN", result)
        self.assertNotIn("RM_PFIFO_INTERNE_ACTIF_ECARTS_RAMFC_PRAMIN", result)
        self.assertEqual(result["RM_QUARANTAINE"], "OUI")

    def test_retirement_requires_the_same_token_and_all_three_drained_views(self):
        token = 0x513da229
        lines = self.execute_log(token)
        i = lines.index(restore_note(0x6d1, token))
        end = i + 19
        result, ok = self.pfifo_verdict(lines, execute=True)
        self.assertTrue(ok)
        self.assertEqual(result["RM_PFIFO_PREEMPTION_AUTORISEE"], "OUI")
        for field in ("JETON_ATTENDU", "SIGNAL_AVANT_IMAGE", "SIGNAL_APRES_IMAGE", "SIGNAL_RELU_APRES_DRAINAGE"):
            self.assertEqual(result["RM_PFIFO_" + field], f"{token:08x}")
        for phase in ("PRAMIN_AVANT", "BAR1", "PRAMIN_APRES"):
            self.assertEqual(result["RM_PFIFO_USERD_RETIRE_" + phase], "00000001 00000001 00402030 00402030")
        self.assertEqual(result["RM_PFIFO_RELECTURE_APRES_DRAINAGE"], "VERIFIEE")
        earlier = ((1, 1, 0x40202c, 0x40202c),) * 3
        for group in ([], retirement_observations(token ^ 2), retirement_observations(token, views=earlier)):
            self.assertFalse(self.pfifo_verdict(lines[:i] + group + lines[end:], execute=True)[1])
        for j in range(i, end):
            key = 0x6d1 + j - i
            row = lines[j]
            value = int(row.split()[-1], 16)
            for replacement in ([], [row, row], [row + "0"], [restore_note(key, value ^ 1)],
                                [row, sample(0x123, 0)]):
                with self.subTest(key=hex(key), replacement=replacement):
                    self.assertFalse(self.pfifo_verdict(lines[:j] + replacement + lines[j+1:], execute=True)[1])
            self.assertFalse(self.pfifo_verdict(lines[:j] + [lines[j+1], row] + lines[j+2:], execute=True)[1])

    def test_retirement_timeout_preserves_active_progress_without_promoting_a_late_signal(self):
        token = 0x513da229
        prefix = [restore_note(0x660 + i, value) for i, value in enumerate((0, 1, token, token))]
        prefix += fifo_observations(count=937, elapsed=50_050_000) + engine_observations()[:8]
        prefix += userd_observations(10, 512, 60000, -1, 125000, 28_000_000, 0, 1, 0, 0)
        prefix += bar1_observations(0x402030, 0x402030, 10, 170000, -1, 0, 0x200, 0x200)
        prefix += l2_observations(2, 7, 8)
        stale = (0, 1, 0, 0)
        split = (stale, END_WORDS, stale)
        active = prefix + userd_views(gaps=0xd, active=split, suspended=split)
        # A previous archive without the new block remains a refusal.
        old = self.fifo_refusal(active)
        self.assertEqual(old["RM_PFIFO_RC"], -110)
        self.assertNotIn("RM_PFIFO_JETON_ATTENDU", old)
        group = retirement_observations(token, eligible=0, retired=0)
        for parked in (active, prefix + userd_views(gaps=0xd, active=split)):
            result = self.fifo_refusal(parked + group)
            self.assertEqual(result["RM_PFIFO_PREEMPTION_AUTORISEE"], "NON")
            self.assertEqual(result["RM_PFIFO_SIGNAL_APRES_IMAGE"], result["RM_PFIFO_SIGNAL_LU"])
            self.assertEqual(result["RM_PFIFO_IMAGE_SUSPENDUE"], "VERIFIEE")
            self.assertEqual(result["RM_PFIFO_RC"], -110)
            self.assertEqual(result["RM_QUARANTAINE"], "OUI")
            self.assertEqual(result["RM_RESTITUTION"], "NON_CONFIRMEE")
            self.assertNotIn("RM_PFIFO_USERD_RETIRE_BAR1", result)
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(parked + group, rc=-116))
        for bad in (retirement_observations(token, retired=0),
                    retirement_observations(token, eligible=0, retired=1),
                    retirement_observations(token ^ 2, eligible=0, retired=0),
                    retirement_observations(token, park=3, eligible=0, retired=0)):
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(active + bad))
        for i, row in enumerate(group):
            for replacement in ([], [row, row]):
                invalid = active + group[:i] + replacement + group[i+1:]
                self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(invalid))
            if i:
                invalid = active + group[:i-1] + [row, group[i-1]] + group[i+1:]
                self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(invalid))

    def test_retirement_park_distinguishes_a_missing_read_from_a_zero_signal(self):
        token = 0x513da229
        counters = userd_observations(1, 1, 10, 5, 15, 75, 1, 1, 1, 0)
        counters += bar1_observations() + l2_observations() + userd_views(state=0)
        prefix = fifo_observations(count=1, elapsed=100) + engine_observations()[:8] + counters
        partial = fifo_observations()[:14] + engine_observations()[:6] + counters
        for phase in range(1, 5):
            group = retirement_observations(token, park=phase, eligible=0, retired=0)
            if phase == 2:
                group[2] = restore_note(0x6d3, 0)
            if phase == 4:
                group[3] = restore_note(0x6d4, 0)
            result = self.fifo_refusal(prefix + group, stage=49, rc=-116)
            self.assertEqual(result["RM_PFIFO_SIGNAL_AVANT_IMAGE"],
                             ("NON_OBSERVE", "00000000", f"{token:08x}", f"{token:08x}")[phase-1])
            self.assertEqual(result["RM_PFIFO_SIGNAL_APRES_IMAGE"], "00000000" if phase == 4 else "NON_OBSERVE")
            self.assertEqual(result["RM_PFIFO_USERD_SUSPENSION"], "NON_TENTEE")
            self.assertEqual(result["RM_PFIFO_PREEMPTION_AUTORISEE"], "NON")
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(partial + group, stage=49, rc=-116))
            for j in (2, 3):
                if (j, phase) in ((2, 2), (3, 4)):
                    continue
                bad = group[:j] + [restore_note(0x6d1 + j, token ^ 2)] + group[j+1:]
                self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + bad, stage=49, rc=-116))

    def test_retirement_refusal_distinguishes_a_drained_measurement_from_verified_readback(self):
        token = 0x513da229
        prefix = fifo_observations(count=1, elapsed=100) + engine_observations()
        prefix += userd_observations(1, 1, 10, 5, 15, 75, 1, 1, 1, 0)
        prefix += bar1_observations() + l2_observations() + userd_views()
        lag = (1, 1, 0, 0x402030)
        views = (lag, END_WORDS, lag)
        for phase in (1, 2, 3):
            group = retirement_observations(token, retired=phase, views=views if phase == 2 else (END_WORDS,) * 3)
            if phase == 3:
                group[6] = restore_note(0x6d7, token ^ 2)
            result = self.fifo_refusal(prefix + group, stage=50, rc=-116)
            self.assertEqual(result["RM_PFIFO_PREEMPTION_AUTORISEE"], "OUI")
            self.assertNotIn("RM_PFIFO_GP_GET_LU", result)
            self.assertEqual(result["RM_PFIFO_IMAGE_APRES_DRAINAGE"], "NON_CONFIRMEE")
            self.assertEqual(result.get("RM_PFIFO_USERD_RETIRE_ECARTS"), (None, "4", "0")[phase-1])
            self.assertEqual(result["RM_PFIFO_SIGNAL_RELU_APRES_DRAINAGE"],
                             f"{token ^ 2:08x}" if phase == 3 else "NON_OBSERVE")
            for stage in (34, 35, 51):
                self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + group, stage=stage, rc=-116))
        for stage, required in ((34, 0), (50, 1), (51, 4), (35, 4), (42, 4)):
            for phase in (0, 1, 4):
                group = retirement_observations(token, retired=phase)
                result = self.fifo_refusal(prefix + group, stage=stage, rc=-116)
                self.assertEqual("RM_PFIFO_RC" in result, phase == required)
        for i in range(19):
            group = retirement_observations(token)
            group[i] = restore_note(0x6d1 + i, int(group[i].split()[-1], 16) ^ 1)
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + group, stage=51, rc=-116))
        stale = retirement_observations(token, retired=3, views=views)
        self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + stale, stage=50, rc=-116))
        for key, old, bad in ((0x69c, 0x40007121, 0x400071e1), (0x6d8, 1, 2),
                              (0x6dd, 1, 0), (0x6e3, 0x402030, 0xffffffff)):
            lines = prefix + retirement_observations(token, retired=2, views=views)
            lines[lines.index(restore_note(key, old))] = restore_note(key, bad)
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(lines, stage=50, rc=-116))

    def test_retirement_keeps_a_failed_post_drain_signal_distinct_from_the_expected_token(self):
        token = 0x513da229
        prefix = [restore_note(0x660 + i, value) for i, value in enumerate((1, 1, token ^ 2, token))]
        prefix += fifo_observations(count=1, elapsed=100) + engine_observations()
        prefix += userd_observations(1, 1, 10, 5, 15, 75, 1, 1, 1, 0)
        prefix += bar1_observations() + l2_observations() + userd_views()
        group = retirement_observations(token, retired=3)
        group[6] = restore_note(0x6d7, token ^ 2)
        result = self.fifo_refusal(prefix + group, stage=50, rc=-116)
        self.assertEqual(result["RM_PFIFO_SIGNAL_LU"], result["RM_PFIFO_SIGNAL_RELU_APRES_DRAINAGE"])
        self.assertNotEqual(result["RM_PFIFO_SIGNAL_LU"], result["RM_PFIFO_JETON_ATTENDU"])
        self.assertEqual(result["RM_PFIFO_RELECTURE_APRES_DRAINAGE"], "COMPTEURS_ET_SIGNAL_LUS")
        self.assertEqual(result["RM_PFIFO_IMAGE_APRES_DRAINAGE"], "NON_CONFIRMEE")

    def test_userd_views_required_in_order_and_at_exact_packet_end(self):
        lines = self.execute_log()
        start = lines.index(restore_note(0x6b6, 0))
        end = start + 27
        result, ok = self.pfifo_verdict(lines, execute=True)
        self.assertTrue(ok)
        self.assertEqual(result["RM_PFIFO_USERD_SUSPENSION"], "TERMINEE")
        for phase in ("ACTIF", "SUSPENDU"):
            for aperture in ("PRAMIN_AVANT", "BAR1", "PRAMIN_APRES"):
                self.assertEqual(result[f"RM_PFIFO_USERD_{phase}_{aperture}"],
                                 "00000001 00000001 00402030 00402030")
            for key in ("ECARTS", "TRANSITIONS"):
                self.assertEqual(result[f"RM_PFIFO_USERD_{phase}_{key}"], "0")
        # A phase-33 success record cannot stand in for the new evidence.
        self.assertFalse(self.pfifo_verdict(lines[:start] + lines[end:], execute=True)[1])
        for i in range(start, end):
            key = 0x6b6 + i - start
            row = lines[i]
            value = int(row.split()[-1], 16)
            for replacement in ([], [row + "0"], [row, row], [restore_note(key, value ^ 1)],
                                [row, sample(0x123, 0)]):
                with self.subTest(key=hex(key), replacement=replacement):
                    self.assertFalse(self.pfifo_verdict(lines[:i] + replacement + lines[i+1:], execute=True)[1])
            self.assertFalse(self.pfifo_verdict(lines[:i] + [lines[i+1], row] + lines[i+2:], execute=True)[1])
        # Equal pairs on both paths at an earlier address are insufficient.
        earlier = ((1, 1, 0x40202c, 0x40202c),) * 3
        i = lines.index(restore_note(0x6ab, 0x402030))
        stale = bar1_observations(0x40202c, 0x40202c) + l2_observations()
        stale += userd_views(active=earlier, suspended=earlier)
        self.assertFalse(self.pfifo_verdict(lines[:i] + stale + lines[end:], execute=True)[1])

    def test_userd_masks_cover_distinct_active_comparisons(self):
        for count, gaps, transitions, expected in (
                (1, 4, 0, False), (2, 4, 8, True), (2, 4, 4, False),
                (4, 4, 4, True), (4, 2, 0, False), (4, 0, 0x10, False)):
            lines = self.execute_log(count=count)
            i = lines.index(restore_note(0x6b6, 0))
            lines[i:i+27] = userd_views(gaps=gaps, transitions=transitions)
            with self.subTest(count=count, gaps=gaps, transitions=transitions):
                result, ok = self.pfifo_verdict(lines, execute=True)
                self.assertEqual(ok, expected)
                if ok:
                    self.assertEqual(result["RM_PFIFO_USERD_ECARTS_CUMULES"], f"{gaps:x}")
                    self.assertEqual(result["RM_PFIFO_USERD_TRANSITIONS_CUMULEES"], f"{transitions:x}")
                    self.assertEqual(result["RM_PFIFO_USERD_ACTIF_ECARTS"], "0")
                    self.assertEqual(result["RM_PFIFO_USERD_ACTIF_TRANSITIONS"], "0")

    def test_userd_timeout_never_promotes_a_post_suspension_read(self):
        # The older timeout measured only GP_GET through both apertures.
        # All additional ordinary pointer and suspension views are synthetic.
        token = 0x4b31fdad
        prefix = [restore_note(0x660 + i, value) for i, value in enumerate((0, 1, token, token))]
        prefix += fifo_observations(count=949, elapsed=50_025_246) + engine_observations()[:8]
        prefix += userd_observations(10, 512, 59915, -1, 102002, 27_482_079, 0, 1, 0, 0)
        prefix += bar1_observations(0x402030, 0x402030, 10, 113512, -1, 0, 0x200, 0x200)
        prefix += l2_observations(2, 7, 8)
        old = self.fifo_refusal(prefix)
        self.assertEqual(old["RM_PFIFO_L2_ETAPE"], "TERMINEE")
        self.assertNotIn("RM_PFIFO_USERD_SUSPENSION", old)
        lag = (0, 1, 0x402030, 0x402030)
        active = (lag, END_WORDS, lag)
        for state, label in enumerate(("NON_TENTEE", "TERMINEE", "LECTURE_REFUSEE")):
            result = self.fifo_refusal(prefix + userd_views(gaps=1, active=active, state=state))
            self.assertEqual(result["RM_PFIFO_USERD_SUSPENSION"], label)
            self.assertEqual(result["RM_PFIFO_USERD_ACTIF_ECARTS"], "1")
            self.assertEqual(result["RM_PFIFO_USERD_ACTIF_TRANSITIONS"], "0")
            self.assertEqual(result["RM_PFIFO_PREMIER_GET_PRAMIN_NS"], "NON_OBSERVE")
            self.assertEqual(result["RM_PFIFO_USERD_DIVERGENCE"], "PERSISTANTE_AUX_SONDAGES")
            self.assertEqual(result["RM_PFIFO_RC"], -110)
            self.assertEqual(result["RM_QUARANTAINE"], "OUI")
            self.assertEqual(result["RM_RESTITUTION"], "NON_CONFIRMEE")
            if state == 1:
                self.assertEqual(result["RM_PFIFO_USERD_SUSPENDU_ECARTS"], "0")
            else:
                self.assertFalse(any(k.startswith("RM_PFIFO_USERD_SUSPENDU_") for k in result))
        group = userd_views(gaps=1, active=active)
        for i, row in enumerate(group):
            for replacement in ([], [row, row]):
                invalid = prefix + group[:i] + replacement + group[i+1:]
                self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(invalid))
        for key, bad in ((0x6b6, 0), (0x6b7, 1), (0x6b8, 1), (0x6b9, 0), (0x6be, 0),
                         (0x6c4, 0), (0x6c4, 2), (0x6c4, 3), (0x6c5, 2), (0x6ca, 0), (0x6d0, -1)):
            i = key - 0x6b6
            invalid = prefix + group[:i] + [restore_note(key, bad)] + group[i+1:]
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(invalid))
        for stage, rc in ((48, -5), (49, -116), (55, -5)):
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + group, stage=stage, rc=rc))

    def test_userd_compare_pending_bar1_and_separate_stable_from_changing_words(self):
        prefix = fifo_observations(count=1, elapsed=50_000_000) + engine_observations()[:8]
        prefix += userd_observations(1, 1, 10, -1, -1, 100, 0, 0, 0, 0)
        prefix += bar1_observations(-1, -1) + l2_observations()
        # While GP_GET is pending, the original predicate skips ordinary
        # pointers. The diagnostic can observe them without granting success.
        # A 0xbad prefix on a USERD word is not a PRI read failure.
        active = ((0, 1, 0, 0), (0, 1, 0xbad00000, 4), (0, 1, 0, 4))
        suspended = ((0, 1, 0, 0), END_WORDS, (1, 1, 0x402030, 0))
        group = userd_views(gaps=4, transitions=8, active=active, suspended=suspended)
        result = self.fifo_refusal(prefix + group)
        self.assertEqual(result["RM_PFIFO_BAR1_GET"], "NON_OBSERVE")
        self.assertEqual(result["RM_PFIFO_USERD_ACTIF_BAR1"], "00000000 00000001 bad00000 00000004")
        self.assertEqual(result["RM_PFIFO_USERD_ACTIF_ECARTS"], "4")
        self.assertEqual(result["RM_PFIFO_USERD_ACTIF_TRANSITIONS"], "8")
        self.assertEqual(result["RM_PFIFO_USERD_SUSPENDU_ECARTS"], "8")
        self.assertEqual(result["RM_PFIFO_USERD_SUSPENDU_TRANSITIONS"], "5")
        for masks in ((0, 8), (4, 0), (8, 4), (0xc, 8), (4, 0xc)):
            wrong = userd_views(gaps=masks[0], transitions=masks[1], active=active)
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + wrong))

    def test_userd_suspension_veto_retains_the_original_in_budget_comparison(self):
        prefix = fifo_observations(count=1, elapsed=100) + engine_observations()[:8]
        prefix += userd_observations(1, 1, 10, 5, 15, 75, 1, 1, 1, 0)
        prefix += bar1_observations() + l2_observations()
        lag = (1, 1, 0, 0x402030)
        for group in (userd_views(state=2), userd_views(suspended=(lag, END_WORDS, lag))):
            result = self.fifo_refusal(prefix + group, stage=49, rc=-116)
            self.assertEqual(result["RM_PFIFO_ETAPE"], "EXEC_SUSPENSION")
            self.assertEqual(result["RM_PFIFO_USERD_ACTIF_ECARTS"], "0")
            self.assertEqual(result["RM_PFIFO_USERD_DERNIERE_COMPARAISON_NS"], 75)
            self.assertEqual(result["RM_QUARANTAINE"], "OUI")
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + group, stage=24, rc=-116))
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(prefix + group))

    def test_userd_converged_gp_get_after_l2_with_split_ordinary_pointer_stays_quarantined(self):
        token = 0x4b31fdad
        prefix = [restore_note(0x660 + i, value) for i, value in enumerate((1, 1, token, token))]
        prefix += fifo_observations()[:14] + engine_observations()[:6]
        prefix += userd_observations(3, 3, 59915, 320000, 102002, 410000, 1, 1, 1, 0)
        prefix += bar1_observations(0x402030, 0x402030, 2, 113512, 410000, 0, 0x200, 0x200)
        prefix += l2_observations(2, 7, 8)
        lag = (1, 1, 0, 0x402030)
        views = userd_views(gaps=5, active=(lag, END_WORDS, lag), state=0)
        result = self.fifo_refusal(prefix + views, rc=-116)
        self.assertEqual(result["RM_PFIFO_L2_ETAPE"], "TERMINEE")
        self.assertEqual(result["RM_PFIFO_USERD_DIVERGENCE"], "TRANSITOIRE")
        self.assertEqual(result["RM_PFIFO_USERD_CONVERGENCE_NS"], 410000)
        self.assertEqual(result["RM_PFIFO_USERD_ACTIF_ECARTS"], "4")
        self.assertEqual(result["RM_PFIFO_USERD_ECARTS_CUMULES"], "5")
        self.assertEqual(result["RM_PFIFO_USERD_SUSPENSION"], "NON_TENTEE")
        self.assertEqual(result["RM_QUARANTAINE"], "OUI")

    def test_userd_timeout_distinguishes_an_undated_legacy_signal_from_missing_get(self):
        token = 0x513da229
        progress = [restore_note(0x660 + i, value) for i, value in enumerate((0, 1, token, token))]
        notes = progress + fifo_observations(count=963, elapsed=50007062) + engine_observations()[:8]
        older = self.fifo_refusal(notes)
        self.assertEqual(older["RM_PFIFO_SIGNAL_LU"], older["RM_PFIFO_JETON"])
        self.assertNotIn("RM_PFIFO_PREMIER_SIGNAL_NS", older)
        sampled = userd_observations(11, 512, 12000, -1, -1, 24000000, 0, 0, 0, 0)
        result = self.fifo_refusal(notes + sampled)
        self.assertEqual(result["RM_PFIFO_PREMIER_SIGNAL_NS"], 12000)
        self.assertEqual(result["RM_PFIFO_PREMIER_GET_PRAMIN_NS"], "NON_OBSERVE")
        self.assertEqual(result["RM_PFIFO_PREMIER_GET_BAR1_NS"], "NON_OBSERVE")
        self.assertEqual(result["RM_PFIFO_USERD_DERNIER_TOUR"], 512)
        self.assertEqual(result["RM_PFIFO_ECHANTILLONS"], 963)
        self.assertEqual(result["RM_QUARANTAINE"], "OUI")
        for i, row in enumerate(sampled):
            with self.subTest(i=i):
                for replacement in ([], [row, row], [row + "0"]):
                    malformed = sampled[:i] + replacement + sampled[i+1:]
                    self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(notes + malformed))
                if i:
                    swapped = sampled[:i-1] + [row, sampled[i-1]] + sampled[i+1:]
                    self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(notes + swapped))
        for index, wrong in ((0, 9), (0, 13), (1, 964), (5, -1), (6, 2), (7, 2), (8, 2), (9, 12)):
            malformed = sampled[:index] + [restore_note(0x6a1 + index, wrong)] + sampled[index+1:]
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(notes + malformed))

    def test_userd_failure_preserves_disagreement_and_partial_engine_observations(self):
        group = userd_observations(1, 1, -1, -1, 0, 25, 0, 1, 0, 0)
        for size, n in ((14, 6), (33, 6), (33, 8)):
            notes = fifo_observations()[:size] + engine_observations()[:n]
            result = self.fifo_refusal(notes + group, rc=-116)
            self.assertEqual(result["RM_PFIFO_USERD_GET_PRAMIN_AVANT"], 0)
            self.assertEqual(result["RM_PFIFO_USERD_GET_BAR1"], 1)
            self.assertEqual(result["RM_PFIFO_USERD_GET_PRAMIN_APRES"], 0)
            self.assertEqual(result["RM_PFIFO_PREMIER_GET_BAR1_NS"], 0)
            self.assertEqual(result["RM_PFIFO_PREMIER_SIGNAL_NS"], "NON_OBSERVE")
            self.assertEqual(result["RM_RESTITUTION"], "NON_CONFIRMEE")
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(notes + group, execute=False))
        for size, n in ((9, 6), (14, 4), (33, 0)):
            notes = fifo_observations()[:size] + engine_observations()[:n]
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(notes + group, rc=-116))

    def test_fifo_inherited_configuration_refusal_precedes_gp_put(self):
        config = [0xb000000c, 0, 0x7f, 0x10000200]
        for index, value in enumerate((0xb400000c, 1, 0x7e, 0)):
            changed = config.copy()
            changed[index] = value
            notes = fifo_observations(changed)
            result = self.fifo_refusal(notes[:4], stage=52, rc=-116)
            self.assertEqual(result["RM_PFIFO_ETAPE"], "EXEC_CONFIG_FIFO")
            self.assertEqual(result["RM_PFIFO_BIF_LU"], "NON_MESURE")
            self.assertEqual(result["RM_QUARANTAINE"], "OUI")
            self.assertNotIn("RM_PFIFO_GP_PUT_LU", result)
            for stage, rc, size in ((52, -5, 4), (52, -116, 9), (48, -110, 4)):
                self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(notes[:size], stage=stage, rc=rc))
        self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(fifo_observations()[:4], stage=52, rc=-116))
        missing = self.fifo_refusal([], stage=52, rc=-5)
        self.assertEqual(missing["RM_PFIFO_ETAPE"], "EXEC_CONFIG_FIFO")
        self.assertNotIn("RM_PFIFO_BAR1_BAS", missing)

    def test_fifo_timeout_replays_R32XKXM6_and_rejects_split_snapshots(self):
        samples = [restore_note(0x660 + i, value) for i, value in enumerate((0, 1, 0, 0x7b101f59))]
        observations = fifo_observations(elapsed=0xffffffff)
        observations[-1] = restore_note(0x690, 0xc0)
        for n in range(34):
            result = self.fifo_refusal(samples + observations[:n])
            if n not in (0, 9, 14, 33):
                self.assertNotIn("RM_PFIFO_RC", result)
                self.assertNotIn("RM_PFIFO_BAR1_BAS", result)
                continue
            self.assertEqual(result["RM_PFIFO_ETAPE"], "EXEC_ATTENTE")
            self.assertEqual(result["RM_PFIFO_GP_GET_LU"], 0)
            self.assertEqual(result["RM_PFIFO_GP_PUT_LU"], 1)
            self.assertEqual(result["RM_PFIFO_SIGNAL_LU"], "00000000")
            self.assertEqual(result["RM_PFIFO_JETON"], "7b101f59")
            self.assertEqual(result["RM_QUARANTAINE"], "OUI")
            self.assertEqual(result["RM_RESTITUTION"], "NON_CONFIRMEE")
            for size, name in ((4, "BAR1_BAS"), (9, "CCSR_AVANT"), (14, "CCSR_ACTIF"),
                               (33, "CCSR_APRES"), (33, "DUREE_NS"), (33, "PBDMA0_BASE_AVANT"),
                               (33, "PBDMA1_INTR1_APRES")):
                self.assertEqual("RM_PFIFO_" + name in result, n >= size)
        self.assertEqual(result["RM_PFIFO_DUREE_NS"], 0xffffffff)
        self.assertEqual(result["RM_PFIFO_PBDMA1_INTR1_APRES"], "000000c0")
        for notes in (observations[1:], observations[::-1], observations * 2,
                      fifo_observations(count=0), fifo_observations(count=50001),
                      observations[:-1] + [restore_note(0x690, 0xffffffff)],
                      observations + [restore_note(0x690, 0xc0)],
                      observations[:5] + [restore_note(0x675, 0xbad12345)] + observations[6:]):
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(samples + notes))
        self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(observations, stage=25, execute=False))

    def test_fifo_refused_observations_match_the_reached_operation(self):
        notes = fifo_observations()
        for stage, sizes in ((6, ()), (7, (4,)), (23, (4,)), (24, (33,)), (42, (33,)),
                             (44, (4,)), (45, (4,)), (46, (4, 9)), (47, (9,)),
                             (48, (9, 14, 33)), (49, (9, 14, 33)), (50, (33,)), (51, (33,))):
            for n in (4, 9, 14, 19, 21, 33):
                with self.subTest(stage=stage, size=n):
                    result = self.fifo_refusal(notes[:n], stage=stage, rc=-5)
                    self.assertEqual("RM_PFIFO_RC" in result, n in sizes)
                    self.assertEqual("RM_PFIFO_BAR1_BAS" in result, n in sizes)
        notes[13] = restore_note(0x67d, 3)
        result = self.fifo_refusal(notes[:14], stage=48, rc=-116)
        self.assertEqual(result["RM_PFIFO_LISTE_ACTIF"], "00000003")
        self.assertNotIn("RM_PFIFO_LISTE_APRES", result)

    def test_pbdma_refusal_keeps_raw_interrupts_and_initial_mask_intersection_distinct(self):
        samples = [restore_note(0x660 + i, value) for i, value in enumerate((0, 1, 0, 0x5e814755))]
        fifo = fifo_observations(count=1050, elapsed=50043049)
        fifo[0x68c - 0x670] = restore_note(0x68c, 0x01000000)
        # Older timeout archives had no mask or shared-engine evidence.
        old = self.fifo_refusal(samples + fifo)
        self.assertEqual(old["RM_PFIFO_PBDMA0_INTR0_APRES"], "01000000")
        self.assertNotIn("RM_PFIFO_PBDMA0_INTR_EN0_AVANT", old)
        self.assertNotIn("RM_PFIFO_PBDMA0_INTR0_ACTIVEES", old)
        engines = engine_observations()[:8]
        engines[4:6] = [restore_note(0x695, 0x01000008), restore_note(0x696, 0x01000000)]
        engines[6] = restore_note(0x697, 0)
        result = self.fifo_refusal(samples + fifo + engines, stage=55, rc=-5)
        self.assertEqual(result["RM_PFIFO_ETAPE"], "INTERRUPTION_PBDMA")
        self.assertEqual(result["RM_PFIFO_GP_GET_LU"], 0)
        self.assertEqual(result["RM_PFIFO_GP_PUT_LU"], 1)
        self.assertEqual(result["RM_PFIFO_SIGNAL_LU"], "00000000")
        self.assertEqual(result["RM_PFIFO_PBDMA0_INTR_EN0_APRES"], "00000000")
        self.assertEqual(result["RM_PFIFO_PBDMA0_INTR0_ACTIF"], "01000008")
        self.assertEqual(result["RM_PFIFO_PBDMA0_INTR0_ACTIVEES"], "01000000")
        self.assertEqual(result["RM_PFIFO_PBDMA1_INTR0_ACTIF"], "01000000")
        self.assertEqual(result["RM_PFIFO_PBDMA1_INTR0_ACTIVEES"], "00000000")
        self.assertEqual(result["RM_QUARANTAINE"], "OUI")
        self.assertNotIn("RM_PFIFO_PMC_ARRET", result)

    def test_engine_refusals_only_decode_ordered_prefixes_and_whole_lane_pairs(self):
        fifo, engines = fifo_observations(), engine_observations()
        samples = [restore_note(0x660 + i, v) for i, v in enumerate((0, 0, 0, 0x5e814755))]
        for stage, name, size, n in (
                (53, "CONTROLE_MOTEURS", 4, 0), (53, "CONTROLE_MOTEURS", 4, 1),
                (54, "ACTIVATION_MOTEURS", 4, 1), (54, "ACTIVATION_MOTEURS", 4, 2),
                (55, "INTERRUPTION_PBDMA", 9, 2), (55, "INTERRUPTION_PBDMA", 9, 4),
                (55, "INTERRUPTION_PBDMA", 9, 6), (55, "INTERRUPTION_PBDMA", 9, 8),
                (55, "INTERRUPTION_PBDMA", 14, 6), (55, "INTERRUPTION_PBDMA", 33, 6),
                (55, "INTERRUPTION_PBDMA", 33, 8), (56, "REPOS_MOTEURS", 33, 8),
                (56, "REPOS_MOTEURS", 33, 10), (57, "ARRET_MOTEURS", 33, 10),
                (58, "VERIFICATION_ARRET", 33, 10), (58, "VERIFICATION_ARRET", 33, 11),
                (58, "VERIFICATION_ARRET", 33, 12),
                (58, "VERIFICATION_ARRET", 33, 14), (58, "VERIFICATION_ARRET", 33, 16)):
            with self.subTest(stage=stage, n=n):
                notes = fifo[:size] + engines[:n]
                result = self.fifo_refusal(notes, stage=stage, rc=-116)
                self.assertEqual(result["RM_PFIFO_ETAPE"], name)
                self.assertEqual(result["RM_QUARANTAINE"], "OUI")
                self.assertEqual(result["RM_RESTITUTION"], "NON_CONFIRMEE")
                self.assertEqual("RM_PFIFO_PMC_AVANT" in result, n >= 1)
                self.assertEqual("RM_PFIFO_PBDMA0_INTR0_ACTIF" in result, n >= 6)
                self.assertEqual("RM_PFIFO_PMC_CONFIRME" in result, n >= 12)
                self.assertEqual("RM_PFIFO_PBDMA1_INTR1_FINAL" in result, n == 16)
                self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(notes, stage=stage, execute=False))
                progress = self.fifo_refusal(samples + notes, stage=stage, rc=-5)
                self.assertEqual("RM_PFIFO_GP_GET_LU" in progress, stage == 55)
                if n:
                    for bad in (notes[:-1] + [notes[-1], notes[-1]], notes[:size] + engines[1:n+1],
                                notes[:-1] + [restore_note(0x690 + n, 0xffffffff)]):
                        self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(bad, stage=stage))
        for stage, size, n in ((53, 9, 1), (53, 4, 2), (54, 4, 3), (55, 4, 4), (55, 14, 5), (55, 33, 7),
                               (56, 33, 9), (57, 14, 10), (57, 33, 11), (58, 33, 13), (58, 33, 15), (59, 33, 16)):
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(fifo[:size] + engines[:n], stage=stage))
        busy = engines[:9] + [restore_note(0x69a, 0x80000000)]
        result = self.fifo_refusal(fifo + busy, stage=56, rc=-16)
        self.assertEqual(result["RM_PFIFO_CE1_RETRAIT"], "80000000")
        self.assertNotIn("RM_PFIFO_PMC_ARRET", result)
        # A late interrupt is still observable in quarantine.
        engines[-1] = restore_note(0x6a0, 0x20)
        result = self.fifo_refusal(fifo + engines, stage=58, rc=-5)
        self.assertEqual(result["RM_PFIFO_PBDMA1_INTR1_FINAL"], "00000020")
        self.assertNotIn("RM_CE", result)

    def test_existing_refusals_with_shared_engine_observations(self):
        fifo, engines = fifo_observations(), engine_observations()
        for stage, size, n in ((17, 4, 2), (23, 4, 2), (46, 4, 2), (46, 9, 2), (46, 9, 4),
                               (47, 9, 4), (48, 9, 4), (48, 14, 4), (48, 14, 6), (48, 33, 8),
                               (49, 33, 6), (24, 33, 8), (32, 33, 8), (32, 33, 16), (33, 33, 16),
                               (42, 33, 16), (50, 33, 16), (51, 33, 16)):
            with self.subTest(stage=stage, size=size, n=n):
                result = self.fifo_refusal(fifo[:size] + engines[:n], stage=stage, rc=-116)
                self.assertEqual(result["RM_PFIFO_PMC_ACTIF"], "400071e1")
                self.assertEqual("RM_PFIFO_PBDMA1_INTR1_FINAL" in result, n == 16)
        for stage, size, n in ((7, 4, 2), (16, 4, 2), (23, 4, 4), (48, 9, 8), (31, 33, 16), (50, 33, 8)):
            self.assertNotIn("RM_PFIFO_RC", self.fifo_refusal(fifo[:size] + engines[:n], stage=stage))
        for stage in (17, 23):
            notes = [restore_note(0x644, 0x200), restore_note(0x645, 0x40007121)]
            result = self.fifo_refusal(notes + fifo[:4] + engines[:2], stage=stage, rc=-116)
            self.assertEqual(result["RM_PFIFO_REGISTRE"], "00000200")
            self.assertEqual(result["RM_PFIFO_VALEUR"], "40007121")
        # Phase 59: shared engine PRI sample telemetry (including bad PRI on rc=-5).
        for stage, n, reg, raw, rc in (
            (54, 1, 0x104418, 0xbadf1000, -5),
            (54, 1, 0x104028, 0xffffffff, -5),
            (57, 10, 0x104498, 0xbadf1000, -5),
            (54, 1, 0x104418, 0x00000001, -116),
            (54, 1, 0x2678, 0x80000000, -16),
        ):
            size = 4 if stage == 54 else 33
            notes = [restore_note(0x644, reg), restore_note(0x645, raw)] + fifo[:size] + engines[:n]
            result = self.fifo_refusal(notes, stage=stage, rc=rc)
            self.assertEqual(result["RM_PFIFO_REGISTRE"], f"{reg:08x}")
            self.assertEqual(result["RM_PFIFO_VALEUR"], f"{raw:08x}")
            self.assertEqual(result["RM_PFIFO_RC"], rc)
            self.assertEqual(result["RM_QUARANTAINE"], "OUI")
        for stage, n, reg, raw, rc in (
            (54, 1, 0x104418, 0x00000000, -5),
            (54, 1, 0x104418, 0xbadf1000, -116),
            (54, 1, 0x106000, 0xbadf1000, -5),
            (54, 1, 0x104418, 0x00000001, -16),
        ):
            notes = [restore_note(0x644, reg), restore_note(0x645, raw)] + fifo[:4] + engines[:n]
            result = self.fifo_refusal(notes, stage=stage, rc=rc)
            self.assertNotIn("RM_PFIFO_ETAPE", result)
        # Phase 60: early CE routing prefix (0x74c..=0x74f) preserved on refusal.
        for prefix, expected in (
            ([(0x74c, 0x7)], {"RM_CE_PCE_MAP_LU": "00000007"}),
            ([(0x74c, 0x7), (0x74d, 0x210), (0x74e, 0)],
             {"RM_CE_PCE_MAP_LU": "00000007", "RM_CE_PCE2LCE_LU": "00000210", "RM_CE_GRCE_LU": "00000000"}),
            ([(0x74c, 0x7), (0x74d, 0x210), (0x74e, 0), (0x74f, 1)],
             {"RM_CE_PCE_MAP_LU": "00000007", "RM_CE_PCE2LCE_LU": "00000210",
              "RM_CE_GRCE_LU": "00000000", "RM_CE_MAPPING_APPLIQUE_LU": 1}),
        ):
            notes = [restore_note(0x644, 0x10402c), restore_note(0x645, 0x320)] + fifo[:4] + engines[:1] + [
                restore_note(k, v) for k, v in prefix
            ]
            result = self.fifo_refusal(notes, stage=54, rc=-116)
            for k, v in expected.items():
                self.assertEqual(result[k], v)
        for bad_prefix in (
            [(0x74d, 0x210)],
            [(0x74c, 0x7), (0x74e, 0)],
            [(0x74c, 0xbadf1000)],
            [(0x74c, 0x7), (0x74d, 0x210), (0x74e, 0), (0x74f, 2)],
        ):
            notes = [restore_note(0x644, 0x10402c), restore_note(0x645, 0x320)] + fifo[:4] + engines[:1] + [
                restore_note(k, v) for k, v in bad_prefix
            ]
            self.assertNotIn("RM_PFIFO_ETAPE", self.fifo_refusal(notes, stage=54, rc=-116))
        # Compare the initial list again after powering the CEs and
        # the empty list again after stopping them.
        log = self.gr_log()
        prefix = log[:log.index(restore_note(5, 0)) + 1]
        for stage, phase, label, obs in ((17, 1, "AVANT_PUBLICATION", fifo[:4] + engines[:2]),
                                         (32, 3, "LISTE_VIDE", fifo + engines)):
            notes = [restore_note(0x640, phase), restore_note(0x641, 0x1fec20), restore_note(0x642, 2),
                     restore_note(0x643, stage), *obs, restore_note(0x63f, -116)]
            result, ok = self.pfifo_verdict([*prefix, *notes, *teardown_failure()[-2:]], execute=True)
            self.assertFalse(ok)
            self.assertEqual(result["RM_PFIFO_PHASE_LISTE"], label)
            self.assertEqual(result["RM_QUARANTAINE"], "OUI")

    def test_execute_profile_cannot_be_substituted_or_mixed(self):
        lines = self.execute_log()
        mode = "gp104-rm-execute"
        for name, value in self.files.items():
            if name != "rm-runtime.json":
                (self.path / name).write_text(value)
        (self.path / "kernel.log").write_text("\n".join(lines))
        self.assertFalse(report.verdict(self.path, mode)[1])
        record = json.dumps(dict(self.data, profile=mode))
        (self.path / "rm-execute.json").write_text(record)
        self.assertEqual(report.verdict(self.path, mode, live=True), self.pfifo_verdict(lines, execute=True))
        self.assertFalse(self.pfifo_verdict(lines)[1])
        self.assertFalse(self.pfifo_verdict(self.pfifo_log(), execute=True)[1])
        self.assertFalse(self.gr_verdict(self.gr_log(), execute=True)[1])
        self.assertFalse(self.verdict(lines, pfifo=True, reserve_compute=True, execute=True)[1])
        self.assertFalse(self.verdict(lines, pfifo=True, hold_gr=True, execute=True)[1])
        self.assertFalse(self.pfifo_verdict(lines, execute=True, test_extension=True)[1])
        self.assertFalse(self.pfifo_verdict(self.pfifo_log(), **{"rm-execute.json": record})[1])
        for old in ("attach", "runtime", "reserve", "extension", "gr", "pfifo"):
            wrong = json.dumps(dict(self.data, profile="gp104-rm-" + old))
            self.assertFalse(self.pfifo_verdict(lines, execute=True, **{f"rm-{old}.json": wrong})[1])
            self.assertFalse(self.pfifo_verdict(lines, execute=True, **{"rm-execute.json": wrong})[1])

    def test_execute_rejects_stale_partial_displaced_or_unretired_proof(self):
        lines = self.execute_log()
        start = lines.index(restore_note(0x650, 0x1fe21a))
        for i in range(start, start + 12):
            key = 0x650 + i - start
            row = lines[i]
            value = int(row.split()[-1], 16)
            with self.subTest(key=hex(key)):
                for replacement in ([], [row + "0"], [row, row], [restore_note(key, value ^ 1)],
                                    [restore_note(key, -1)], [row, sample(0x123, 0)], [sample(0x123, 0), row]):
                    self.assertFalse(self.pfifo_verdict(lines[:i] + replacement + lines[i+1:], execute=True)[1])
                self.assertFalse(self.pfifo_verdict(lines[:i] + [lines[i+1], row] + lines[i+2:], execute=True)[1])
        for token in (0, 2, 0x80000001, 0xffffffff):
            self.assertFalse(self.pfifo_verdict(self.execute_log(token), execute=True)[1])
        # A partial receipt cannot turn into a terminal GR failure diagnostic.
        late = [restore_note(0x643, 43), restore_note(0x63f, -116), *teardown_failure()[-2:]]
        end = lines.index(restore_note(0x624, 0x801fe221))
        for i in range(start, end + 1):
            result, ok = self.pfifo_verdict(lines[:i] + late, execute=True)
            self.assertFalse(ok)
            self.assertEqual(result.get("RM_PFIFO_ETAPE"), "GR_APRES" if i == end else None)
        for i in range(lines.index(restore_note(5, 0)) + 1, len(lines)):
            self.assertFalse(self.pfifo_verdict(lines[:i] + lines[i+1:], execute=True)[1])
        self.assertFalse(self.pfifo_verdict(lines[:-2] + teardown_failure()[-2:], execute=True)[1])

    def test_execute_refusal_samples_are_atomic_and_never_grant_success(self):
        log = self.execute_log()
        prefix = log[:log.index(restore_note(5, 0)) + 1]
        tail = [restore_note(0x63f, -110), *teardown_failure()[-2:]]
        samples = [restore_note(0x660 + i, value) for i, value in enumerate((1, 1, 0, 0x513da229))]
        for stage, name in enumerate(("EXEC_ALLOCATION", "EXEC_PREPARATION", "EXEC_GP_PUT", "EXEC_ACTIVATION",
                                      "EXEC_ATTENTE", "EXEC_SUSPENSION", "EXEC_RELECTURE", "EXEC_EFFACEMENT"), 44):
            step = restore_note(0x643, stage)
            for extra in ([], samples):
                lines = [*prefix, step, *extra, *tail]
                result, ok = self.pfifo_verdict(lines, execute=True)
                self.assertFalse(ok)
                self.assertNotIn("RM_PFIFO_RC", self.pfifo_verdict(lines)[0])
                if extra and not 46 <= stage <= 50:
                    self.assertNotIn("RM_PFIFO_RC", result)
                    continue
                self.assertEqual(result["RM_PFIFO_RC"], -110)
                self.assertEqual(result["RM_PFIFO_ETAPE"], name)
                self.assertEqual(result["RM_QUARANTAINE"], "OUI")
                self.assertEqual(result["RM_RESTITUTION"], "NON_CONFIRMEE")
                if extra:
                    self.assertEqual(result["RM_PFIFO_GP_GET_LU"], 1)
                    self.assertEqual(result["RM_PFIFO_GP_PUT_LU"], 1)
                    self.assertEqual(result["RM_PFIFO_SIGNAL_LU"], "00000000")
                    self.assertEqual(result["RM_PFIFO_JETON"], "513da229")
                else:
                    self.assertNotIn("RM_PFIFO_JETON", result)
        wait = restore_note(0x643, 48)
        invalid = [[], samples, [wait, *samples[::-1]], [wait, *samples, *samples],
                   [wait, *samples, restore_note(0x646, 0x40)], [restore_note(0x643, 52)],
                   [wait, *samples[:-1], restore_note(0x663, 0)],
                   [wait, *samples[:-1], restore_note(0x663, -1)]]
        for i in range(len(samples)):
            invalid.append([wait, *samples[:i], *samples[i+1:]])
            invalid.append([wait, *samples[:i], sample(0x123, 0), *samples[i:]])
        for extra in invalid:
            result, ok = self.pfifo_verdict([*prefix, *extra, *tail], execute=True)
            self.assertFalse(ok)
            self.assertNotIn("RM_PFIFO_RC", result)
            self.assertNotIn("RM_QUARANTAINE", result)

    def test_pfifo_needs_both_current_buffers_even_if_no_events(self):
        for mask, seen in enumerate(("0/2", "1/2", "1/2", "2/2")):
            result, ok = self.pfifo_verdict(self.pfifo_log(mask))
            self.assertTrue(ok)
            self.assertEqual({k: v for k, v in result.items() if k.startswith("RM_PFIFO_")}, {
                "RM_PFIFO_TRANSITIONS": "2/2", "RM_PFIFO_RETRAIT": "PASS", "RM_PFIFO_LISTE": 0,
                "RM_PFIFO_ORDONNANCEMENT": "SUSPENDU", "RM_PFIFO_CANAL": 0, "RM_PFIFO_TSG": 0,
                "RM_PFIFO_RESTITUTION": "MASQUE_DE_SUSPENSION_7/7",
                "RM_PFIFO_BASE_INITIALE": "RESTITUTION_NON_DEMONTREE",
                "RM_PFIFO_LECTURE_DESCRIPTEURS": "NON_DEMONTREE", "RM_PFIFO_EXECUTION": "NON_DEMONTREE",
                "RM_PFIFO_INSTANCE_PHYS": "0x1fe21c000", "RM_PFIFO_RACINE_PHYS": "0x1fe229000",
                "RM_PFIFO_GPFIFO_PHYS": "0x1fe22a000", "RM_PFIFO_GROUPE_PHYS": "0x1fe22c000",
                "RM_PFIFO_BASE_CHARGEE": "0x1fec20", "RM_PFIFO_LONGUEUR_CHARGEE": 2,
                "RM_PFIFO_BASE_VIDE": "0x1fec10", "RM_PFIFO_LONGUEUR_VIDE": 0,
                "RM_PFIFO_MASQUE_EVENEMENTS": hex(mask), "RM_PFIFO_EVENEMENTS": seen})
            self.assertEqual(result["RM_CE"], "DESACTIVE_LISTES_VIDES")
            for key in ("RM_GR_TAMPONS", "RM_GR_RETRAIT", "RM_RUNTIME_ACTIVATION", "RM_RUNTIME_STOP",
                        "RM_CLIENT_CLOSE", "RM_RESERVATION_13MIO", "PCI_DMA_DRAIN"):
                self.assertEqual(result[key], "PASS")
            for key in ("RM_SCRUB_LISTES_RESTITUEES", "LISTES_RESTITUEES"):
                self.assertEqual(result[key], "7/7")

    def test_pfifo_rejects_mixed_modes_and_unconfirmed_stop(self):
        lines = self.pfifo_log()
        mode = "gp104-rm-pfifo"
        for name, value in self.files.items():
            if name != "rm-runtime.json":
                (self.path / name).write_text(value)
        (self.path / "kernel.log").write_text("\n".join(lines))
        self.assertFalse(report.verdict(self.path, mode)[1])
        (self.path / "rm-pfifo.json").write_text(json.dumps(dict(self.data, profile=mode)))
        self.assertEqual(report.verdict(self.path, mode, live=True), self.pfifo_verdict(lines))
        self.assertFalse(self.gr_verdict(lines)[1])
        self.assertFalse(self.verdict(lines, pfifo=True, reserve_compute=True)[1])
        self.assertFalse(self.verdict(lines, pfifo=True, hold_gr=True)[1])
        self.assertFalse(self.pfifo_verdict(lines, test_extension=True)[1])
        for old in ("attach", "runtime", "reserve", "extension", "gr"):
            wrong = json.dumps(dict(self.data, profile="gp104-rm-" + old))
            self.assertFalse(self.pfifo_verdict(lines, **{f"rm-{old}.json": wrong})[1])
            self.assertFalse(self.pfifo_verdict(lines, **{"rm-pfifo.json": wrong})[1])
        for other in (self.gr_log(), self.extension_log(), lines[:-2] + teardown_failure()[-2:]):
            self.assertFalse(self.pfifo_verdict(other)[1])

    def test_pfifo_rejects_partial_out_of_order_or_stale_observations(self):
        lines = self.pfifo_log()
        start = lines.index(restore_note(5, 0)) + 1
        for i in range(start, start + 15):
            key = 0x630 + i - start
            row = lines[i]
            value = int(row.split()[-1], 16)
            changed = 4 if key == 0x63e else value ^ 1
            with self.subTest(key=hex(key)):
                for replacement in ([], [row + "0"], [row, row], [restore_note(key, changed)],
                                    [restore_note(key, -1)], [row, sample(0x123, 0)], [sample(0x123, 0), row]):
                    self.assertFalse(self.pfifo_verdict(lines[:i] + replacement + lines[i+1:])[1])
                self.assertFalse(self.pfifo_verdict(lines[:i] + [lines[i+1], row] + lines[i+2:])[1])
        for k, value in ((0x636, 0x1fec10), (0x637, 0), (0x638, 0x1fec20), (0x639, 2)):
            i = start + k - 0x630
            self.assertFalse(self.pfifo_verdict(lines[:i] + [restore_note(k, value)] + lines[i+1:])[1])

    def test_pfifo_refusals_never_convert_to_gr_success(self):
        lines = self.gr_log()
        i = lines.index(restore_note(5, 0)) + 1
        for value in (0, 1, -5, -110, -116, -4096):
            result, ok = self.pfifo_verdict(lines[:i] + [restore_note(0x63f, value)] + lines[i:])
            self.assertFalse(ok)
            self.assertEqual(result.get("RM_PFIFO_RC"), value if -4095 <= value < 0 else None)

    def test_pfifo_reports_raw_diagnostics_only_for_a_complete_refusal(self):
        lines = self.gr_log()
        i = lines.index(restore_note(5, 0)) + 1
        tail = teardown_failure()[-2:]
        sample = [restore_note(0x641, 0x001fec20), restore_note(0x642, 0x00100002), restore_note(0x63f, -116)]
        for phase, name in enumerate(("AVANT_PUBLICATION", "LISTE_CHARGEE", "LISTE_VIDE", "APRES_DRAINAGE"), 1):
            notes = [restore_note(0x640, phase), *sample]
            result, ok = self.pfifo_verdict(lines[:i] + notes + tail)
            self.assertFalse(ok)
            self.assertEqual(result["RM_PFIFO_ETAPE"], name)
            self.assertEqual(result["RM_PFIFO_BASE_LUE"], "001fec20")
            self.assertEqual(result["RM_PFIFO_ETAT_LU"], "00100002")
            self.assertEqual(result["RM_PFIFO_RC"], -116)
        for malformed in (notes[:-1], notes[1:], notes + notes, notes[::-1], [restore_note(0x640, 0), *sample],
                          [restore_note(0x640, 5), *sample], [*notes[:2], *notes[3:]],
                          [*notes[:-1], restore_note(0x63f, -110)],
                          [notes[0], restore_note(0x641, 0xffffffff), *notes[2:]],
                          [*notes[:2], restore_note(0x642, 0xbad00001), notes[-1]],
                          [restore_note(0x640, 2), notes[1], restore_note(0x642, 2), notes[-1]],
                          [notes[0], restore_note(0x641, 0x1fec10), restore_note(0x642, 0), notes[-1]]):
            result, ok = self.pfifo_verdict(lines[:i] + malformed + tail)
            self.assertFalse(ok)
            self.assertNotIn("RM_PFIFO_RC", result)
            self.assertNotIn("RM_PFIFO_ETAPE", result)
        passed = self.pfifo_log()
        self.assertFalse(self.pfifo_verdict(passed[:i] + notes + passed[i:])[1])
        self.assertFalse(self.pfifo_verdict(passed[:i] + notes[:-1] + passed[i:])[1])
        late = passed.index(restore_note(0x624, 0x801fe221))
        result, ok = self.pfifo_verdict(passed[:late] + [restore_note(0x63f, -116)] + tail)
        self.assertFalse(ok)
        self.assertEqual(result["RM_PFIFO_RC"], -116)

    def test_historical_7gHGCfN4_failed_at_close_before_deactivation(self):
        lines = self.gr_log()
        prefix = lines[:lines.index(restore_note(5, 0)) + 1]
        tail = teardown_failure()[-2:]
        failed = restore_note(0x63f, -116)
        result, ok = self.pfifo_verdict([*prefix, failed, *tail], **{"rm-pfifo.json": ""})
        self.assertFalse(ok)
        for key, value in {
            "RM_ETAPE": "FERMETURE_PFIFO", "RM_PUBLICATION": "CONFIRMEE", "RM_GR_CUR_CTX_AVANT": "801fe221",
            "RM_GR_PMC_AVANT": "40007121", "RM_PFIFO_RC": -116, "RM_KERNEL_RC": "-116",
            "RM_RUNTIME_STOP": "ECHEC", "RM_QUARANTAINE": "OUI", "RM_RESTITUTION": "NON_CONFIRMEE",
            "RM_CLIENT_CLOSE": "NON_CONFIRME", "RUNLIST_OWNERSHIP": "NON_ETABLIE",
            "VRAM_OWNERSHIP": "NON_ETABLIE", "RM_SCRUB_LISTES_RESTITUEES": "7/7",
        }.items():
            self.assertEqual(result[key], value)
        self.assertNotIn("PASS", result.values())
        for field in ("RM_PFIFO_ETAPE", "RM_DESACTIVATION", "RM_GR_CUR_CTX_APRES", "RM_CE"):
            self.assertNotIn(field, result)
        for i in range(len(prefix) - 6, len(prefix)):
            bad = prefix.copy()
            bad[i] = bad[i][:-8] + "00000001"
            result, ok = self.pfifo_verdict([*bad, failed, *tail])
            self.assertFalse(ok)
            self.assertNotIn("RM_PUBLICATION", result)
            self.assertNotIn("RM_QUARANTAINE", result)

    def test_pfifo_needs_a_matching_worker_and_join_to_report_quarantine(self):
        lines = self.gr_log()
        prefix = lines[:lines.index(restore_note(5, 0)) + 1]
        worker, stop = teardown_failure()[-2:]
        # gr_boundary forces ESTALE at teardown even for a different internal errno.
        failed = restore_note(0x63f, -5)
        result, ok = self.pfifo_verdict([*prefix, failed, worker, stop])
        self.assertFalse(ok)
        self.assertEqual(result["RM_PFIFO_RC"], -5)
        self.assertEqual(result["RM_KERNEL_RC"], "-116")
        self.assertEqual(result["RM_QUARANTAINE"], "OUI")
        for tail in ([], [worker], [stop], [stop, worker], [worker, stop, stop], [worker, worker, stop],
                     [worker, stop.replace("=0", "=1")], [worker.replace("01:00", "02:00"), stop],
                     [worker, stop.replace("-116", "-5")], teardown_failure(-5)[-2:],
                     [restore_note(6, 0), worker, stop], [worker, restore_note(7, 0), stop]):
            result, ok = self.pfifo_verdict([*prefix, failed, *tail])
            self.assertFalse(ok)
            self.assertEqual(result["RM_PFIFO_RC"], -5)
            self.assertNotEqual(result.get("RM_ETAPE"), "FERMETURE_PFIFO")
            for key in ("RM_PUBLICATION", "RM_KERNEL_RC", "RM_QUARANTAINE", "RM_RUNTIME_STOP"):
                self.assertNotIn(key, result)

    def test_pfifo_distinguishes_stage_sample_status_and_late_error(self):
        lines = self.pfifo_log()
        early = lines[:lines.index(restore_note(5, 0)) + 1]
        late = lines[:lines.index(restore_note(0x624, 0x801fe221))]
        tail = [restore_note(0x63f, -116), *teardown_failure()[-2:]]
        for stage, name, extra, detail in (
                (3, "SAUVEGARDE_GR", [], {}),
                (7, "REPOS_INITIAL", [restore_note(0x644, 0x2630), restore_note(0x645, 0x7e)],
                 {"RM_PFIFO_REGISTRE": "00002630", "RM_PFIFO_VALEUR": "0000007e"}),
                (12, "CANAL", [restore_note(0x646, 0x40)], {"RM_PFIFO_STATUT_RM": "00000040"}),
                (18, "LIAISON_CCSR", [restore_note(0x644, 0x800004), restore_note(0x645, 1 << 24)],
                 {"RM_PFIFO_REGISTRE": "00800004", "RM_PFIFO_VALEUR": "01000000"}),
                (22, "EVENEMENT_CHARGEMENT", [restore_note(0x644, 0x2100), restore_note(0x645, 4)],
                 {"RM_PFIFO_REGISTRE": "00002100", "RM_PFIFO_VALEUR": "00000004"}),
                (25, "CCSR_APRES_PREEMPTION", [restore_note(0x644, 0x800004), restore_note(0x645, 0x11000000)],
                 {"RM_PFIFO_REGISTRE": "00800004", "RM_PFIFO_VALEUR": "11000000"}),
                (43, "GR_APRES", [], {})):
            prefix = late if stage == 43 else early
            result, ok = self.pfifo_verdict([*prefix, restore_note(0x643, stage), *extra, *tail])
            self.assertFalse(ok)
            self.assertEqual(result["RM_QUARANTAINE"], "OUI")
            self.assertEqual(result["RM_PFIFO_ETAPE"], name)
            for key, value in detail.items():
                self.assertEqual(result[key], value)
        unbind = [restore_note(0x643, 31), restore_note(0x644, 0x2100), restore_note(0x645, 2)]
        result, ok = self.pfifo_verdict([*early, *unbind, restore_note(0x63f, -5), *tail[1:]])
        self.assertFalse(ok)
        self.assertEqual(result["RM_PFIFO_ETAPE"], "DELIAISON_CCSR")
        self.assertEqual(result["RM_PFIFO_RC"], -5)
        self.assertEqual(result["RM_KERNEL_RC"], "-116")
        mismatch = [restore_note(0x640, 2), restore_note(0x641, 0x1fec10), restore_note(0x642, 0)]
        result, ok = self.pfifo_verdict([*early, *mismatch, restore_note(0x643, 21), *tail])
        self.assertFalse(ok)
        self.assertEqual(result["RM_PFIFO_PHASE_LISTE"], "LISTE_CHARGEE")
        self.assertEqual(result["RM_PFIFO_ETAPE"], "SOUMISSION_CHARGEMENT")
        self.assertEqual(result["RM_PFIFO_BASE_LUE"], "001fec10")
        self.assertEqual(result["RM_PFIFO_ETAT_LU"], "00000000")

    def test_pfifo_vacancy_does_not_confuse_bound_status_with_withdrawal(self):
        lines = self.pfifo_log()
        early = lines[:lines.index(restore_note(5, 0)) + 1]

        def decode(stage, reg, raw, rc):
            notes = [restore_note(0x643, stage), restore_note(0x644, reg),
                     restore_note(0x645, raw), restore_note(0x63f, rc)]
            result, ok = self.pfifo_verdict([*early, *notes, *teardown_failure()[-2:]])
            self.assertFalse(ok)
            return result

        for stage, name in ((17, "VACANCE_AVANT"), (32, "VACANCE_APRES")):
            for reg, raw in ((0x2638, 1), (0x2284, 2), (0x800000, 0x801fe21c), (0x800004, 0x11000000)):
                result = decode(stage, reg, raw, -16)
                self.assertEqual(result["RM_PFIFO_ETAPE"], name)
                self.assertEqual(result["RM_PFIFO_REGISTRE"], f"{reg:08x}")
                self.assertEqual(result["RM_PFIFO_VALEUR"], f"{raw:08x}")
                self.assertEqual(result["RM_PFIFO_RC"], -16)
                self.assertEqual(result["RM_QUARANTAINE"], "OUI")
                self.assertEqual(result["RM_RESTITUTION"], "NON_CONFIRMEE")
            for reg, raw, rc in ((0x800004, 0, -16), (0x80000c, 1, -16), (0x800004, 1, -116),
                                 (0x800004, 0xbad00001, -16), (0x800004, 0xffffffff, -16)):
                self.assertNotIn("RM_PFIFO_ETAPE", decode(stage, reg, raw, rc))
        self.assertNotIn("RM_PFIFO_ETAPE", decode(25, 0x800004, 0x11000000, -16))

    def test_pfifo_rejects_mixed_incomplete_or_displaced_failure_notes(self):
        lines = self.pfifo_log()
        early = lines[:lines.index(restore_note(5, 0)) + 1]
        late = lines[:lines.index(restore_note(0x624, 0x801fe221))]
        tail = [restore_note(0x63f, -116), *teardown_failure()[-2:]]
        stage, reg, raw, status = (restore_note(0x643 + i, value) for i, value in enumerate((22, 0x2100, 4, 0x40)))
        final = restore_note(0x643, 43)
        bad = late.copy()
        bad[-1] = restore_note(0x63e, 4)
        for prefix in ([*late, stage], [*bad, final], [*early, final]):
            result, ok = self.pfifo_verdict([*prefix, *tail])
            self.assertFalse(ok)
            self.assertNotIn("RM_QUARANTAINE", result)
        for extra in ([stage, stage], [restore_note(0x643, 0)], [restore_note(0x643, 44)], [stage + "x"],
                      [status], [reg, raw], [stage, reg], [stage, raw], [stage, raw, reg], [stage, reg, raw, status],
                      [stage, status], [restore_note(0x643, 12), restore_note(0x646, 0)],
                      [stage, reg, restore_note(0x645, 0xffffffff)], [stage, restore_note(0x644, 0x800004), raw],
                      [stage, restore_note(0x644, 0x2101), raw], [stage, reg, sample(0x123, 0), raw],
                      [restore_note(0x640, 2), restore_note(0x641, 0x1fec10), restore_note(0x642, 0), stage]):
            result, ok = self.pfifo_verdict([*early, *extra, *tail])
            self.assertFalse(ok)
            for key in ("RM_QUARANTAINE", "RM_PFIFO_RC", "RM_PFIFO_ETAPE", "RM_PFIFO_STATUT_RM",
                        "RM_PFIFO_REGISTRE", "RM_PFIFO_VALEUR", "RM_PFIFO_PHASE_LISTE"):
                self.assertNotIn(key, result)

    def test_gr_requires_its_own_client_and_both_fifo_returns(self):
        lines = self.gr_log()
        mode = "gp104-rm-gr"
        for name, value in self.files.items():
            if name != "rm-runtime.json":
                (self.path / name).write_text(value)
        (self.path / "kernel.log").write_text("\n".join(lines))
        self.assertFalse(report.verdict(self.path, mode)[1])
        (self.path / "rm-gr.json").write_text(json.dumps(dict(self.data, profile=mode)))
        result, ok = report.verdict(self.path, mode, live=True)
        self.assertTrue(ok)
        self.assertEqual(result, self.gr_verdict(lines)[0])
        self.assertEqual({k: v for k, v in result.items() if k.startswith("RM_GR_")}, {
            "RM_GR_RESIDENCE": "LIEE_PENDANT_CLIENT_PUIS_RETIREE", "RM_GR_TAMPONS": "PASS",
            "RM_GR_SAUVEGARDE": "PASS", "RM_GR_RETRAIT": "PASS", "RM_GR_ATTRIB_OCTETS": "0x40f800",
            "RM_GR_GROUPE_PROJETE": "0x1fe22c000", "RM_GR_MAIN_PHYS": "0x1fe74d000",
            "RM_GR_ATTRIB_PHYS": "0x1fe31a000", "RM_GR_INSTANCE_PHYS": "0x1fe221000",
            "RM_GR_CUR_CTX_AVANT": "801fe221", "RM_GR_CUR_CTX_APRES": "801fe221",
            "RM_GR_PMC_AVANT": "40007121", "RM_GR_PMC_APRES": "40007121",
            "RM_GR_CUR_CTX_RETRAIT": "001fe221", "RM_GR_MAIN_NON_NULS": 13732,
            "RM_GR_MAIN_CHECKSUM": "052984b3"})
        self.assertEqual(result["RM_CE"], "DESACTIVE_LISTES_VIDES")
        for key in ("RM_RUNTIME_ACTIVATION", "RM_RUNTIME_STOP", "RM_CLIENT_CLOSE", "RM_RESERVATION_13MIO"):
            self.assertEqual(result[key], "PASS")
        self.assertEqual(result["RM_SCRUB_LISTES_RESTITUEES"], "7/7")
        self.assertEqual(result["LISTES_RESTITUEES"], "7/7")
        self.assertTrue(self.gr_verdict(lines[:-4] + lines[-2:])[1])
        for key in ("identity", "rm-closed", "rm-apertures", "claims", "fb.aperture", "detached"):
            self.assertFalse(self.gr_verdict(lines, **{key: ""})[1])
        for other in ("attach", "runtime", "reserve", "extension"):
            self.assertFalse(self.gr_verdict(lines, **{f"rm-{other}.json": "{}"})[1])
            wrong = json.dumps(dict(self.data, profile=f"gp104-rm-{other}"))
            self.assertFalse(self.gr_verdict(lines, **{"rm-gr.json": wrong})[1])
        for other in (self.reserve_log(), self.extension_log(), lines[:-2] + teardown_failure()[-2:]):
            self.assertFalse(self.gr_verdict(other)[1])
        self.assertFalse(self.extension_verdict(lines)[1])
        self.assertFalse(self.gr_verdict(lines, test_extension=True)[1])
        self.assertFalse(self.verdict(lines, hold_gr=True)[1])

    def test_gr_needs_one_exact_ordered_binding_and_save(self):
        lines = self.gr_log()
        start = lines.index(restore_note(0x616, 0x40f800))
        for i in [lines.index(sample(0xd50, 0x3f)), lines.index(restore_note(0x601, 0x1fe200)),
                  lines.index(restore_note(0x602, 0x1fef00)), *range(start, len(lines))]:
            line = lines[i]
            with self.subTest(line=line):
                for replacement in ([], [line, line], [line + "0"]):
                    self.assertFalse(self.gr_verdict(lines[:i] + replacement + lines[i + 1:])[1])
                if i < len(lines) - 1:
                    self.assertFalse(self.gr_verdict(lines[:i] + [lines[i+1], line] + lines[i+2:])[1])
                if "4c52062" in line or "4c52061" in line:
                    for j in (i, i + 1):
                        self.assertFalse(self.gr_verdict(lines[:j] + [sample(0x123, 0)] + lines[j:])[1])
        for code in (0x610, 0x614, 0x61e, 0x61f, 0x62e, 0x62f):
            self.assertFalse(self.gr_verdict(lines[:start] + [restore_note(code, -5)] + lines[start:])[1])

    def test_gr_rejects_any_pmc_drift_even_if_both_values_agree(self):
        lines = self.gr_log()
        pmc = 0x40007121
        checkpoints = (0x629, 0x62a)
        # Cover every bit including the CE enables. Also reject an old transcript
        # with neither checkpoint, and a matching but wrong pair of observations.
        markers = [restore_note(key, pmc) for key in checkpoints]
        self.assertFalse(self.gr_verdict([row for row in lines if row not in markers])[1])
        for keys in ((0x629,), (0x62a,), checkpoints):
            for bit in range(32):
                with self.subTest(keys=keys, bit=bit):
                    changes = {restore_note(k, pmc): restore_note(k, pmc ^ (1 << bit)) for k in keys}
                    self.assertFalse(self.gr_verdict([changes.get(row, row) for row in lines])[1])

    def test_gr_requires_the_same_live_instance_and_checks_save_bounds(self):
        lines = self.gr_log()

        def changed(key, raw):
            prefix = restore_note(key, 0)[:-8]
            return self.gr_verdict([restore_note(key, raw) if s.startswith(prefix) else s for s in lines])

        for key, values in [
                (4, (0xeb200,)), (5, (1,)), (6, (1,)), (0x616, (0x40f801,)), (0x617, (0x1fe22d,)),
                (0x620, (0x1fe74e,)), (0x621, (0x1fe31b,)), (0x622, (0x1fe220,)),
                (0x623, (0x001fe221, 0x901fe221, 0x801fe222, 0xffffffff, 0xbad00001)),
                (0x624, (0x001fe221, 0x901fe221, 0x801fe222, 0xffffffff, 0xbad00001)),
                (0x625, (0, 63, 0xeb100 // 4 + 1)), (0x627, (0x801fe221, 0xffffffff, 0xbad00001)),
                (0x628, (1, -5))]:
            for value in values:
                with self.subTest(key=key, value=value):
                    self.assertFalse(changed(key, value)[1])
        for key, field, values in [
                (0x623, "CUR_CTX_AVANT", (0xc01fe221,)), (0x624, "CUR_CTX_APRES", (0xc01fe221,)),
                (0x625, "MAIN_NON_NULS", (64, 0xeb100 // 4)),
                (0x626, "MAIN_CHECKSUM", (0, 0xffffffff, 0xbad00001)),
                (0x627, "CUR_CTX_RETRAIT", (0, 0x401fe221))]:
            for value in values:
                result, ok = changed(key, value)
                self.assertTrue(ok)
                self.assertEqual(result["RM_GR_" + field], value if key == 0x625 else f"{value:08x}")

    def test_gr_reports_signed_failures_without_claiming_a_clean_close(self):
        lines = self.gr_log()
        for key, phase, first in [(0x62e, "LIAISON", restore_note(0x620, 0x1fe74d)),
                                   (0x62f, "RETRAIT", restore_note(0x624, 0x801fe221))]:
            prefix = lines[:lines.index(first)]
            for rc in (-116, -5, -4095):
                result, ok = self.gr_verdict(prefix + [restore_note(key, rc)])
                self.assertFalse(ok)
                self.assertEqual(result["RM_GR_RC"], rc)
                self.assertEqual(result["RM_GR_ETAPE"], phase)
            for code, rc in ((key, 0), (key, 1), (key, -4096), (key ^ 1, -5)):
                result, ok = self.gr_verdict(prefix + [restore_note(code, rc)])
                self.assertFalse(ok)
                self.assertNotIn("RM_GR_RC", result)

    def extension_log(self):
        lines = self.reserve_log()
        start = lines.index(restore_note(3, 0)) + 1
        lines[start:start] = [restore_note(0x610, 0x001fe210), restore_note(0x611, 0x001fe700),
                              restore_note(0x612, 0x4f), restore_note(0x613, 0x13c0)]
        gr = lines.index(restore_note(4, 0xeb100))
        lines[gr:gr] = [restore_note(0x616, 0x40f800), restore_note(0x617, 0x1fe22c)]
        lines[-2:-2] = [restore_note(0x614, 0x4f), restore_note(0x615, 0x13c0)]
        return lines

    def extension_verdict(self, lines, **override):
        files = {"rm-runtime.json": "", "rm-extension.json": json.dumps(dict(self.data, profile="gp104-rm-extension"))}
        result, ok = self.verdict(lines, reserve_compute=True, test_extension=True, **{**files, **override})
        self.assertEqual(result["COHERENCE_CUDA"], "NON_MESUREE")
        if not ok:
            self.assertNotEqual(result["RM_EXTENSION_PRAMIN"], "PASS")
            self.assertNotEqual(result["RM_EXTENSION_RESTAURATION"], "PASS")
            self.assertEqual(result["RM_RESERVATION_13MIO"], "NON_CONFIRMEE")
            self.assertEqual(result["RM_RUNTIME_ACTIVATION"], "NON_DEMONTREE")
            for name in ("RM_EXTENSION_GRANULES", "RM_EXTENSION_OCTETS_PAR_MOTIF",
                         "RM_EXTENSION_MOTIFS", "LISTES_RESTITUEES"):
                self.assertNotIn(name, result)
        return result, ok

    def test_extension_requires_its_own_record_and_the_full_reservation(self):
        lines = self.extension_log()
        mode = "gp104-rm-extension"
        for name, value in self.files.items():
            if name != "rm-runtime.json":
                (self.path / name).write_text(value)
        (self.path / "kernel.log").write_text("\n".join(lines))
        record = self.path / "rm-extension.json"
        self.assertFalse(report.verdict(self.path, mode)[1])
        record.write_text(json.dumps(dict(self.data, profile=mode)))
        result, ok = report.verdict(self.path, mode, live=True)
        self.assertTrue(ok)
        self.assertEqual(result["RM_GR_ATTRIB_OCTETS"], "0x40f800")
        self.assertEqual(result["RM_GR_GROUPE_PROJETE"], "0x1fe22c000")
        self.assertEqual(result["RM_GR_RESIDENCE"], "NON_ETABLIE")
        self.assertFalse(self.extension_verdict(
            [restore_note(4, 0xeb200) if r == restore_note(4, 0xeb100) else r for r in lines])[1])
        self.assertEqual({k: v for k, v in result.items() if k.startswith("RM_EXTENSION_")}, {
            "RM_EXTENSION_PRAMIN": "PASS", "RM_EXTENSION_GRANULES": "79/79",
            "RM_EXTENSION_OCTETS_PAR_MOTIF": 5056, "RM_EXTENSION_MOTIFS": "2/2",
            "RM_EXTENSION_RESTAURATION": "PASS"})
        for key in ("RM_RESERVATION_13MIO", "RM_RUNTIME_ACTIVATION", "RM_RUNTIME_STOP", "RM_CLIENT_CLOSE"):
            self.assertEqual(result[key], "PASS")
        self.assertEqual(result["LISTES_RESTITUEES"], "7/7")
        self.assertEqual(result["RM_SCRUB_LISTES_RESTITUEES"], "7/7")
        self.assertEqual(result["COHERENCE_CUDA"], "NON_MESUREE")
        for other in ("attach", "runtime", "reserve"):
            with self.subTest(other=other):
                self.assertFalse(report.verdict(self.path, "gp104-rm-" + other)[1])
                self.assertFalse(self.extension_verdict(lines, **{f"rm-{other}.json": "{}"})[1])
                wrong = json.dumps(dict(self.data, profile="gp104-rm-" + other))
                self.assertFalse(self.extension_verdict(lines, **{"rm-extension.json": wrong})[1])
        duplicate = '{"profile":"gp104-rm-runtime",' + record.read_text()[1:]
        self.assertFalse(self.extension_verdict(lines, **{"rm-extension.json": duplicate})[1])
        for key in ("rm-extension.json", "rm-closed", "rm-apertures", "identity", "detached", "claims", "fb.aperture"):
            self.assertFalse(self.extension_verdict(lines, **{key: ""})[1])
        self.assertFalse(self.extension_verdict(self.reserve_log())[1])
        self.assertFalse(self.extension_verdict(lines[:7] + lines[lines.index(restore_note(2, 0)):])[1])
        for line in (restore_note(0x601, 0x1fe200), restore_note(0x602, 0x1fef00), sample(0xd5b, 1),
                     sample(0xeb4, 1), sample(0xe0f, 0x1e00), sample(0x328, 0), restore_note(7, 0), lines[-1]):
            self.assertFalse(self.extension_verdict([s for s in lines if s != line])[1])

    def test_extension_requires_both_exact_passes_at_their_respective_boundaries(self):
        lines = self.extension_log()
        # A cursor already in position needs no 500/501 correction.
        self.assertTrue(self.extension_verdict(lines[:-6] + lines[-4:])[1])
        self.assertFalse(self.extension_verdict(lines[:-6] + lines[-4:-2] + lines[-6:-4] + lines[-2:])[1])
        for i, line in enumerate(lines):
            if "4c52061" not in line:
                continue
            with self.subTest(line=line):
                changed = line[:-1] + f"{int(line[-1], 16) ^ 1:x}"
                for replacement in ([], [line, line], [line + "0"], [changed],
                                    [sample(0x123, 0), line], [line, sample(0x123, 0)]):
                    self.assertFalse(self.extension_verdict(lines[:i] + replacement + lines[i + 1:])[1])
                other = lines[:i] + lines[i + 1:]
                for j in range(len(other) + 1):
                    if j != i:
                        self.assertFalse(self.extension_verdict(other[:j] + [line] + other[j:])[1])
        self.assertFalse(self.extension_verdict(lines[:-2] + teardown_failure()[-2:])[1])

    def test_extension_pass_errors_never_award_restoration_or_imply_quarantine(self):
        lines = self.extension_log()
        start = lines.index(restore_note(3, 0)) + 1
        prefix = lines[:start]
        refusal = PREFIX + "gp104 rm first open rc=-5"
        result, ok = self.extension_verdict(prefix + [restore_note(0x61e, -5), refusal])
        self.assertFalse(ok)
        self.assertEqual(result["RM_EXTENSION_PRAMIN"], "ECHEC")
        self.assertEqual(result["RM_EXTENSION_ETAPE"], "AVANT_ACR")
        self.assertEqual(result["RM_EXTENSION_RC"], -5)
        self.assertEqual(result["RM_KERNEL_RC"], "-5")
        self.assertNotIn("RM_QUARANTAINE", result)

        failure = restore_note(0x61f, -116)
        close = teardown_failure()[-2:]
        for parked in (lines[:-6], lines[:-4]):
            result, ok = self.extension_verdict(parked + [failure, restore_note(0x107, -116), *close])
            self.assertFalse(ok)
            self.assertEqual(result["RM_EXTENSION_PRAMIN"], "ECHEC")
            self.assertEqual(result["RM_EXTENSION_ETAPE"], "APRES_RM")
            self.assertEqual(result["RM_EXTENSION_RC"], -116)
            self.assertEqual(result["RM_QUARANTAINE"], "OUI")
            self.assertEqual(result["RM_RESTITUTION_ETAPE"], "LISTES_SUSPENDUES")
            for tail in ([], [restore_note(0x107, -5), *close], [restore_note(0x108, -116), *close],
                         [restore_note(0x107, -5), *teardown_failure(-5)[-2:]], lines[-2:]):
                result, ok = self.extension_verdict(parked + [failure] + tail)
                self.assertFalse(ok)
                self.assertNotIn("RM_QUARANTAINE", result)
        for key, preceding in ((0x61e, prefix), (0x61f, lines[:-4])):
            for invalid in (0, 5, -4096):
                result, ok = self.extension_verdict(preceding + [restore_note(key, invalid)])
                self.assertFalse(ok)
                self.assertNotIn("RM_EXTENSION_RC", result)
            duplicate = restore_note(key, -5)
            for invalid in ([duplicate, duplicate], [restore_note(key ^ 1, -5)], [duplicate + "0"]):
                result, ok = self.extension_verdict(preceding + invalid)
                self.assertFalse(ok)
                self.assertNotIn("RM_EXTENSION_RC", result)

        # A later drain failure is independently diagnosable only after both passes.
        drain = [restore_note(0x108, -116), *close]
        result, ok = self.extension_verdict(lines[:-2] + drain)
        self.assertFalse(ok)
        self.assertEqual(result["RM_QUARANTAINE"], "OUI")
        self.assertEqual(result["RM_RESTITUTION_ETAPE"], "DRAIN_PCI")
        self.assertNotIn("RM_EXTENSION_RC", result)
        self.assertNotIn("RM_QUARANTAINE", self.extension_verdict(lines[:-4] + drain)[0])

    def test_extension_final_parked_comparisons_precede_the_pass_errno(self):
        lines = self.extension_log()
        start = lines.index(restore_note(3, 0)) + 1
        refusal = PREFIX + "gp104 rm first open rc=-116"
        stop = [restore_note(0x107, -116), *teardown_failure()[-2:]]
        for changes, expected in (
                ([restore_note(0x203, 0x20), restore_note(0x303, 0x10),
                  restore_note(0x204, 0), restore_note(0x304, 1)],
                 {"RM_ECART_PMU_CPUCTL": "00000020 00000010", "RM_ECART_PMU_DMACTL": "00000000 00000001"}),
                ([restore_note(0x20c, 0), restore_note(0x30c, 2)],
                 {"RM_ECART_WPR_POSITION": "00000000 00000002"})):
            for prefix, error, phase, trailer in (
                    (lines[:start], 0x61e, "AVANT_ACR", [refusal]),
                    (lines[:-6], 0x61f, "APRES_RM", stop),
                    (lines[:-4], 0x61f, "APRES_RM", stop)):
                with self.subTest(error=error, length=len(prefix), expected=expected):
                    result, ok = self.extension_verdict([*prefix, *changes, restore_note(error, -116), *trailer])
                    self.assertFalse(ok)
                    self.assertEqual(result["RM_EXTENSION_ETAPE"], phase)
                    self.assertEqual(result["RM_EXTENSION_RC"], -116)
                    self.assertEqual(result["RM_KERNEL_RC"], "-116")
                    self.assertEqual({k: v for k, v in result.items() if k.startswith("RM_ECART_")}, expected)
                    if error == 0x61f:
                        self.assertEqual(result["RM_QUARANTAINE"], "OUI")
                        self.assertEqual(result["RM_RESTITUTION_ETAPE"], "LISTES_SUSPENDUES")
                    else:
                        self.assertNotIn("RM_QUARANTAINE", result)

    def test_extension_refuses_inconsistent_comparisons_and_unload_echoes(self):
        lines = self.extension_log()
        start = lines.index(restore_note(3, 0)) + 1
        baseline = [restore_note(0x203, 0x20), restore_note(0x303, 0x10)]
        protection = [restore_note(0x20c, 0), restore_note(0x30c, 2)]
        echoes = [restore_note(0x502, 0x08000000), restore_note(0x503, 0x00fffe02)]
        for changed in (baseline[:1], baseline[::-1], baseline * 2, baseline + protection,
                        protection + baseline, [baseline[0], protection[1]], echoes, protection + echoes):
            for prefix, error, trailer in (
                    (lines[:start], 0x61e, [PREFIX + "gp104 rm first open rc=-116"]),
                    (lines[:-6], 0x61f, [restore_note(0x107, -116), *teardown_failure()[-2:]])):
                with self.subTest(changed=changed, error=error):
                    result, ok = self.extension_verdict([*prefix, *changed, restore_note(error, -116), *trailer])
                    self.assertFalse(ok)
                    self.assertNotIn("RM_EXTENSION_RC", result)
                    self.assertNotIn("RM_QUARANTAINE", result)
                    self.assertFalse(any(k.startswith("RM_ECART_") for k in result))
        # A failed read cannot establish either a comparison or an echo mismatch.
        for impossible in (baseline, protection, echoes):
            result, ok = self.extension_verdict([*lines[:-6], *impossible, restore_note(0x61f, -5),
                                                 restore_note(0x107, -5), *teardown_failure(-5)[-2:]])
            self.assertFalse(ok)
            self.assertNotIn("RM_EXTENSION_RC", result)
            self.assertNotIn("RM_QUARANTAINE", result)
        # Echo conflict belongs to the earlier PMU check, before pass B starts.
        result, ok = self.extension_verdict([*lines[:-6], *protection, *echoes,
                                             restore_note(0x107, -116), *teardown_failure()[-2:]])
        self.assertFalse(ok)
        self.assertEqual(result["RM_WPR_ECHO_SUSPENSION"], "00fffe02")
        self.assertEqual(result["RM_QUARANTAINE"], "OUI")
        self.assertNotIn("RM_EXTENSION_RC", result)

    def test_extension_evidence_cannot_be_replayed_as_a_legacy_profile(self):
        for reserve, lines in ((False, transcript()), (True, self.reserve_log())):
            files = ({"rm-runtime.json": "", "rm-reserve.json": json.dumps(dict(self.data, profile="gp104-rm-reserve"))}
                     if reserve else {})
            self.assertTrue(self.verdict(lines, reserve_compute=reserve, **files)[1])
            self.assertFalse(self.verdict(lines, reserve_compute=reserve, **files, **{"rm-extension.json": "{}"})[1])
            for key in (*range(0x610, 0x618), 0x61e, 0x61f):
                with self.subTest(reserve=reserve, key=key):
                    extra = restore_note(key, -5 if key >= 0x61e else 0)
                    self.assertFalse(self.verdict(lines + [extra], reserve_compute=reserve, **files)[1])

    def test_only_the_explicit_reserve_profile_accepts_both_physical_pages(self):
        lines = self.reserve_log()
        reserve = dict(self.data, profile="gp104-rm-reserve")
        path = self.path
        for name, value in self.files.items():
            (path / name).write_text(value)
        (path / "kernel.log").write_text("\n".join(lines))
        mode = "gp104-rm-reserve"
        self.assertFalse(report.verdict(path, "gp104-rm-runtime", live=True)[1])
        self.assertFalse(report.verdict(path, mode, live=True)[1])
        record = path / "rm-reserve.json"
        record.write_text(json.dumps(reserve))
        self.assertFalse(report.verdict(path, mode, live=True)[1])
        (path / "rm-runtime.json").unlink()
        result, ok = report.verdict(path, mode, live=True)
        self.assertTrue(ok)
        self.assertEqual(result["RM_RESERVATION_13MIO"], "PASS")
        self.assertEqual(result["RM_RESERVATION_DEBUT"], "0x1fe200000")
        self.assertEqual(result["RM_RESERVATION_FIN_EXCLUE"], "0x1fef00000")
        self.assertEqual(result["RM_FWSEC"], "[0x1d300000,0x1fd300000)")
        self.assertEqual(result["RM_SCRUB_LISTES_RESTITUEES"], "7/7")
        self.assertEqual(result["LISTES_RESTITUEES"], "7/7")
        self.assertEqual(result["COHERENCE_CUDA"], "NON_MESUREE")
        record.write_text(json.dumps(self.data))
        self.assertFalse(report.verdict(path, mode)[1])

    def test_reserve_rejects_missing_displaced_or_unretired_grants_even_in_archives(self):
        lines = self.reserve_log()
        client = {"rm-runtime.json": "", "rm-reserve.json": json.dumps(dict(self.data, profile="gp104-rm-reserve"))}

        def accepted(log):
            result, ok = self.verdict(log, reserve_compute=True, **client)
            if not ok:
                self.assertEqual(result["RM_RESERVATION_13MIO"], "NON_CONFIRMEE")
                self.assertNotIn("LISTES_RESTITUEES", result)
            return ok

        self.assertTrue(accepted(lines))
        # A cursor already in position needs no correction.
        self.assertTrue(accepted(lines[:-4] + lines[-2:]))
        start = lines.index(restore_note(0x601, 0x1fe200))
        pair = lines[start:start + 2]
        ordinary = lines[:start] + lines[start + 2:]
        self.assertFalse(accepted(ordinary))
        for i in range(len(ordinary) + 1):
            if i != start:
                self.assertFalse(accepted(ordinary[:i] + pair + ordinary[i:]))
        for replacement in (pair[::-1], [restore_note(0x601, 0x1fe700), pair[1]],
                            [pair[0], restore_note(0x602, 0x1feeff)]):
            self.assertFalse(accepted(lines[:start] + replacement + lines[start + 2:]))
        for i, line in enumerate(lines):
            if ("4c52" in line or "4c470eb" in line or "4c470ed" in line or "4c470d1" in line
                    or "4c470d5" in line or "4c470df" in line or "runtime stop" in line):
                with self.subTest(line=line):
                    for replacement in ([], [line, line], [line + "0"]):
                        self.assertFalse(accepted(lines[:i] + replacement + lines[i + 1:]))
        for key, invalid in ((0xd14, 0), (0xd55, 0), (0xd58, 1), (0xdf1, 0), (0xe10, 0x686001d4),
                             (0xe0e, 0xbad001d3), (0xe0d, 0xffffffff)):
            self.assertFalse(accepted([sample(key, invalid) if f"4c47{key:04x}" in s else s for s in lines]))
        # Equal fields are insufficient at zero size, adjacency or overlap.
        for size in (0, 0x1e0f, 0x1e10):
            self.assertFalse(accepted([s.replace(" 00001e00", f" {size:08x}") for s in lines]))
        self.assertFalse(accepted(lines[:7] + lines[lines.index(restore_note(2, 0)):]))
        self.assertFalse(accepted(lines[:-2] + teardown_failure()[-2:]))

    def test_post_scrub_refusal_is_distinct_from_last_rm_step(self):
        lines = [*transcript()[:7], *scrub_window(witnesses=False),
                 PREFIX + "gp104 rm first open rc=-95"]
        result, ok = self.verdict(lines)
        self.assertFalse(ok)
        self.assertEqual((result["RM_ETAPE"], result["RM_KERNEL_RC"]), ("DRAIN_PCI", "-95"))
        self.assertEqual(result["RM_REFUS"], "CAPTURE_WPR_APRES_SCRUB")
        self.assertEqual(result["RM_WPR_ECHO_APRES_SCRUB"], "0000006f")
        self.assertEqual(result["RM_WPR_SELECTEUR_APRES_SCRUB"], 15)
        self.assertEqual(result["RM_SCRUB_LISTES_RESTITUEES"], "7/7")
        self.assertEqual(result["RM_SCRUB_PMC_RETOUR"], "CONFIRME")
        self.assertNotIn("LISTES_RESTITUEES", result)
        self.assertEqual(result["RUNLIST_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(result["VRAM_OWNERSHIP"], "NON_ETABLIE")
        self.assertEqual(result["RM_RUNTIME_ACTIVATION"], "NON_DEMONTREE")
        self.assertEqual(result["RM_CLIENT_CLOSE"], "NON_CONFIRME")
        for i, line in enumerate(lines):
            with self.subTest(i=i, line=line):
                for replacement in ([], [line, line], [line + "1"]):
                    result, ok = self.verdict(lines[:i] + replacement + lines[i + 1:])
                    self.assertFalse(ok)
                    self.assertNotIn("RM_REFUS", result)
                    self.assertNotIn("RM_SCRUB_LISTES_RESTITUEES", result)
        for extra in (sample(0xd76, 1), sample(0xeb0, 0x6f), sample(0xd64, 1)):
            self.assertNotIn("RM_REFUS", self.verdict(lines[:8] + [extra] + lines[8:])[0])
        self.assertNotIn("RM_REFUS", self.verdict(lines[:-3] + lines[-3:-1][::-1] + lines[-1:])[0])
        for raw in (0x50, 0x55, 0xffffffff, 0xbad0000f):
            self.assertNotIn("RM_REFUS", self.verdict(lines[:-3] + [sample(0xd18, raw)] + lines[-2:])[0])

    def test_wpr_witnesses_bound_to_the_pre_inventory_window(self):
        start, end = transcript()[:7], transcript()[7:]
        window = scrub_window(witnesses=True)
        self.assertFalse(self.verdict(start + end, live=True)[1])
        stripped = [line for line in window if "4c470eb" not in line]
        self.assertFalse(self.verdict(start + stripped + end, live=True)[1])
        result, ok = self.verdict(start + window + end, live=True)
        self.assertTrue(ok)
        self.assertEqual(result["RM_WPR_ECHO_HALT"], "0000006f")
        self.assertEqual(result["RM_WPR_ECHO_APRES_PMC"], "00000050")
        self.assertEqual(result["RM_WPR_POSITION_RESTITUEE_HALT"], 0)
        self.assertEqual(result["RM_WPR_POSITION_RESTITUEE_APRES_PMC"], 0)
        self.assertEqual(result["RM_WPR_REVALIDATION"], "CONFIRMEE")
        for i, line in enumerate(window):
            if "4c470eb" not in line:
                continue
            with self.subTest(line=line):
                for replacement in ([], [line, line], [line + "1"]):
                    self.assertFalse(self.verdict(start + window[:i] + replacement + window[i + 1:] + end)[1])
                self.assertFalse(self.verdict(start + window + end + [line])[1])
        for code, old, bad in ((0xeb0, 0x6f, 0xffffffff), (0xeb1, 0x50, 0xbad00001),
                               (0xeb2, 0, 1), (0xeb3, 0, 1), (0xeb4, 1, 0),
                               (0xd18, 0x50, 0x51), (0xd18, 0x08000000, 0x08000006),
                               (0xe08, 0x2a, 0x2b), (0xe09, 0x1ffffe04, 0x1ffffe05), (0xe0a, 5, 4),
                               (0xe01, 0, 1), (0xe0c, 0, 1), (0xd5b, 1, 0)):
            with self.subTest(code=code):
                broken = window.copy()
                broken[window.index(sample(code, old))] = sample(code, bad)
                self.assertFalse(self.verdict(start + broken + end)[1])
        self.assertFalse(self.verdict(start + window[:-2] + [sample(0xd19, 2)] + window[-1:] + end)[1])
        i = window.index(sample(0xeb0, 0x6f))
        swapped = window[:i] + window[i:i + 2][::-1] + window[i + 2:]
        self.assertFalse(self.verdict(start + swapped + end)[1])
        self.assertFalse(self.verdict(start + end[:1] + window + end[1:])[1])
        refusal = [PREFIX + "gp104 rm first open rc=-116"]
        incomplete = window[:i + 1] + [sample(0xe01, 0xffffff8c), sample(0xd76, 1)]
        result, ok = self.verdict(start + incomplete + refusal)
        self.assertFalse(ok)
        self.assertEqual(result["RM_WPR_ECHO_HALT"], "0000006f")
        self.assertEqual(result["RM_WPR_REVALIDATION"], "NON_CONFIRMEE")
        self.assertNotIn("RM_WPR_POSITION_RESTITUEE_HALT", result)
        result, ok = self.verdict(start + window + refusal)
        self.assertFalse(ok)
        self.assertEqual(result["RM_WPR_REVALIDATION"], "CONFIRMEE")
        self.assertEqual(result["RM_RUNTIME_ACTIVATION"], "NON_DEMONTREE")

    def test_live_vpr_requires_both_released_captures_in_order(self):
        start, end = transcript()[:7], transcript()[7:]
        for after in (VPR_CLEAR, (*VPR_BOOT[:2], 0x2a)):
            window = scrub_window(witnesses=True, after=after)
            result, ok = self.verdict(start + window + end, live=True)
            self.assertTrue(ok)
            self.assertEqual(result["RM_VPR_REVALIDATION"], "CONFIRMEE")
            self.assertEqual(result["RM_VPR_HALT"], " ".join(f"{word:08x}" for word in after))
            self.assertEqual(result["RM_VPR_APRES_PMC"], result["RM_VPR_HALT"])
        window = scrub_window(witnesses=True)
        i = window.index(sample(0xed1, VPR_CLEAR[0]))
        archive = start + window[:i] + window[i + 6:] + end
        result, ok = self.verdict(archive)
        self.assertTrue(ok)
        self.assertNotIn("RM_VPR_REVALIDATION", result)
        self.assertFalse(self.verdict(archive, live=True)[1])
        for base, words in ((0xd28, VPR_BOOT), (0xd38, VPR_BOOT), (0xed1, VPR_CLEAR * 2)):
            for line in block(base, *words):
                j = window.index(line)
                with self.subTest(line=line):
                    for replacement in ([], [line, line], [line + "1"]):
                        broken = start + window[:j] + replacement + window[j + 1:] + end
                        for live in (False, True):
                            self.assertFalse(self.verdict(broken, live=live)[1])
                    if base == 0xed1:
                        swapped = window[:j] + window[j:j + 2][::-1] + window[j + 2:]
                        self.assertFalse(self.verdict(start + swapped + end, live=True)[1])
        for line in window[i:i + 6]:
            self.assertFalse(self.verdict([line] + start + window + end, live=True)[1])
            self.assertFalse(self.verdict(start + window + end + [line], live=True)[1])
        for j in range(i, i + 7):
            self.assertFalse(self.verdict(start + window[:j] + [sample(0xdf0, 1)] + window[j:] + end,
                                          live=True)[1])
        for key, old, bad in ((0xd28, VPR_BOOT[0], VPR_BOOT[0] + 0x1000), (0xe08, 0x2a, 0x22),
                              (0xed3, 0x2a, 0x22), (0xed6, 0x2a, 0x22)):
            broken = window.copy()
            broken[window.index(sample(key, old))] = sample(key, bad)
            self.assertFalse(self.verdict(start + broken + end, live=True)[1])
        split = window[:i + 3] + block(0xed4, *VPR_BOOT[:2], 0x2a) + window[i + 6:]
        self.assertFalse(self.verdict(start + split + end, live=True)[1])

    def test_vpr_duplicate_reads_do_not_make_invalid_transitions_valid(self):
        for before, after in (
                (VPR_BOOT, VPR_BOOT), (VPR_BOOT, (0xff0000, 1, 0x22)),
                (VPR_BOOT, (0xff0004, 1, 0x2a)), (VPR_BOOT, (0xff0000, 0x11, 0x2a)),
                (VPR_BOOT, (VPR_BOOT[0], 1, 0x2a)), (VPR_BOOT, (0xff0000, VPR_BOOT[1], 0x2a)),
                ((0xff0000, VPR_BOOT[1], 0x3a), VPR_CLEAR),
                ((*VPR_BOOT[:2], 0x2a), VPR_CLEAR), ((*VPR_BOOT[:2], 0x32), VPR_CLEAR),
                ((0xbad00000, 0xc0000001, 0x3a), VPR_CLEAR),
                ((0x001d3001, VPR_BOOT[1], 0x3a), VPR_CLEAR),
                (VPR_BOOT, (*VPR_BOOT[:2], 0xbad00002))):
            with self.subTest(before=before, after=after):
                window = scrub_window(witnesses=True, before=before, after=after)
                result, ok = self.verdict(transcript()[:7] + window + transcript()[7:], live=True)
                self.assertFalse(ok)
                self.assertEqual(result["RM_RUNTIME_ACTIVATION"], "NON_DEMONTREE")
                self.assertNotIn("RM_VPR_REVALIDATION", result)

    def test_quarantine_preserves_the_failed_check_without_guessing_a_field(self):
        lines = quarantine()
        result, ok = self.verdict(lines, live=True)
        self.assertFalse(ok)
        self.assertEqual(result["RM_REFUS"], "CONTROLE_PROTECTIONS_APRES_HALT")
        self.assertEqual(result["RM_SCRUB_QUARANTAINE"], "OUI")
        self.assertEqual(result["RM_SCRUB_LISTES_RESTITUEES"], "0/7")
        self.assertEqual(result["RM_SCRUB_PMC_LU"], "40002121")
        self.assertEqual((result["RM_SCRUB_RC"], result["RM_KERNEL_RC"]), (-5, "-116"))
        for key in ("RM_PROTECTION_MOTIF", "RM_SCRUB_PMC_RETOUR", "RM_WPR_RELEVE", "LISTES_RESTITUEES"):
            self.assertNotIn(key, result)
        for i in [*range(len(lines) - 21, len(lines)), lines.index(sample(0xd17, 127))]:
            for block_rows in ([], [lines[i], lines[i]], [sample(0xd50, 0), lines[i]]):
                verdict, ok = self.verdict(lines[:i] + block_rows + lines[i + 1:])
                self.assertFalse(ok)
                self.assertNotIn("RM_SCRUB_LISTES_RESTITUEES", verdict)
        for key, value in ((0xe01, 0xfffffffb), (0xe02, 7), (0xeb2, 0)):
            altered = lines.copy()
            altered[lines.index(sample(key, value))] = sample(key, value ^ 1)
            self.assertNotIn("RM_REFUS", self.verdict(altered)[0])

    def test_sample_failures_keep_the_first_error_and_raw_fields(self):
        for phase in (0, 1):
            for reason in range(1, 8):
                lines = quarantine(phase, reason)
                result, ok = self.verdict(lines, live=True)
                self.assertFalse(ok)
                self.assertEqual(result["RM_REFUS"], "CONTROLE_PROTECTIONS_APRES_" + ("PMC" if phase else "HALT"))
                self.assertEqual(result["RM_PROTECTION_RC"], -5 if reason in (1, 3) else -116)
                self.assertEqual("RM_WPR_RELEVE" in result, reason >= 3)
                self.assertEqual("RM_CA8_APRES" in result, reason >= 4)
                if reason == 6:
                    self.assertEqual(result["RM_CA8_AVANT"], "00000000 BASE_NON_LUE")
                if reason == 7:
                    self.assertEqual(result["RM_LIBERATION_REFUS"], "PERMISSIONS_ACTIVES")
                    self.assertEqual(result["RM_VPR_RELEVE"], "001d3000 01eff001 0000002a")
        lines = quarantine(1, 7)
        for i, line in enumerate(lines):
            if "4c470ec" in line or "4c470ed0" in line:
                for replacement in ([], [line, line], [line + "1"]):
                    self.assertNotIn("RM_PROTECTION_MOTIF", self.verdict(lines[:i] + replacement + lines[i + 1:])[0])
                for window in ([], scrub_window(witnesses=True)):
                    success = transcript()[:7] + window
                    self.assertFalse(self.verdict(success + [line] + transcript()[7:])[1])
                    self.assertFalse(self.verdict(success + transcript()[7:] + [line])[1])
        for key, bad in ((0xec0, 0), (0xec2, 0), (0xec5, 0x1e01), (0xec7, 0xbad00000),
                         (0xecc, 4), (0xecf, 0x29), (0xed0, 0), (0xed0, 0x400), (0xed0, 2)):
            changed = [sample(key, bad) if f"4c47{key:04x}" in s else s for s in lines]
            self.assertNotIn("RM_PROTECTION_MOTIF", self.verdict(changed)[0])
        lines[lines.index(sample(0xecf, 0x2a))] = sample(0xecf, 0x3a)
        lines[lines.index(sample(0xed0, 0x10))] = sample(0xed0, 0x12)
        self.assertEqual(self.verdict(lines)[0]["RM_LIBERATION_REFUS"], "VPR_VERROUILLEE,PERMISSIONS_ACTIVES")

    def test_post_pmc_divergence_requires_its_own_complete_failure_record(self):
        lines = quarantine(1, 8)
        result, ok = self.verdict(lines, live=True)
        self.assertFalse(ok)
        self.assertEqual(result["RM_RUNTIME_ACTIVATION"], "NON_DEMONTREE")
        self.assertEqual(result["RM_REFUS"], "CONTROLE_PROTECTIONS_APRES_PMC")
        self.assertEqual(result["RM_PROTECTION_MOTIF"], "VPR_INSTABLE_APRES_PMC")
        self.assertEqual(result["RM_PROTECTION_RC"], -116)
        self.assertEqual(result["RM_VPR_RELEVE"], "001d3000 01eff001 0000002a")
        self.assertEqual(result["RM_SCRUB_LISTES_RESTITUEES"], "0/7")
        for field in ("RM_LIBERATION_MASQUE", "RM_VPR_HALT", "RM_VPR_APRES_PMC", "RM_VPR_REVALIDATION"):
            self.assertNotIn(field, result)
        i = lines.index(sample(0xecd, VPR_BOOT[0]))
        reverse = lines[:i] + block(0xecd, *VPR_CLEAR) + lines[i + 3:]
        result, ok = self.verdict(reverse, live=True)
        self.assertFalse(ok)
        self.assertEqual(result["RM_PROTECTION_MOTIF"], "VPR_INSTABLE_APRES_PMC")
        self.assertEqual(result["RM_VPR_RELEVE"], "00ff0000 00000001 0000002a")
        self.assertNotIn("RM_PROTECTION_MOTIF", self.verdict(quarantine(0, 8), live=True)[0])
        for i, line in enumerate(lines):
            if "4c470ec" in line:
                for replacement in ([], [line, line]):
                    self.assertNotIn("RM_PROTECTION_MOTIF",
                                     self.verdict(lines[:i] + replacement + lines[i + 1:], live=True)[0])
        for key, bad in ((0xec2, 0xfffffffb), (0xec7, 0x08000100), (0xec9, 2),
                         (0xecd, 0x00ff0000), (0xecf, 0x3a)):
            changed = [sample(key, bad) if f"4c47{key:04x}" in s else s for s in lines]
            self.assertNotIn("RM_PROTECTION_MOTIF", self.verdict(changed, live=True)[0])
        i = lines.index(sample(0xe01, 0))
        for extra in ([sample(0xed0, 0)], block(0xed1, *VPR_CLEAR, *VPR_CLEAR)):
            result, ok = self.verdict(lines[:i] + extra + lines[i:], live=True)
            self.assertFalse(ok)
            self.assertNotIn("RM_PROTECTION_MOTIF", result)

    def test_historical_2lLfhAj2_keeps_its_original_release_mask(self):
        lines = quarantine(0, 7)
        lines[lines.index(sample(0xec7, 0x08000100))] = sample(0xec7, 0x08000000)
        i = lines.index(sample(0xecd, VPR_BOOT[0]))
        lines[i:i + 4] = block(0xecd, *VPR_CLEAR, 0x180)
        result, ok = self.verdict(lines, live=True)
        self.assertFalse(ok)
        self.assertEqual(result["RM_PROTECTION_MOTIF"], "LIBERATION")
        self.assertEqual(result["RM_LIBERATION_MASQUE"], "00000180")
        self.assertEqual(result["RM_LIBERATION_REFUS"], "DEBUT_VPR_MODIFIE,FIN_VPR_MODIFIEE")
        self.assertEqual(result["RM_VPR_RELEVE"], "00ff0000 00000001 0000002a")

    def test_historical_gOstfP1b_published_then_quarantined(self):
        lines = teardown_failure()
        for live in (False, True):
            # A saved kernel log alone can establish these milestones.
            result, ok = report.rm_runtime_verdict(self.fail, lines, live=live)
            self.assertFalse(ok)
            self.assertEqual(result["RM_PUBLICATION"], "CONFIRMEE")
            self.assertEqual(result["RM_DESACTIVATION"], "CONFIRMEE")
            self.assertEqual(result["RM_ETAPE"], "DESACTIVATION")
            self.assertEqual(result["RM_RESTITUTION"], "NON_CONFIRMEE")
            self.assertEqual(result["RM_RUNTIME_STOP"], "ECHEC")
            self.assertEqual(result["RM_QUARANTAINE"], "OUI")
            self.assertEqual(result["RM_KERNEL_RC"], "-116")
            self.assertEqual(result["FECS_CONTEXT_BYTES"], "0xeb100")
            self.assertEqual(result["BAR1_USERD"], "PASS")
            self.assertEqual(result["RM_WPR_ECHO_APRES_PMC"], "08000000")
            self.assertEqual(result["RM_VPR_REVALIDATION"], "CONFIRMEE")
            self.assertEqual(result["RM_RUNTIME_ACTIVATION"], "NON_DEMONTREE")
            self.assertEqual(result["RM_CLIENT_CLOSE"], "NON_CONFIRME")
            self.assertEqual(result["RUNLIST_OWNERSHIP"], "NON_ETABLIE")
            self.assertEqual(result["VRAM_OWNERSHIP"], "NON_ETABLIE")
            self.assertNotIn("LISTES_RESTITUEES", result)
            self.assertNotIn("RM_RESTITUTION_ETAPE", result)

    def test_historical_XfMMfQy8_reports_both_parked_pmu_differences(self):
        lines = teardown_failure()
        notes = [restore_note(0x203, 0x20), restore_note(0x303, 0x10),
                 restore_note(0x204, 0), restore_note(0x304, 1), restore_note(0x107, -116)]
        result, ok = self.verdict(lines[:-2] + notes + lines[-2:], live=True)
        self.assertFalse(ok)
        self.assertEqual(result["RM_RESTITUTION_ETAPE"], "LISTES_SUSPENDUES")
        self.assertEqual(result["RM_KERNEL_RC"], "-116")
        self.assertEqual(result["RM_QUARANTAINE"], "OUI")
        self.assertEqual({k: v for k, v in result.items() if k.startswith("RM_ECART_")}, {
            "RM_ECART_PMU_CPUCTL": "00000020 00000010", "RM_ECART_PMU_DMACTL": "00000000 00000001"})
        for key in ("RM_PMU_CPUCTL_FIN", "RM_PMU_DMACTL_FIN", "LISTES_RESTITUEES"):
            self.assertNotIn(key, result)

    def test_historical_tfp4XxN4_refused_wpr_position_before_realignment(self):
        lines = teardown_failure()
        notes = [restore_note(0x20c, 0), restore_note(0x30c, 2), restore_note(0x107, -116)]
        result, ok = self.verdict(lines[:-2] + notes + lines[-2:], live=True)
        self.assertFalse(ok)
        self.assertEqual(result["RM_RESTITUTION_ETAPE"], "LISTES_SUSPENDUES")
        self.assertEqual(result["RM_KERNEL_RC"], "-116")
        self.assertEqual({k: v for k, v in result.items() if k.startswith("RM_ECART_")}, {
            "RM_ECART_WPR_POSITION": "00000000 00000002"})
        for key in ("RM_WPR_ECHO_DECHARGEMENT", "RM_WPR_POSITION_RESTITUEE_FIN", "LISTES_RESTITUEES"):
            self.assertNotIn(key, result)

    def test_unload_echo_conflict_must_fail_at_parked_comparison(self):
        lines = teardown_failure()
        stage = restore_note(0x107, -116)
        pair = [restore_note(0x502, 0x08000000), restore_note(0x503, 0x00fffe02)]
        pos = [restore_note(0x20c, 0), restore_note(0x30c, 2)]
        result, ok = self.verdict(lines[:-2] + pos + pair + [stage] + lines[-2:], live=True)
        self.assertFalse(ok)
        self.assertEqual(result["RM_WPR_ECHO_DECHARGEMENT"], "08000000")
        self.assertEqual(result["RM_WPR_ECHO_SUSPENSION"], "00fffe02")
        self.assertEqual(result["RM_ECART_WPR_POSITION"], "00000000 00000002")
        self.assertEqual(result["RM_QUARANTAINE"], "OUI")
        self.assertNotIn("RM_WPR_POSITION_RESTITUEE_FIN", result)
        for bad in ([*pair, restore_note(0x10a, -116)], [*pair[::-1], stage], [pair[0], stage],
                    [*pair, *pair, stage], [*pair, *pos, stage],
                    [restore_note(0x203, 0), restore_note(0x303, 1), *pair, stage],
                    [pair[0], restore_note(0x503, 0x08000000), stage],
                    [restore_note(0x502, 0xbad00002), pair[1], stage],
                    [pair[0], restore_note(0x503, 6), stage]):
            self.assert_no_teardown_diagnosis(lines[:-2] + bad + lines[-2:])
        self.assertFalse(self.verdict(lines[:-2] + pair + transcript()[-2:], live=True)[1])

    def test_wpr_realignment_requires_the_full_stop_or_a_later_quarantine(self):
        lines = teardown_failure()
        pair = [restore_note(0x500, 0x00fffe02), restore_note(0x501, 0)]
        success = lines[:-2] + transcript()[-2:]
        for live in (False, True):
            previous, ok = self.verdict(success, live=live)
            self.assertTrue(ok)
            self.assertNotIn("RM_WPR_ECHO_DECHARGEMENT", previous)
            self.assertNotIn("RM_WPR_POSITION_RESTITUEE_FIN", previous)
            aligned = success[:-2] + pair + success[-2:]
            result, ok = self.verdict(aligned, live=live)
            self.assertTrue(ok)
            self.assertEqual(result, dict(previous, RM_WPR_ECHO_DECHARGEMENT="00fffe02",
                                          RM_WPR_POSITION_RESTITUEE_FIN=0))
            for key in self.files:
                self.assertFalse(self.verdict(aligned, live=live, **{key: ""})[1])
        for stage in range(8, 14):
            detail = [restore_note(0x100 + stage, -116)]
            if stage == 10:
                detail[:0] = [restore_note(0x20c, 0), restore_note(0x30c, 2)]
            failed = lines[:-2] + pair + detail + lines[-2:]
            result, ok = report.rm_runtime_verdict(self.fail, failed, live=True)
            self.assertFalse(ok)
            self.assertEqual(result["RM_WPR_ECHO_DECHARGEMENT"], "00fffe02")
            self.assertEqual(result["RM_WPR_POSITION_RESTITUEE_FIN"], 0)
            self.assertEqual(result["RM_RUNTIME_ACTIVATION"], "NON_DEMONTREE")
            self.assertEqual(result["RM_RESTITUTION"], "NON_CONFIRMEE")
            self.assertEqual(result["RM_KERNEL_RC"], "-116")
            self.assertEqual(result["RM_QUARANTAINE"], "OUI")
            self.assertNotIn("LISTES_RESTITUEES", result)
            if stage == 10:
                self.assertEqual(result["RM_ECART_WPR_POSITION"], "00000000 00000002")

    def test_vpr_cursor_realignment_accepts_paired_notes_and_rejects_orphans(self):
        lines = teardown_failure()
        wpr = [restore_note(0x500, 0x00fffe02), restore_note(0x501, 0)]
        vpr = [restore_note(0x504, 1), restore_note(0x505, 3)]
        success = lines[:-2] + transcript()[-2:]
        previous, ok = self.verdict(success, live=True)
        self.assertTrue(ok)
        aligned = success[:-2] + wpr + vpr + success[-2:]
        result, ok = self.verdict(aligned, live=True)
        self.assertTrue(ok)
        self.assertEqual(result, dict(
            previous,
            RM_WPR_ECHO_DECHARGEMENT="00fffe02",
            RM_WPR_POSITION_RESTITUEE_FIN=0,
            RM_VPR_POSITION_DECHARGEMENT=1,
            RM_VPR_POSITION_RESTITUEE_FIN=3,
        ))
        for bad in (
            vpr,
            [*wpr, vpr[0]],
            [*wpr, vpr[1], vpr[0]],
            [*wpr, restore_note(0x504, 2), vpr[1]],
            [*wpr, vpr[0], restore_note(0x505, 2)],
        ):
            with self.subTest(bad=bad):
                self.assertFalse(self.verdict(success[:-2] + bad + success[-2:], live=True)[1])

    def test_wpr_realignment_rejects_malformed_or_misplaced_notes(self):
        lines = teardown_failure()
        echo, pos = restore_note(0x500, 0x00fffe02), restore_note(0x501, 0)
        stage = restore_note(0x108, -116)
        for trailer in (transcript()[-2:], [stage, *lines[-2:]]):
            for broken in ([echo], [pos], [pos, echo], [echo, echo, pos], [echo, pos, pos],
                           [echo, pos, echo, pos], [echo, sample(0x123, 0), pos],
                           [echo, restore_note(0x502, 0), pos], [echo[:-1], pos], [echo, pos + "0"],
                           [restore_note(0x500, 0x1ffffe02), pos], [echo, restore_note(0x501, 2)]):
                with self.subTest(broken=broken):
                    self.assert_no_teardown_diagnosis(lines[:-2] + broken + trailer)
            log = lines[:-2] + trailer
            for i in range(len(log) + 1):
                if i != len(lines) - 2:
                    self.assert_no_teardown_diagnosis(log[:i] + [echo, pos] + log[i:])
        prefix = lines[:-2] + [echo, pos]
        for step in range(1, 8):
            self.assert_no_teardown_diagnosis(prefix + [restore_note(0x100 + step, -116)] + lines[-2:])
        self.assert_no_teardown_diagnosis(prefix + lines[-2:])
        self.assert_no_teardown_diagnosis(prefix + [stage] + lines[-1:])
        self.assert_no_teardown_diagnosis(prefix + transcript()[-2:-1])
        no_window = transcript()[:-2] + [echo, pos] + transcript()[-2:]
        self.assertFalse(self.verdict(no_window)[1])
        # A consistent earlier capture at position 1 cannot attest return to 0.
        shifted = {sample(0xd18, 0x08000000): sample(0xd18, 0x08000001),
                   sample(0xeb2, 0): sample(0xeb2, 1), sample(0xeb3, 0): sample(0xeb3, 1)}
        start = [shifted.get(s, s) for s in lines[:-2]]
        self.assertTrue(self.verdict(start + transcript()[-2:], live=True)[1])
        self.assert_no_teardown_diagnosis(start + [echo, pos] + transcript()[-2:])
        self.assert_no_teardown_diagnosis(start + [echo, pos, stage] + lines[-2:])

    def test_pmu_receipt_failure_with_and_without_final_reset_observations(self):
        lines = teardown_failure()
        stage = restore_note(0x106, -116)
        legacy, ok = self.verdict(lines[:-2] + [stage] + lines[-2:], live=True)
        self.assertFalse(ok)
        self.assertEqual(legacy["RM_RESTITUTION_ETAPE"], "PREUVE_PMU")
        self.assertEqual(legacy["RM_KERNEL_RC"], "-116")
        self.assertEqual(legacy["RM_QUARANTAINE"], "OUI")
        self.assertNotIn("RM_PMU_CPUCTL_FIN", legacy)
        self.assertNotIn("RM_PMU_DMACTL_FIN", legacy)
        for cpu, dma in ((0x10, 1), (0x20, 0), (0, 0), (0xabc00001, 0x80000009)):
            notes = [restore_note(0x403, cpu), restore_note(0x404, dma), stage]
            for live in (False, True):
                result, ok = self.verdict(lines[:-2] + notes + lines[-2:], live=live)
                self.assertFalse(ok)
                self.assertEqual(result, dict(legacy, RM_PMU_CPUCTL_FIN=f"{cpu:08x}",
                                              RM_PMU_DMACTL_FIN=f"{dma:08x}"))

    def assert_no_teardown_diagnosis(self, lines):
        result, ok = self.verdict(lines, live=True)
        self.assertFalse(ok)
        self.assertEqual(result["RM_RUNTIME_ACTIVATION"], "NON_DEMONTREE")
        for key in ("RM_PUBLICATION", "RM_DESACTIVATION", "RM_KERNEL_RC", "RM_RESTITUTION_ETAPE",
                    "RM_RUNTIME_STOP", "RM_QUARANTAINE", "BAR1_USERD", "LISTES_RESTITUEES",
                    "RM_PMU_CPUCTL_FIN", "RM_PMU_DMACTL_FIN",
                    "RM_WPR_ECHO_DECHARGEMENT", "RM_WPR_POSITION_RESTITUEE_FIN"):
            self.assertNotIn(key, result)
        self.assertFalse(any(key.startswith("RM_ECART_") for key in result))

    def test_final_pmu_pair_requires_exact_position_status_and_idle_words(self):
        lines = teardown_failure()
        cpu, dma = restore_note(0x403, 0x10), restore_note(0x404, 1)
        stage = restore_note(0x106, -116)
        diff = [restore_note(0x203, 0x20), restore_note(0x303, 0x10)]
        for broken in ([cpu], [dma], [dma, cpu], [cpu, cpu], [dma, dma], [cpu, dma, cpu, dma],
                       [cpu, dma, *diff], [*diff, cpu, dma], diff, [cpu, *diff, dma],
                       [cpu[:-1], dma], [cpu, dma + "0"], [cpu + " ", dma], [cpu, dma[:-1] + "z"]):
            with self.subTest(broken=broken):
                self.assert_no_teardown_diagnosis(lines[:-2] + broken + [stage] + lines[-2:])
        for bad in (0xffffffff, 0xbad00000, 0xbadfff01, 2, 0x12):
            self.assert_no_teardown_diagnosis(lines[:-2] + [restore_note(0x403, bad), dma, stage] + lines[-2:])
        for bad in (0xffffffff, 0xbad00000, 0xbadfff01, 2, 4, 6, 7):
            self.assert_no_teardown_diagnosis(lines[:-2] + [cpu, restore_note(0x404, bad), stage] + lines[-2:])
        for step in range(1, 14):
            if step != 6:
                notes = [cpu, dma, restore_note(0x100 + step, -116)]
                self.assert_no_teardown_diagnosis(lines[:-2] + notes + lines[-2:])
        other = teardown_failure(-5)
        self.assert_no_teardown_diagnosis(other[:-2] + [cpu, dma, restore_note(0x106, -5)] + other[-2:])
        self.assert_no_teardown_diagnosis(lines[:-2] + [cpu, dma] + lines[-2:])
        failure = lines[:-2] + [stage] + lines[-2:]
        success = lines[:-2] + transcript()[-2:]
        for log in (failure, success):
            for i in range(len(log) + 1):
                if log is failure and i == len(log) - 3:
                    continue
                self.assert_no_teardown_diagnosis(log[:i] + [cpu, dma] + log[i:])

    def test_teardown_requires_complete_sequence_and_matching_errno(self):
        lines = teardown_failure()
        for i, line in enumerate(lines):
            if "4c470d" in line or "4c470e" in line:
                continue  # Window mutations are covered separately.
            with self.subTest(line=line):
                for replacement in ([], [line, line], [line + "1"]):
                    self.assert_no_teardown_diagnosis(lines[:i] + replacement + lines[i + 1:])
        for rc in (0, 1, -4096, "-01"):
            self.assert_no_teardown_diagnosis(teardown_failure(rc))
        for bad in (lines[-1].replace("=0 ", "=1 "), lines[-1].replace("-116", "-5")):
            self.assert_no_teardown_diagnosis(lines[:-1] + [bad])
        self.assert_no_teardown_diagnosis(lines[:-2] + lines[-2:][::-1])
        self.assert_no_teardown_diagnosis(lines[:-2] + [restore_note(7, 0)] + lines[-2:])
        self.assert_no_teardown_diagnosis([line.replace("000eb100", "000eb101") for line in lines])
        self.assert_no_teardown_diagnosis([line for line in lines if "4c470ed" not in line])
        self.assert_no_teardown_diagnosis([line for line in lines if "4c470eb4" not in line])

    def test_teardown_stages_and_ordered_word_pairs(self):
        lines = teardown_failure(-5)
        steps = ("ACCES_GPU", "PROPRIETE_PCI", "GENERATION_AVANT", "RESERVATION", "DECHARGEMENT_FIRMWARE",
                 "PREUVE_PMU", "LISTES_SUSPENDUES", "DRAIN_PCI", "LIBERATION_RESERVATION",
                 "RESTITUTION_LISTES", "GENERATION_APRES", "FIN_PCI", "INVENTAIRE_FINAL")
        for i, name in enumerate(steps, 1):
            result, ok = self.verdict(lines[:-2] + [restore_note(0x100 + i, -5)] + lines[-2:], live=True)
            self.assertFalse(ok)
            self.assertEqual(result["RM_KERNEL_RC"], "-5")
            self.assertEqual(result["RM_RESTITUTION_ETAPE"], name)
        lines = teardown_failure()
        for step in (7, 10):
            for base, names in (
                    (0, "PFB_2008 PMU_10A3C0 PMU_10A3C4 PMU_CPUCTL PMU_DMACTL PMU_10A04C "
                        "PMU_HWCFG PMU_10AC08 REG_21644 SEC2_HWCFG SEC2_CPUCTL SEC2_DMACTL"),
                    (12, "WPR_POSITION VPR_POSITION WPR_DROITS_0 WPR_DROITS_1 WPR1_DEBUT WPR1_FIN "
                         "WPR2_DEBUT WPR2_FIN VPR_DEBUT VPR_FIN VPR_ETAT FWSEC_TAILLE FWSEC_BASE")):
                notes = []
                expected = {}
                for i, name in enumerate(names.split(), base):
                    notes.extend([restore_note(0x200 + i, i), restore_note(0x300 + i, ~i)])
                    expected["RM_ECART_" + name] = f"{i:08x} {0xffffffff - i:08x}"
                notes.append(restore_note(0x100 + step, -116))
                result, ok = self.verdict(lines[:-2] + notes + lines[-2:], live=True)
                self.assertFalse(ok)
                self.assertEqual(result["RM_RESTITUTION_ETAPE"], steps[step - 1])
                self.assertEqual({k: v for k, v in result.items() if k.startswith("RM_ECART_")}, expected)

    def test_invalid_teardown_details_never_fall_back_to_legacy(self):
        lines = teardown_failure()
        stage = restore_note(0x107, -116)
        first = [restore_note(0x200, 1), restore_note(0x300, 2)]
        second = [restore_note(0x20b, 3), restore_note(0x30b, 4)]
        other = [restore_note(0x20c, 5), restore_note(0x30c, 6)]
        for bad in ([stage, stage], [restore_note(0x100, -116)], [restore_note(0x10e, -116)],
                    [restore_note(0x107, -5)], [*first, restore_note(0x109, -116)],
                    first, [*first, stage, *second], [*first, *first, stage], [*second, *first, stage],
                    [*first, *other, stage], [*first[::-1], stage], [first[0], stage], [first[1], stage],
                    [first[0], second[1], stage], [first[0], restore_note(0x300, 1), stage],
                    [restore_note(0x219, 1), restore_note(0x319, 2), stage]):
            with self.subTest(bad=bad):
                self.assert_no_teardown_diagnosis(lines[:-2] + bad + lines[-2:])
        failure = teardown_failure(-5)
        self.assert_no_teardown_diagnosis(failure[:-2] + first + [restore_note(0x107, -5)] + failure[-2:])
        good = lines[:-2] + transcript()[-2:]
        self.assertTrue(self.verdict(good, live=True)[1])
        for extra in [*first, stage]:
            self.assert_no_teardown_diagnosis(good[:-2] + [extra] + good[-2:])
            self.assert_no_teardown_diagnosis(lines[:-3] + [extra] + lines[-3:])
            self.assert_no_teardown_diagnosis(lines + [extra])

    def test_activation_and_join_require_all_observations(self):
        lines = transcript()
        result, ok = self.verdict(lines)
        self.assertTrue(ok)
        self.assertEqual(result["RM_RUNTIME_ACTIVATION"], "PASS")
        self.assertEqual(result["LISTES_RESTITUEES"], "7/7")
        self.assertEqual(result["COHERENCE_CUDA"], "NON_MESUREE")
        for i, line in enumerate(lines):
            with self.subTest(line=line):
                self.assertFalse(self.verdict(lines[:i] + lines[i + 1:])[1])
                self.assertFalse(self.verdict(lines[:i] + [line] + lines[i:])[1])
                self.assertFalse(self.verdict(lines[:i] + [line + "1"] + lines[i + 1:])[1])
        for key in self.files:
            self.assertFalse(self.verdict(lines, **{key: ""})[1])

    def test_bad_worker_teardown_mixed_profiles_and_early_failure(self):
        lines = transcript()
        for extra in ("nvidia_rs: gp104 rm runtime stop generation=0 rc=-116",
                      "nvidia_rs: runtime worker teardown failed (-5)",
                      "nvidia_rs 0000:01:00.0: gp104 rm attach minor=0",
                      "nvidia_rs 0000:01:00.0: bringup note 4c470074 fffffffb"):
            self.assertFalse(self.verdict([*lines, extra])[1])
        result, ok = self.verdict(lines[:-4] + ["nvidia_rs 0000:01:00.0: gp104 rm first open rc=-116"])
        self.assertFalse(ok)
        self.assertEqual((result["RM_ETAPE"], result["RM_KERNEL_RC"]), ("FECS", "-116"))
        self.assertFalse(self.verdict(lines[:-2] + lines[-2:][::-1])[1])
        self.assertFalse(self.verdict(lines, **{"rm-attach.json": "{}"})[1])
        self.data["workers"][2][0]["pid"] += 1
        self.assertFalse(self.verdict(lines, **{"rm-runtime.json": json.dumps(self.data)})[1])

    def test_sm61_compute_report_accepts_verified_and_rejects_bad_fields(self):
        token = 0x513da229
        delta, qmd_payload, act_crc, grd_crc, in_crc = report._sm61_expected_values(token)
        sm_end = (1, 1, report.RM_SM61_END_LOW, report.RM_SM61_END_LOW)
        sm_counters = (1, report.RM_SM61_END_LOW, report.RM_SM61_END_LOW)
        sm_views = ((0, 1, 0, 0), sm_end, (0, 1, 0, 0))
        fifo = fifo_observations(count=8, elapsed=380000)
        for offset in (9, 14):
            for i, word in enumerate((3, LANE0[1], LANE0[3])):
                fifo[offset + i] = restore_note(0x670 + offset + i, word)
        samples = [
            *fifo, *engine_observations(),
            *userd_observations(4, 8, 60000, -1, 92000, 373000, 0, 1, 0, 0),
            *bar1_observations(get=report.RM_SM61_END_LOW, put=report.RM_SM61_END_LOW, gaps=4, first=120000, first_window=0),
            *l2_observations(2, 7, 8),
            *userd_views(gaps=0xd, active=sm_views, state=1, suspended=sm_views),
            *retirement_observations(token, views=(sm_end,) * 3),
            *internal_observations(8, lane0=sm_counters),
            *internal_observations(8, base=0x714, lane0=sm_counters),
            *resident_observations(token, final=sm_counters),
            *target_observations(0, 0x03000000, 0x03000000, 0x03000000, 0x03000000),
        ]

        def sm_notes(**overrides):
            words = [
                257, delta, qmd_payload, 257, act_crc, 767, grd_crc, in_crc,
                overrides.get("preempt", 0x001fe21c),
                overrides.get("unload", 0),
                overrides.get("final", 0x001fe21c),
                overrides.get("gr_intr", 0),
                overrides.get("gr_exc", 0),
                overrides.get("group_nz", 13755),
                overrides.get("group_diff", 4),
                overrides.get("stop", 0x001fe21c),
            ]
            for idx, key in ((0, "threads"), (1, "delta"), (2, "payload"), (3, "act_n"),
                             (4, "act_crc"), (5, "grd_n"), (6, "grd_crc"), (7, "in_crc")):
                if key in overrides:
                    words[idx] = overrides[key]
            return [restore_note(0x750 + i, w) for i, w in enumerate(words)]

        def build(notes, *, push=0x1fe214, signal=0x1fe215):
            lines = self.pfifo_log(0)
            i = lines.index(restore_note(0x624, 0x801fe221))
            execution = [push, signal, 0, 0, 0, token, 1, 0x7e, 0, token, 0x7f, token]
            lines[i:i] = [*samples, *notes]
            lines[i:i] = [restore_note(0x650 + j, value) for j, value in enumerate(execution)]
            return lines

        for preempt, unload in ((0x001fe21c, 0), (0x801fe21c, 1)):
            result, ok = self.pfifo_verdict(build(sm_notes(preempt=preempt, unload=unload)), execute=True)
            self.assertTrue(ok)
            self.assertEqual(result["RM_CE"], "SM61_VRAM_PUIS_RETIREE")
            self.assertFalse(any(k.startswith("RM_SM61_DMA_") for k in result))
            self.assertEqual(result["RM_SM61_COMPUTE"], "PASS")
            self.assertEqual(result["RM_SM61_GR_FECS_UNLOAD"], unload)
            self.assertEqual(result["RM_SM61_ACTIVE_CHECKSUM"], f"{act_crc:08x}")
            self.assertEqual(result["RM_SM61_GUARD_CHECKSUM"], f"{grd_crc:08x}")
            self.assertEqual(result["RM_SM61_INPUT_CHECKSUM"], f"{in_crc:08x}")

        for bad in (
            sm_notes(threads=256),
            sm_notes(delta=delta ^ 1),
            sm_notes(payload=qmd_payload ^ 2),
            sm_notes(act_crc=act_crc ^ 1),
            sm_notes(grd_crc=grd_crc ^ 1),
            sm_notes(in_crc=in_crc ^ 1),
            sm_notes(gr_intr=1),
            sm_notes(gr_exc=2),
            sm_notes(final=0x801fe21c),
            sm_notes(stop=0x801fe21c),
            sm_notes(unload=2),
            sm_notes(group_nz=63),
        ):
            with self.subTest(bad=bad):
                self.assertFalse(self.pfifo_verdict(build(bad), execute=True)[1])
        self.assertFalse(self.pfifo_verdict(build(sm_notes(), push=0x1fe216, signal=0x1fe217), execute=True)[1])
        # Reproduce quarantine at LISTES_SUSPENDUES after RM_DESACTIVATION=CONFIRMEE:
        # SM61 telemetry must be preserved while verdict stays False and LISTES_RESTITUEES absent.
        full = build(sm_notes())
        stage6 = full.index(restore_note(6, 0)) + 1
        teardown = [
            restore_note(0x20c, 0), restore_note(0x30c, 2),
            restore_note(0x20d, 3), restore_note(0x30d, 1),
            restore_note(0x107, -116),
            *teardown_failure()[-2:],
        ]
        q_result, q_ok = self.pfifo_verdict(full[:stage6] + teardown, execute=True)
        self.assertFalse(q_ok)
        self.assertEqual(q_result["RM_DESACTIVATION"], "CONFIRMEE")
        self.assertEqual(q_result["RM_RUNTIME_ACTIVATION"], "NON_DEMONTREE")
        self.assertEqual(q_result["RM_RESTITUTION_ETAPE"], "LISTES_SUSPENDUES")
        self.assertEqual(q_result["RM_ECART_WPR_POSITION"], "00000000 00000002")
        self.assertEqual(q_result["RM_ECART_VPR_POSITION"], "00000003 00000001")
        self.assertEqual(q_result["RM_SM61_COMPUTE"], "PASS")
        self.assertEqual(q_result["RM_SM61_THREADS"], 257)
        self.assertEqual(q_result["RM_PFIFO_JETON"], f"{token:08x}")
        self.assertNotIn("LISTES_RESTITUEES", q_result)

        # SM61 coherent sysmem DMA report: notes 0x76a..=0x76d paired with 0x750..=0x75f.
        dma_tail = [restore_note(0x76a + i, v) for i, v in enumerate((0x20001, 0x20002, 0x20003, 0x00012345))]
        # Exercise both paths, including immediate convergence without resident/target notes.
        immediate = build(sm_notes() + dma_tail)
        start = immediate.index(restore_note(0x658, 0))
        end = immediate.index(restore_note(0x750, 257))
        immediate[start:end] = [
            restore_note(0x658, 1), restore_note(0x659, token), restore_note(0x65a, 0x7f),
            restore_note(0x65b, token), *fifo_observations(count=17, elapsed=10101), *engine_observations(),
            *userd_observations(6, 17, 10101, 10101, 10101, 10101, 1, 1, 1, 0),
            *bar1_observations(get=report.RM_SM61_END_LOW, put=report.RM_SM61_END_LOW), *l2_observations(),
            *userd_views(active=(sm_end,) * 3, suspended=(sm_end,) * 3),
            *retirement_observations(token, views=(sm_end,) * 3),
            *internal_observations(17, lane0=sm_counters),
            *internal_observations(17, base=0x714, lane0=sm_counters),
        ]
        for log in (immediate, build(sm_notes() + dma_tail)):
            dma_res, dma_ok = self.pfifo_verdict(log, execute=True)
            self.assertTrue(dma_ok)
            self.assertEqual(dma_res["RM_CE"], "SM61_DMA_PUIS_RETIREE")
            self.assertEqual(dma_res["RM_SM61_DMA_FLUSH_PFN"], "0x20001")
            self.assertEqual(dma_res["RM_SM61_DMA_INPUT_PFN"], "0x20002")
            self.assertEqual(dma_res["RM_SM61_DMA_OUTPUT_PFN"], "0x20003")
            self.assertEqual(dma_res["RM_SM61_DMA_FLUSH_SAVED"], "00012345")
            self.assertEqual(dma_res["COHERENCE_CUDA"], "NON_MESUREE")
            self.assertEqual(dma_res["LISTES_RESTITUEES"], "7/7")
            self.assertEqual(dma_res["RM_SM61_DMA_TLB"], "NON_MESURE")
        ack = [restore_note(0x76e, 0x200010)]
        observed, ok = self.pfifo_verdict(build(sm_notes() + dma_tail + ack), execute=True)
        self.assertTrue(ok)
        self.assertEqual(observed["RM_SM61_DMA_TLB"], "ACQUITTE_SOUS_MASTER")
        self.assertEqual(observed["COHERENCE_CUDA"], "NON_MESUREE")
        self.assertNotIn("RM_RESERVATION_21MIO", observed)
        prefix = [restore_note(0x76f, 0x1fda00), restore_note(0x770, 0x1fe200),
                  restore_note(0x771, 8)]
        full = sm_notes() + dma_tail + ack
        ctx, ok = self.pfifo_verdict(build(full + prefix), execute=True)
        self.assertTrue(ok)
        self.assertEqual(ctx["RM_RESERVATION_21MIO"], "PASS")
        self.assertEqual(ctx["RM_PREFIXE_PRIVE_INVALIDATIONS"], "8/8")
        self.assertEqual(ctx["RM_PREFIXE_PRIVE_DEBUT"], "0x1fda00000")
        self.assertEqual(ctx["RM_PREFIXE_PRIVE_FIN_EXCLUE"], ctx["RM_RESERVATION_DEBUT"])
        self.assertEqual(ctx["COHERENCE_CUDA"], "NON_MESUREE")
        for bad in (prefix[:1], prefix[1:], prefix[::-1], prefix + prefix,
                    [restore_note(0x76f, 0x1fda01)] + prefix[1:],
                    [prefix[0], restore_note(0x770, 0x1fe201), prefix[2]],
                    prefix[:2] + [restore_note(0x771, 7)]):
            self.assertFalse(self.pfifo_verdict(build(full + bad), execute=True)[1])
        self.assertFalse(self.pfifo_verdict(build(full[:-1] + prefix), execute=True)[1])
        for tail in (ack, dma_tail[:-1] + ack, ack + dma_tail, dma_tail + ack + ack,
                     dma_tail + [restore_note(0x76e, 0)], dma_tail + [restore_note(0x76e, 0x200020)]):
            with self.subTest(dma_ack=tail):
                self.assertFalse(self.pfifo_verdict(build(sm_notes() + tail), execute=True)[1])
        for bad in (sm_notes(act_crc=act_crc ^ 1), sm_notes(grd_crc=grd_crc ^ 1), sm_notes(in_crc=in_crc ^ 1)):
            self.assertFalse(self.pfifo_verdict(build(bad + dma_tail), execute=True)[1])
        # Quarantine after RM_DESACTIVATION=CONFIRMEE preserves RM_SM61_DMA_* without LISTES_RESTITUEES.
        dma_full = build(sm_notes() + dma_tail)
        dma_stage6 = dma_full.index(restore_note(6, 0)) + 1
        dq_res, dq_ok = self.pfifo_verdict(dma_full[:dma_stage6] + teardown, execute=True)
        self.assertFalse(dq_ok)
        self.assertEqual(dq_res["RM_DESACTIVATION"], "CONFIRMEE")
        self.assertEqual(dq_res["RM_SM61_DMA_OUTPUT_PFN"], "0x20003")
        self.assertNotIn("LISTES_RESTITUEES", dq_res)
        # Reject duplicate/zero/out-of-range PFNs, bad saved flush, and truncated/orphan tails.
        for bad_tail in (
            [restore_note(0x76a + i, v) for i, v in enumerate((0x20001, 0x20001, 0x20003, 0x1))],
            [restore_note(0x76a + i, v) for i, v in enumerate((0, 0x20002, 0x20003, 0x1))],
            [restore_note(0x76a + i, v) for i, v in enumerate((0x100000, 0x20002, 0x20003, 0x1))],
            [restore_note(0x76a + i, v) for i, v in enumerate((0x20001, 0x20002, 0x20003, 0xffffffff))],
            dma_tail[:3] + [restore_note(0x76d, 0xbadf1000)],
            dma_tail[:1], dma_tail[:2], dma_tail[:3], dma_tail[1:],
            dma_tail[::-1], dma_tail * 2, dma_tail[:1] + dma_tail,
        ):
            with self.subTest(bad_tail=bad_tail):
                self.assertFalse(self.pfifo_verdict(build(sm_notes() + bad_tail), execute=True)[1])
        self.assertFalse(self.pfifo_verdict(build(dma_tail), execute=True)[1])

    def test_sm61_gr_sample_refusals_decode_cleanly(self):
        for stage, reg, value, rc in (
            (54, 0x400100, 0x00000010, -116),
            (57, 0x409b00, 0x801fe21c, -116),
            (25, 0x400100, 0x00000001, -116),
            (25, 0x2640, 0x00002000, -116),
            (47, 0x2100, 0x10000000, -116),
            (48, 0x2100, 0x10000000, -116),
        ):
            with self.subTest(stage=stage, reg=hex(reg)):
                self.assertTrue(report.rm_pfifo_sample(stage, reg, value, rc, execute=True, shared=True))
        for stage, reg, value, rc in (
            (25, 0x400100, 0x00000001, -5),
            (25, 0x400100, 0x00000001, -116),
        ):
            with self.subTest(bad=(stage, hex(reg), rc)):
                self.assertFalse(report.rm_pfifo_sample(stage, reg, value, rc, execute=False, shared=True))
        self.assertFalse(report.rm_pfifo_sample(54, 0x400100, 0xbadf1000, -116, execute=True, shared=True))
        self.assertTrue(report.rm_pfifo_sample(54, 0x400100, 0xbadf1000, -5, execute=True, shared=True))

    def test_mmu_fault_notes_decode_read_only_snapshot(self):
        keys = (*report.RM_FIFO_OBSERVATIONS[:9], *report.RM_ENGINE_KEYS[:6], *report.RM_MMU_FAULT_KEYS)
        vals = {k: 0 for k in keys}
        vals[0x670], vals[0x671], vals[0x672], vals[0x673] = 0xb000000c, 0, 0x7f, 0x10000200
        vals[0x677] = 0xd0003000
        vals[0x691], vals[0x692] = 0x40007121, 0x400071e1
        # bit 6 == 1 -> HUB (bGpc = bit6 ^ 1), bit 7 == 1 -> WRITE, fault_type == 6 (RO_VIOLATION), client == 0x01
        vals[0x764] = 0x10000000
        vals[0x765] = 0x00000001
        vals[0x766] = 0x801fe21c
        vals[0x767] = 0x004060c8
        vals[0x768] = 0x00000002
        vals[0x769] = 0x000001c6
        fields = report.rm_fifo_observations(vals, keys, stage=48)
        self.assertIsNotNone(fields)
        self.assertEqual(fields["RM_PFIFO_MMU_INTR"], "10000000")
        self.assertEqual(fields["RM_PFIFO_MMU_FAULT_ID"], "00000001")
        self.assertEqual(fields["RM_PFIFO_MMU_FAULT_INST"], "801fe21c")
        self.assertEqual(fields["RM_PFIFO_MMU_FAULT_VA"], "02004060c8")
        self.assertEqual(fields["RM_PFIFO_MMU_FAULT_INFO"], "000001c6")
        self.assertEqual(fields["RM_PFIFO_MMU_FAULT_TYPE"], "RO_VIOLATION")
        self.assertEqual(fields["RM_PFIFO_MMU_FAULT_ACCES"], "WRITE")
        self.assertEqual(fields["RM_PFIFO_MMU_FAULT_CLIENT_TYPE"], "HUB")
        self.assertEqual(fields["RM_PFIFO_MMU_FAULT_CLIENT_ID"], "01")
        # Truncated MMU fault snapshot must be rejected.
        self.assertIsNone(report.rm_fifo_observations(vals, keys[:-1], stage=48))
        # Independent coverage of bit 6 == 0 (GPC) and bit 7 == 0 (READ).
        vals[0x769] = 0x00000106
        fields_rd_ro = report.rm_fifo_observations(vals, keys, stage=48)
        self.assertEqual(fields_rd_ro["RM_PFIFO_MMU_FAULT_TYPE"], "RO_VIOLATION")
        self.assertEqual(fields_rd_ro["RM_PFIFO_MMU_FAULT_ACCES"], "READ")
        self.assertEqual(fields_rd_ro["RM_PFIFO_MMU_FAULT_CLIENT_TYPE"], "GPC")
        self.assertEqual(fields_rd_ro["RM_PFIFO_MMU_FAULT_CLIENT_ID"], "01")
        vals[0x769] = 0x00000202
        fields_rd = report.rm_fifo_observations(vals, keys, stage=48)
        self.assertEqual(fields_rd["RM_PFIFO_MMU_FAULT_TYPE"], "PTE")
        self.assertEqual(fields_rd["RM_PFIFO_MMU_FAULT_ACCES"], "READ")
        self.assertEqual(fields_rd["RM_PFIFO_MMU_FAULT_CLIENT_TYPE"], "GPC")
        self.assertEqual(fields_rd["RM_PFIFO_MMU_FAULT_CLIENT_ID"], "02")
