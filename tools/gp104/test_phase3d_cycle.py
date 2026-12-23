"""Only synthetic states. No MMIO, physical firmware or hardware evidence."""
from dataclasses import replace
import itertools
import unittest

from phase3d_cycle import ReplayChecks, outcome


class Completion(unittest.TestCase):
    normal = dict(recovery_entry=False, reset=[0, 0], launcher=0, status=0, state=[0])
    complete = ReplayChecks(scrub_complete=True, sec2_load_verified=True, wpr1_active_before=True,
                            wpr1_inactive_after=True, wpr2_inactive_after=True, pmu_retired=True,
                            sec2_retired=True, window_restored=True, runlists_restored=(True,) * 7)

    def test_return_needs_all_seven_independent_readbacks(self):
        for values in itertools.product((False, True), repeat=7):
            trial = replace(self.complete, runlists_restored=values)
            self.assertEqual(outcome(self.normal, trial), "MODEL_COMPLETE" if all(values)
                             else "LISTS_UNVERIFIED")
        for values in ((), (True,) * 6, (True,) * 8):
            self.assertEqual(outcome(self.normal, replace(self.complete, runlists_restored=values)),
                             "LISTS_UNVERIFIED")

    def test_no_implied_postcondition_or_recovery(self):
        for reason, fields in (
            ("PREFIX_INCOMPLETE", ("scrub_complete", "sec2_load_verified", "wpr1_active_before")),
            ("WPR_UNVERIFIED", ("wpr1_inactive_after", "wpr2_inactive_after")),
            ("RETURN_UNVERIFIED", ("pmu_retired", "sec2_retired", "window_restored")),
        ):
            for name in fields:
                self.assertEqual(outcome(self.normal, replace(self.complete, **{name: False})), reason)

    def test_earlier_error_survives_successful_final_status(self):
        for reset in ([0x65, 0], [0, 0x56], [0], []):
            self.assertEqual(outcome(dict(self.normal, reset=reset), self.complete), "RESET_ERROR")
        for changes in (dict(launcher=0x65), dict(status=0xffff), dict(state=[1])):
            self.assertEqual(outcome(dict(self.normal, **changes), self.complete), "UNLOAD_ERROR")
        self.assertEqual(outcome(dict(self.normal, recovery_entry=True), self.complete), "RESET_ONLY")
