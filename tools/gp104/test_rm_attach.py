"""Offline checks of RM ioctl envelopes, ordering, rejection and descriptor cleanup."""
import contextlib
import ctypes
import io
import json
import os
from pathlib import Path
import stat
import struct
import unittest
from unittest import mock

import rm_attach as rm


# One request list, with independent ABI sizes and expected parent relationships.
ROOT, DEVICE, SUB = 0xc1d00001, 0x5c100001, 0x5c100002
CARD = [1, 0, 1, 0, 0, 0x10de, 0x1be0, 256, 19, 0xdb000000, 1 << 24, 0xb0000000, 1 << 28, 0]
INVALID = 0xffffffff
PROBED = [256] + [INVALID] * 63 + [0] * 32
EMPTY = [INVALID] * 32
INFO = [256, 0, 0, 0, 0, 256, 0, INVALID]
USED = [256, 1, 0, 0, 0, 256, 0, INVALID]
CALLS = [
    (0xc04846d2,), (0xc90046c8,), (0xc030462b, 0, 0, 0, 0, b""),
    (0xc020462a, ROOT, 0x214, PROBED), (0xc020462a, ROOT, 0x201, EMPTY),
    (0xc020462a, ROOT, 0x201, [256] + [INVALID] * 31),
    (0xc020462a, ROOT, 0x205, INFO),
    (0xc030462b, ROOT, ROOT, DEVICE, 0x80, struct.pack("<14I", 0, ROOT, *([0] * 10), 2, 0)),
    (0xc030462b, ROOT, DEVICE, SUB, 0x2080, bytes(4)),
    (0xc020462a, ROOT, 0x205, USED),
    (0xc020462a, SUB, 0x20800142, [256]),
    (0xc020462a, SUB, 0x20801701, [0x130, 4, 0xa1, 0]),
    (0xc020462a, SUB, 0x20801801, [0x1be010de, 0x1bf01043, 0xa1, 0x1be0]),
    (0xc0104629, DEVICE, SUB), (0xc0104629, ROOT, DEVICE),
    (0xc020462a, ROOT, 0x205, INFO), (0xc020462a, ROOT, 0x201, EMPTY),
    (0xc020462a, ROOT, 0x214, PROBED), (0xc0104629, 0, ROOT),
]


class RmAttach(unittest.TestCase):
    def setUp(self):
        # Even a regression in the profile guard must never reach actual /dev nodes.
        self.enterContext(mock.patch.object(os, "open", side_effect=AssertionError))
        self.issued = 0
        self.opened = []
        self.closed = []
        self.fault = None
        self.change = None

    @contextlib.contextmanager
    def descriptor(self, name):
        self.opened.append((name, self.issued))
        try:
            yield 41 if name == rm.CTL else 42
        finally:
            self.closed.append(name)

    def reply(self, fd, cmd, buf, mutable):
        index = self.issued
        self.issued += 1
        expected, *args = CALLS[index]
        self.assertEqual((fd, cmd, len(buf), mutable), (41, expected, cmd >> 16 & 0x3fff, True))
        if self.fault == index:
            raise OSError("ioctl failed")
        if cmd == 0xc04846d2:
            self.assertEqual(bytes(buf), struct.pack("<II64s", 0, 0, b"580.178.04"))
            buf[4] = 1
        elif cmd == 0xc90046c8:
            self.assertEqual(buf, bytes(2304))
            struct.pack_into("<B3xIBBBxHHIH2xQQQQI12x", buf, 0, *CARD)
        elif cmd == 0xc030462b:
            client, parent, obj, klass, params = args
            fields = struct.unpack("<IIIIQQIIII", buf)
            self.assertEqual(fields[:4], (client, parent, obj, klass))
            self.assertEqual(fields[5:], (0, len(params), 0, INVALID, 0))
            if params:
                self.assertEqual(ctypes.string_at(fields[4], len(params)), params)
            else:
                self.assertEqual(fields[4], 0)
                struct.pack_into("<II", buf, 8, ROOT, 0x41)
            struct.pack_into("<I", buf, 40, 0)
        elif cmd == 0xc020462a:
            obj, ctrl, output = args
            fields = struct.unpack("<IIIIQII", buf)
            self.assertEqual(fields[:4], (ROOT, obj, ctrl, 0))
            self.assertEqual(fields[5:], (4 * len(output), INVALID))
            params = (ctypes.c_uint32 * len(output)).from_address(fields[4])
            if ctrl == 0x205:
                self.assertEqual(params[0], 256)
            params[:] = output
            struct.pack_into("<I", buf, 28, 0)
        else:
            self.assertEqual(struct.unpack("<IIII", buf), (ROOT, *args, INVALID))
            struct.pack_into("<I", buf, 12, 0)
        if self.change is not None and index == self.change[0]:
            buf[self.change[1]] ^= 1
        return 0

    def run_client(self, profiles=((19, 0xa1, 0xdb000000),) * 3):
        with mock.patch.object(rm, "profile", side_effect=profiles), \
                mock.patch.object(rm, "node", self.descriptor), \
                mock.patch.object(rm.fcntl, "ioctl", self.reply):
            return rm.measure()

    def test_control_open_attach_free_and_last_close(self):
        data = self.run_client()
        self.assertEqual(self.issued, len(CALLS))
        self.assertEqual(self.opened, [(rm.CTL, 0), (rm.GPU, 5)])
        self.assertEqual(self.closed, [rm.GPU, rm.CTL])
        self.assertEqual(data["in_use"], [0, 1, 0])
        self.assertEqual(data["attached"], [[], [256], []])
        rm.validate(json.loads(json.dumps(data)))

    def test_runtime_options_are_strictly_ordered(self):
        output = io.StringIO()
        with mock.patch.object(rm, "measure", return_value={}) as measure, \
                contextlib.redirect_stdout(output):
            for args in ([], ["--runtime"], ["--runtime", "--reserve-compute"],
                         ["--runtime", "--reserve-compute", "--test-extension"],
                         ["--runtime", "--reserve-compute", "--hold-gr"],
                         ["--runtime", "--reserve-compute", "--hold-gr", "--pfifo"],
                         ["--runtime", "--reserve-compute", "--hold-gr", "--pfifo", "--execute"]):
                rm.main(args)
            self.assertEqual(measure.call_args_list, [
                mock.call(runtime=False, reserve_compute=False, test_extension=False, hold_gr=False, pfifo=False, execute=False),
                mock.call(runtime=True, reserve_compute=False, test_extension=False, hold_gr=False, pfifo=False, execute=False),
                mock.call(runtime=True, reserve_compute=True, test_extension=False, hold_gr=False, pfifo=False, execute=False),
                mock.call(runtime=True, reserve_compute=True, test_extension=True, hold_gr=False, pfifo=False, execute=False),
                mock.call(runtime=True, reserve_compute=True, test_extension=False, hold_gr=True, pfifo=False, execute=False),
                mock.call(runtime=True, reserve_compute=True, test_extension=False, hold_gr=True, pfifo=True, execute=False),
                mock.call(runtime=True, reserve_compute=True, test_extension=False, hold_gr=True, pfifo=True, execute=True),
            ])
            measure.reset_mock()
            for args in (["--reserve-compute"], ["--reserve-compute", "--runtime"],
                         ["--runtime", "--runtime"], ["--runtime", "--reserve"],
                         ["--runtime", "--reserve-compute", "--reserve-compute"],
                         ["--test-extension"], ["--runtime", "--test-extension"],
                         ["--reserve-compute", "--test-extension"],
                         ["--runtime", "--test-extension", "--reserve-compute"],
                         ["--test-extension", "--runtime", "--reserve-compute"],
                         ["--pfifo"], ["--runtime", "--pfifo"], ["--runtime", "--reserve-compute", "--pfifo"],
                         ["--runtime", "--reserve-compute", "--pfifo", "--hold-gr"],
                         ["--runtime", "--reserve-compute", "--test-extension", "--pfifo"],
                         ["--runtime", "--reserve-compute", "--hold-gr", "--pfifo", "--pfifo"],
                         ["--execute"], ["--runtime", "--execute"], ["--pfifo", "--execute"],
                         ["--runtime", "--reserve-compute", "--hold-gr", "--execute"],
                         ["--runtime", "--reserve-compute", "--hold-gr", "--execute", "--pfifo"],
                         ["--runtime", "--reserve-compute", "--hold-gr", "--pfifo", "--execute", "--execute"],
                         ["--runtime", "--reserve-compute", "--test-extension", "--pfifo", "--execute"],
                         ["--hold-gr"], ["--runtime", "--hold-gr"],
                         ["--reserve-compute", "--hold-gr"],
                         ["--runtime", "--hold-gr", "--reserve-compute"],
                         ["--hold-gr", "--runtime", "--reserve-compute"],
                         ["--runtime", "--reserve-compute", "--hold-gr", "--hold-gr"],
                         ["--runtime", "--reserve-compute", "--hold-gr", "--test-extension"],
                         ["--runtime", "--reserve-compute", "--test-extension", "--hold-gr"],
                         ["--runtime", "--reserve-compute", "--test-extension", "--test-extension"]):
                with self.subTest(args=args), self.assertRaisesRegex(ValueError, "unexpected arguments"):
                    rm.main(args)
            measure.assert_not_called()
        self.assertEqual(output.getvalue(), "{}\n" * 7)

    def test_invalid_profiles_do_not_read_the_host(self):
        with mock.patch.object(Path, "read_text", side_effect=AssertionError), \
                mock.patch.object(os, "geteuid", side_effect=AssertionError):
            for call in (rm.profile, rm.measure):
                for args in ((False, True), (True, 1), (1, False), (True, "N"), (None, False),
                             (False, False, True), (False, True, True), (True, False, True),
                             (False, False, False, True), (False, True, False, True),
                             (True, False, False, True), (True, True, True, True),
                             (True, True, False, 1), (True, True, False, None),
                             (True, True, False, True, False, True), (True, True, False, True, True, 1),
                             (True, True, True, True, True, True),
                             (True, True, 1), (True, True, None), (True, True, "N")):
                    with self.subTest(call=call, args=args), self.assertRaisesRegex(ValueError, "invalid profile"):
                        call(*args)

    def test_report_requires_the_real_open_and_cleanup(self):
        import report
        prefix = "nvidia_rs 0000:01:00.0: "
        probe = prefix + "Rust PCI/DMA preparation complete; runtime_engines=0 (engine initialization and CUDA disabled)"
        opened = prefix + "gp104 rm attach minor=0 boot0=134000a1 boot42=134a1000 capacity=00000208"
        data = self.run_client()
        files = {"identity": "verified", "rm-closed": "verified", "rm-apertures": "unchanged",
                 "rm-attach.json": json.dumps(data)}

        def verdict(*messages):
            files["kernel.log"] = "\n".join(messages)
            with mock.patch.object(Path, "is_file", lambda p: p.name in files), \
                    mock.patch.object(Path, "read_text", lambda p, **kw: files[p.name]):
                return report.verdict(Path("attempt"), "gp104-rm-attach", live=True)

        result, ok = verdict(probe, opened)
        self.assertTrue(ok)
        self.assertEqual(result["RM_PCI_ATTACH"], "PASS")
        self.assertEqual(result["RM_RUNTIME_ACTIVATION"], "NON_ATTEINT")
        for events in ((opened,), (probe,), (opened, probe), (probe, opened, opened),
                       (probe, opened[:-1] + "0"), (probe, opened, prefix + "bringup note 4c470407 00000208")):
            self.assertFalse(verdict(*events)[1])
        for name in ("rm-closed", "rm-apertures", "identity", "rm-attach.json"):
            with mock.patch.dict(files, {name: ""}):
                self.assertFalse(verdict(probe, opened)[1])
        files["rm-attach.json"] = json.dumps(dict(data, attached=[[], [256], [256]]))
        self.assertFalse(verdict(probe, opened)[1])

    def test_each_failed_ioctl_stops_and_closes(self):
        for i in range(len(CALLS)):
            with self.subTest(call=i):
                self.issued, self.closed, self.fault = 0, [], i
                with self.assertRaises(OSError):
                    self.run_client()
                self.assertEqual(self.issued, i + 1)
                self.assertEqual(self.closed, [rm.CTL] if i < 5 else [rm.GPU, rm.CTL])

    def test_corrupt_envelope_and_nonzero_rm_status(self):
        for index, offset in ((0, 4), (1, 72), (1, 16), (2, 12), (2, 40), (3, 28),
                              (7, 8), (9, 28), (10, 4), (13, 12), (18, 12)):
            with self.subTest(call=index, offset=offset):
                self.issued, self.closed, self.change = 0, [], (index, offset)
                with self.assertRaises(ValueError):
                    self.run_client()
                self.assertEqual(self.issued, index + 1)
                self.assertEqual(self.closed[-1], rm.CTL)

    def test_changed_profile_prevents_open_or_result(self):
        for step in (1, 2):
            profiles = [(19, 0xa1, 0xdb000000)] * 3
            profiles[step] = (19, 0xa1, 0xdc000000)
            self.issued, self.closed = 0, []
            with self.assertRaises(ValueError):
                self.run_client(profiles)
            self.assertEqual(self.closed, [rm.CTL] if step == 1 else [rm.GPU, rm.CTL])

    def test_reject_incomplete_or_inconsistent_record(self):
        data = self.run_client()
        for key in data:
            with self.subTest(missing=key), self.assertRaises(ValueError):
                rm.validate({k: v for k, v in data.items() if k != key})
        for key, value in (("schema", True), ("irq", 42), ("revision", 0),
                           ("gpu_id", 256.0), ("in_use", [0, True, 0]),
                           ("id_info", [INFO] * 3), ("client", 0xc1d00002),
                           ("architecture", [0x130, 0, 0xa1, 0]), ("runtime", True),
                           ("attached", [[], [256], [256]]), ("freed", [DEVICE, SUB, ROOT])):
            with self.subTest(field=key), self.assertRaises(ValueError):
                rm.validate({**data, key: value})

    def test_no_stock_fallback_and_close_on_identity_race(self):
        before = os.stat_result((stat.S_IFCHR | 0o600, 1, 1, 1, 0, 0, 0, 0, 0, 0))
        device = mock.Mock(st_mode=before.st_mode, st_rdev=os.makedev(10, 42),
                           st_uid=0, st_dev=1, st_ino=1)
        with mock.patch.object(Path, "read_text", return_value="10:42"), \
                mock.patch.object(Path, "resolve", return_value=Path("/fake/misc")), \
                mock.patch.object(Path, "lstat", return_value=device), \
                mock.patch.object(os, "open", return_value=19) as opened, \
                mock.patch.object(os, "fstat", return_value=before), \
                mock.patch.object(os, "close") as closed:
            for name in ("nvidiactl", "nvidia0", "nvidia-rsctl", "nvidia-rs-rmapi-gpu1"):
                with self.assertRaises(ValueError), rm.node(name):
                    self.fail("unexpected open")
            opened.assert_not_called()
            with self.assertRaises(ValueError), rm.node(rm.GPU):
                self.fail("descriptor mismatch")
            opened.assert_called_once()
            closed.assert_called_once_with(19)

    def test_wrong_profile_aborts_before_open(self):
        def read(path):
            if path.name == "tainted":
                return "0"
            if path.name == "cmdline":
                return ("systemd.unit=multi-user.target module_blacklist=nvidia,nvidia_drm,"
                        "nvidia_uvm,nvidia_modeset,nvidia_peermem,nouveau")
            return wrong if path.name == name else rm.PARAMETERS[path.name]

        with mock.patch.object(os, "geteuid", return_value=0), \
                mock.patch.object(Path, "exists", return_value=False), \
                mock.patch.object(Path, "read_text", read):
            for name, wrong in (("gp104_rm_attach_check", "N"), ("gp104_rm_reserve_compute", "Y"),
                                ("gp104_rm_test_extension", "Y"), ("gp104_rm_hold_gr", "Y"), ("gp104_rm_pfifo", "Y"),
                                ("gp104_rm_execute", "Y"), ("gp104_rm_shared_ce", "Y"), ("gp104_rm_userd_l2", "Y"),
                                ("gp104_rm_resident_end", "Y"), ("gp104_rm_ce_copy", "Y"),
                                ("gp104_rm_sm61_compute", "Y"), ("gp104_rm_sm61_dma", "Y"),
                                ("gp104_rm_context_prefix", "Y")):
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, name):
                    rm.measure()


if __name__ == "__main__":
    unittest.main()
