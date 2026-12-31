"""Synthetic private-node and procfs observations for the first-owner trial."""
import contextlib
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import unittest
from unittest import mock

import rm_attach as rm
import test_rm_attach as client


WORKER = dict(name="nvidia_rs_rt0", pid=431, start_ticks=720, flags=0x00208040)
SAMPLES = [[], [], [WORKER], [dict(WORKER, flags=0x00208000)], []]
PROFILES = ((False, False, False, False, False, "gp104-rm-runtime"),
            (True, False, False, False, False, "gp104-rm-reserve"),
            (True, True, False, False, False, "gp104-rm-extension"),
            (True, False, True, False, False, "gp104-rm-gr"),
            (True, False, True, True, False, "gp104-rm-pfifo"),
            (True, False, True, True, True, "gp104-rm-execute"))


def profile_switches(reserve, extension, hold, pfifo, execute):
    return {"gp104_rm_reserve_compute": "Y" if reserve else "N",
            "gp104_rm_test_extension": "Y" if extension else "N",
            "gp104_rm_hold_gr": "Y" if hold else "N",
            "gp104_rm_pfifo": "Y" if pfifo else "N",
            "gp104_rm_execute": "Y" if execute else "N",
            "gp104_rm_shared_ce": "Y" if execute else "N",
            "gp104_rm_userd_l2": "Y" if execute else "N",
            "gp104_rm_resident_end": "N",
            "gp104_rm_ce_copy": "N",
            "gp104_rm_sm61_compute": "N",
            "gp104_rm_sm61_dma": "N",
            "gp104_rm_context_prefix": "N"}


class RuntimeClient(unittest.TestCase):
    def setUp(self):
        # Reuse the independent native ioctl fixture including its os.open guard.
        self.wire = client.RmAttach()
        self.wire.setUp()
        self.addCleanup(self.wire.doCleanups)
        self.stderr = self.enterContext(contextlib.redirect_stderr(io.StringIO()))

    def measure_client(self, samples, reserve_compute, test_extension=False, hold_gr=False, pfifo=False, execute=False):
        self.wire.issued, self.wire.opened, self.wire.closed = 0, [], []
        with mock.patch.object(rm, "runtime_workers", side_effect=samples), \
                mock.patch.object(rm, "node", self.wire.descriptor), \
                mock.patch.object(rm.fcntl, "ioctl", self.wire.reply):
            return rm.measure(runtime=True, reserve_compute=reserve_compute,
                              test_extension=test_extension, hold_gr=hold_gr, pfifo=pfifo, execute=execute)

    def run_client(self, samples=SAMPLES, reserve_compute=False, test_extension=False, hold_gr=False, pfifo=False, execute=False):
        with mock.patch.object(rm, "profile", return_value=(19, 0xa1, 0xdb000000)) as profile:
            flags = (reserve_compute, test_extension, hold_gr, pfifo, execute)
            data = self.measure_client(samples, *flags)
            self.assertEqual(profile.call_args_list, [mock.call(True, *flags)] * 3)
            return data

    def test_runtime_profiles_are_distinct_with_the_same_client_and_worker(self):
        ordinary = self.run_client()
        for *flags, name in PROFILES:
            data = self.run_client(SAMPLES, *flags)
            self.assertEqual(data, dict(ordinary, profile=name))
            self.assertEqual(self.wire.issued, 19)
            self.assertEqual(self.wire.closed, [rm.GPU, rm.CTL])
            rm.validate_runtime(json.loads(json.dumps(data)), *flags)
            with self.assertRaises(ValueError):
                rm.validate(data)
            others = [p for *_, p in PROFILES if p != name]
            for other in others + ["gp104-rm-attach", "gp104-rm-unknown"]:
                with self.subTest(expected=name, actual=other), self.assertRaisesRegex(ValueError, "runtime profile"):
                    rm.validate_runtime(dict(data, profile=other), *flags)
            with self.assertRaises(ValueError):
                rm.validate_runtime(dict(data, workers=[[], [], [], []]), *flags)

    def test_invalid_runtime_selection_cannot_validate_a_saved_record(self):
        data = self.run_client(reserve_compute=True, test_extension=True)
        for flags in ((1, True), (None, False), (False, True), (True, 1), (True, None),
                      (True, False, 1), (True, False, None), (False, False, True), (True, True, True),
                      (True, False, False, True), (False, False, True, True),
                      (True, True, True, True), (True, False, True, 1),
                      (True, False, True, False, True), (True, False, True, True, 1),
                      (True, True, True, True, True)):
            with self.subTest(flags=flags), self.assertRaisesRegex(ValueError, "invalid profile"):
                rm.validate_runtime(data, *flags)

    def test_execute_needs_every_prerequisite_and_excludes_extension(self):
        from itertools import product
        valid = {(True, *flags): name for *flags, name in PROFILES}
        valid[(False,) * 6] = "gp104-rm-attach"
        for flags in product((False, True), repeat=6):
            with self.subTest(flags=flags):
                if flags in valid:
                    self.assertEqual(rm.selected_profile(*flags)[0], valid[flags])
                else:
                    with self.assertRaisesRegex(ValueError, "invalid profile"):
                        rm.selected_profile(*flags)

    def test_worker_brackets_same_19_requests(self):
        data = self.run_client()
        self.assertEqual(self.wire.issued, 19)
        self.assertEqual(self.wire.opened, [(rm.CTL, 0), (rm.GPU, 5)])
        self.assertEqual(self.wire.closed, [rm.GPU, rm.CTL])
        self.assertIn("GP104_RM_STAGE=gpu-open\n", self.stderr.getvalue())
        self.assertEqual(data["workers"], SAMPLES[1:])
        self.assertEqual(data["profile"], "gp104-rm-runtime")
        rm.validate_runtime(json.loads(json.dumps(data)))
        with self.assertRaises(ValueError):
            rm.validate(data)

    def test_refusal_prevents_more_requests_and_closes(self):
        for index, value, count, closed in (
                (0, [WORKER], 0, []), (1, [WORKER], 5, [rm.CTL]),
                (2, [], 5, [rm.GPU, rm.CTL]),
                (2, [dict(WORKER, flags=64)], 5, [rm.GPU, rm.CTL]),
                (3, [dict(WORKER, start_ticks=721)], 16, [rm.GPU, rm.CTL]),
                (4, [WORKER], 16, [rm.GPU, rm.CTL])):
            samples = deepcopy(SAMPLES)
            samples[index] = value
            with self.subTest(sample=index):
                with self.assertRaises(ValueError):
                    self.run_client(samples)
                self.assertEqual(self.wire.issued, count)
                self.assertEqual(self.wire.closed, closed)

    def test_no_retry_after_failed_dispatch(self):
        for i in range(len(client.CALLS)):
            with self.subTest(i=i):
                self.wire.fault = i
                with self.assertRaises(OSError):
                    self.run_client()
                self.assertEqual(self.wire.issued, i + 1)
                self.assertEqual(self.wire.closed, [rm.CTL] if i < 5 else [rm.GPU, rm.CTL])

    def test_saved_record_is_strict(self):
        data = self.run_client()
        for key in data:
            with self.subTest(key=key), self.assertRaises(ValueError):
                rm.validate_runtime({k: v for k, v in data.items() if k != key})
        for field in ({"schema": 2.0}, {"profile": "gp104-rm-attach"}, {"extra": True},
                      {"workers": SAMPLES}, {"workers": [[], [], [], []]},
                      {"workers": [[WORKER]] * 4}, {"in_use": [0, False, 0]}):
            with self.subTest(field=field), self.assertRaises(ValueError):
                rm.validate_runtime({**data, **field})
        for worker in (None, {}, dict(WORKER, name="nvidia_rs_rt1"), dict(WORKER, flags=0x40),
                       dict(WORKER, pid=True), dict(WORKER, flags=-1), dict(WORKER, extra=True),
                       dict(WORKER, pid=432), dict(WORKER, start_ticks=720.0)):
            bad = deepcopy(data)
            bad["workers"][2] = [worker]
            with self.subTest(worker=worker), self.assertRaises(ValueError):
                rm.validate_runtime(bad)

    def runtime_files(self):
        files = dict(rm.RUNTIME_PARAMETERS, tainted="0", irq="19", revision="a1", vendor="10de",
                     device="1be0", subsystem_vendor="1043", subsystem_device="1bf0",
                     cmdline="systemd.unit=multi-user.target module_blacklist=nvidia,nvidia_drm,"
                             "nvidia_uvm,nvidia_modeset,nvidia_peermem,nouveau",
                     resource="db000000 dbffffff 200\nb0000000 bfffffff 200\n0 0 0\n"
                              "c0000000 c1ffffff 200")
        graphics = Path("/sys/class/graphics")
        dirs = {rm.PCI: [], graphics: [graphics / "fbcon"]}
        self.enterContext(mock.patch.object(os, "geteuid", return_value=0))
        self.enterContext(mock.patch.object(Path, "exists", return_value=False))
        self.enterContext(mock.patch.object(Path, "is_symlink", return_value=True))
        self.enterContext(mock.patch.object(Path, "read_text", lambda p: files[p.name]))
        self.enterContext(mock.patch.object(Path, "iterdir", lambda p: iter(dirs[p])))
        self.enterContext(mock.patch.object(Path, "resolve", lambda p, strict: {
            rm.PCI / "driver": Path("/sys/bus/pci/drivers/nvidia_rs"),
            rm.PCI / "driver/module": rm.MODULE}[p]))
        return files, dirs

    def test_exact_profile_and_framebuffer_removal(self):
        switches = dict(gp104_rm_initial="Y", gp104_rm_runtime="Y", runtime_engines="Y",
                        gp104_display_handoff="Y", gp104_nvdec_scrub="Y", gp104_rm_attach_check="N")
        self.assertEqual(rm.RUNTIME_PARAMETERS, dict(rm.PARAMETERS, **switches))
        self.assertEqual(rm.PARAMETERS["gp104_rm_reserve_compute"], "N")
        self.assertEqual(rm.PARAMETERS["gp104_rm_test_extension"], "N")
        self.assertEqual(rm.PARAMETERS["gp104_rm_hold_gr"], "N")
        self.assertEqual(rm.PARAMETERS["gp104_rm_pfifo"], "N")
        self.assertEqual(rm.PARAMETERS["gp104_rm_execute"], "N")
        self.assertEqual(rm.PARAMETERS["gp104_rm_shared_ce"], "N")
        self.assertEqual(rm.PARAMETERS["gp104_rm_userd_l2"], "N")
        self.assertEqual(rm.PARAMETERS["gp104_rm_resident_end"], "N")
        self.assertEqual(rm.EXECUTE_PARAMETERS["gp104_rm_resident_end"], "N")
        self.assertEqual(rm.PARAMETERS["gp104_rm_ce_copy"], "N")
        self.assertEqual(rm.EXECUTE_PARAMETERS["gp104_rm_ce_copy"], "N")
        self.assertEqual(rm.PARAMETERS["gp104_rm_sm61_compute"], "N")
        self.assertEqual(rm.EXECUTE_PARAMETERS["gp104_rm_sm61_compute"], "N")
        self.assertEqual(rm.PARAMETERS["gp104_rm_sm61_dma"], "N")
        self.assertEqual(rm.EXECUTE_PARAMETERS["gp104_rm_sm61_dma"], "N")
        self.assertEqual(rm.PARAMETERS["gp104_rm_context_prefix"], "N")
        self.assertEqual(rm.EXECUTE_PARAMETERS["gp104_rm_context_prefix"], "N")
        self.assertEqual(rm.RESERVE_PARAMETERS, dict(rm.RUNTIME_PARAMETERS, gp104_rm_reserve_compute="Y"))
        self.assertEqual(rm.EXTENSION_PARAMETERS, dict(rm.RESERVE_PARAMETERS, gp104_rm_test_extension="Y"))
        self.assertEqual(rm.GR_PARAMETERS, dict(rm.RESERVE_PARAMETERS, gp104_rm_hold_gr="Y"))
        self.assertEqual(rm.PFIFO_PARAMETERS, dict(rm.GR_PARAMETERS, gp104_rm_pfifo="Y"))
        self.assertEqual(rm.EXECUTE_PARAMETERS, dict(rm.PFIFO_PARAMETERS, gp104_rm_execute="Y",
                                                     gp104_rm_shared_ce="Y", gp104_rm_userd_l2="Y"))
        for name, value in switches.items():
            self.assertNotEqual(rm.PARAMETERS[name], value)
        files, dirs = self.runtime_files()
        for *flags, profile in PROFILES:
            files.update(profile_switches(*flags))
            self.assertEqual(rm.profile(True, *flags), (19, 0xa1, 0xdb000000))
            for name in switches:
                with self.subTest(name=name, profile=profile), \
                        mock.patch.dict(files, {name: rm.PARAMETERS[name]}), \
                        self.assertRaisesRegex(ValueError, name):
                    rm.profile(True, *flags)
            for parent, name in ((Path("/sys/class/graphics"), "fb0"), (rm.PCI, "simple-framebuffer.0")):
                with mock.patch.dict(dirs, {parent: [parent / name]}), \
                        self.assertRaisesRegex(ValueError, "display handoff"):
                    rm.profile(True, *flags)

    def test_parameters_are_reread_before_each_open_and_after_close(self):
        files, _ = self.runtime_files()
        for *flags, profile in PROFILES:
            switches = profile_switches(*flags)
            files.update(switches)
            self.assertEqual(self.measure_client(SAMPLES, *flags)["profile"], profile)
            for name, value in switches.items():
                changed = "N" if value == "Y" else "Y"
                for step, count, closed in ((0, 0, []), (1, 5, [rm.CTL]), (2, 19, [rm.GPU, rm.CTL])):
                    values = iter([value] * step + [changed])

                    def read(path):
                        return next(values) if path.name == name else files[path.name]

                    with self.subTest(profile=profile, name=name, step=step), \
                            mock.patch.object(Path, "read_text", read):
                        with self.assertRaisesRegex(ValueError, name):
                            self.measure_client(SAMPLES, *flags)
                        self.assertEqual(self.wire.issued, count)
                        self.assertEqual(self.wire.closed, closed)


class WorkerSnapshot(unittest.TestCase):
    def test_proc_stat_uses_kernel_flags_and_start_time(self):
        task = Path("/fixture/431")
        proc = mock.Mock()
        proc.iterdir.return_value = [Path("/fixture/other"), task]
        row = b"431 (nvidia_rs_rt0) I 2 0 0 0 0 2129984 " + b"0 " * 12 + b"720 0 0\n"
        with mock.patch.object(Path, "read_bytes", return_value=row) as read:
            self.assertEqual(rm.runtime_workers(proc), [WORKER])
            read.return_value = row.replace(b"nvidia_rs_rt0", b"unrelated \xff) task")
            self.assertEqual(rm.runtime_workers(proc), [])
            read.side_effect = FileNotFoundError
            self.assertEqual(rm.runtime_workers(proc), [])
        for malformed in (b"", row[:30], row.replace(b"431", b"42"), row.replace(b" I ", b" D ")):
            with mock.patch.object(Path, "read_bytes", return_value=malformed), \
                    self.assertRaises(ValueError):
                rm.runtime_workers(proc)
