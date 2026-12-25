"""CPU-only exercise of the kernel's GP104 trial filter on the RM client wire."""
import ctypes
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

import test_rm_attach as client


ADAPTER = r"""
#include <stdbool.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#include "ioctl_policy.h"
#include "gp104_rm_attach.h"
int allow(int control, unsigned int command, const u8 *top, size_t size,
          const u8 *params, size_t length)
{
    struct nv_rs_request req;
    return !nv_rs_plan(command, 1, NULL, &req) &&
           gp104_rm_runtime_wire(control, req.command, req.size) &&
           size == req.size && gp104_rm_runtime_top(req.command, top) &&
           gp104_rm_runtime_params(req.command, top, params, length);
}
"""


def request(call):
    cmd, *fields = call
    params = b""
    if cmd == 0xc04846d2:
        top = struct.pack("<II64s", 0, 0, b"580.178.04")
    elif cmd == 0xc90046c8:
        top = bytes(2304)
    elif cmd == 0xc0104629:
        top = struct.pack("<IIII", client.ROOT, *fields, client.INVALID)
    elif cmd == 0xc030462b:
        params = fields.pop()
        top = struct.pack("<IIIIQQIIII", *fields, 0x1000 if params else 0,
                          0, len(params), 0, client.INVALID, 0)
    else:
        obj, control, words = fields
        params = struct.pack("<I", 256 if control == 0x205 else 0) + bytes(4 * (len(words) - 1))
        top = struct.pack("<IIIIQII", client.ROOT, obj, control, 0, 0x1000,
                          len(params), client.INVALID)
    return cmd, top, params


class RuntimeFilter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        library = Path(work.name) / "filter.so"
        includes = Path(__file__).resolve().parents[2] / "kernel-open/nvidia"
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fPIC",
                        "-shared", "-I", str(includes), "-x", "c", "-", "-o", str(library)],
                       text=True, input=ADAPTER, check=True)
        cls.allow = ctypes.CDLL(str(library)).allow
        cls.allow.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_char_p,
                              ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]

    def admitted(self, cmd, top, params, control=True):
        return self.allow(control, cmd, top, len(top), params, len(params))

    def test_native_client_only(self):
        self.assertEqual(len(client.CALLS), 19)
        for i, call in enumerate(client.CALLS):
            with self.subTest(call=i):
                cmd, top, params = request(call)
                self.assertTrue(self.admitted(cmd, top, params))
                self.assertFalse(self.admitted(cmd, top, params, control=False))
                self.assertFalse(self.admitted(cmd ^ (1 << 30), top, params))
                self.assertFalse(self.admitted(cmd + (1 << 16), top + b"\0", params))
                if params:
                    self.assertFalse(self.admitted(cmd, top, params[:-1]))
                xfer = struct.pack("<IIQ", cmd & 255, len(top), 0x2000)
                self.assertFalse(self.admitted(0xc01046d3, xfer, b""))

    def test_reject_other_escapes(self):
        for escape in set(range(256)) - {0xd2, 0xc8, 0x29, 0x2a, 0x2b}:
            self.assertFalse(self.admitted(0xc0204600 | escape, bytes(32), b""))

    def test_reject_substitutions_before_dispatch(self):
        for index, offset, value in (
                (0, 0, 1), (0, 8, 0), (2, 12, 0x41),
                (3, 0, 0xc1d0f000), (3, 8, 0x101), (3, 12, 4), (3, 16, 0),
                (7, 4, 0), (7, 12, 0x3e), (7, 24, 1), (7, 28, 1), (7, 36, 1),
                (8, 12, 0xc06f), (8, 32, 368), (10, 4, client.ROOT),
                (11, 8, 0x20801303), (12, 24, 8), (13, 8, client.ROOT)):
            with self.subTest(call=index, offset=offset):
                cmd, top, params = request(client.CALLS[index])
                changed = top[:offset] + struct.pack("<I", value) + top[offset + 4:]
                self.assertFalse(self.admitted(cmd, changed, params))

    def test_reject_other_gpu_and_device_options(self):
        for index in (6, 7, 8):
            cmd, top, params = request(client.CALLS[index])
            for offset in range(0, len(params) if index == 7 else 4, 4):
                with self.subTest(call=index, offset=offset):
                    changed = bytearray(params)
                    changed[offset] ^= 1
                    self.assertFalse(self.admitted(cmd, top, bytes(changed)))


if __name__ == "__main__":
    unittest.main()
