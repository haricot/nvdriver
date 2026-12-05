#!/usr/bin/env python3
"""Offline GP104 native PTOP note envelope audit; no hardware access or admission."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

BASE = 0x4c470200
NOTE = re.compile(r'\bbringup note\s+([0-9a-f]{8})\s+([0-9a-f]{8})(?:\s|$)', re.I)
BDF = re.compile(r'(?<![0-9a-f:])0000:01:00\.0(?![0-9a-f.])', re.I)
MAX_BYTES = 16 * 1024 * 1024


def require(ok, why):
    if not ok:
        raise ValueError(why)


def parse(raw):
    require(len(raw) <= MAX_BYTES, 'input too large')
    rows = []
    for line in raw.decode('utf-8', errors='strict').splitlines():
        if not BDF.search(line):
            continue
        match = NOTE.search(line)
        if match:
            code, value = (int(x, 16) for x in match.groups())
            if BASE <= code <= BASE + 0xff:
                rows.append((code, value))
    require(len(rows) >= 6, 'missing native PTOP frame')
    require(rows[0] == (BASE, 1) and rows[-1] == (BASE, 2), 'not one successful frame')
    require([c for c, _ in rows[1:5]] == list(range(BASE+2, BASE+6)), 'header order')
    boot, cfg, pmc, reset = (v for _, v in rows[1:5])
    count = cfg & 255
    require((boot >> 20) & 0xfff == 0x134 and 1 <= count <= 16, 'chip or PBDMA bounds')
    expected = [BASE, *range(BASE+2, BASE+6), *range(BASE+0x10, BASE+0x10+count), *range(BASE+0x40, BASE+0x80), BASE]
    require([c for c, _ in rows] == expected, 'missing, repeated, unexpected or out-of-order notes')
    masks = [v for _, v in rows[5:5+count]]
    words = [v for _, v in rows[5+count:-1]]
    require(all(v != 0xffffffff and v >> 20 != 0xbad for v in [boot, cfg, pmc, *masks, *words]), 'invalid register response')
    require(reset != 0 and reset & (reset-1) == 0, 'reset mask is not one bit')
    return dict(schema='gp104-native-ptop-envelope-v1', input_sha256=hashlib.sha256(raw).hexdigest(),
                pci='0000:01:00.0', envelope_valid=True, boot0=boot, cfg=cfg, pmc_enable=pmc,
                enum_reset_mask=reset, masks=masks, words=words,
                physical_origin_authenticated=False, topology_semantics_validated=False,
                hardware_ownership_proven=False, physical_gpu_access=False,
                firmware_executed=False, firmware_admitted=False)


def fixture(count=2):
    return [(BASE,1),(BASE+2,0x134000a1),(BASE+3,count),(BASE+4,128),(BASE+5,128),
            *[(BASE+0x10+i,4) for i in range(count)],
            *[(BASE+0x40+i,v) for i,v in enumerate([0x800840fd,0x80400e3e,67]+[0]*61)],(BASE,2)]


def render(rows, pci='0000:01:00.0'):
    return ''.join(f'[ 1.0] nvidia_rs {pci}: bringup note {c:08x} {v:08x}\n' for c,v in rows).encode()


def self_test():
    for count in (1,2,16):
        r=parse(render(fixture(count)))
        require(len(r['masks'])==count and len(r['words'])==64, 'positive fixture')
    a=fixture()
    bad=[b'',render(a[:-1]),render(a+a),render(a[:2]+a[3:]),render(a[:5]+[a[5]]+a[5:]),
         render(a[:5]+[a[6],a[5]]+a[7:]),render(a[:-1]+[(BASE,3)]),
         render(a[:-1]+[(BASE+1,0xfffffffb),a[-1]]),render(a,pci='0000:02:00.0'),
         render(a[:1]+[(BASE+2,0x136000a1)]+a[2:]),render(a[:2]+[(BASE+3,17)]+a[3:]),
         render(a[:4]+[(BASE+5,3)]+a[5:]),render(a[:7]+[(a[7][0],0xffffffff)]+a[8:]),
         render(a[:7]+[(a[7][0],0xbad00200)]+a[8:]),render(a[:5]+[(BASE+0x30,0)]+a[5:])]
    for raw in bad:
        try:
            parse(raw)
        except ValueError:
            continue
        raise AssertionError('negative fixture accepted')
    print(f'NVDRIVER_GP104_NATIVE_PTOP_RECEIPT_SELF_TEST=PASS positive_cases=3 negative_cases={len(bad)} gpu=false firmware_admitted=false')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    modes=p.add_mutually_exclusive_group(required=True)
    modes.add_argument('--self-test',action='store_true')
    modes.add_argument('--kernel-log',type=Path)
    p.add_argument('--json-out',type=Path)
    a=p.parse_args()
    if a.self_test:
        require(a.json_out is None,'self-test has no output file')
        self_test()
        return
    require(a.json_out is not None,'--json-out required')
    require(a.kernel_log.is_file() and not a.json_out.exists(),'regular input file and new output required')
    with a.kernel_log.open('rb') as f:
        result=parse(f.read(MAX_BYTES+1))
    with a.json_out.open('x') as f:
        json.dump(result,f,indent=2)
        f.write('\n')
    print('NVDRIVER_GP104_NATIVE_PTOP_RECEIPT=PASS envelope_only=true firmware_admitted=false')
    print(f'REPORT={a.json_out}')


if __name__=='__main__':
    try:
        main()
    except (ValueError,OSError) as exc:
        print(f'NVDRIVER_GP104_NATIVE_PTOP_RECEIPT=REFUSED reason={exc}',file=sys.stderr)
        sys.exit(1)
