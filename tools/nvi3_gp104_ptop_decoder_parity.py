#!/usr/bin/env python3
"""C3B: compare the existing offline PTOP oracle with the native Rust decoder.
Only synthetic vectors; no hardware acquisition, module operations or firmware.
"""
import argparse
import copy
import hashlib
import itertools
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PIN = '611158b93c5b295336ac3f41be098dac897dcbed'
ORACLE = 'tools/nvi3_gp104_nvdec_ptop_evidence.py'
NATIVE = 'src/nvidia/src/gpu/gp104_nvdec_ownership.rs'
TEST = 'gpu::gp104_nvdec_ownership::tests::independent_ptop_decoder_parity'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path):
    raw = (ROOT / path).read_bytes()
    expected = subprocess.check_output(['git', 'show', f'{PIN}:{path}'], cwd=ROOT)
    if path == NATIVE:
        # C3C.1D: exact reviewed FIFO policy change only.
        require(
            sha(expected) == '24d39b176391e9d405a95a353da26d5f90ad7732676963a42873df883bf6a5f6',
            'historical native digest mismatch',
        )
        old = b'            || !row\n                .fault_ids()\n                .iter()\n                .zip(topology.lanes)\n                .all(|(&a, b)| a == u32::from(topology.fault_base) + u32::from(b))\n'
        new = b'            || !row.fault_ids().iter().zip(topology.lanes).all(|(&a, b)| {\n                let base = engine_discovery::EngineArchitecture::Gp104\n                    .effective_pbdma_base(topology.fault_base);\n                a == u32::from(base) + u32::from(b)\n            })\n'
        require(expected.count(old) == 1, 'historical FIFO anchor drift')
        expected = expected.replace(old, new, 1)
        require(
            sha(expected) == '9e98fdb596f475075c544f08ee2a30af3d3405a1ffdc97f8879946aa86621428',
            'reviewed native digest mismatch',
        )
    require(raw == expected, f'checkpoint source drift: {path}')
    return sha(raw)


def fixture(count, runlist, lanes, fault, reset, irq, tag, fault_base,
            order=(1, 2, 3), start=0, gap=1):
    masks = [0] * count
    for lane in lanes:
        masks[lane] = 1 << runlist
    data = 0x84000 | (fault << 3) | 5
    enum = (runlist << 21) | (reset << 9) | (irq << 15) | (tag << 26) | 0x3e
    raw = {1: data, 2: enum, 3: 67}
    words = [0] * 64
    for j, kind in enumerate(order):
        words[start + j * gap] = raw[kind] | (0x80000000 if j < 2 else 0)
    snap = dict(boot0=0x134000a1, cfg=(fault_base << 16) | count, masks=masks, words=words)
    expected = dict(instance=0, mmu_fault_id=fault, reset_bit=reset,
                    interrupt_bit=irq, runlist=runlist, fifo_tag=tag, pbdmas=list(lanes),
                    enum_reset_mask=hex(1 << reset), device_type=16, base='0x84000')
    return snap, expected


def cases():
    for count in range(1, 17):
        for runlist in range(16):
            for nlanes in range(1, min(2, count) + 1):
                lanes = [count - 1] if nlanes == 1 else [0, count - 1]
                yield (f'grid_{count}_{runlist}_{nlanes}', *fixture(
                    count, runlist, lanes, (count + runlist) % 32,
                    (2 * runlist + nlanes - 1) % 32, (3 * runlist + count) % 32,
                    (runlist + count) % 16, (count * 17 + runlist) % 256))
    for order in itertools.permutations((1, 2, 3)):
        yield ('order_' + ''.join(map(str, order)), *fixture(
            16, 15, [0, 15], 31, 31, 31, 15, 255, order, 59, 2))
    base, expected = fixture(2, 2, [0, 1], 31, 7, 0, 0, 0)
    s = copy.deepcopy(base)
    s['words'][0] |= 3 << 8  # Volta-only upper fault bits must be ignored.
    yield 'pascal_fault_mask', s, expected
    s = copy.deepcopy(base)
    s['words'][3] = 7  # unrelated completed type-only chain
    yield 'unrelated_chain', s, expected
    s = copy.deepcopy(base)
    s['masks'][0] |= 1 << 31
    yield 'unrelated_pbdma_bit', s, expected
    def bad(name, mutate):
        s = copy.deepcopy(base)
        mutate(s)
        return name, s, None
    for name, value in [('wrong_chip', 0x136000a1), ('boot_all_ones', 0xffffffff), ('boot_bad', 0xbad00000)]:
        yield bad(name, lambda s, v=value: s.update(boot0=v))
    for name, value in [('count_zero', 0), ('count_17', 17), ('count_mismatch', 1), ('cfg_all_ones', 0xffffffff), ('cfg_bad', 0xbad00002)]:
        yield bad(name, lambda s, v=value: s.update(cfg=v))
    for name, masks in [('no_lane', [0, 0]), ('mask_all_ones', [4, 0xffffffff]), ('mask_bad', [4, 0xbad00000]), ('short_masks', [4]), ('long_masks', [4, 4, 0])]:
        yield bad(name, lambda s, v=masks: s.update(masks=v))
    s, _ = fixture(3, 2, [0, 1, 2], 31, 7, 0, 0, 0)
    yield 'three_lanes', s, None
    for name, index, value in [
        ('word_all_ones', 63, 0xffffffff), ('word_bad', 63, 0xbad00000),
        ('wrong_base', 0, base['words'][0] ^ 0x1000),
        ('wrong_instance', 0, base['words'][0] | (1 << 26)),
        ('invalid_data_bit30', 0, base['words'][0] | (1 << 30)),
        ('missing_data_validity', 0, base['words'][0] & ~4),
        ('missing_enum_validity', 1, base['words'][1] & ~4),
        ('missing_data', 0, 0), ('missing_enum', 1, 0),
        ('missing_type', 2, 0), ('other_type', 2, 7),
        ('duplicate_kind', 1, base['words'][0]),
        ('unterminated_tail', 63, 0x80000001),
    ]:
        yield bad(name, lambda s, i=index, v=value: s['words'].__setitem__(i, v))
    yield bad('duplicate_nvdec', lambda s: s['words'].__setitem__(slice(3, 6), s['words'][:3]))


def vectors(decode):
    lines, counts, seen = [], [0, 0], set()
    for name, s, expected in cases():
        require(name not in seen, 'duplicate vector name')
        seen.add(name)
        try:
            actual = decode(s)
        except ValueError:
            require(expected is None, f'oracle refused positive: {name}')
            actual = None
        else:
            require(expected is not None, f'oracle accepted negative: {name}')
            require(all(actual[k] == v for k, v in expected.items()), f'oracle field mismatch: {name}')
        accept = int(actual is not None)
        counts[0 if accept else 1] += 1
        values = [accept, s['boot0'], s['cfg'], len(s['masks']), *s['masks'], *s['words']]
        if accept:
            lanes = actual['pbdmas']
            values += [actual['instance'], actual['mmu_fault_id'], actual['reset_bit'],
                       actual['interrupt_bit'], actual['runlist'], actual['fifo_tag'],
                       lanes[0], lanes[1] if len(lanes) == 2 else 0, len(lanes),
                       (s['cfg'] >> 16) & 255, int(actual['enum_reset_mask'], 16)]
        lines.append(name + ' ' + ' '.join(map(str, values)))
    require(counts == [505, 28], f'vector count drift: {counts}')
    return ('\n'.join(lines) + '\n').encode(), counts


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--json-out', type=Path, required=True)
    a = p.parse_args()
    output = a.json_out.resolve()
    require(not output.exists(), 'output already exists')
    hashes = {path: pinned(path) for path in (ORACLE, NATIVE)}
    # Import the existing oracle, but invoke ONLY its pure decode function.
    from nvi3_gp104_nvdec_ptop_evidence import decode
    data, (positive, negative) = vectors(decode)
    with tempfile.TemporaryDirectory(prefix='nvdriver-gp104-ptop-') as tmp:
        path = Path(tmp) / 'vectors.txt'
        path.write_bytes(data)
        env = dict(os.environ, NV_RS_GP104_PTOP_VECTORS=str(path))
        run = subprocess.run(['cargo', 'test', '--locked', '-p', 'nv-rs-core', '--lib', TEST,
                              '--', '--ignored', '--exact', '--nocapture'], cwd=ROOT, env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        print(run.stdout, end='')
        marker = f'GP104_PTOP_RUST_PARITY positive={positive} negative={negative}'
        require(run.returncode == 0 and marker in run.stdout and '1 passed; 0 failed' in run.stdout,
                'Rust parity test failed or was not executed')
    require(hashes == {path: pinned(path) for path in (ORACLE, NATIVE)}, 'source drift during test')
    report = dict(checkpoint=PIN, head=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                  source_sha256=hashes, vectors_sha256=sha(data), positive_cases=positive,
                  negative_cases=negative, rust_decoder_parity=True, error_variant_parity=False,
                  physical_gpu_access=False, hardware_ownership_proven=False,
                  firmware_executed=False, firmware_admitted=False)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    print(f'NVDRIVER_GP104_NATIVE_PTOP_DECODER_PARITY=PASS positive_cases={positive} negative_cases={negative} gpu=false firmware_admitted=false')
    print(f'REPORT={output}')


if __name__ == '__main__':
    main()
