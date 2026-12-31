# SPDX-License-Identifier: MIT
# Run with python3 -IB tests/gp104-context/test_client.py
def test_client():
    """CPU contract, including cleanup on I/O failure and after a partial acquisition."""
    import os
    import subprocess as sp
    import tempfile
    from pathlib import Path

    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    z = Path(__file__).resolve().parent
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    count = 0

    def check(mode, rc, **errors):
        nonlocal count
        r = sp.run(
            [exe, mode],
            stdin=sp.DEVNULL,
            env={**env, **{k: str(v) for k, v in errors.items()}},
            capture_output=True,
            text=True,
            cwd=work,
            timeout=4,
        )
        assert r.returncode == rc, (errors, r.returncode, r.stderr)
        ids = [int(s.split("=")[1]) for s in r.stderr.splitlines()]
        steps = list(range(1, 8 if mode == "context" else 15))
        if mode == "context":
            steps.append(14)
        if not rc:
            assert ids == steps and r.stdout.endswith(
                "CUDA_TEST=PASS MODE=" + mode + "\n"
            )
            assert r.stdout.count("MATCH=YES") == (2 if mode == "memory" else 0)
        elif rc == 1:
            assert "CUDA_TEST=PASS" not in r.stdout
            stopped = errors.get(
                "FAIL", errors.get("NULL_AT", 8 + 2 * errors.get("CORRUPT", 0))
            )
            assert f"CUDA_TEST=FAIL STEP={stopped} " in r.stdout
            expected = steps[: steps.index(stopped) + 1]
            if mode == "memory" and 8 < stopped < 13:
                expected.append(13)
            if 7 < stopped < 14:
                expected.append(14)
            assert ids == expected, (ids, expected)
        else:
            assert "CUDA_TEST=PASS" not in r.stdout
        count += 1
        return len(r.stdout.splitlines())

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        exe = work / "fixture"
        common = [
            "cc",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-isystem",
            os.getenv("CUDA_INCLUDE_DIR", "/opt/cuda/include"),
        ]
        sp.run(
            common + ["-c", z / "context.c", "-o", "context.o"],
            cwd=work,
            env=env,
            check=True,
        )
        sp.run(
            common + ["context.o", z / "mock.c", "-Wl,--wrap=write", "-o", exe],
            cwd=work,
            env=env,
            check=True,
        )
        assert "libcuda" not in sp.check_output(
            ["readelf", "-d", exe], env=env, text=True
        )
        for mode in ("context", "memory"):
            n = check(mode, 0)
            for i in list(range(1, 8 if mode == "context" else 14)) + [14]:
                check(mode, 1, FAIL=i)
            for i in range(1, n + 1):
                for short in [0, 1]:
                    check(mode, 2, IO=i, SHORT=short)
            check(mode, 1, NULL_AT=7)
        check("memory", 1, NULL_AT=8)
        for n in [1, 2]:
            check("memory", 1, CORRUPT=n)
        print(
            f"CLIENT_CPU={count}/{count} CONTEXT=OK MOCK_COPIES=2X4096 CLEANUP=OK GPU=NO"
        )


if __name__ == "__main__":
    test_client()
