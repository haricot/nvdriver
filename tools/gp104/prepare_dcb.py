"""Build and test the unprivileged Video ROM decoder without any hardware."""
import json
from pathlib import Path
import subprocess
import tempfile

from dcb_lab import DECODER, ROOT


def main():
    artifacts = subprocess.check_output(
        ["cargo", "build", "--locked", "--offline", "--quiet", "-p", "nv-rs-core",
         "--lib", "--message-format=json"], cwd=ROOT, timeout=300)
    libs = {row["target"]["name"]: Path(item)
            for row in map(json.loads, artifacts.splitlines())
            for item in row.get("filenames", []) if item.endswith(".rlib")}
    args = ["rustc", "--edition=2024", "-Dwarnings", "-C", "strip=symbols",
            "--extern", f"nv_rs_core={libs['nv_rs_core']}", "-L",
            f"dependency={libs['nv_rs_abi'].parent}", str(Path(__file__).with_name("dcb_shadow.rs"))]
    DECODER.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=DECODER.parent) as tmp:
        exe = Path(tmp) / "decode"
        subprocess.run([*args, "--test", "-o", exe], check=True, timeout=90)
        subprocess.run([exe], check=True, timeout=15)
        subprocess.run([*args, "-o", exe], check=True, timeout=90)
        exe.chmod(0o700)
        exe.replace(DECODER)


if __name__ == "__main__":
    main()
