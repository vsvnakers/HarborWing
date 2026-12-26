"""Optional offline native component. No third-party crates."""
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def build():
    if not shutil.which("cargo"):
        print("No Cargo; using Python ranking")
        return []
    target = ROOT / "build/rust"
    for command in ("test", "build"):
        subprocess.run(["cargo", command, "--offline", "--release", "--target-dir", target],
                       cwd=ROOT / "native/traffic", check=True)
    return [target / "release/wing_traffic.dll"]

if __name__ == "__main__":
    build()
