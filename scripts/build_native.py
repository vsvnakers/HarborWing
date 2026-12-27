"""Build the core and the optional ranking accelerator with pinned dependencies."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def notices(target):
    host = next(line.split(": ",1)[1] for line in subprocess.check_output(
        ["rustc","-vV"],text=True).splitlines() if line.startswith("host: "))
    info = json.loads(subprocess.check_output(
        ["cargo","metadata","--format-version","1","--locked","--offline","--filter-platform",host],
        cwd=ROOT/"native/core"))
    parts = []
    for pkg in info["packages"]:
        if not pkg["source"]:
            continue
        parts.append(f"{pkg['name']} {pkg['version']} ({pkg['license']})")
        folder = Path(pkg["manifest_path"]).parent
        for file in sorted(folder.iterdir()):
            if file.is_file() and file.name.upper().startswith(("LICENSE","COPYING","NOTICE")):
                parts.extend((file.name, file.read_text("utf8")))
    path = target/"Rust-NOTICES.txt"
    path.write_text("\n\n".join(parts),"utf8")
    return path


def build():
    if not shutil.which("cargo"):
        raise RuntimeError("Building both cores requires Cargo and a native linker")
    target = ROOT / "build/rust"
    env = os.environ.copy()
    prefixes = [(ROOT, "workspace"), (Path.home(), "user"),
                (Path(os.getenv("CARGO_HOME", Path.home()/".cargo")), "cargo")]
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(
        f"--remap-path-prefix={p}={label}" for p, label in prefixes)
    for module in ("traffic", "core"):
        for command in ("test", "build"):
            args = ["cargo", command, "--locked", "--release", "--target-dir", target]
            if os.getenv("CARGO_NET_OFFLINE") == "true":
                args.append("--offline")
            subprocess.run(args, cwd=ROOT/"native"/module, env=env, check=True)
    names = ("wing_traffic.dll", "harborwing-core.exe") if sys.platform=="win32" else ("libwing_traffic.so","harborwing-core")
    return [target/"release"/name for name in names]+[notices(target)]


if __name__=="__main__":
    build()
