"""Build a self-contained Rust-only macOS app and drag-to-install disk image."""
from importlib.metadata import distribution
from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig

from build_native import notices

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/macos"
DIST = ROOT / "dist"
APP = DIST / "HarborWing.app"


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def build():
    if sys.platform != "darwin":
        raise SystemExit("Requires macOS")
    BUILD.mkdir(parents=True, exist_ok=True)
    run("clang", "-Wall", "-Wextra", "-Werror", "-O2", "native/macos/utun.c",
        "-o", BUILD / "harborwing-utun")
    target = ROOT / "build/rust"
    run("cargo", "build", "--release", "--locked", "--manifest-path",
        "native/core/Cargo.toml", "--target-dir", target)
    desktop = BUILD / "desktop"
    desktop.mkdir(exist_ok=True)
    for name in ("shell.js", "icons.js", "i18n.js", "shell.css"):
        shutil.copy2(ROOT / "desktop" / name, desktop)
    html = (ROOT / "desktop/home.html").read_text("utf8")
    (desktop / "home.html").write_text(html.replace("https://assets.harborwing.invalid/harbor.png",
                                                    "harbor.png"), "utf8")
    icon = ROOT / "docs/harbor.png"
    shutil.copy2(icon, desktop)
    icons = BUILD / "HarborWing.iconset"
    icons.mkdir(exist_ok=True)
    for size in (16, 32, 128, 256, 512):
        for scale in (1, 2):
            pixels = str(size * scale)
            suffix = "@2x" if scale == 2 else ""
            run("sips", "-z", pixels, pixels, icon, "--out", icons / f"icon_{size}x{size}{suffix}.png")
    run("iconutil", "-c", "icns", icons)
    licenses = BUILD / "licenses"
    licenses.mkdir(exist_ok=True)
    shutil.copy2(notices(target), licenses)
    shutil.copy2(Path(sysconfig.get_path("stdlib")) / "LICENSE.txt", licenses / "Python.txt")
    for name in ("PyYAML", "pyobjc-core", "pyobjc-framework-Cocoa", "pyobjc-framework-WebKit",
                 "pyobjc-framework-Security", "pyobjc-framework-ServiceManagement", "pyobjc-framework-SystemConfiguration", "cryptography", "cffi"):
        package = distribution(name)
        for path in package.files:
            if path.name.upper().startswith("LICENSE"):
                shutil.copy2(package.locate_file(path), licenses / (name + "-" + path.name))
    run(sys.executable, "-m", "PyInstaller", "--noconfirm", "--windowed", "--onedir",
        "--log-level", "WARN", "--name", "HarborWing", "--osx-bundle-identifier", "dev.harborwing.desktop",
        "--specpath", BUILD, "--workpath", BUILD / "work", "--distpath", DIST,
        "--paths", ROOT / "src", "--icon", BUILD / "HarborWing.icns",
        "--add-data", f"{desktop}:desktop", "--add-data", f"{licenses}:licenses",
        "--add-data", f"{ROOT}/docs/harbor.png:docs", "--add-binary", f"{target}/release/harborwing-core:.",
        "--add-binary", f"{BUILD}/harborwing-utun:.",
        ROOT / "native/macos/main.py")
    # Keep only the macOS bundle in the distribution directory.
    shutil.rmtree(DIST / "HarborWing")
    run("codesign", "--verify", "--deep", "--strict", APP)
    check = subprocess.run([APP / "Contents/MacOS/HarborWing", "--smoke-test"],
                           capture_output=True, timeout=30)
    if check.returncode or b"HarborWing smoke passed" not in check.stdout:
        raise RuntimeError(check.stderr.decode(errors="replace")[-2000:] or "Desktop smoke test failed")
    staging = BUILD / "image"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir()
    run("ditto", APP, staging / APP.name)
    (staging / "Applications").symlink_to("/Applications")
    run("hdiutil", "create", "-ov", "-volname", "HarborWing", "-format", "UDZO",
        "-srcfolder", staging, DIST / "HarborWing.dmg")


if __name__ == "__main__":
    build()
