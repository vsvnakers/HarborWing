"""Local x64 Windows bundle. Build from an explicit file allowlist only."""
import io
import os
from pathlib import Path
import subprocess
import sys
import zipfile
from importlib import metadata
import yaml
from build_native import build as native_build
from build_view import build as view_build
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
import bridge
PY=Path(sys.base_prefix)
RUST_ONLY="--rust-only" in sys.argv
FLAVOR="rust-only" if RUST_ONLY else ""
BUILD=ROOT/"build"/FLAVOR
DIST=ROOT/"dist"/FLAVOR
FILES=["HarborWing.pyw","native/windows/HarborWing.ico","THIRD_PARTY.md"]
FILES+=["src/"+f+".py" for f in "wing panel app service messages clinic cores diagnose apphost geodata migrate takeover ranking processes traffic_history bridge appearance engine filters monitor nodes rule_ui health inherit tray updater".split()]
FILES+=["docs/harbor.png"]
FILES+=["desktop/"+f for f in "home.html shell.css shell.js browser.js icons.js i18n.js".split()]
def build():
    if sys.platform!="win32" or sys.version_info[:2]!=(3,12) or sys.maxsize<2**32:
        raise SystemExit("Requires Windows x64 CPython 3.12")
    BUILD.mkdir(exist_ok=True,parents=True)
    DIST.mkdir(exist_ok=True,parents=True)
    view_files=view_build()+native_build()
    if "--test-suite" in sys.argv:
        env=dict(os.environ,PYTHONPATH=str(ROOT/"src"))
        for cmd in ([sys.executable,"-m","unittest","discover","-s","tests","-v"],
                    [sys.executable,"tests/check_ui.py"],["node","tests/test_lab.js"],["node","tests/test_mobile.js"]):
            subprocess.run(cmd,cwd=ROOT,env=env,check=True)
    bundle=BUILD/"windows.zip"
    if not RUST_ONLY:
        core=Path(bridge.binary())
        print("Packing",subprocess.check_output([str(core),"-v"]).decode().splitlines()[0],flush=True)
    library=io.BytesIO()
    with zipfile.ZipFile(library,"w") as lib:
        for f in sorted((PY/"Lib").rglob("*.py")):
            rel=f.relative_to(PY/"Lib")
            if set(rel.parts)&{"site-packages","test","tests","idlelib","venv","ensurepip","turtledemo","distutils","lib2to3"}: continue
            if len(rel.parts)>1 and not (PY/"Lib"/rel.parts[0]/"__init__.py").exists(): continue
            lib.write(f,rel.as_posix())
    with zipfile.ZipFile(bundle,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=5) as z:
        z.writestr("python312.zip",library.getvalue())
        z.writestr("python312._pth","python312.zip\nDLLs\nsrc\n.\n")
        for name in ("pythonw.exe","python3.dll","python312.dll","vcruntime140.dll","vcruntime140_1.dll","LICENSE.txt"):
            z.write(PY/name,name)
        for file in sorted((PY/"DLLs").iterdir()):
            if file.suffix in (".dll",".pyd") and "test" not in file.name: z.write(file,file.relative_to(PY))
        for name in ("tcl8","tcl8.6","tk8.6"):
            for file in sorted((PY/"tcl"/name).rglob("*")):
                if file.is_file() and "demos" not in file.parts: z.write(file,file.relative_to(PY))
        for file in Path(yaml.__file__).parent.glob("*.py"): z.write(file,"yaml/"+file.name)
        dist=metadata.distribution("PyYAML")
        license_file=next(f for f in dist.files if f.name=="LICENSE")
        z.write(dist.locate_file(license_file),"PyYAML-LICENSE.txt")
        for name in FILES:
            z.write(ROOT/name,name)
        for f in view_files: z.write(f,f.name)
        z.write(ROOT/"tests/smoke.py","smoke.py")
        if "--preview" in sys.argv: z.writestr("preview.flag","1")
        if RUST_ONLY: z.writestr("rust-only.flag","1")
        else: z.write(core,"mihomo.exe")
    csc=Path(os.environ["WINDIR"])/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    for stale in BUILD.glob("replaced-*.exe"):
        try: stale.unlink()
        except OSError: pass
    for mode in ("Desktop","Web"):
        exe=DIST/f"HarborWing-{mode}.exe"
        if exe.exists():
            try:
                with exe.open("r+b"): pass
            except OSError:
                exe.rename(BUILD/f"replaced-{mode}-{os.getpid()}.exe")
        subprocess.run([str(csc),"/nologo","/codepage:65001","/platform:x64","/target:winexe",
            "/define:"+mode.upper(),"/optimize+","/win32icon:"+str(ROOT/"native/windows/HarborWing.ico"),
            "/r:System.Windows.Forms.dll","/r:System.IO.Compression.dll","/r:System.IO.Compression.FileSystem.dll",
            "/resource:"+str(bundle)+",payload","/out:"+str(exe),str(ROOT/"native/windows/Launcher.cs")],cwd=ROOT,check=True)
        print(exe.name,round(exe.stat().st_size/1048576,2),"MiB",flush=True)
        subprocess.run([str(exe),"--self-test"],cwd=BUILD,timeout=90,check=True,
                       env=dict(os.environ,HARBORWING_TEST_MODE=mode))
        print(mode,"standalone test passed")

if __name__=="__main__": build()
