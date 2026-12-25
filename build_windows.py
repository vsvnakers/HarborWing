"""Local x64 Windows bundle. Build from an explicit file allowlist only."""
import io
import os
from pathlib import Path
import subprocess
import sys
import zipfile
from importlib import metadata
import yaml
import bridge

ROOT=Path(__file__).resolve().parent
PY=Path(sys.base_prefix)
BUILD=ROOT/"build"
DIST=ROOT/"dist"
FILES="""HarborWing.pyw HarborWing.ico app.py appearance.py bridge.py engine.py filters.py
health.py inherit.py monitor.py nodes.py rule_ui.py tray.py smoke.py harbor.png
index.html lab.js mobile.html mobile.js theme.js GUIDE.md README.md THIRD_PARTY.md""".split()

def build():
    if sys.platform!="win32" or sys.version_info[:2]!=(3,12) or sys.maxsize<2**32:
        raise SystemExit("Requires Windows x64 CPython 3.12")
    BUILD.mkdir(exist_ok=True)
    DIST.mkdir(exist_ok=True)
    exe=DIST/"HarborWing.exe"
    bundle=BUILD/"windows.zip"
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
        z.writestr("python312._pth","python312.zip\nDLLs\n.\n")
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
        for name in FILES: z.write(ROOT/name,name)
        z.write(core,"mihomo.exe")
    csc=Path(os.environ["WINDIR"])/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    subprocess.run([str(csc),"/nologo","/codepage:65001","/platform:x64","/target:winexe",
        "/optimize+","/win32icon:HarborWing.ico","/r:System.Windows.Forms.dll",
        "/r:System.IO.Compression.dll","/r:System.IO.Compression.FileSystem.dll",
        "/resource:build/windows.zip,payload","/out:dist/HarborWing.exe","Launcher.cs"],cwd=ROOT,check=True)
    print(exe,round(exe.stat().st_size/1048576,2),"MiB",flush=True)
    subprocess.run([str(exe),"--self-test"],cwd=BUILD,timeout=65,check=True)
    print("Standalone test passed")

if __name__=="__main__": build()
