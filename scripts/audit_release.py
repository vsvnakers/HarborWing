"""Check the release payload, embedded runtime, and both actual PE launchers."""
import io
import sys
import os
from pathlib import Path, PurePosixPath
import re
import zipfile

ROOT = Path(__file__).resolve().parents[1]
markers = {os.getenv(k, "") for k in ("USERNAME","COMPUTERNAME","USERPROFILE","USERDOMAIN")}
markers.update((str(ROOT), ROOT.as_posix()))
needles = {s.lower().encode(enc) for s in markers if len(s)>3 and s.lower() not in
           {"runneradmin","runner","workgroup","users","system","administrator"}
           for enc in ("utf8","utf-16le")}
forbidden = {"profile.bin","settings.json","runtime.json","appearance.txt","wininet.json",
             "wininet-conflict.json",".env","config.yaml","config.yml","subscriptions.json"}
sensitive = re.compile(rb"(?i)(?:github_pat_|gh[pousr]_[a-z0-9]{25,}|-----BEGIN (?:RSA |OPENSSH )?PRIVATE KEY|[?&](?:access_token|token|api_key)=[a-z0-9_-]{10,})")


def check(name, data):
    lower = data.lower().replace(b"vsvnakers/harborwing", b"public-project")
    if any(pattern in lower for pattern in needles):
        raise ValueError("Local machine marker in "+name)
    if sensitive.search(data):
        raise ValueError("Possible credential in "+name)


def audit(data):
    with zipfile.ZipFile(io.BytesIO(data)) as bundle:
        names = bundle.namelist()
        if len(names)!=len(set(names)):
            raise ValueError("Duplicate archive path")
        for name in names:
            path = PurePosixPath(name)
            if (path.is_absolute() or ".." in path.parts or ":" in name or "\\" in name
                    or path.name.lower() in forbidden or path.suffix.lower() in
                    {".log",".key",".pem",".pfx",".har",".sqlite",".db",".pdb"}):
                raise ValueError("Unexpected archive path")
            block = bundle.read(name)
            check(name, block)
            if name.endswith(".zip"):
                audit(block)
        print("Checked",len(names),"archive entries")
        return set(names)


if __name__=="__main__":
    rust_only = "--rust-only" in sys.argv
    flavor = "rust-only" if rust_only else ""
    payload = (ROOT/"build"/flavor/"windows.zip").read_bytes()
    required = {"src/panel.py","src/cores.py","harborwing-core.exe","desktop/browser.js","rust-only.flag" if rust_only else "mihomo.exe","WingView.exe","python312.zip"}
    names = audit(payload)
    if ("--preview" in sys.argv) != ("preview.flag" in names):
        raise ValueError("Wrong release channel")
    if rust_only and any("mihomo" in name.lower() for name in names):
        raise ValueError("Unexpected external core")
    if not rust_only and "rust-only.flag" in names:
        raise ValueError("Unexpected single-core marker")
    if not required.issubset(names):
        raise ValueError("Incomplete payload")
    binaries = []
    for mode in ("Desktop","Web"):
        path = ROOT/"dist"/flavor/f"HarborWing-{mode}.exe"
        exe = path.read_bytes()
        if exe.count(payload)!=1:
            raise ValueError("Payload differs from audited build")
        check(path.name,exe.replace(payload,b""))
        binaries.append(exe)
    if binaries[0]==binaries[1]:
        raise ValueError("Expected separate launcher builds")
    print("Release privacy checks passed")
