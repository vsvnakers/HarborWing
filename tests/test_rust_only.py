"""Isolated single-core profile, UI data and dispatch checks."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class Standalone(unittest.TestCase):
    def test_isolated_profile_and_dispatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            env=dict(os.environ,LOCALAPPDATA=tmp,XDG_CONFIG_HOME=tmp,
                     HARBORWING_RUST_ONLY="1",HARBORWING_CORE="unusable")
            subprocess.run([sys.executable,"-c",SCENARIO],env=env,
                           cwd=Path(__file__).resolve().parents[1]/"src",check=True,timeout=20)


SCENARIO = """
import asyncio, json
from unittest.mock import patch
import bridge, cores, service

original=bridge.HOME/"profile.bin"
data=dict(engine="mihomo",port=9517,auto=True,
          nodes=[dict(name="demo",type="http",server="localhost",port=82,
                      username="u",password="never-print-this",**{"skip-cert-verify":True})],
          sources=[dict(url="https://example.org",names=[],updated=0,auto=True)])
before=bridge.protect(json.dumps(data).encode())
original.write_bytes(before)
events=[]
s=service.Service(events.append)
assert s.data["engine"]=="rust" and s.data["port"]==9517
assert not s.data["auto"] and not s.data["sources"][0]["auto"]
s.state()
assert events[-1]["rustOnly"] and events[-1]["nodes"][0]["rustIssue"]
assert "never-print-this" not in json.dumps(events)
for fn in (bridge.binary,lambda:cores.create("mihomo"),
           lambda:asyncio.run(s.action(dict(cmd="engine",engine="mihomo")))):
    try: fn()
    except (RuntimeError,ValueError): pass
    else: raise AssertionError("external core accepted")
with patch.object(bridge,"binary",side_effect=AssertionError):
    assert isinstance(cores.create("rust"),cores.RustCore)
    s.data["port"]=9333
    bridge.save(s.data)
    assert bridge.load()["port"]==9333 and original.read_bytes()==before
"""
