"""Repeat the large-first-write test with a local independent VMess receiver."""
import asyncio as aio
import json
import sys
import uuid
from pathlib import Path
from phase2_lab import HOST,client
from vmess_probe import trial


async def probe(exe):
    ident=str(uuid.uuid4())
    proc=await aio.create_subprocess_exec(exe,stdin=aio.subprocess.PIPE,stdout=aio.subprocess.PIPE)
    try:
        proc.stdin.write((ident+"\n").encode())
        port=int(await aio.wait_for(proc.stdout.readline(),5))
        node=dict(name='fixture',type='vmess',server=HOST,port=port,uuid=ident,
                  alterId=0,cipher='aes-128-gcm')
        for engine in ('rust','mihomo'):
            async with client(engine,[node]) as (proxy,_):
                for size in (4096,4097,16384,65537,65537):
                    result=await trial(proxy,8080,size)
                    first=int(await aio.wait_for(proc.stdout.readline(),3))
                    print(json.dumps(dict(engine=engine,first_frame=first,**result)),flush=True)
    finally:
        if proc.returncode is None:
            proc.terminate()
        await proc.wait()


if __name__=="__main__":
    default=Path("build/rust/release/examples/vmess_echo"+(".exe" if sys.platform=="win32" else ""))
    aio.run(probe(sys.argv[1] if len(sys.argv)>1 else default),debug=True)
