"""Run the native generator against persistent clients in rotating order."""
import argparse
import asyncio as aio
from contextlib import AsyncExitStack
import json
from pathlib import Path
import sys
from unittest.mock import patch

import bridge
import cores
from phase2_lab import client, dns_config


async def run(args):
    binaries = {"rust":args.current or cores.rust_binary(),"mihomo":None}
    if args.baseline:
        binaries["baseline"]=args.baseline
    if args.extra:
        binaries["extra"]=args.extra
    labels=list(binaries)
    ports={}
    async with AsyncExitStack() as stack:
        for label,exe in binaries.items():
            port=bridge.freeport()
            with patch.object(cores,"rust_binary",return_value=exe.resolve() if exe else None):
                await stack.enter_async_context(client("rust" if exe else "mihomo",[],dns_config(port)))
            ports[label]=port
        for rep in range(args.rounds):
            for label in labels:
                for window in (1,16):
                    proc=await aio.create_subprocess_exec(str(args.driver),str(ports[label]),str(window),
                                                         stdout=aio.subprocess.PIPE)
                    data,_=await proc.communicate()
                    if proc.returncode:
                        raise RuntimeError(f"DNS load failed: {label}/{window}")
                    print(json.dumps(dict(engine=label,window=window,trial=rep,qps=json.loads(data))),flush=True)
            labels.append(labels.pop(0))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for opt in ("baseline","current","extra"):
        parser.add_argument("--"+opt,type=Path)
    parser.add_argument("--rounds",type=int,default=3)
    parser.add_argument("--driver",type=Path,default=Path("build/dns_load"+(".exe" if sys.platform=="win32" else "")))
    aio.run(run(parser.parse_args()))
