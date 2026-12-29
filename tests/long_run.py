"""Sustained VMess mixed load. JSONL contains only timings and counts."""
import argparse
import asyncio as aio
from collections import Counter
from contextlib import AsyncExitStack
import json
import time
from pathlib import Path
import cores
import secrets

import bridge
from bench_cores import process_memory_mib
from phase2_lab import client, connect, datagram, dns_config, lab, peer, query, relay
from stream_trace import trace


async def wave(port,dns,tcp,udp):
    errors=Counter()
    counts=Counter()
    async def big():
        row=await trace(port,262144,limit=4)
        if row['up'] or row['down'] or row['errors']:
            errors[str([row['up'],row['down'],row['errors']])]+=1
        else:
            counts["large"]+=1

    async def short():
        for i in range(20):
            payload=secrets.token_bytes(32)
            try:
                async with aio.timeout(3),connect(port,tcp) as (r,w):
                    w.write(payload)
                    if await r.readexactly(32)!=payload:
                        raise ValueError()
                    counts["short"]+=1
            except (OSError,ValueError,aio.IncompleteReadError) as exc:
                errors["short_"+type(exc).__name__]+=1

    async def dns_load():
        for i in range(40):
            try:
                reply=await query(dns,f"local{i}.bench.example",txid=i+1)
                if reply[3]&15 or reply[-4:-2]!=bytes([198,18]):
                    raise ValueError()
                counts["dns"]+=1
            except (OSError,AssertionError,ValueError) as exc:
                errors["dns_"+type(exc).__name__]+=1

    async def udp_load():
        try:
            async with aio.timeout(5), relay(port) as sock:
                for _ in range(40):
                    await datagram(sock,udp,secrets.token_bytes(1024))
                    counts["udp"]+=1
        except (OSError,AssertionError,aio.IncompleteReadError) as exc:
            errors["udp_"+type(exc).__name__]+=1

    await aio.gather(*(big() for _ in range(16)),short(),dns_load(),udp_load())
    return counts,errors


async def main(args):
    async with lab() as ports,peer("vmess") as (nodes,_),AsyncExitStack() as stack:
        instances={}
        for engine in args.engines:
            dns=bridge.freeport()
            port,core=await stack.enter_async_context(client(engine,nodes,dns_config(dns)))
            instances[engine]=(port,dns,core)
        start=time.monotonic()
        index=0
        while time.monotonic()-start<args.seconds:
            for engine in list(instances)[::1 if index%2==0 else -1]:
                port,dns,core=instances[engine]
                t=time.monotonic()
                async with aio.timeout(45):
                    counts,errors=await wave(port,dns,*ports)
                dt=time.monotonic()-t
                await aio.sleep(.25)
                rss,private=process_memory_mib(core.proc.pid)
                active=len((await aio.to_thread(core.call,"connections")).get("connections") or [])
                print(json.dumps(dict(engine=engine,wave=index,elapsed=round(time.monotonic()-start,2),
                      seconds=round(dt,3),counts=counts,errors=errors,active=active,
                      rss=round(rss,2),private=round(private,2))),flush=True)
            index+=1
            await aio.sleep(args.pause)


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("--seconds",type=int,default=900)
    cli.add_argument("--pause",type=float,default=1)
    cli.add_argument("--engines",nargs="+",default=["rust","mihomo"])
    cli.add_argument("--binary",type=Path)
    args=cli.parse_args()
    if args.binary:
        cores.rust_binary=lambda:args.binary.resolve()
    aio.run(main(args))
