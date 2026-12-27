"""Paired application throughput comparison, using only disposable loopback nodes."""
import argparse
import asyncio as aio
import json
from pathlib import Path
import secrets
import socket
import struct
import time
from contextlib import AsyncExitStack
from unittest.mock import patch

import bridge
import cores
from phase2_lab import HOST,client,connect,dns_config,lab,peer


def queries():
    packets=[]
    for i in range(2048):
        label=f"host{i%64}".encode()
        packets.append(struct.pack("!6HB",i,256,1,0,0,0,len(label))+label+b"\x05bench\x07example\0\0\1\0\1")
    return packets


async def dns_batch(port,packets):
    loop=aio.get_running_loop()
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,1<<20)
        sock.setblocking(False)
        sock.connect((HOST,port))
        start=time.perf_counter()
        assigned={}
        for i in range(0,len(packets),16):
            pending=set(range(i,i+16))
            for pkt in packets[i:i+16]:
                await loop.sock_sendall(sock,pkt)
            for _ in range(16):
                resp=await loop.sock_recv(sock,4096)
                idx=int.from_bytes(resp[:2],"big")
                if idx not in pending or resp[3]&15 or resp[6:8]!=b"\0\1" or resp[-4:-2]!=bytes([198,18]):
                    raise ValueError("unexpected DNS answer")
                pending.remove(idx)
                if assigned.setdefault(idx%64,resp[-4:])!=resp[-4:]:
                    raise ValueError("lease changed")
        elapsed=time.perf_counter()-start
        if len(set(assigned.values()))!=64:
            raise ValueError("duplicate leases")
        return round(len(packets)/elapsed)


async def throughput(port,dest,blocks):
    async with connect(port,dest) as (r,w):
        # Separate sustained throughput from unpaced first-write integrity.
        w.write(b"warmup")
        if await r.readexactly(6)!=b"warmup":
            raise ValueError("warmup")
        async def send():
            for block in blocks:
                w.write(block)
                await w.drain()
        async def recv():
            for block in blocks:
                if await r.readexactly(len(block))!=block:
                    raise ValueError("mismatch")
        start=time.perf_counter()
        task=aio.create_task(send())
        try:
            await recv()
            await task
        finally:
            task.cancel()
            await aio.gather(task,return_exceptions=True)
        return round(sum(map(len,blocks))/1048576/(time.perf_counter()-start),2)


async def run(args):
    blocks=[secrets.token_bytes(65536) for _ in range(192)]
    packets=queries()
    labels=["rust","mihomo"]
    if args.baseline:
        labels.insert(0,"baseline")
    async with lab() as (tcp,_),peer("vmess") as (nodes,_),AsyncExitStack() as stack:
        clients={}
        for name in labels:
            dns=bridge.freeport()
            engine="rust" if name=="baseline" else name
            binary=args.baseline.resolve() if name=="baseline" else (args.current or cores.rust_binary())
            with patch.object(cores,"rust_binary",return_value=binary):
                local,core=await stack.enter_async_context(client(engine,nodes,dns_config(dns)))
            clients[name]=(local,dns)
        for rep in range(args.rounds):
            for name in labels:
                local,dns=clients[name]
                result=dict(engine=name,trial=rep)
                for metric,fn in [("vmess_mib_s",lambda:throughput(local,tcp,blocks)),
                                  ("fake_qps",lambda:dns_batch(dns,packets))]:
                    try:
                        async with aio.timeout(8):
                            result[metric]=await fn()
                    except (OSError,ValueError,aio.IncompleteReadError) as exc:
                        result[metric]=type(exc).__name__
                print(json.dumps(result),flush=True)
            labels.append(labels.pop(0))


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("--baseline",type=Path)
    cli.add_argument("--current",type=Path)
    cli.add_argument("--rounds",type=int,default=9)
    aio.run(run(cli.parse_args()))
