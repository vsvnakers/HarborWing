"""End-to-end synthetic TCP integrity test. No payloads, ports or secrets in results."""
import asyncio as aio
import argparse
import json
import secrets
import time
from pathlib import Path
import cores
from contextlib import AsyncExitStack
from statistics import median
from phase2_lab import HOST, client, connect, peer


def mismatch(expected, data):
    if expected == data:
        return None
    n = next((i for i, (x,y) in enumerate(zip(expected,data)) if x!=y),len(data))
    offset = expected.find(data[n:n+24]) if n+24<=len(data) else -1
    return [len(data),n,offset-n if offset >= 0 else None]


async def trace(port, size, echo_chunk=65536, limit=3, sender_chunk=0):
    payload = secrets.token_bytes(size)
    arrived, returned = bytearray(), bytearray()
    closed = aio.Event()
    errors = []
    times = [0,0]
    gaps = [0,0]
    def mark(i):
        t = time.perf_counter()-start
        gaps[i] = max(gaps[i], t-times[i])
        times[i] = t
    accepted = False
    async def origin(r,w):
        nonlocal accepted
        if accepted:
            w.close()
            return
        accepted = True
        try:
            while data := await r.read(echo_chunk):
                mark(0)
                arrived.extend(data)
                w.write(data)
                await w.drain()
        except OSError as e:
            errors.append(type(e).__name__)
        finally:
            w.close()
            closed.set()

    async with await aio.start_server(origin,HOST,0) as srv:
        dest = srv.sockets[0].getsockname()[1]
        start = time.perf_counter()
        try:
            async with aio.timeout(limit), connect(port,dest) as (r,w):
                for i in range(0,size,sender_chunk or size):
                    w.write(payload[i:i+(sender_chunk or size)])
                    await w.drain()
                while len(returned)<size:
                    data=await r.read(size-len(returned))
                    if not data:
                        errors.append("EOF")
                        break
                    mark(1)
                    returned.extend(data)
        except (OSError, aio.IncompleteReadError) as e:
            errors.append(type(e).__name__)
        elapsed = time.perf_counter()-start
        if arrived and not closed.is_set():
            try:
                await aio.wait_for(closed.wait(),.25)
            except TimeoutError:
                errors.append("close")
    return dict(sent=size,up=mismatch(payload,arrived),down=mismatch(arrived,returned),
                errors=errors,last=[round(t,3) for t in times],gaps=[round(g,3) for g in gaps],ms=round(elapsed*1000,2))


async def run(args):
    start = time.monotonic()
    waves = 0
    async with peer(args.kind) as (nodes,_), AsyncExitStack() as stack:
        ports = {e:(await stack.enter_async_context(client(e,nodes)))[0] for e in args.engines}
        while True:
            for engine in list(ports)[::1 if waves%2==0 else -1]:
                t=time.monotonic()
                rows=await aio.gather(*(trace(ports[engine],args.size,args.echo_chunk,args.timeout,args.send_chunk)
                                        for _ in range(args.parallel)))
                failed=[r for r in rows if r['errors'] or r['up'] or r['down']]
                print(json.dumps(dict(engine=engine,wave=waves,elapsed=round(time.monotonic()-start,2),
                    parallel=args.parallel,size=args.size,seconds=round(time.monotonic()-t,4),
                    median_ms=median(r["ms"] for r in rows),max_gap=[max(row["gaps"][k] for row in rows) for k in (0,1)],failed=failed)),flush=True)
            waves+=1
            if time.monotonic()-start>=args.seconds:
                return
            await aio.sleep(args.interval)


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("--seconds",type=int,default=0)
    cli.add_argument("--parallel",type=int,default=16)
    cli.add_argument("--size",type=int,default=262144)
    cli.add_argument("--timeout",type=float,default=3)
    cli.add_argument("--interval",type=float,default=1)
    cli.add_argument("--echo-chunk",type=int,default=65536)
    cli.add_argument("--send-chunk",type=int,default=0)
    cli.add_argument("--debug",action="store_true")
    cli.add_argument("--kind",default="vmess")
    cli.add_argument("--engines",nargs="+",default=["rust","mihomo"])
    cli.add_argument("--baseline",type=Path)
    args=cli.parse_args()
    if args.baseline:
        cores.rust_binary=lambda:args.baseline.resolve()
    aio.run(run(args),debug=args.debug)
