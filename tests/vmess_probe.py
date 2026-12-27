"""Compare unpaced VMess first writes. Emit counts only, never plaintext or IDs."""
import asyncio as aio
import json
import secrets

from phase2_lab import client, connect, lab, peer


async def trial(port, target, size):
    data = secrets.token_bytes(size)
    received = bytearray()
    async with connect(port, target) as (reader, writer):
        writer.write(data)
        await writer.drain()
        try:
            async with aio.timeout(2):
                while len(received) < size:
                    chunk = await reader.read(size-len(received))
                    if not chunk:
                        break
                    received.extend(chunk)
        except TimeoutError:
            pass
    return {"sent": size, "received": len(received), "equal": received == data}


async def probe(debug):
    rows = []
    async with lab() as (tcp,_), peer("vmess") as (nodes,server):
        for engine in ("rust","mihomo"):
            async with client(engine,nodes) as (port,_):
                for size in (4096,4097,16384,65537,65537):
                    rows.append(dict(debug=debug,engine=engine,**await trial(port,tcp,size)))
    return rows


if __name__ == "__main__":
    results = [row for debug in (False,True) for row in aio.run(probe(debug),debug=debug)]
    print(json.dumps(results,indent=2))
    if any(not row["equal"] for row in results):
        raise SystemExit(1)
