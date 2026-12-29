"""Unattended 24-hour stability, weak-network, and disconnect-reconnect soak test for HarborWing Core.
Usage:
  $env:PYTHONPATH="src;tests"
  python tests/soak_24h.py --hours 24 --out build/soak24h.jsonl
  python tests/soak_24h.py --seconds 60 --out build/soak60s.jsonl
"""
import argparse
import asyncio as aio
import json
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import bridge as b
import cores


def private_mib(pid):
    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command",
             f"(Get-Process -Id {pid} -ErrorAction SilentlyContinue).PrivateMemorySize64"],
            text=True, timeout=5, creationflags=subprocess.CREATE_NO_WINDOW if b.WINDOWS else 0,
        ).strip()
        return round(int(out) / 1048576, 2) if out.isdigit() else 0.0
    except Exception:
        return 0.0


async def run_soak(total_seconds, pause, out_path):
    state = {"primary_up": True, "jitter_ms": 0}

    async def make_proxy(is_primary):
        async def handler(r, w):
            try:
                head = await r.readuntil(b"\r\n\r\n")
                if is_primary and not state["primary_up"]:
                    w.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    await w.drain()
                    return
                if state["jitter_ms"] > 0:
                    await aio.sleep(state["jitter_ms"] / 1000.0)
                w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await w.drain()
                while chunk := await aio.wait_for(r.read(32768), 8):
                    if state["jitter_ms"] > 0:
                        await aio.sleep(0.002)
                    w.write(chunk)
                    await w.drain()
            except Exception:
                pass
            finally:
                w.close()
        return await aio.start_server(handler, "127.0.0.1", 0)

    s_primary = await make_proxy(True)
    s_backup = await make_proxy(False)
    p1 = s_primary.sockets[0].getsockname()[1]
    p2 = s_backup.sockets[0].getsockname()[1]

    mix = b.freeport()
    dns_port = b.freeport()
    pool = [
        {"name": "🇺🇸 US-Primary", "type": "http", "server": "127.0.0.1", "port": p1},
        {"name": "🇺🇸 US-Backup", "type": "http", "server": "127.0.0.1", "port": p2},
    ]
    cfg = b.config(pool, 0, mix, "PROXY", "BLOCK ads.test")
    cfg["fallback"] = True
    cfg["node-regions"] = ["US", "US"]
    cfg["dns"] = {"enable": True, "listen": f"127.0.0.1:{dns_port}", "enhanced-mode": "fake-ip"}

    core = cores.RustCore()
    await core.start(cfg)
    started = time.monotonic()
    round_no = 0
    totals = {"ok": 0, "fail": 0, "outage_recoveries": 0, "max_priv_mib": 0.0, "nonzero_conn_rounds": 0}
    out_file = open(out_path, "w", encoding="utf8") if out_path else None

    async def probe_stream(host, size):
        payload = os.urandom(size)
        r, w = await aio.open_connection("127.0.0.1", mix)
        try:
            w.write(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
            await w.drain()
            head = await aio.wait_for(r.readuntil(b"\r\n\r\n"), 6)
            if b"200" not in head:
                return False
            w.write(payload)
            await w.drain()
            got = await aio.wait_for(r.readexactly(size), 12)
            return got == payload
        finally:
            w.close()
            await w.wait_closed()

    try:
        while time.monotonic() - started < total_seconds:
            round_no += 1
            # Every 4th round inject weak-network jitter; every 5th round simulate primary outage & fallback recovery!
            state["jitter_ms"] = 25 if round_no % 4 == 0 else 0
            outage = (round_no % 5 == 0)
            state["primary_up"] = not outage

            host = f"soak-r{round_no % 8}.example.test"
            results = await aio.gather(
                *(probe_stream(host, 65536) for _ in range(4)),
                return_exceptions=True,
            )
            ok = sum(1 for x in results if x is True)
            fail = len(results) - ok
            totals["ok"] += ok
            totals["fail"] += fail
            if outage and ok == len(results):
                totals["outage_recoveries"] += 1

            state["primary_up"] = True
            await aio.sleep(0.2)
            snap = await core.request("connections")
            metrics = await core.metrics()
            active = len(snap["connections"])
            if active > 0:
                totals["nonzero_conn_rounds"] += 1
            priv = private_mib(core.proc.pid)
            totals["max_priv_mib"] = max(totals["max_priv_mib"], priv)

            row = {
                "round": round_no,
                "elapsed_s": round(time.monotonic() - started, 1),
                "mode": "outage-fallback" if outage else ("weak-jitter" if state["jitter_ms"] else "normal"),
                "ok": ok,
                "fail": fail,
                "active_conns": active,
                "priv_mib": priv,
                "fallback_recovered": metrics.get("fallbackRecovered", 0),
                "total_conns": metrics.get("totalConnections", 0),
            }
            line = json.dumps(row, ensure_ascii=False)
            print(line, flush=True)
            if out_file:
                out_file.write(line + "\n")
                out_file.flush()
            if time.monotonic() - started < total_seconds:
                await aio.sleep(pause)
    finally:
        if out_file:
            out_file.close()
        await core.stop()
        s_primary.close()
        s_backup.close()
        await s_primary.wait_closed()
        await s_backup.wait_closed()

    summary = dict(rounds=round_no, elapsed_s=round(time.monotonic() - started, 1), **totals)
    print("SUMMARY:", json.dumps(summary, ensure_ascii=False), flush=True)
    if totals["fail"] > 0:
        raise SystemExit(1)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=float, default=24.0)
    ap.add_argument("--seconds", type=float, default=0.0)
    ap.add_argument("--pause", type=float, default=2.0)
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    dur = args.seconds if args.seconds > 0 else args.hours * 3600.0
    aio.run(run_soak(dur, args.pause, args.out))
