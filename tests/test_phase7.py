"""Live Rust control-plane tests, using isolated loopback listeners and profiles."""
import asyncio
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import bridge
import cores
from phase2_lab import client, connect, dns_config, lab, mock_dns, query
from service import Service


@unittest.skipUnless(cores.rust_binary(), "build native/core first")
class PhaseSeven(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(bridge, HOME=home, STATE=home/"profile", BACKUP=home/"backup"))
        self.service = Service(lambda event: None)
        self.addAsyncCleanup(self.service.shutdown)
        self.service.data.update(engine="rust", port=bridge.freeport(), lines="")

    async def response(self, host, port=443, timeout=4):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.service.port)
        try:
            writer.write(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
            return await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_hot_swap_preserves_stream_and_rolls_back_on_save_failure(self):
        s = self.service
        await s.start("local", s.data)
        core = s.core
        async with lab() as (target, _), connect(s.port, target) as (reader, writer):
            await s.action(dict(cmd="rules", lines="BLOCK 127.0.0.0/8", default="DIRECT"))
            self.assertIs(core, s.core)
            self.assertIn(b"403", await self.response("127.0.0.1", target))
            with self.assertRaises(ValueError):
                await core.reload_rules(["INVALID", "MATCH,DIRECT"])
            with patch.object(bridge, "save", side_effect=OSError("disk full")), self.assertRaises(OSError):
                await s.action(dict(cmd="rules", lines="", default="DIRECT"))
            self.assertIn(b"403", await self.response("127.0.0.1", target))
            self.assertEqual(bridge.load()["lines"], "BLOCK 127.0.0.0/8")
            writer.write(b"still here")
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.readexactly(10), 2), b"still here")
            await s.action(dict(cmd="rules", lines="", default="DIRECT"))
            self.assertIn(b"200", await self.response("127.0.0.1", target))
            self.assertIs(core, s.core)

    async def test_pinned_and_regional_rules_survive_selector_and_fallback(self):
        seen = []
        async def proxy(reader, writer):
            try:
                seen.append(await reader.readuntil(b"\r\n\r\n"))
                writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
                await writer.drain()
            finally:
                writer.close()
        server = await asyncio.start_server(proxy, "127.0.0.1", 0)
        self.addCleanup(server.close)
        nodes = [
            dict(type="http", name="Tokyo JP", server="127.0.0.1", port=bridge.freeport()),
            dict(type="http", name="US 01", server="127.0.0.1", port=server.sockets[0].getsockname()[1]),
        ]
        s = self.service
        s.data.update(nodes=nodes, default="PROXY", automatic=True, fallback=True,
                      lines="N0 fixed.test\nREGION:JP region.test")
        await s.start("local", s.data)
        self.assertTrue(await s.core.request("select", index=1))
        for host in ("fixed.test", "region.test"):
            self.assertIn(b"502", await self.response(host))
        self.assertFalse(seen)
        self.assertIn(b"200", await self.response("ordinary.test"))
        self.assertEqual(len(seen), 1)
        metrics = await s.core.metrics()
        self.assertEqual(metrics["dialErrors"].get("refused"), 2)
        self.assertEqual(metrics["failedDials"], 2)
        self.assertNotIn("fixed.test", str(metrics))
        self.assertTrue(await s.core.request("network_changed"))

    async def test_old_dns_response_cannot_repopulate_new_network(self):
        key = ("moving.example", 1)
        records = {key: bytes([203, 0, 113, 1])}
        async with mock_dns(records, delay=0.2) as (port, state):
            dns = bridge.freeport()
            cfg = dns_config(dns, "redir-host", [f"127.0.0.1:{port}"])
            async with client("rust", [], cfg) as (_, core):
                old = asyncio.create_task(query(dns, key[0]))
                async with asyncio.timeout(2):
                    while not state["count"]:
                        await asyncio.sleep(0.005)
                records[key] = bytes([203, 0, 113, 2])
                self.assertTrue(await core.request("network_changed"))
                new = await query(dns, key[0], txid=77)
                self.assertEqual((await old)[3] & 15, 2)
                self.assertEqual(new[-4:], records[key])
                self.assertEqual((await query(dns, key[0]))[-4:], records[key])
                self.assertEqual(state["count"], 2)

    async def test_fourth_peer_can_recover_after_three_stalled_handshakes(self):
        attempts = []

        async def proxy(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                port = writer.get_extra_info("sockname")[1]
                attempts.append(port)
                if port == ports[-1]:
                    writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
                    await writer.drain()
                else:
                    await reader.read()
            finally:
                writer.close()

        ports = []
        for _ in range(4):
            server = await asyncio.start_server(proxy, "127.0.0.1", 0)
            self.addCleanup(server.close)
            ports.append(server.sockets[0].getsockname()[1])
        s = self.service
        nodes = [dict(type="http", name=f"JP {i}", server="127.0.0.1", port=p)
                 for i, p in enumerate(ports)]
        s.data.update(nodes=nodes, default="PROXY", fallback=True)
        await s.start("local", s.data)
        self.assertIn(b"200", await self.response("stall.test", timeout=13))
        self.assertEqual(attempts, ports)
        self.assertIn(b"200", await self.response("stall.test", timeout=2))
        self.assertEqual(attempts, ports + [ports[-1]])
        metrics = await s.core.metrics()
        self.assertEqual(metrics["fallbackRecovered"], 1)
        self.assertEqual(metrics["fallbackAttempts"], 3)
