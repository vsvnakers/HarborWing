"""Live loopback checks for listener changes and per-request failover."""
import asyncio
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

import bridge
import cores
from service import Service


@unittest.skipUnless(cores.rust_binary(), "build native/core first")
class ConnectionPolicy(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(bridge, HOME=home, STATE=home/"profile", BACKUP=home/"backup"))
        self.service = Service(lambda _: None)
        self.addAsyncCleanup(self.service.shutdown)
        self.service.data.update(engine="rust", port=bridge.freeport(), lines="")

    async def test_live_fixed_port_change_and_conflict(self):
        s = self.service
        await s.start("local", s.data)
        command = dict(cmd="settings", portOnly=True, portMode="fixed", startupMode="manual")
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            previous = s.core
            with self.assertRaises(ValueError):
                await s.action(dict(command, port=busy.getsockname()[1]))
            self.assertIs(s.core, previous)
        new_port = bridge.freeport()
        await s.action(dict(command, port=new_port))
        self.assertEqual((s.port, bridge.load()["port"]), (new_port, new_port))
        reader, writer = await asyncio.open_connection("127.0.0.1", new_port)
        try:
            writer.write(b"\x05\x01\x00")
            self.assertEqual(await asyncio.wait_for(reader.readexactly(2), 2), b"\x05\x00")
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_explore_beyond_first_eight_then_prefer_healthy_node(self):
        async def accept(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
                await writer.drain()
            finally:
                writer.close()

        healthy = await asyncio.start_server(accept, "127.0.0.1", 0)
        self.addCleanup(healthy.close)
        async def refuse(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                await writer.drain()
            finally:
                writer.close()

        ports = []
        for _ in range(8):
            server = await asyncio.start_server(refuse, "127.0.0.1", 0)
            self.addCleanup(server.close)
            ports.append(server.sockets[0].getsockname()[1])
        ports.append(healthy.sockets[0].getsockname()[1])
        nodes = [dict(type="http", name=f"JP {i}", server="127.0.0.1", port=p)
                 for i, p in enumerate(ports)]
        s = self.service
        s.data.update(nodes=nodes, default="PROXY", fallback=True)
        await s.start("local", s.data)
        status = []
        for _ in range(4):
            reader, writer = await asyncio.open_connection("127.0.0.1", s.port)
            try:
                writer.write(b"CONNECT list.test:443 HTTP/1.1\r\nHost: list.test:443\r\n\r\n")
                reply = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 6)
                status.append(reply.split()[1])
            finally:
                writer.close()
                await writer.wait_closed()
        self.assertEqual(status[-2:], [b"200", b"200"])
