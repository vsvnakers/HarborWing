"""Stage 3 verification: gRPC transport, zero-copy VMess large stream, HTTPUpgrade, TUN config."""
import asyncio as aio
import secrets
import unittest
from unittest.mock import patch

import bridge
import cores
from phase2_lab import client, connect, datagram, lab, peer, relay, verify


@unittest.skipUnless(cores.rust_binary(), "build Rust first")
class PhaseThree(unittest.IsolatedAsyncioTestCase):
    async def test_grpc_vmess_and_vless(self):
        async with lab() as ports:
            for kind, cipher in [("vmess", "aes-128-gcm"), ("vless", None)]:
                with self.subTest(kind=kind):
                    async with peer(kind, cipher, network="grpc") as (nodes, server):
                        await verify("rust", nodes, server, *ports)

    async def test_vmess_large_stream_tcp_and_ws(self):
        # Verify 1 MiB continuous transfer through direct zero-duplex VmessStream
        async with lab() as (tcp_port, _):
            for net in ("tcp", "ws"):
                with self.subTest(network=net):
                    async with peer("vmess", "aes-128-gcm", network=net) as (nodes, _):
                        async with client("rust", nodes) as (port, _), aio.timeout(10):
                            payload = secrets.token_bytes(1024 * 1024)
                            async with connect(port, tcp_port) as (r, w):
                                async def send_all():
                                    for i in range(0, len(payload), 65536):
                                        w.write(payload[i:i + 65536])
                                        await w.drain()

                                async def recv_all():
                                    return await r.readexactly(len(payload))

                                _, got = await aio.gather(send_all(), recv_all())
                                self.assertEqual(got, payload)

    async def test_httpupgrade_validation_and_roundtrip(self):
        # Mock HTTPUpgrade server that strips HTTP 101 and forwards raw VLESS stream to Mihomo
        async with lab() as (tcp_port, _), peer("vless") as (nodes, _):
            vless_node = nodes[0]

            async def hu_server(r, w):
                req = await r.readuntil(b"\r\n\r\n")
                if b"Upgrade: websocket" not in req or b"GET /hu " not in req:
                    w.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    w.close()
                    return
                w.write(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
                await w.drain()
                ur, uw = await aio.open_connection("127.0.0.1", vless_node["port"])

                async def pump(src, dst):
                    try:
                        while chunk := await src.read(65536):
                            dst.write(chunk)
                            await dst.drain()
                    except ConnectionError:
                        pass
                    finally:
                        dst.close()

                await aio.gather(pump(r, uw), pump(ur, w))

            srv = await aio.start_server(hu_server, "127.0.0.1", 0)
            try:
                hu_node = dict(
                    vless_node,
                    port=srv.sockets[0].getsockname()[1],
                    network="httpupgrade",
                    **{"ws-opts": {"path": "/hu", "headers": {"Host": "hu.local.test"}}},
                )
                async with client("rust", [hu_node]) as (port, _), aio.timeout(8):
                    async with connect(port, tcp_port) as (r, w):
                        data = secrets.token_bytes(65537)
                        w.write(data)
                        await w.drain()
                        self.assertEqual(await r.readexactly(len(data)), data)
            finally:
                srv.close()

    async def test_tun_validation_and_metrics(self):
        cfg = bridge.config([], 0, bridge.freeport(), "DIRECT", "", tun=True)
        with patch.object(cores, "wintun_binary", return_value=None):
            with self.assertRaises(ValueError):
                cores.validate("rust", cfg)
        async with client("rust", []) as (_, core):
            m = await core.metrics()
            self.assertIn("tun", m)
            self.assertFalse(m["tun"]["enabled"])
            self.assertEqual(m["activeTcp"], 0)
            self.assertEqual(m["activeUdp"], 0)
