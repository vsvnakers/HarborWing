import asyncio as aio
import base64
import json
import uuid
import secrets
import nodes
import socket
import unittest
from unittest.mock import patch

import bridge
import cores
import service
from phase2_lab import (
    client,
    connect,
    datagram,
    dns_config,
    lab,
    mock_dns,
    peer,
    query,
    relay,
    verify,
)


@unittest.skipUnless(cores.rust_binary(), 'build Rust first')
class PhaseTwo(unittest.IsolatedAsyncioTestCase):
    def test_protocol_import(self):
        record = dict(add="127.0.0.1",port=443,id=str(uuid.uuid4()),net="grpc",path="GunService",tls="tls")
        uri = "vmess://"+base64.b64encode(json.dumps(record).encode()).decode()
        node = nodes.clean(nodes.uri(uri))
        self.assertEqual(node["grpc-opts"]["grpc-service-name"],"GunService")
        cores.validate("rust",bridge.config([node],0,0,"PROXY",""))
        with self.assertRaises(ValueError):
            nodes.uri("vless://"+record["id"]+"@localhost:443?security=unknown")
        with self.assertRaises(ValueError):
            cores.validate("rust",{"proxies":[dict(type="trojan",password="fixture",server="node.example",port=443,tls=False)]})

    async def test_echo(self):
        matrix = [
            ('direct', None, 'tcp', ('rust', 'mihomo')),
            ('socks5', None, 'tcp', ('rust', 'mihomo')),
            ('ss', None, 'tcp', ('rust', 'mihomo')),
            ('ss', 'aes-256-gcm', 'tcp', ('rust', 'mihomo')),
            ('ss', 'chacha20-ietf-poly1305', 'tcp', ('rust', 'mihomo')),
            ('ss', '2022-blake3-aes-128-gcm', 'tcp', ('rust', 'mihomo')),
            ('ss', '2022-blake3-aes-256-gcm', 'tcp', ('rust', 'mihomo')),
            ('vmess', None, 'tcp', ('rust', 'mihomo')),
            ('vmess', 'chacha20-poly1305', 'tcp', ('rust', 'mihomo')),
            ('vmess', 'aes-128-gcm', 'ws', ('rust', 'mihomo')),
            ('vless', None, 'tcp', ('rust', 'mihomo')),
            # Mihomo client always forces TLS on trojan; loopback plaintext-after-wrap_tls tests Rust wire codec directly
            ('trojan', None, 'tcp', ('rust',)),
        ]
        async with lab() as ports:
            for kind, cipher, net, engines in matrix:
                with self.subTest(kind=kind, cipher=cipher, network=net):
                    async with peer(kind, cipher, network=net) as (nodes, server):
                        for engine in engines:
                            with self.subTest(engine=engine):
                                await verify(engine, nodes, server, *ports)

    async def test_dns(self):
        dns = bridge.freeport()
        async with client('rust', [], dns_config(dns, 'redir-host')):
            data = await query(dns, 'localhost')
            self.assertEqual(data[-4:], socket.inet_aton('127.0.0.1'))
            self.assertEqual((await query(dns, 'localhost', 28, True))[3] & 15, 0)
            self.assertEqual((await query(dns, 'localhost', 65))[3] & 15, 0)  # HTTPS RR -> NOERROR empty
            self.assertEqual((await query(dns, 'localhost', 15))[3] & 15, 4)  # MX on system-only -> NOTIMP

    async def test_dns_upstream_cache_singleflight_and_filter(self):
        records = {
            ('real.local.test', 1): socket.inet_aton('203.0.113.7'),
            ('txt.local.test', 16): b'\x05hello',
            ('slow.local.test', 1): socket.inet_aton('203.0.113.9'),
        }
        async with mock_dns(records, delay=0.05) as (up_port, state):
            dns = bridge.freeport()
            cfg = dns_config(
                dns,
                mode='fake-ip',
                nameserver=[f'127.0.0.1:{up_port}'],
                fake_ip_filter=['real.local.test', 'slow.local.test'],
            )
            async with client('rust', [], cfg) as (_, core):
                # Filtered domain resolves to real upstream IP
                ans = await query(dns, 'real.local.test')
                self.assertEqual(ans[-4:], socket.inet_aton('203.0.113.7'))
                self.assertEqual(state['count'], 1)
                # Cached second query does not hit upstream
                ans2 = await query(dns, 'real.local.test', txid=99)
                self.assertLess(int.from_bytes(ans2[-10:-6],"big"),60)
                self.assertEqual(ans2[-4:], socket.inet_aton('203.0.113.7'))
                self.assertEqual(state['count'], 1)
                # Non-filtered domain gets Fake-IP & HTTPS RR gets NOERROR empty (no bypass leak)
                fake_ans = await query(dns, 'proxied.example')
                self.assertEqual(fake_ans[-4:-2], bytes([198, 18]))
                https_ans = await query(dns, 'proxied.example', kind=65)
                self.assertEqual(https_ans[3] & 15, 0)
                self.assertEqual(https_ans[6:8], bytes(2))
                # TXT forwarded to real upstream
                txt_ans = await query(dns, 'txt.local.test', kind=16)
                self.assertIn(b'hello', txt_ans)
                # 16 concurrent identical queries coalesce into 1 upstream request (singleflight)
                before = state['count']
                results = await aio.gather(*(query(dns, 'slow.local.test', txid=100 + i) for i in range(16)))
                self.assertTrue(all(r[-4:] == socket.inet_aton('203.0.113.9') for r in results))
                self.assertEqual(state['count'] - before, 1)
                # Metrics endpoint reports cache hits & active leases
                metrics = await core.metrics()
                self.assertGreaterEqual(metrics['dns']['hits'], 16)
                self.assertGreaterEqual(metrics['dns']['activeLeases'], 1)

    async def test_explicit_dns_failure_and_no_implicit_fallback(self):
        # A valid reply for a different question must not be cached or forwarded.
        class WrongReply(aio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                self.transport.sendto(data[:2]+bytes([129,128])+data[4:].replace(b"localhost",b"wrongname"),addr)

        srv,_=await aio.get_running_loop().create_datagram_endpoint(WrongReply,local_addr=("127.0.0.1",0))
        try:
            dns = bridge.freeport()
            upstream = "127.0.0.1:"+str(srv.get_extra_info("sockname")[1])
            async with client("rust",[],dns_config(dns,"redir-host",[upstream])) as (_,core):
                reply = await query(dns, "localhost")
                self.assertEqual(reply[3]&15,2)
                self.assertEqual((await core.metrics())["dns"]["upstreamErrors"],1)
        finally:
            srv.close()

    async def test_fake(self):
        dns = bridge.freeport()
        cfg = dns_config(dns)
        async with client('rust', [], cfg, 'BLOCK denied.example') as (_, core):
            self.assertEqual((await query(dns, 'denied.example'))[3] & 15, 5)
            data = await query(dns, 'localhost')
            self.assertEqual(data[-4:-2], bytes([198, 18]))
            self.assertEqual((await query(dns, 'localhost', 28))[6:8], bytes(2))
            cfg['leases'] = await core.request('leases')
        async with lab() as (tcp, udp), client('rust', [], cfg) as (port, _), aio.timeout(6):
            self.assertNotEqual((await query(dns))[-4:], data[-4:])
            self.assertEqual((await query(dns, 'LOCALHOST', tcp=True))[-4:], data[-4:])
            host = socket.inet_ntoa(data[-4:])
            async with connect(port, tcp, host) as (r, w):
                w.write(b'hello')
                self.assertEqual(await r.readexactly(5), b'hello')
            async with relay(port) as sock:
                await datagram(sock, udp, b'hello', host)

    async def test_udp_opener_and_queued_bytes_count_once(self):
        async with lab() as (_, target), client("rust", []) as (port, core), aio.timeout(8):
            loop = aio.get_running_loop()
            header = bytes([0, 0, 0, 1]) + socket.inet_aton("127.0.0.1") + target.to_bytes(2, "big")
            packets = [bytes([i]) * (37 + i) for i in range(8)]
            async with relay(port) as sock:
                for body in packets:
                    await loop.sock_sendall(sock, header + body)
                replies = [await loop.sock_recv(sock, 2048) for _ in packets]
                self.assertCountEqual(replies, [header + body for body in packets])
                total = sum(map(len, packets))
                metrics = await core.metrics()
                self.assertEqual(metrics["uploadTotal"], total)
                self.assertEqual(metrics["downloadTotal"], total)
                self.assertEqual(metrics["udpDrops"], 0)

    async def test_http_chunked_and_udp_burst(self):
        received = []

        async def origin(r, w):
            head = await r.readuntil(b'\r\n\r\n')
            body = bytearray()
            while True:
                sz_line = await r.readuntil(b'\r\n')
                sz = int(sz_line.strip(), 16)
                if sz == 0:
                    await r.readuntil(b'\r\n')
                    break
                body.extend(await r.readexactly(sz))
                await r.readexactly(2)
            received.append((head, bytes(body)))
            w.write(b'HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone')
            await w.drain()
            w.close()

        srv = await aio.start_server(origin, '127.0.0.1', 0)
        origin_port = srv.sockets[0].getsockname()[1]
        try:
            async with lab() as (_, udp), client('rust', []) as (port, core), aio.timeout(8):
                r, w = await aio.open_connection('127.0.0.1', port)
                try:
                    w.write(
                        f'POST http://127.0.0.1:{origin_port}/up HTTP/1.1\r\n'
                        'Transfer-Encoding: chunked\r\n\r\n'
                        '5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n'.encode()
                    )
                    await w.drain()
                    resp = await r.read()
                    self.assertTrue(resp.endswith(b'done'))
                finally:
                    w.close()
                    await w.wait_closed()
                self.assertEqual(received[0][1], b'hello world')

                # 48 sequential round trips, with one outstanding packet at a time.
                async with relay(port) as sock:
                    for _ in range(48):
                        await datagram(sock, udp, secrets.token_bytes(1024))
                metrics = await core.metrics()
                self.assertEqual(metrics['udpDrops'], 0)
        finally:
            srv.close()

    async def test_resolver_setting(self):
        with patch.object(bridge, 'load', return_value={}), patch.object(bridge, 'save'), patch.object(bridge, 'BACKUP') as backup:
            backup.exists.return_value = False
            app = service.Service(lambda msg: None)
            app.data.update(engine='rust', port=bridge.freeport())
            self.addAsyncCleanup(app.stop)
            with self.assertRaises(ValueError):
                await app.action(dict(cmd='resolver', mode='fake-ip', port=app.data['port']))
            dns = bridge.freeport()
            await app.action(dict(cmd='resolver', mode='fake-ip', port=dns))
            with self.assertRaises(ValueError):
                await app.action(dict(cmd='settings',port=dns,target=app.data['target'],automatic=False,auto=False))
            await app.start('local', app.data)
            data = await query(dns)
            await app.start('local', app.data)
            self.assertEqual((await query(dns))[-4:], data[-4:])
