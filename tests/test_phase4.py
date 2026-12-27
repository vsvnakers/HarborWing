"""Stage 4 end-to-end interoperability & security tests for VLESS Reality/Vision and Hysteria2.

Tests HarborWing Core (Rust) directly against real Mihomo v1.19.20 Reality and Hysteria2
listeners over loopback 127.0.0.1 with ephemeral per-run keys and certificates.
"""
import asyncio as aio
import contextlib
import hashlib
import os
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

import yaml

import bridge
import cores
import filters
import nodes


def _find_openssl():
    found = shutil.which("openssl")
    if found:
        return found
    for env_key in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(env_key)
        if base:
            for rel in ("Git/mingw64/bin/openssl.exe", "Git/usr/bin/openssl.exe"):
                cand = Path(base) / rel
                if cand.is_file():
                    return str(cand)
    return None


def _gen_cert_and_key(directory):
    openssl = _find_openssl()
    if not openssl:
        raise unittest.SkipTest("openssl not found for ephemeral test cert")
    cert = str(Path(directory) / "cert.pem")
    key = str(Path(directory) / "key.pem")
    subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", key, "-out", cert, "-days", "1", "-nodes",
            "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    der = ssl.PEM_cert_to_DER_cert(Path(cert).read_text(encoding="utf-8"))
    fp_hex = hashlib.sha256(der).hexdigest()
    return cert, key, fp_hex


def _gen_reality_keypair():
    out = subprocess.check_output(
        [str(bridge.binary()), "generate", "reality-keypair"],
        text=True,
    )
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    priv = lines[0].split()[-1]
    pub = lines[1].split()[-1]
    return priv, pub


class _UdpEcho(aio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(data, addr)


def _start_tls_echo_thread(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    port = srv.getsockname()[1]

    def accept_loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                break

            def handle(c):
                try:
                    with ctx.wrap_socket(c, server_side=True) as tls:
                        while chunk := tls.recv(16384):
                            tls.sendall(chunk)
                except Exception:
                    pass
                finally:
                    with contextlib.suppress(OSError):
                        c.close()

            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    threading.Thread(target=accept_loop, daemon=True).start()
    return srv, port


class Phase4ValidationTests(unittest.TestCase):
    def test_uri_parsing_reality_and_hysteria2(self):
        priv, pub = _gen_reality_keypair()
        del priv
        vless_uri = (
            "vless://00000000-0000-4000-8000-000000000001@example.com:443"
            f"?security=reality&pbk={pub}&sid=0123456789abcdef&sni=www.example.com"
            "&fp=chrome&flow=xtls-rprx-vision#RealityNode"
        )
        parsed, skipped = nodes.parse(vless_uri)
        self.assertEqual(skipped, 0)
        self.assertEqual(len(parsed), 1)
        node = parsed[0]
        self.assertEqual(node["type"], "vless")
        self.assertTrue(node["tls"])
        self.assertEqual(node["flow"], "xtls-rprx-vision")
        self.assertEqual(node["reality-opts"]["public-key"], pub)
        self.assertEqual(node["reality-opts"]["short-id"], "0123456789abcdef")

        fp_hex = "a" * 64
        hy2_uri = (
            "hy2://s3cr3t@hy2.example.com:443"
            f"?sni=hy2.example.com&obfs=salamander&obfs-password=opass&pinSHA256={fp_hex}&alpn=h3#Hy2Node"
        )
        parsed2, skipped2 = nodes.parse(hy2_uri)
        self.assertEqual(skipped2, 0)
        hy2 = parsed2[0]
        self.assertEqual(hy2["type"], "hysteria2")
        self.assertEqual(hy2["password"], "s3cr3t")
        self.assertEqual(hy2["obfs"], "salamander")
        self.assertEqual(hy2["obfs-password"], "opass")
        self.assertEqual(hy2["fingerprint"], fp_hex)
        self.assertEqual(hy2["alpn"], ["h3"])

        # Hysteria2 URI with mport (port hopping)
        hy2_hop_uri = f"hy2://s3cr3t@hy2.example.com:443?sni=hy2.example.com&mport=20000-20010,30000&pinSHA256={fp_hex}#Hy2Hop"
        parsed3, skipped3 = nodes.parse(hy2_hop_uri)
        self.assertEqual(skipped3, 0)
        self.assertEqual(parsed3[0]["ports"], "20000-20010,30000")

        # P0 filters: proc:, geoip:, geosite:
        rule_text = "\n".join([
            "DIRECT proc:WeChat.exe",
            "BLOCK geosite:ads",
            "DIRECT geosite:cn",
            "DIRECT geoip:private",
            "DIRECT geoip:cn",
            "PROXY geosite:geolocation-!cn",
        ])
        compiled = filters.compile_rules(rule_text, {"DIRECT": "DIRECT", "PROXY": "N0", "BLOCK": "REJECT"})
        self.assertEqual(compiled, [
            "PROCESS-NAME,WeChat.exe,DIRECT",
            "GEOSITE,ads,REJECT",
            "GEOSITE,cn,DIRECT",
            "GEOIP,PRIVATE,DIRECT,no-resolve",
            "GEOIP,CN,DIRECT,no-resolve",
            "GEOSITE,geolocation-!cn,N0",
        ])

        if cores.rust_binary():
            cfg = bridge.config([node, hy2, parsed3[0]], 0, bridge.freeport(), "PROXY", rule_text)
            cores.validate("rust", cfg)

    @unittest.skipUnless(cores.rust_binary(), "build native/core first")
    def test_validation_rejects_invalid_variants(self):
        _, pub = _gen_reality_keypair()
        bad_nodes = [
            # Invalid reality public-key
            dict(
                type="vless", name="B1", server="example.com", port=443,
                uuid="00000000-0000-4000-8000-000000000001", tls=True,
                **{"reality-opts": {"public-key": "not-32-bytes", "short-id": ""}},
            ),
            # Odd-length short-id
            dict(
                type="vless", name="B2", server="example.com", port=443,
                uuid="00000000-0000-4000-8000-000000000001", tls=True,
                **{"reality-opts": {"public-key": pub, "short-id": "abc"}},
            ),
            # Vision over ws is unsupported
            dict(
                type="vless", name="B3", server="example.com", port=443,
                uuid="00000000-0000-4000-8000-000000000001", tls=True,
                network="ws", flow="xtls-rprx-vision",
                **{"reality-opts": {"public-key": pub, "short-id": ""}},
            ),
            # Hysteria2 with unknown obfs
            dict(
                type="hysteria2", name="B4", server="example.com", port=443,
                password="p", obfs="xor", **{"obfs-password": "x"},
            ),
            # Hysteria2 with salamander missing password
            dict(
                type="hysteria2", name="B5", server="example.com", port=443,
                password="p", obfs="salamander",
            ),
            # Hysteria2 with invalid fingerprint
            dict(
                type="hysteria2", name="B6", server="example.com", port=443,
                password="p", fingerprint="not-a-sha256",
            ),
            # Hysteria2 with skip-cert-verify
            dict(
                type="hysteria2", name="B7", server="example.com", port=443,
                password="p", **{"skip-cert-verify": True},
            ),
            # Hysteria2 with invalid port-hopping range
            dict(
                type="hysteria2", name="B8", server="example.com", port=443,
                password="p", ports="30000-20000",
            ),
        ]
        for node in bad_nodes:
            with self.subTest(name=node["name"]):
                cfg = bridge.config([node], 0, bridge.freeport(), "PROXY", "")
                with self.assertRaises(ValueError):
                    cores.validate("rust", cfg)


@unittest.skipUnless(cores.rust_binary(), "build native/core first")
class Phase4InteropTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cert, self.key, self.fp_hex = _gen_cert_and_key(self.tmp.name)
        self.priv, self.pub = _gen_reality_keypair()
        self.uuid = "00000000-0000-4000-8000-000000000001"
        self.short_id = "0123456789abcdef"

        # Plain TCP echo server
        async def tcp_echo(reader, writer):
            try:
                while chunk := await reader.read(65536):
                    writer.write(chunk)
                    await writer.drain()
            except ConnectionError:
                pass
            finally:
                writer.close()

        self.echo_srv = await aio.start_server(tcp_echo, "127.0.0.1", 0)
        self.addCleanup(self.echo_srv.close)
        self.echo_port = self.echo_srv.sockets[0].getsockname()[1]

        # UDP echo server
        loop = aio.get_running_loop()
        self.udp_transport, _ = await loop.create_datagram_endpoint(
            _UdpEcho, local_addr=("127.0.0.1", 0)
        )
        self.addCleanup(self.udp_transport.close)
        self.udp_port = self.udp_transport.get_extra_info("sockname")[1]

        # TLS 1.3 decoy + inner-TLS echo server
        self.tls_srv, self.tls_port = _start_tls_echo_thread(self.cert, self.key)
        self.addCleanup(self.tls_srv.close)

        # Start Mihomo v1.19.20 server with 4 listeners:
        # 1) VLESS Reality (plain, no flow)
        # 2) VLESS Reality + xtls-rprx-vision
        # 3) Hysteria2 plain
        # 4) Hysteria2 + Salamander
        self.p_rl_plain = bridge.freeport()
        self.p_rl_vision = bridge.freeport()
        self.p_hy2_plain = bridge.freeport()
        self.p_hy2_sala = bridge.freeport()

        srv_cfg = {
            "mode": "rule",
            "log-level": "warning",
            "listeners": [
                {
                    "name": "rl-plain",
                    "type": "vless",
                    "listen": "127.0.0.1",
                    "port": self.p_rl_plain,
                    "users": [{"username": "u1", "uuid": self.uuid}],
                    "reality-config": {
                        "dest": f"127.0.0.1:{self.tls_port}",
                        "private-key": self.priv,
                        "short-id": [self.short_id, ""],
                        "server-names": ["localhost"],
                    },
                },
                {
                    "name": "rl-vision",
                    "type": "vless",
                    "listen": "127.0.0.1",
                    "port": self.p_rl_vision,
                    "users": [{"username": "u1", "uuid": self.uuid, "flow": "xtls-rprx-vision"}],
                    "reality-config": {
                        "dest": f"127.0.0.1:{self.tls_port}",
                        "private-key": self.priv,
                        "short-id": [self.short_id],
                        "server-names": ["localhost"],
                    },
                },
                {
                    "name": "hy2-plain",
                    "type": "hysteria2",
                    "listen": "127.0.0.1",
                    "port": self.p_hy2_plain,
                    "users": {"u1": "hy2-plain-pass"},
                    "certificate": "cert.pem",
                    "private-key": "key.pem",
                    "udp": True,
                },
                {
                    "name": "hy2-sala",
                    "type": "hysteria2",
                    "listen": "127.0.0.1",
                    "port": self.p_hy2_sala,
                    "users": {"u1": "hy2-sala-pass"},
                    "certificate": "cert.pem",
                    "private-key": "key.pem",
                    "obfs": "salamander",
                    "obfs-password": "salamander-secret",
                    "udp": True,
                },
            ],
            "rules": ["MATCH,DIRECT"],
        }
        cfg_path = Path(self.tmp.name) / "server.yaml"
        cfg_path.write_text(yaml.safe_dump(srv_cfg), encoding="utf-8")
        self.srv_proc = subprocess.Popen(
            [str(bridge.binary()), "-d", self.tmp.name, "-f", str(cfg_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW if bridge.WINDOWS else 0,
        )
        self.addCleanup(self._stop_server)

        # Wait until Reality TCP listener is accepting connections
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                s = socket.create_connection(("127.0.0.1", self.p_rl_plain), timeout=0.2)
                s.close()
                break
            except OSError:
                await aio.sleep(0.05)

    def _stop_server(self):
        if self.srv_proc and self.srv_proc.poll() is None:
            self.srv_proc.terminate()
            try:
                self.srv_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.srv_proc.kill()
                self.srv_proc.wait(timeout=3)

    async def _start_rust(self, node):
        port = bridge.freeport()
        cfg = bridge.config([node], 0, port, "PROXY", "")
        core = cores.RustCore()
        self.addAsyncCleanup(core.stop)
        await core.start(cfg)
        return core, port

    async def _tcp_echo_via(self, proxy_port, target_port, payload):
        async with aio.timeout(8):
            r, w = await aio.open_connection("127.0.0.1", proxy_port)
            try:
                req = (
                    f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{target_port}\r\n\r\n"
                ).encode()
                w.write(req)
                await w.drain()
                hdr = await r.readuntil(b"\r\n\r\n")
                self.assertIn(b"200", hdr.splitlines()[0])
                w.write(payload)
                await w.drain()
                w.write_eof()
                got = await r.read()
                return got
            finally:
                w.close()
                with contextlib.suppress(ConnectionError):
                    await w.wait_closed()

    async def _udp_echo_via(self, proxy_port, target_port, payloads):
        async with aio.timeout(8):
            r, w = await aio.open_connection("127.0.0.1", proxy_port)
            try:
                w.write(b"\x05\x01\x00")
                await w.drain()
                self.assertEqual(await r.readexactly(2), b"\x05\x00")
                w.write(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
                await w.drain()
                rep = await r.readexactly(10)
                self.assertEqual(rep[:4], b"\x05\x00\x00\x01")
                relay_port = struct.unpack("!H", rep[8:10])[0]

                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setblocking(False)
                sock.bind(("127.0.0.1", 0))
                loop = aio.get_running_loop()
                try:
                    hdr = b"\x00\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", target_port)
                    results = []
                    for payload in payloads:
                        await loop.sock_sendto(sock, hdr + payload, ("127.0.0.1", relay_port))
                        raw = await loop.sock_recv(sock, 65535)
                        self.assertEqual(raw[:10], hdr)
                        results.append(raw[10:])
                    return results
                finally:
                    sock.close()
            finally:
                w.close()
                with contextlib.suppress(ConnectionError):
                    await w.wait_closed()

    async def test_vless_reality_plain_tcp_and_udp(self):
        node = {
            "type": "vless",
            "name": "RL-Plain",
            "server": "127.0.0.1",
            "port": self.p_rl_plain,
            "uuid": self.uuid,
            "tls": True,
            "udp": True,
            "servername": "localhost",
            "client-fingerprint": "chrome",
            "reality-opts": {"public-key": self.pub, "short-id": self.short_id},
        }
        _, port = await self._start_rust(node)
        payload = os.urandom(131072)
        got = await self._tcp_echo_via(port, self.echo_port, payload)
        self.assertEqual(got, payload)

        udp_msgs = [b"reality-udp-1", b"reality-udp-2" * 50]
        got_udp = await self._udp_echo_via(port, self.udp_port, udp_msgs)
        self.assertEqual(got_udp, udp_msgs)

    async def test_vless_reality_vision_plain_and_inner_tls13_splice(self):
        node = {
            "type": "vless",
            "name": "RL-Vision",
            "server": "127.0.0.1",
            "port": self.p_rl_vision,
            "uuid": self.uuid,
            "tls": True,
            "udp": True,
            "servername": "localhost",
            "flow": "xtls-rprx-vision",
            "client-fingerprint": "chrome",
            "reality-opts": {"public-key": self.pub, "short-id": self.short_id},
        }
        _, port = await self._start_rust(node)

        # 1. Plain TCP payload + concurrent 8 streams
        async def one_plain(i):
            data = bytes([(i * 17 + j) % 251 for j in range(65537)])
            got = await self._tcp_echo_via(port, self.echo_port, data)
            self.assertEqual(got, data)

        await aio.gather(*(one_plain(i) for i in range(8)))

        # 2. Inner TLS 1.3 connection through Vision (triggers COMMAND_PADDING_DIRECT splice!)
        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        client_ctx.load_verify_locations(cafile=self.cert)

        async with aio.timeout(8):
            r, w = await aio.open_connection("127.0.0.1", port)
            try:
                w.write(
                    f"CONNECT 127.0.0.1:{self.tls_port} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{self.tls_port}\r\n\r\n".encode()
                )
                await w.drain()
                hdr = await r.readuntil(b"\r\n\r\n")
                self.assertIn(b"200", hdr.splitlines()[0])

                # Upgrade the proxied tunnel to inner TLS 1.3
                await w.start_tls(client_ctx, server_hostname="localhost")
                # Send several chunks across multiple records to exercise direct-copy splice
                for size in (100, 16384, 65536):
                    msg = os.urandom(size)
                    w.write(msg)
                    await w.drain()
                    got = await r.readexactly(size)
                    self.assertEqual(got, msg)
            finally:
                w.close()
                with contextlib.suppress(ConnectionError):
                    await w.wait_closed()

    async def test_vless_reality_rejects_wrong_key_and_short_id(self):
        _, wrong_pub = _gen_reality_keypair()
        for label, pub, sid in [
            ("wrong-pbk", wrong_pub, self.short_id),
            ("wrong-sid", self.pub, "fedcba9876543210"),
        ]:
            with self.subTest(case=label):
                node = {
                    "type": "vless",
                    "name": "RL-Bad",
                    "server": "127.0.0.1",
                    "port": self.p_rl_vision,
                    "uuid": self.uuid,
                    "tls": True,
                    "servername": "localhost",
                    "flow": "xtls-rprx-vision",
                    "reality-opts": {"public-key": pub, "short-id": sid},
                }
                _, port = await self._start_rust(node)
                async with aio.timeout(8):
                    r, w = await aio.open_connection("127.0.0.1", port)
                    try:
                        w.write(
                            f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{self.echo_port}\r\n\r\n".encode()
                        )
                        await w.drain()
                        hdr = await r.readuntil(b"\r\n\r\n")
                        self.assertIn(b"502", hdr.splitlines()[0])
                    finally:
                        w.close()
                        with contextlib.suppress(ConnectionError):
                            await w.wait_closed()

    async def test_hysteria2_plain_and_salamander_tcp_and_udp(self):
        cases = [
            (
                "plain",
                {
                    "type": "hysteria2",
                    "name": "HY2-Plain",
                    "server": "127.0.0.1",
                    "port": self.p_hy2_plain,
                    "password": "hy2-plain-pass",
                    "sni": "localhost",
                    "fingerprint": self.fp_hex,
                    "udp": True,
                },
            ),
            (
                "salamander",
                {
                    "type": "hysteria2",
                    "name": "HY2-Sala",
                    "server": "127.0.0.1",
                    "port": self.p_hy2_sala,
                    "password": "hy2-sala-pass",
                    "sni": "localhost",
                    "fingerprint": self.fp_hex,
                    "obfs": "salamander",
                    "obfs-password": "salamander-secret",
                    "up": "100 Mbps",
                    "down": "200 Mbps",
                    "udp": True,
                },
            ),
        ]
        for label, node in cases:
            with self.subTest(mode=label):
                _, port = await self._start_rust(node)

                # Concurrent TCP streams multiplexed over one QUIC session
                async def one_tcp(i):
                    data = bytes([(i * 29 + j) % 253 for j in range(131072)])
                    got = await self._tcp_echo_via(port, self.echo_port, data)
                    self.assertEqual(got, data)

                await aio.gather(*(one_tcp(i) for i in range(8)))

                # UDP relay: small packets + large fragmented packet (> 1500B)
                udp_payloads = [b"hy2-udp-small", os.urandom(2400)]
                got_udp = await self._udp_echo_via(port, self.udp_port, udp_payloads)
                self.assertEqual(got_udp, udp_payloads)

    async def test_hysteria2_rejects_bad_auth_and_bad_fingerprint(self):
        bad_cases = [
            ("wrong-password", "wrong-pass", self.fp_hex, "salamander-secret"),
            ("wrong-fingerprint", "hy2-sala-pass", "0" * 64, "salamander-secret"),
            ("wrong-obfs-pass", "hy2-sala-pass", self.fp_hex, "wrong-obfs"),
        ]
        for label, pwd, fp, obfs_pwd in bad_cases:
            with self.subTest(case=label):
                node = {
                    "type": "hysteria2",
                    "name": "HY2-Bad",
                    "server": "127.0.0.1",
                    "port": self.p_hy2_sala,
                    "password": pwd,
                    "sni": "localhost",
                    "fingerprint": fp,
                    "obfs": "salamander",
                    "obfs-password": obfs_pwd,
                    "udp": True,
                }
                _, port = await self._start_rust(node)
                async with aio.timeout(15):
                    r, w = await aio.open_connection("127.0.0.1", port)
                    try:
                        w.write(
                            f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{self.echo_port}\r\n\r\n".encode()
                        )
                        await w.drain()
                        hdr = await r.readuntil(b"\r\n\r\n")
                        self.assertIn(b"502", hdr.splitlines()[0])
                    finally:
                        w.close()
                        with contextlib.suppress(ConnectionError):
                            await w.wait_closed()

    async def test_vless_reality_all_browser_fingerprints(self):
        for fp in ("chrome", "firefox", "safari", "edge", "randomized"):
            with self.subTest(fingerprint=fp):
                node = {
                    "type": "vless",
                    "name": f"RL-{fp}",
                    "server": "127.0.0.1",
                    "port": self.p_rl_vision,
                    "uuid": self.uuid,
                    "tls": True,
                    "servername": "localhost",
                    "flow": "xtls-rprx-vision",
                    "client-fingerprint": fp,
                    "reality-opts": {"public-key": self.pub, "short-id": self.short_id},
                }
                _, port = await self._start_rust(node)
                data = os.urandom(32768)
                got = await self._tcp_echo_via(port, self.echo_port, data)
                self.assertEqual(got, data)

    async def test_hysteria2_live_port_hopping_and_brutal(self):
        # Multi-port UDP relay forwarding 3 distinct ports to Mihomo's Salamander Hy2 server
        # and replying from the last active hop port to simulate iptables DNAT port hopping.
        loop = aio.get_running_loop()
        seen_ports = set()
        state = {"client_addr": None, "last_hop_tr": None}

        class _BackendProto(aio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                del addr
                if state["client_addr"] and state["last_hop_tr"]:
                    state["last_hop_tr"].sendto(data, state["client_addr"])

        back_tr, _ = await loop.create_datagram_endpoint(
            _BackendProto, remote_addr=("127.0.0.1", self.p_hy2_sala)
        )
        self.addCleanup(back_tr.close)

        hop_ports = []
        for _ in range(3):
            class _HopProto(aio.DatagramProtocol):
                def __init__(self):
                    self.port = 0

                def connection_made(self, transport):
                    self.transport = transport
                    self.port = transport.get_extra_info("sockname")[1]

                def datagram_received(self, data, addr):
                    state["client_addr"] = addr
                    state["last_hop_tr"] = self.transport
                    seen_ports.add(self.port)
                    back_tr.sendto(data)

            tr, _ = await loop.create_datagram_endpoint(_HopProto, local_addr=("127.0.0.1", 0))
            self.addCleanup(tr.close)
            hop_ports.append(tr.get_extra_info("sockname")[1])

        node = {
            "type": "hysteria2",
            "name": "HY2-Hop",
            "server": "127.0.0.1",
            "port": hop_ports[0],
            "ports": ",".join(str(p) for p in hop_ports),
            "hop-interval": 1,
            "password": "hy2-sala-pass",
            "sni": "localhost",
            "fingerprint": self.fp_hex,
            "obfs": "salamander",
            "obfs-password": "salamander-secret",
            "up": "100 Mbps",
            "down": "200 Mbps",
            "udp": True,
        }
        _, port = await self._start_rust(node)
        async with aio.timeout(10):
            r, w = await aio.open_connection("127.0.0.1", port)
            try:
                w.write(
                    f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{self.echo_port}\r\n\r\n".encode()
                )
                await w.drain()
                hdr = await r.readuntil(b"\r\n\r\n")
                self.assertIn(b"200", hdr.splitlines()[0])

                # Send packets before and after the 1-second hop interval
                for i in range(4):
                    msg = f"hop-chunk-{i}-".encode() + os.urandom(4096)
                    w.write(msg)
                    await w.drain()
                    got = await r.readexactly(len(msg))
                    self.assertEqual(got, msg)
                    if i < 3:
                        await aio.sleep(0.45)
            finally:
                w.close()
                with contextlib.suppress(ConnectionError):
                    await w.wait_closed()
        self.assertGreaterEqual(len(seen_ports), 2, f"expected >=2 hop ports, saw {seen_ports}")

    @unittest.skipUnless(bridge.WINDOWS, "Windows process-name lookup")
    async def test_process_name_geoip_and_geosite_live_routing(self):
        import sys
        exe_name = Path(sys.executable).name
        # 1. PROCESS-NAME block rule matches current Python process
        port_block = bridge.freeport()
        core_block = cores.RustCore()
        self.addAsyncCleanup(core_block.stop)
        cfg = bridge.config([], 0, port_block, "DIRECT", f"BLOCK proc:{exe_name}")
        if os.name == "nt":
            import ctypes
            size = ctypes.c_ulong()
            denied = any(fn(None, ctypes.byref(size), 0, 2, kind, 0) == 5 for fn, kind in (
                (ctypes.windll.iphlpapi.GetExtendedTcpTable, 5),
                (ctypes.windll.iphlpapi.GetExtendedUdpTable, 1)))
        else:
            denied = True
        if denied:
            with self.assertRaisesRegex(RuntimeError, "无法读取进程表"):
                await core_block.start(cfg)
            self.skipTest("Process routing blocked as expected, live owner table unavailable")
        await core_block.start(cfg)
        async with aio.timeout(5):
            r, w = await aio.open_connection("127.0.0.1", port_block)
            try:
                w.write(
                    f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{self.echo_port}\r\n\r\n".encode()
                )
                await w.drain()
                hdr = await r.readuntil(b"\r\n\r\n")
                self.assertIn(b"403", hdr.splitlines()[0])
            finally:
                w.close()
                with contextlib.suppress(ConnectionError):
                    await w.wait_closed()

        # 2. PROCESS-NAME direct rule + GEOSITE/GEOIP rules & live metadata.process check
        port_allow = bridge.freeport()
        core_allow = cores.RustCore()
        self.addAsyncCleanup(core_allow.stop)
        rules_text = "\n".join([
            "BLOCK geosite:ads",
            f"DIRECT proc:{exe_name}",
            "DIRECT geoip:private",
        ])
        await core_allow.start(bridge.config([], 0, port_allow, "BLOCK", rules_text))
        async with aio.timeout(5):
            # Ad domain blocked before process rule
            r1, w1 = await aio.open_connection("127.0.0.1", port_allow)
            try:
                w1.write(b"CONNECT ad.doubleclick.net:443 HTTP/1.1\r\nHost: ad.doubleclick.net:443\r\n\r\n")
                await w1.drain()
                self.assertIn(b"403", (await r1.readuntil(b"\r\n\r\n")).splitlines()[0])
            finally:
                w1.close()
                with contextlib.suppress(ConnectionError):
                    await w1.wait_closed()

            # Current Python process allowed directly & process name reported in connections API
            r2, w2 = await aio.open_connection("127.0.0.1", port_allow)
            try:
                w2.write(
                    f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{self.echo_port}\r\n\r\n".encode()
                )
                await w2.drain()
                self.assertIn(b"200", (await r2.readuntil(b"\r\n\r\n")).splitlines()[0])
                w2.write(b"proc-ok")
                await w2.drain()
                self.assertEqual(await r2.readexactly(7), b"proc-ok")
                snap = await core_allow.request("connections")
                self.assertEqual(len(snap["connections"]), 1)
                row = snap["connections"][0]
                self.assertEqual(row["rule"], "PROCESS-NAME")
                self.assertEqual(row["metadata"]["process"].lower(), exe_name.lower())
            finally:
                w2.close()
                with contextlib.suppress(ConnectionError):
                    await w2.wait_closed()


if __name__ == "__main__":
    unittest.main()
