"""Loopback only. Random credentials are generated per run and never printed."""
import asyncio as aio
import base64
from contextlib import asynccontextmanager
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import uuid

import bridge
import cores

HOST = '127.0.0.1'


class Echo(aio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(data, addr)


async def echo(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


@asynccontextmanager
async def lab(*, backlog=100):
    tcp = await aio.start_server(echo, HOST, 0, backlog=backlog)
    udp, _ = await aio.get_running_loop().create_datagram_endpoint(Echo, local_addr=(HOST, 0))
    async with tcp:
        try:
            yield tcp.sockets[0].getsockname()[1], udp.get_extra_info('sockname')[1]
        finally:
            udp.close()


def certificate():
    # Only the temporary test relay trusts this ephemeral certificate.
    exe = shutil.which("openssl") or Path(os.environ.get("ProgramFiles", "")) / "Git/mingw64/bin/openssl.exe"
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run(
            [exe, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
             "-keyout", "key.pem", "-out", "cert.pem"],
            cwd=folder, check=True, capture_output=True,
        )
        return [(Path(folder) / name).read_text() for name in ("cert.pem", "key.pem")]


async def wrap_tls(port, pem, alpn=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=pem)
    if alpn:
        context.set_alpn_protocols(alpn)

    async def pump(reader, writer):
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()

    async def tunnel(r, w):
        tasks = []
        upstream = None
        try:
            source, upstream = await aio.open_connection(HOST, port, ssl=context, server_hostname="localhost")
            tasks = [aio.create_task(pump(r, upstream)), aio.create_task(pump(source, w))]
            await aio.wait(tasks, return_when=aio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await aio.gather(*tasks, return_exceptions=True)
            if upstream:
                upstream.close()
            w.close()

    return await aio.start_server(tunnel, HOST, 0)


@asynccontextmanager
async def peer(kind, cipher=None, network='tcp'):
    if kind == 'direct':
        yield [], None
        return
    port = bridge.freeport()
    node = dict(name='lab', type=kind, server=HOST, port=port, udp=True)
    inbound_type = {'ss': 'shadowsocks', 'socks5': 'socks'}.get(kind, kind)
    inbound = {'name': 'local-lab', 'type': inbound_type, 'listen': HOST, 'port': port, 'udp': True}
    needs_tls_wrap = False

    if kind == 'ss':
        method = cipher or 'aes-128-gcm'
        if method.startswith('2022-blake3-'):
            key_len = 16 if '128' in method else 32
            pw = base64.b64encode(secrets.token_bytes(key_len)).decode()
        else:
            pw = secrets.token_hex(16)
        auth = dict(cipher=method, password=pw)
        inbound.update(auth)
        node.update(auth)
    elif kind == 'socks5':
        pass
    elif kind == 'trojan':
        pw = secrets.token_hex(16)
        node.update(password=pw, tls=False)
        inbound['users'] = [dict(username='local', password=pw)]
        inbound['certificate'], inbound['private-key'] = await aio.to_thread(certificate)
        needs_tls_wrap = True
    else:
        node['uuid'] = str(uuid.uuid4())
        inbound['users'] = [dict(username='local', uuid=node['uuid'], alterId=0)]
        if kind == 'vmess':
            node.update(cipher=cipher or 'aes-128-gcm', alterId=0)
        if kind == 'vless':
            inbound['certificate'], inbound['private-key'] = await aio.to_thread(certificate)
            needs_tls_wrap = True

    if network == 'ws':
        ws_path = '/hw-ws'
        inbound['ws-path'] = ws_path
        node['network'] = 'ws'
        node['ws-opts'] = {'path': ws_path, 'headers': {'Host': 'localhost'}}
    elif network == 'grpc':
        svc = 'GunService'
        inbound['grpc-service-name'] = svc
        node['network'] = 'grpc'
        node['grpc-opts'] = {'grpc-service-name': svc}
        if 'certificate' not in inbound:
            inbound['certificate'], inbound['private-key'] = await aio.to_thread(certificate)
            needs_tls_wrap = True

    server = bridge.Core()
    cfg = bridge.config([], 0, 0, 'DIRECT', '')
    cfg['listeners'] = [inbound]
    await server.start(cfg)
    try:
        if needs_tls_wrap:
            alpn = ['h2'] if network == 'grpc' else None
            async with await wrap_tls(port, inbound['certificate'], alpn=alpn) as front:
                node['port'] = front.sockets[0].getsockname()[1]
                yield [node], server
        else:
            yield [node], server
    finally:
        await server.stop()


@asynccontextmanager
async def client(engine, nodes, dns=None, rules=''):
    port = bridge.freeport()
    cfg = bridge.config(nodes, 0, port, 'PROXY' if nodes else 'DIRECT', rules)
    if dns:
        cfg['dns'] = dns
    core = cores.create(engine)
    await core.start(cfg)
    try:
        yield port, core
    finally:
        await core.stop()


@asynccontextmanager
async def connect(port, dest, host=HOST):
    r, w = await aio.open_connection(HOST, port)
    try:
        w.write(f'CONNECT {host}:{dest} HTTP/1.1\r\nHost: {host}:{dest}\r\n\r\n'.encode())
        if b' 200 ' not in await r.readuntil(b'\r\n\r\n'):
            raise ConnectionError('CONNECT rejected')
        yield r, w
    finally:
        w.close()
        await w.wait_closed()


@asynccontextmanager
async def relay(port):
    r, w = await aio.open_connection(HOST, port)
    try:
        w.write(bytes([5, 1, 0]))
        assert await r.readexactly(2) == bytes([5, 0])
        w.write(bytes([5, 3, 0, 1]) + bytes(6))
        result = await r.readexactly(10)
        assert result[:4] == bytes([5, 0, 0, 1])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            sock.connect((HOST, int.from_bytes(result[-2:], 'big')))
            yield sock
    finally:
        w.close()
        await w.wait_closed()


async def datagram(sock, dest, body, host=HOST):
    loop = aio.get_running_loop()
    prefix = bytes([0, 0, 0, 1]) + socket.inet_aton(host) + struct.pack('!H', dest)
    await loop.sock_sendall(sock, prefix + body)
    reply = await aio.wait_for(loop.sock_recv(sock, 65536), 2)
    assert reply == prefix + body, 'datagram mismatch'


def dns_config(port, mode='fake-ip', nameserver=None, fake_ip_filter=None):
    cfg = {
        'enable': True,
        'listen': f'{HOST}:{port}',
        'enhanced-mode': mode,
        'fake-ip-range': '198.18.0.1/16',
        'nameserver': nameserver or ['system'],
    }
    if fake_ip_filter is not None:
        cfg['fake-ip-filter'] = fake_ip_filter
    return cfg


async def query(port, name='local-test.example', kind=1, tcp=False, txid=42):
    labels = b''.join(bytes([len(s)]) + s.encode() for s in name.split('.'))
    data = struct.pack('!6H', txid, 256, 1, 0, 0, 0) + labels + b'\0' + struct.pack('!HH', kind, 1)
    async with aio.timeout(2):
        if tcp:
            r, w = await aio.open_connection(HOST, port)
            try:
                w.write(struct.pack('!H', len(data)) + data)
                reply = await r.readexactly(int.from_bytes(await r.readexactly(2), 'big'))
            finally:
                w.close()
                await w.wait_closed()
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setblocking(False)
                sock.connect((HOST, port))
                loop = aio.get_running_loop()
                await loop.sock_sendall(sock, data)
                reply = await loop.sock_recv(sock, 4096)
    assert reply[:2] == data[:2] and reply[2] & 128
    return reply


def _build_mock_dns_reply(req, records):
    txid = req[:2]
    # Locate end of question
    i = 12
    labels = []
    while i < len(req) and req[i] != 0:
        ln = req[i]
        labels.append(req[i + 1:i + 1 + ln].decode('ascii', 'ignore').lower())
        i += 1 + ln
    qname = '.'.join(labels)
    qend = i + 5
    qtype = struct.unpack('!H', req[i + 1:i + 3])[0]
    question = req[12:qend]
    rdata = records.get((qname, qtype))
    if rdata is None:
        return txid + struct.pack('!5H', 0x8180, 1, 0, 0, 0) + question
    ans = b'\xc0\x0c' + struct.pack('!HHIH', qtype, 1, 60, len(rdata)) + rdata
    return txid + struct.pack('!5H', 0x8180, 1, 1, 0, 0) + question + ans


@asynccontextmanager
async def mock_dns(records, delay=0.0):
    state = {'count': 0}

    class Proto(aio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            state['count'] += 1
            reply = _build_mock_dns_reply(data, records)
            if delay > 0:
                aio.get_running_loop().call_later(delay, self.transport.sendto, reply, addr)
            else:
                self.transport.sendto(reply, addr)

    transport, _ = await aio.get_running_loop().create_datagram_endpoint(Proto, local_addr=(HOST, 0))
    try:
        yield transport.get_extra_info('sockname')[1], state
    finally:
        transport.close()


async def verify(engine, nodes, server, dest, udp, check_udp=True):
    async with client(engine, nodes) as (port, _), aio.timeout(8):
        async def count():
            return (await aio.to_thread(server.call, 'connections'))['uploadTotal'] if server else 0

        before = await count()
        async with connect(port, dest) as (r, w):
            data = secrets.token_bytes(65537)
            # Both clients use identical bounded request/reply turns for VMess.
            # Unpaced first-write stress is compared separately in vmess_probe.py.
            turn = 4096 if nodes and nodes[0]["type"]=="vmess" else len(data)
            for pos in range(0,len(data),turn):
                piece=data[pos:pos+turn]
                w.write(piece)
                await w.drain()
                assert await r.readexactly(len(piece)) == piece
            if server:
                assert await count() > before, 'missing TCP traffic on peer'
        if check_udp:
            before = await count()
            async with relay(port) as sock:
                for size in (32, 1200, 512):
                    await datagram(sock, udp, secrets.token_bytes(size))
                if server:
                    assert await count() > before, 'missing UDP traffic on peer'
