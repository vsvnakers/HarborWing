"""HarborWing local CONNECT engine."""
import asyncio as aio
import ipaddress
import re
from dataclasses import dataclass

def domain(value):
    name = value.lower().removesuffix(".")
    if len(name) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                                 for part in name.split(".")):
        raise ValueError("请使用 ASCII 域名或 IPv4 地址")
    return name

def endpoint(value):
    host, _, port = value.strip().rpartition(":")
    if not re.fullmatch("[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError("请填写 主机:端口，端口范围为 1–65535")
    return domain(host), int(port)

@dataclass(frozen=True)
class Policy:
    default: str
    upstream: tuple | None
    rules: tuple

    @classmethod
    def parse(cls, default, server, lines):
        rules = []
        for i, line in enumerate(lines.splitlines(), 1):
            fields = line.split()
            if not fields or line.lstrip().startswith("#"):
                continue
            if len(fields) != 2 or fields[0] not in ("DIRECT", "PROXY", "BLOCK"):
                raise ValueError(f"第 {i} 行应为 动作 域名")
            rules.append((fields[0], domain(fields[1])))
        node = endpoint(server) if server.strip() else None
        if default not in ("DIRECT", "PROXY", "BLOCK"):
            raise ValueError("未知默认策略")
        if not node and (default == "PROXY" or any(a == "PROXY" for a, _ in rules)):
            raise ValueError("PROXY 需要上游地址")
        return cls(default, node, tuple(rules))

    def route(self, host):
        host = domain(host)
        for action, suffix in self.rules:
            if host == suffix or host.endswith("." + suffix):
                return action
        return self.default

async def direct(host, port):
    loop = aio.get_running_loop()
    for family, _, _, _, addr in await loop.getaddrinfo(host, port, type=1):
        ip = ipaddress.ip_address(addr[0])
        if ip.is_global and not ip.is_multicast:
            try:
                return await aio.open_connection(str(ip), port, family=family)
            except OSError:
                continue
    raise OSError("no public endpoint")

async def pump(reader, writer, count):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
        count(len(data))
    if writer.can_write_eof():
        writer.write_eof()

class Engine:
    def __init__(self, policy, report=print):
        self.policy, self.report = policy, report
        self.active = self.up = self.down = 0

    async def handle(self, reader, client):
        remote = None
        established = False
        status = 400
        host = "?"
        try:
            self.active += 1
            if self.active > 128:
                client.write(b"HTTP/1.1 503 Busy\r\n\r\n")
                return
            async with aio.timeout(12):
                raw = await reader.readuntil(b"\r\n\r\n")
                method, target, version = raw.split(b"\r\n", 1)[0].decode("ascii").split()
                if method != "CONNECT" or version not in ("HTTP/1.0", "HTTP/1.1"):
                    status = 405
                    raise ValueError()
                host, port = endpoint(target)
                action = self.policy.route(host)
                self.report(f"{host}:{port}  →  {action}")
                if port != 443 or action == "BLOCK":
                    status = 403
                    raise ValueError()
                status = 502
                if action == "DIRECT":
                    source, remote = await direct(host, port)
                else:
                    source, remote = await aio.open_connection(*self.policy.upstream, limit=16384)
                    remote.write(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
                    await remote.drain()
                    reply = await source.readuntil(b"\r\n\r\n")
                    if not re.match(rb"HTTP/1\.[01] 2\d\d ", reply):
                        raise OSError()
                client.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                established = True
            async with aio.TaskGroup() as group:
                group.create_task(pump(reader, remote, self.upload))
                group.create_task(pump(source, client, self.download))
        except (ValueError, OSError, aio.IncompleteReadError, aio.LimitOverrunError, ExceptionGroup) as exc:
            self.report(f"{host}  ·  {type(exc).__name__}  " + ("连接中断" if established else str(status)))
            if not established:
                client.write(f"HTTP/1.1 {status} Failed\r\nConnection: close\r\n\r\n".encode())
        finally:
            if remote:
                remote.close()
            client.close()
            self.active -= 1

    def upload(self, n):
        self.up += n

    def download(self, n):
        self.down += n
