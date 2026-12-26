"""Capture both WebView themes using only an isolated loopback transfer."""
import asyncio
import os
from pathlib import Path
import tempfile
import time
from unittest.mock import patch

async def run():
    import bridge, inherit, processes, service, wing
    samples = []
    desktop = service.Service(samples.append)
    desktop.data["port"] = bridge.freeport()

    async def echo(reader, writer):
        try:
            while chunk := await reader.read(65536):
                writer.write(chunk * 4)
                await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(echo, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        with patch.object(inherit, "read_system", return_value=("", "", False, False)):
            await desktop.start("follow", desktop.data)
        desktop.state()
        reader, writer = await asyncio.open_connection("127.0.0.1", desktop.port)
        writer.write(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
        assert b"200" in await reader.readuntil(b"\r\n\r\n")
        desktop.log("本机回环测试已连接")
        for kib in (8,40,95,60,100,110,90,15,35,65,160,50,55,45,25,80,115,75,105,95)*3:
            writer.write(bytes(kib*1024))
            await writer.drain()
            await reader.readexactly(kib*4096)
            await asyncio.sleep(1)
            sample = await asyncio.to_thread(processes.describe, desktop.core, desktop.port, desktop.names)
            samples.append(dict(event="stats", at=time.time(), **sample))
        assert sample["down"] and sample["count"]
        writer.close()
        await writer.wait_closed()
    finally:
        server.close()
        await desktop.shutdown()
    assert await wing.launch(True, samples)

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["LOCALAPPDATA"] = tmp
        asyncio.run(asyncio.wait_for(run(), 110))
        time.sleep(2)
