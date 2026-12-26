"""Render public documentation previews with synthetic content only."""
import asyncio
import math
import os
from pathlib import Path
import time


async def preview():
    import wing

    now = int(time.time())
    events = [dict(event="state", mode="follow", running=True, started=now-120,
                   port=7890, preferredPort=7890, upstream="系统直连", busy=False,
                   testing=False, theme="light", preferred=0, active=0, recovery=False,
                   health="", nodes=[], delays={}, sources=[], auto=False, automatic=False,
                   lines="", target="", default="DIRECT"),
              dict(event="notice", time="12:00:00", kind="info", message="演示模式 · 本地代理已就绪")]
    down = up = 0
    for i in range(61):
        down += int(1024*(310+135*math.sin(i/3)+80*math.cos(i*2)+175*math.sin(i*.7)**6))
        up += int(1024*(85+40*math.cos(i/2)+25*math.sin(i*3)))
        events.append(dict(event="stats", at=now-60+i, up=up, down=down, count=3, rows=[]))
    assert await asyncio.wait_for(wing.launch(True, events), 35)


if __name__ == "__main__":
    os.environ["LOCALAPPDATA"] = str(Path(__file__).resolve().parents[1]/"build/public-preview")
    asyncio.run(preview())
