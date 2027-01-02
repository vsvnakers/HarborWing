"""Health-based switching using a live selector, independent of the user's default route."""
import asyncio as aio
from collections import deque
import json
import time
from urllib import request
from urllib.parse import urlsplit

GROUP="HarborWing"


class NodeStats:
    """Rolling per-node probe history (last 16 probes) for stability-weighted scoring."""
    def __init__(self, window=16):
        self.window=window
        self.samples={}

    def record(self, index, delay):
        ok=bool(delay and delay>0)
        buf=self.samples.get(index)
        if buf is None:
            buf=deque(maxlen=self.window)
            self.samples[index]=buf
        buf.append((ok, int(delay) if ok else None))

    def summary(self, index):
        buf=self.samples.get(index)
        if not buf: return None
        total=len(buf)
        ok=sum(1 for flag,_ in buf if flag)
        delays=[d for flag,d in buf if flag and d is not None]
        loss=round((total-ok)*100/total)
        avg=round(sum(delays)/len(delays)) if delays else None
        jitter=round(sum(abs(ms-avg) for ms in delays)/len(delays)) if delays else 0
        history=[int(d) if (flag and d is not None) else -1 for flag,d in buf]
        return dict(ok=ok,total=total,loss=loss,avg=avg,jitter=jitter,history=history)

    def snapshot(self):
        return {str(i):s for i in sorted(self.samples) if (s:=self.summary(i))}

    def score(self, index, delay):
        s=self.summary(index)
        if not s: return int(delay)
        # Recent success gets the most weight, but a single lucky sample cannot
        # conceal sustained loss or variation in the rolling window.
        return (3*int(delay)+(s["avg"] or int(delay)))//4+s["jitter"]+20*s["loss"]

    def clear(self):
        self.samples.clear()

def enable(cfg,selected,target,*,explicit_group=False):
    usable=[n["name"] for n in cfg["proxies"] if n.get("type")!="disabled"]
    if len(usable)<2: raise ValueError("智能切换至少需要两个可用节点")
    u=urlsplit(target)
    if u.scheme!="https" or not u.hostname or u.username is not None:
        raise ValueError("请设置有效的 HTTPS 测速地址")
    active=cfg["proxies"][selected]["name"]
    if active not in usable:
        raise ValueError("当前所选节点不可用")
    names=[n for n in usable if n!=active]
    rules=[]
    for rule in cfg["rules"]:
        fields=rule.split(",")
        index=-2 if fields[-1]=="no-resolve" else -1
        # Explicit group configs already distinguish PROXY from a fixed exit
        # that happens to be the active node (including AI policy targets).
        if not explicit_group and fields[index]==active: fields[index]=GROUP
        rules.append(",".join(fields))
    cfg["rules"]=rules
    cfg["proxy-groups"]=[{"name":GROUP,"type":"select","proxies":[active]+names}]

def select(core,index):
    if hasattr(core,'select'): return core.select(index)
    req=request.Request(f"http://127.0.0.1:{core.api}/proxies/{GROUP}",method="PUT",
        data=json.dumps({"name":f"N{index}"}).encode(),
        headers={"Authorization":"Bearer "+core.secret,"Content-Type":"application/json"})
    with request.build_opener(request.ProxyHandler({})).open(req,timeout=3) as response:
        response.read()
    if core.call("proxies/"+GROUP)["now"]!=f"N{index}": raise RuntimeError("节点切换未获确认")

class Guard:
    def __init__(self,core,active,count,target,stats=None,auto_fast=False,eligible=None,fail_threshold=2,cooldown_sec=90,auto_fast_delta=35):
        self.core,self.active,self.count,self.target=core,active,count,target
        self.stats=stats if stats is not None else NodeStats()
        self.auto_fast=bool(auto_fast)
        self.eligible=set(eligible) if eligible is not None else None
        self.fail_threshold=max(1,min(5,int(fail_threshold)))
        self.cooldown_sec=max(30,min(300,int(cooldown_sec)))
        self.auto_fast_delta=max(10,min(200,int(auto_fast_delta)))
        self.failed=0
        self.next_at=0
        self.next_fast=time.monotonic()+300
        self.busy=False
        self.cooldown=0
        self.scan_cursor=0

    def _candidates(self,exclude):
        if self.eligible is not None:
            return [i for i in range(self.count) if i!=exclude and i in self.eligible]
        return [i for i in range(self.count) if i!=exclude]

    async def _scan_best(self,exclude):
        others=self._candidates(exclude)
        if len(others)>25:
            start=self.scan_cursor%len(others)
            self.scan_cursor=(start+25)%len(others)
            others=(others[start:]+others[:start])[:25]
        best=None
        for start in range(0,len(others),5):
            group=others[start:start+5]
            samples=await aio.gather(*(self.core.delay(i,self.target) for i in group))
            for i,d in zip(group,samples):
                self.stats.record(i,d)
                if d and d>0:
                    cand=(self.stats.score(i,d),d,i)
                    if best is None or cand<best: best=cand
        return best

    async def check(self,now):
        if self.busy or now<self.next_at: return
        self.busy=True
        self.next_at=now+30
        try:
            d=await self.core.delay(self.active,self.target)
            self.stats.record(self.active,d)
            if d and d>0:
                self.failed=0
                if self.auto_fast and self.count>=2 and now>=self.next_fast and now>=self.cooldown:
                    self.next_fast=now+300
                    cur_score=self.stats.score(self.active,d)
                    best=await self._scan_best(self.active)
                    if best and best[0]+self.auto_fast_delta<cur_score:
                        _,delay,candidate=best
                        await aio.to_thread(select,self.core,candidate)
                        self.active=candidate
                        self.cooldown=time.monotonic()+self.cooldown_sec
                        return f"自动优选节点 · {delay} ms · 仅影响新连接"
                return f"当前节点健康 · {d} ms"
            self.failed+=1
            if self.failed<self.fail_threshold: return "首次探测失败 · 30 秒后复查"
            if now<self.cooldown: return "切换冷却中 · 等待复查"
            # Probe small batches to avoid a request burst for large subscriptions.
            others=self._candidates(self.active)
            for start in range(0,len(others),5):
                group=others[start:start+5]
                samples=await aio.gather(*(self.core.delay(i,self.target) for i in group))
                valid=[]
                for i,sd in zip(group,samples):
                    self.stats.record(i,sd)
                    if sd and sd>0: valid.append((self.stats.score(i,sd),sd,i))
                if valid:
                    _,delay,candidate=min(valid)
                    await aio.to_thread(select,self.core,candidate)
                    self.active=candidate
                    self.failed=0
                    self.cooldown=time.monotonic()+self.cooldown_sec
                    return f"故障切换成功 · {delay} ms · 仅影响新连接"
            return "全部节点探测失败 · 保留原出口"
        finally:
            self.next_at=max(self.next_at,time.monotonic()+30)
            self.busy=False
