"""Health-based switching using a live selector, independent of the user's default route."""
import asyncio as aio
import json
import time
from urllib import request
from urllib.parse import urlsplit

GROUP="HarborWing"

def enable(cfg,selected,target):
    if not cfg["proxies"] or len(cfg["proxies"])<2: raise ValueError("智能切换至少需要两个节点")
    u=urlsplit(target)
    if u.scheme!="https" or not u.hostname or u.username is not None:
        raise ValueError("请设置有效的 HTTPS 测速地址")
    names=[n["name"] for n in cfg["proxies"]]
    active=names.pop(selected)
    rules=[]
    for rule in cfg["rules"]:
        fields=rule.split(",")
        index=-2 if fields[-1]=="no-resolve" else -1
        if fields[index]==active: fields[index]=GROUP
        rules.append(",".join(fields))
    cfg["rules"]=rules
    cfg["proxy-groups"]=[{"name":GROUP,"type":"select","proxies":[active]+names}]

def select(core,index):
    req=request.Request(f"http://127.0.0.1:{core.api}/proxies/{GROUP}",method="PUT",
        data=json.dumps({"name":f"N{index}"}).encode(),
        headers={"Authorization":"Bearer "+core.secret,"Content-Type":"application/json"})
    with request.build_opener(request.ProxyHandler({})).open(req,timeout=3) as response:
        response.read()
    if core.call("proxies/"+GROUP)["now"]!=f"N{index}": raise RuntimeError("节点切换未获确认")

class Guard:
    def __init__(self,core,active,count,target):
        self.core,self.active,self.count,self.target=core,active,count,target
        self.failed=0
        self.next_at=0
        self.busy=False
        self.cooldown=0

    async def check(self,now):
        if self.busy or now<self.next_at: return
        self.busy=True
        self.next_at=now+30
        try:
            d=await self.core.delay(self.active,self.target)
            if d and d>0:
                self.failed=0
                return f"当前节点健康 · {d} ms"
            self.failed+=1
            if self.failed<2: return "首次探测失败 · 30 秒后复查"
            if now<self.cooldown: return "切换冷却中 · 等待复查"
            # Probe small batches to avoid a request burst for large subscriptions.
            others=[i for i in range(self.count) if i!=self.active]
            for start in range(0,len(others),5):
                group=others[start:start+5]
                samples=await aio.gather(*(self.core.delay(i,self.target) for i in group))
                valid=[(d,i) for i,d in zip(group,samples) if d and d>0]
                if valid:
                    delay,candidate=min(valid)
                    await aio.to_thread(select,self.core,candidate)
                    self.active=candidate
                    self.failed=0
                    self.cooldown=time.monotonic()+90
                    return f"故障切换成功 · {delay} ms · 仅影响新连接"
            return "全部节点探测失败 · 保留原出口"
        finally:
            self.next_at=max(self.next_at,time.monotonic()+30)
            self.busy=False
