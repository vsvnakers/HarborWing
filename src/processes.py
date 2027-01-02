"""Map missing local TCP metadata to an owning process, scoped to this listener."""
import ctypes as c
import os
import socket
import struct
import time
from pathlib import PureWindowsPath
import filters
import traffic_history
from ranking import top_rows

def clients(port):
    if os.name!="nt": return {}
    api=c.windll.iphlpapi.GetExtendedTcpTable
    size=c.c_ulong()
    if api(None,c.byref(size),False,2,5,0) not in (0,122): return None
    size.value+=4096
    buf=c.create_string_buffer(size.value)
    if api(buf,c.byref(size),False,2,5,0): return None
    result={}
    kernel=c.windll.kernel32
    kernel.OpenProcess.restype=c.c_void_p
    for i in range(struct.unpack_from("<I",buf)[0]):
        state,ip,local,peer,remote,pid=struct.unpack_from("<6I",buf,4+i*24)
        if state!=5 or peer!=0x0100007f or socket.ntohs(remote&65535)!=port: continue
        h=c.c_void_p(kernel.OpenProcess(0x1000,False,pid))
        if not h: continue
        try:
            size=c.c_uint32(4096)
            path=c.create_unicode_buffer(size.value)
            if kernel.QueryFullProcessImageNameW(h,0,path,c.byref(size)):
                result[str(socket.ntohs(local&65535))]=PureWindowsPath(path.value).name
        finally: kernel.CloseHandle(h)
    return result

class ChannelTracker:
    """Tracks per-channel byte totals, rates, active counts, and exits across polls."""
    def __init__(self):
        self.reset()

    def reset(self):
        self._seen = {}
        self._totals = {}
        self._last_at = None

    def update(self, conns, closed, channels, names, now=None, *, deltas=None, groups=()):
        now = time.monotonic() if now is None else float(now)
        matchers = filters.compile_channel_matchers(channels)
        proc_matchers = [
            (str(ch["id"]), frozenset(p.lower() for p in filters.CHANNEL_PROCESSES.get(ch.get("preset") or "", ())))
            for ch in (channels or ())
            if isinstance(ch, dict) and ch.get("id") and filters.CHANNEL_PROCESSES.get(ch.get("preset") or "")
        ]
        ch_ids = [cid for cid, _ in matchers]
        for cid, _ in proc_matchers:
            if cid not in ch_ids:
                ch_ids.append(cid)
        for cid in ch_ids:
            self._totals.setdefault(cid, [0, 0])
        valid = set(ch_ids)
        for k in list(self._totals):
            if k not in valid:
                del self._totals[k]

        tick_up = {cid: 0 for cid in ch_ids}
        tick_down = {cid: 0 for cid in ch_ids}
        active_cnt = {cid: 0 for cid in ch_ids}
        exits = {cid: [] for cid in ch_ids}
        next_seen = {}
        conn_channels = {}

        def record(host, chains, du=0, dd=0, count=0, ref="", proc=""):
            hits = list(filters.match_channel_ids(host, matchers))
            if proc and proc_matchers:
                pname = PureWindowsPath(str(proc)).name.strip().lower()
                if pname:
                    for cid, procs in proc_matchers:
                        if pname in procs and cid not in hits:
                            hits.append(cid)
            if not hits:
                return
            if ref:
                conn_channels[ref] = list(hits)
            out = " → ".join((names or {}).get(x, x) for x in reversed(chains or []))
            for cid in hits:
                self._totals[cid][0] += du
                self._totals[cid][1] += dd
                tick_up[cid] += du
                tick_down[cid] += dd
                active_cnt[cid] += count
                if out and out not in exits[cid] and len(exits[cid]) < 2:
                    exits[cid].append(out)

        # The Rust sampler advances exactly one cursor, even while switching views.
        # Counts come from either the compact groups or the visible connection rows.
        if deltas is not None:
            for host, chain, count in groups:
                record(host, [chain], count=count)
            for chain, host, proc, up, down in deltas:
                record(host, [chain], up, down, proc=proc)

        for active, items in ((True, conns), (False, closed if deltas is None else ())):
            for item in items or ():
                ref = str(item.get("id") or "")
                if not active and ref and ref in next_seen:
                    continue
                meta = item.get("metadata") or {}
                host = item.get("host") or meta.get("host") or ""
                proc = meta.get("process") or meta.get("processPath") or item.get("process") or ""
                du = dd = 0
                if deltas is None:
                    up = max(0, int(item.get("upload") or 0))
                    down = max(0, int(item.get("download") or 0))
                    prev = self._seen.get(ref, (0, 0))
                    du, dd = max(0, up-prev[0]), max(0, down-prev[1])
                    if active and ref:
                        next_seen[ref] = (up, down)
                record(host, item.get("chains"), du, dd, int(active), ref if active else "", proc=proc)

        self._seen = next_seen
        dt = (now - self._last_at) if (self._last_at is not None and now > self._last_at) else 1.0
        self._last_at = now
        dt = max(0.2, dt)

        result = {}
        for cid in ch_ids:
            tot_up, tot_down = self._totals[cid]
            result[cid] = dict(
                up=tot_up,
                down=tot_down,
                upRate=round(tick_up[cid] / dt, 1),
                downRate=round(tick_down[cid] / dt, 1),
                count=active_cnt[cid],
                exits=exits[cid],
            )
        return result, conn_channels


def describe(core,port,names,channels=None,tracker=None,usage=None,compact=False):
    raw=usage.poll(core, channels=channels, compact=compact) if usage is not None else core.call("connections")
    conns=raw.get("connections") or []
    ch_stats=None
    conn_channels={}
    if channels is not None:
        tr=tracker if tracker is not None else ChannelTracker()
        ch_stats,conn_channels=tr.update(conns,raw.get("closed"),channels,names,
            deltas=raw.get("destinationDeltas"),groups=raw.get("activeDestinations",()))
    restricted=False
    owners=None
    rows=[]
    for item in top_rows(conns):
        m=item.get("metadata") or {}
        process=m.get("process") or PureWindowsPath(m.get("processPath") or "").name
        if not process and m.get("sourceIP")=="127.0.0.1" and m.get("network")=="tcp":
            if owners is None:
                owners=clients(port)
                restricted=owners is None
                owners=owners or {}
            process=owners.get(str(m.get("sourcePort")))
        row=dict(id=item.get("id"),app=process or "未识别",
            dest=(m.get("host") or m.get("destinationIP") or "—")+":"+str(m.get("destinationPort","")),
            net=str(m.get("network","")).upper(),out=" → ".join(names.get(x,x) for x in reversed(item.get("chains") or [])),
            rule=item.get("rule"),up=item.get("upload",0),down=item.get("download",0))
        requested=item.get("requested")
        actual=(item.get("chains") or [None])[0]
        host=traffic_history.address(m.get("host") or m.get("destinationIP") or "")
        row.update(host=host,service=traffic_history.classify(host,process),
                   ruleIndex=item.get("ruleIndex"),policy=item.get("policy"),
                   requested=names.get(requested,requested),
                   fallback=(requested!=actual) if requested and actual else None)
        if channels is not None:
            row["channels"]=conn_channels.get(str(item.get("id") or ""),[])
        rows.append(row)
    out=dict(up=raw.get("uploadTotal",0),down=raw.get("downloadTotal",0),count=raw.get("activeCount",len(conns)),rows=rows,restricted=restricted)
    exit_totals=raw.get("exitTotals")
    if isinstance(exit_totals,dict) and exit_totals:
        direct_up=direct_down=proxy_up=proxy_down=0
        for chain,pair in exit_totals.items():
            if not isinstance(pair,(list,tuple)) or len(pair)<2:
                continue
            u,d=max(0,int(pair[0] or 0)),max(0,int(pair[1] or 0))
            if chain=="DIRECT":
                direct_up+=u
                direct_down+=d
            elif chain!="REJECT":
                proxy_up+=u
                proxy_down+=d
        out["directUp"]=direct_up
        out["directDown"]=direct_down
        out["proxyUp"]=proxy_up
        out["proxyDown"]=proxy_down
    if ch_stats is not None:
        out["channels"]=ch_stats
    return out
