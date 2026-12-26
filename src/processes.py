"""Map missing local TCP metadata to an owning process, scoped to this listener."""
import ctypes as c
import os
import socket
from ranking import top_rows
import struct
from pathlib import PureWindowsPath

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

def describe(core,port,names):
    raw=core.call("connections")
    conns=raw.get("connections") or []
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
        rows.append(dict(id=item.get("id"),app=process or "未识别",
            dest=(m.get("host") or m.get("destinationIP") or "—")+":"+str(m.get("destinationPort","")),
            net=str(m.get("network","")).upper(),out=" → ".join(names.get(x,x) for x in reversed(item.get("chains") or [])),
            rule=item.get("rule"),up=item.get("upload",0),down=item.get("download",0)))
    return dict(up=raw.get("uploadTotal",0),down=raw.get("downloadTotal",0),count=len(conns),rows=rows,restricted=restricted)
