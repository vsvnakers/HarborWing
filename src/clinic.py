"""Connection Clinic: 6-stage URL reachability doctor & smart root-cause advisor."""
import asyncio as aio
from ipaddress import ip_address
import socket
import ssl
import time
from urllib.parse import urlsplit

import filters
import messages
import inherit


def parse_target(raw):
    text = str(raw or "").strip()
    if not text or any(c.isspace() for c in text):
        raise ValueError("请输入要排查的网址或域名，例如 https://example.com")
    if "://" not in text:
        text = "https://" + text
    u = urlsplit(text)
    scheme = (u.scheme or "https").lower()
    if scheme not in ("http", "https") or not u.hostname:
        raise ValueError("仅支持 HTTP / HTTPS 网址或域名")
    host = u.hostname.strip().rstrip(".").lower()
    if not host or host in ("localhost", "127.0.0.1", "::1"):
        raise ValueError("请输入需要排查的外部网址或域名")
    port = u.port or (443 if scheme == "https" else 80)
    if not 1 <= port <= 65535:
        raise ValueError("端口号无效")
    path = u.path or "/"
    probe_url = f"https://{host}" + (f":{port}" if port != 443 else "") + (path if scheme == "https" else "/")
    return dict(url=text, probeUrl=probe_url, scheme=scheme, host=host, port=port)


def _classify_exc(exc):
    if isinstance(exc, (aio.TimeoutError, TimeoutError, socket.timeout)):
        return "timeout", "连接超时"
    if isinstance(exc, (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError)):
        return "reset", "连接被重置（TCP RST）"
    if isinstance(exc, ConnectionRefusedError):
        return "refused", "目标端口拒绝连接"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "tls_cert", "TLS 证书校验失败"
    if isinstance(exc, ssl.SSLError):
        return "tls", "TLS 握手异常"
    if isinstance(exc, socket.gaierror):
        return "dns", "域名解析失败"
    if isinstance(exc, OSError):
        return "network", "网络不可达"
    return "error", type(exc).__name__


async def _tcp_ping(ip, port, timeout=1.5):
    t0 = time.monotonic()
    try:
        _, writer = await aio.wait_for(aio.open_connection(ip, port), timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return max(1, int((time.monotonic() - t0) * 1000))
    except Exception:
        return None


async def probe_local_network():
    """Check whether local Wi-Fi / WAN connectivity is alive at all."""
    targets = (("223.5.5.5", 53), ("114.114.114.114", 53), ("119.29.29.29", 53))
    results = await aio.gather(*(_tcp_ping(ip, port, 1.5) for ip, port in targets))
    ok = [ms for ms in results if ms is not None]
    if ok:
        best = min(ok)
        return dict(id="local_net", ok=True, status="ok", ms=best,
                    title="本地 Wi-Fi / 宽带连通性",
                    detail=f"公网连通正常（基础延迟 {best} ms）")
    return dict(id="local_net", ok=False, status="error", ms=0,
                title="本地 Wi-Fi / 宽带连通性",
                detail="无法连通本地公网网关（223.5.5.5 / 114.114.114.114 均超时），请先检查 Wi-Fi、网线或路由器。")


async def probe_dns(host, port):
    t0 = time.monotonic()
    loop = aio.get_running_loop()
    try:
        infos = await aio.wait_for(loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), 2.5)
        ms = max(1, int((time.monotonic() - t0) * 1000))
        ips = []
        for item in infos:
            addr = item[4][0]
            if addr not in ips:
                ips.append(addr)
            if len(ips) >= 6:
                break
        if not ips:
            return dict(id="dns", ok=False, status="error", ms=ms, ips=[], poisoned=False,
                        title="本地 DNS 解析", detail="DNS 未返回任何 IP 地址")
        bogus = []
        for raw_ip in ips:
            try:
                ip = ip_address(raw_ip)
                if ip.is_loopback or ip.is_unspecified or ip.is_private:
                    bogus.append(raw_ip)
            except ValueError:
                pass
        if bogus and len(bogus) == len(ips):
            return dict(id="dns", ok=False, status="warn", ms=ms, ips=ips, poisoned=True,
                        title="本地 DNS 解析",
                        detail=f"解析返回内网/回环地址 {', '.join(ips[:3])}（疑似本地 hosts、Fake-IP 或 DNS 劫持/污染）")
        return dict(id="dns", ok=True, status="ok", ms=ms, ips=ips, poisoned=False,
                    title="本地 DNS 解析",
                    detail=f"解析成功（{ms} ms）· {', '.join(ips[:3])}")
    except Exception as exc:
        code, msg = _classify_exc(exc)
        return dict(id="dns", ok=False, status="error", ms=0, ips=[], poisoned=False,
                    title="本地 DNS 解析", detail=f"{msg}（{code}）")


async def probe_direct(host, port, use_tls=True, timeout=3.0):
    t0 = time.monotonic()
    writer = None
    try:
        ssl_ctx = ssl.create_default_context() if use_tls else None
        _, writer = await aio.wait_for(
            aio.open_connection(host, port, ssl=ssl_ctx, server_hostname=host if use_tls else None),
            timeout,
        )
        ms = max(1, int((time.monotonic() - t0) * 1000))
        return dict(id="direct", ok=True, status="ok", ms=ms,
                    title="本机直连握手",
                    detail=f"直连 {'TLS ' if use_tls else ''}握手成功（{ms} ms）")
    except Exception as exc:
        code, msg = _classify_exc(exc)
        ms = max(1, int((time.monotonic() - t0) * 1000))
        return dict(id="direct", ok=False, status=code, ms=ms,
                    title="本机直连握手",
                    detail=f"直连失败：{msg}（{ms} ms）")
    finally:
        if writer:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


SERVICE_HOSTS = {"chatgpt": "chatgpt.com", "gemini": "gemini.google.com", "claude": "claude.ai"}


async def check_service(port, service):
    """Explicit HTTPS check through the current listener. No credentials or redirects."""
    host = SERVICE_HOSTS[service]
    writer = None
    start = time.monotonic()
    stage = "proxy"
    try:
        async with aio.timeout(8):
            reader, writer = await aio.open_connection("127.0.0.1", port, limit=16384)
            writer.write(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode("ascii"))
            await writer.drain()
            response = (await reader.readuntil(b"\r\n\r\n")).split(b"\r\n", 1)[0].split()
            if len(response)<2 or response[1]!=b"200":
                return dict(stage=stage, reason="refused")
            stage = "tls"
            await writer.start_tls(ssl.create_default_context(), server_hostname=host)
            stage = "http"
            writer.write(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii"))
            await writer.drain()
            response = (await reader.readline()).split()
            if len(response)<2 or not response[0].startswith(b"HTTP/") or not response[1].isdigit():
                return dict(stage=stage, reason="protocol")
            return dict(stage=stage, status=int(response[1]), ms=max(1,round((time.monotonic()-start)*1000)))
    except (OSError, TimeoutError, ValueError, aio.IncompleteReadError, aio.LimitOverrunError) as exc:
        return dict(stage=stage, reason=_classify_exc(exc)[0])
    finally:
        if writer:
            writer.close()


async def probe_via_local_proxy(proxy_port, host, port, use_tls=True, timeout=4.5):
    t0 = time.monotonic()
    writer = None
    try:
        reader, writer = await aio.wait_for(aio.open_connection("127.0.0.1", proxy_port), 1.5)
        req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode("ascii")
        writer.write(req)
        await aio.wait_for(writer.drain(), 1.5)
        head = await aio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
        first = head.split(b"\r\n", 1)[0].decode("ascii", "replace")
        if " 200 " not in first:
            status_code = first.split(" ")[1] if len(first.split(" ")) > 1 else "err"
            return dict(id="proxy", ok=False, status="rejected" if status_code == "403" else "error",
                        ms=max(1, int((time.monotonic() - t0) * 1000)),
                        title="当前代理通道实测",
                        detail=f"代理拒绝或上游失败（{first}）")
        if use_tls:
            ssl_ctx = ssl.create_default_context()
            loop = aio.get_running_loop()
            transport = writer.transport
            protocol = transport.get_protocol()
            await aio.wait_for(
                loop.start_tls(transport, protocol, ssl_ctx, server_hostname=host),
                timeout,
            )
        ms = max(1, int((time.monotonic() - t0) * 1000))
        return dict(id="proxy", ok=True, status="ok", ms=ms,
                    title="当前代理通道实测",
                    detail=f"通过当前节点 {'TLS ' if use_tls else ''}握手成功（{ms} ms）")
    except Exception as exc:
        code, msg = _classify_exc(exc)
        ms = max(1, int((time.monotonic() - t0) * 1000))
        return dict(id="proxy", ok=False, status=code, ms=ms,
                    title="当前代理通道实测",
                    detail=f"代理通道失败：{msg}（{ms} ms）")
    finally:
        if writer:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


def _matches_bypass(host, bypass_list):
    h = host.lower().strip(".")
    for raw in bypass_list or ():
        item = str(raw or "").strip().lower()
        if not item or item == "<local>":
            continue
        if item.startswith("*") and item.endswith("*") and len(item) > 2:
            kw = item[1:-1].strip(".")
            if kw and kw in h:
                return raw
            continue
        if item.startswith("*."):
            pat = item[2:].lstrip(".")
            if pat and (h == pat or h.endswith("." + pat)):
                return raw
            continue
        if item.startswith("*"):
            pat = item[1:].lstrip(".")
            if not pat:
                continue
            if "." not in pat:
                if pat in h:
                    return raw
            elif h == pat or h.endswith("." + pat):
                return raw
            continue
        if h == item:
            return raw
    return ""


def _pick_backup_candidates(nodes, active_idx, delays, limit=3, include_active=False, region=""):
    """Pick up to `limit` diverse usable backup nodes (preferring different regions first)."""
    if not nodes or (not include_active and len(nodes) <= 1):
        return []
    active_reg = (filters.node_region(nodes[active_idx].get("name", "")) or ("",))[0] if 0 <= active_idx < len(nodes) else ""
    first = []
    if include_active and 0 <= active_idx < len(nodes) and filters.eligible(nodes[active_idx], region):
        first.append(active_idx)
    diff_reg = []
    same_reg = []
    seen_regions = set()
    ranked = sorted(
        (i for i, n in enumerate(nodes) if i != active_idx and filters.eligible(n, region)),
        key=lambda i: (0 if (delays.get(i, -1) or -1) > 0 else 1, delays.get(i, 99999) if (delays.get(i, -1) or -1) > 0 else 99999, i),
    )
    for i in ranked:
        reg = (filters.node_region(nodes[i].get("name", "")) or ("",))[0]
        if reg and reg != active_reg and reg not in seen_regions:
            seen_regions.add(reg)
            diff_reg.append(i)
        else:
            same_reg.append(i)
    return (first + diff_reg + same_reg)[:limit]


def _classify_route(svc, target):
    d = svc.data
    host = target["host"]
    channels = d.get("channels", ())
    bypass_hit = _matches_bypass(host, d.get("bypass", ())) if svc.mode == "system" else ""
    detail_text = filters.preview_detail(
        d.get("lines", ""), target["url"], d.get("default", "DIRECT"),
        channels=channels, nodes=d.get("nodes", ()),
        selected=svc.guard.active if svc.guard else d.get("selected", 0),
        delays=svc.delays, stats=svc.node_stats,
    )
    act = ""
    channel_id = ""
    for ch in channels or ():
        if not isinstance(ch, dict) or not ch.get("enabled"):
            continue
        doms = list(filters.CHANNEL_DOMAINS.get(ch.get("preset") or "", ())) + filters.parse_domain_list(ch.get("domains") or "")
        if any(host == dom or host.endswith("." + dom) for dom in doms):
            act = str(ch.get("exit") or "PROXY").upper()
            channel_id = ch.get("id", "")
            break
    if not act:
        _, act, _ = filters.preview(d.get("lines", ""), target["url"], d.get("default", "DIRECT"))
        act = str(act or "DIRECT").upper()
    if bypass_hit:
        return dict(id="routing", ok=True, status="warn", action="DIRECT", bypassHit=bypass_hit,
                    title="分流规则与排除项",
                    detail=f"命中系统代理排除项「{bypass_hit}」，浏览器将直接绕过代理直连（规则预览：{detail_text}）")
    if act == "BLOCK":
        return dict(id="routing", ok=False, status="warn", action="BLOCK", bypassHit="",
                    title="分流规则与排除项",
                    detail=f"当前规则将该网址设为「拦截」（{detail_text}）")
    return dict(id="routing", ok=True, status="ok", action=act, channel=channel_id, bypassHit="",
                title="分流规则与排除项",
                detail=detail_text)


def _route_index(svc, routing):
    action = routing["action"]
    if filters.is_node_action(action):
        return int(action[1:])
    if filters.is_region_action(action):
        cid = routing.get("channel")
        compiled = getattr(svc, "compiled_regions", {})
        if cid in compiled:
            return compiled[cid]
        preferred = next((c.get("regionNode") for c in svc.data.get("channels", ()) if c.get("id") == cid), None)
        return filters.resolve_region(action[7:], svc.data.get("nodes", ()), svc.delays, svc.node_stats, preferred)
    return svc.guard.active if svc.guard else svc.data.get("selected", 0)


def _ai_verdict(svc, target, routing):
    host, action = target["host"], routing["action"]
    if action in ("DIRECT", "BLOCK") or (svc.mode == "follow" and svc.core) or routing.get("bypassHit"):
        return None
    if not any(host == d or host.endswith("." + d) for d in filters.CHANNEL_DOMAINS["ai"]):
        return None
    nodes = svc.data.get("nodes", [])
    idx = _route_index(svc, routing)
    if idx is None or not 0 <= idx < len(nodes) or (filters.node_region(nodes[idx]["name"]) or ("",))[0] != "HK":
        return None
    return dict(level="warn", code="ai_region_hk",
                title="当前出口为香港节点，Google AI / OpenAI / Claude 可能受地区限制",
                summary="根据节点名称和分流规则判断，实际可用性取决于出口 IP 和服务支持范围。",
                actions=[dict(kind="ai_smart", id=routing.get("channel") or "ai",
                              label="将 AI 流量切换为非香港优选（REGION:AI）")])


def _build_verdict(svc, target, local_net, routing, dns_step, direct_step, proxy_step, alts):
    host = target["host"]
    active_idx = _route_index(svc, routing)
    if active_idx is None:
        active_idx = -1
    nodes = svc.data.get("nodes", [])
    active_name = nodes[active_idx]["name"] if 0 <= active_idx < len(nodes) else ""
    active_reg = (filters.node_region(active_name) or ("", ""))[0] if active_name else ""
    working_alts = [a for a in alts if a["ok"]]
    best_alt = min(working_alts, key=lambda a: a["ms"]) if working_alts else None

    if not local_net["ok"]:
        return dict(
            level="error", code="wifi_offline",
            title="本地 Wi-Fi / 宽带网络异常",
            summary="本机目前无法连通基础公网，请先检查 Wi-Fi、网线、路由器或系统代理/虚拟网卡冲突。",
            actions=[dict(kind="resume", label="刷新网络与重置连接池")],
        )

    if verdict := _ai_verdict(svc, target, routing):
        return verdict

    if routing["action"] == "BLOCK":
        return dict(
            level="warn", code="rule_blocked",
            title="该网址被当前分流规则拦截",
            summary=f"分流规则把 {host} 匹配到了「拦截」，因此浏览器无法打开。",
            actions=[
                dict(kind="rule_proxy", host=host, label=f"将 {host} 改为走代理"),
                dict(kind="rule_direct", host=host, label=f"将 {host} 改为直连"),
            ],
        )

    if routing.get("bypassHit") and not direct_step["ok"]:
        acts = [dict(kind="remove_bypass", value=routing["bypassHit"], label=f"移出排除项「{routing['bypassHit']}」")]
        if best_alt:
            acts.append(dict(kind="bind_node", host=host, index=best_alt["index"], label=f"绑定可用节点 {best_alt['name']}"))
        return dict(
            level="warn", code="bypass_override",
            title="被「排除域名」绕过了代理且直连受阻",
            summary=f"{host} 命中了系统代理排除项「{routing['bypassHit']}」，浏览器强制直连并遭遇「{direct_step['detail']}」。",
            actions=acts,
        )

    if not svc.core:
        if direct_step["ok"]:
            return dict(
                level="ok", code="direct_ok_stopped",
                title="直连正常（代理未启动）",
                summary=f"当前代理未运行，本机直连 {host} 正常（{direct_step['ms']} ms）。",
                actions=[],
            )
        return dict(
            level="warn", code="stopped_direct_failed",
            title="代理尚未启动，直连该网址失败",
            summary=f"本机直连 {host} 失败（{direct_step['detail']}），建议先启动 HarborWing 代理再访问。",
            actions=[dict(kind="start_system", label="开启系统代理")],
        )

    # Core is running
    is_direct_route = routing["action"] == "DIRECT"
    if is_direct_route and not direct_step["ok"]:
        if best_alt:
            return dict(
                level="warn", code="direct_reset_use_proxy",
                title="走直连被重置/阻断，通过代理可正常访问",
                summary=f"当前规则让 {host} 走了直连并失败（{direct_step['detail']}），但备用节点「{best_alt['name']}」实测可正常打开（{best_alt['ms']} ms）。",
                actions=[
                    dict(kind="rule_proxy", host=host, label=f"将 {host} 强制走代理"),
                    dict(kind="bind_node", host=host, index=best_alt["index"], label=f"直接绑定节点 {best_alt['name']}"),
                    dict(kind="preset_cn", label="切回「智能分流」"),
                ],
            )
        if proxy_step and proxy_step["ok"]:
            return dict(
                level="warn", code="direct_reset_use_proxy",
                title="当前走了直连被重置，改走代理即可恢复",
                summary=f"当前规则将 {host} 判为直连导致失败，改走代理即可正常连接。",
                actions=[
                    dict(kind="rule_proxy", host=host, label=f"将 {host} 强制走代理"),
                    dict(kind="preset_cn", label="切回「智能分流」"),
                ],
            )

    if not is_direct_route and proxy_step and not proxy_step["ok"]:
        if best_alt:
            alt_reg = best_alt.get("region", "")
            same_region_issue = bool(active_reg and alt_reg and alt_reg != active_reg)
            title = (
                f"当前节点（{active_name}）异常或地区受限，换节点即可解决"
                if same_region_issue
                else f"当前节点 IP 被重置/限流，切换其他节点即可恢复"
            )
            return dict(
                level="warn", code="region_restricted" if same_region_issue else "node_ip_blocked",
                title=title,
                summary=f"当前节点「{active_name}」访问 {host} 失败（{proxy_step['detail']}），但实测「{best_alt['name']}」可正常访问（{best_alt['ms']} ms）。建议换节点或仅为该网站单独绑定可用节点。",
                actions=[
                    dict(kind="switch_node", index=best_alt["index"], label=f"立刻切换到 {best_alt['name']}（{best_alt['ms']} ms）"),
                    dict(kind="bind_node", host=host, index=best_alt["index"], label=f"仅 {host} 走 {best_alt['name']}"),
                    dict(kind="rotate_ip", label="主节点一键换 IP"),
                ],
            )
        if direct_step["ok"]:
            return dict(
                level="warn", code="proxy_failed_direct_ok",
                title="直连正常但代理失败，建议该网址改为直连",
                summary=f"本机直连 {host} 正常（{direct_step['ms']} ms），但当前代理节点无法连通（常见于站点或游戏服务限制了代理访问）。",
                actions=[
                    dict(kind="rule_direct", host=host, label=f"将 {host} 设为直连"),
                    dict(kind="rotate_ip", label="换个代理 IP"),
                ],
            )
        return dict(
            level="error", code="site_down",
            title="直连与多个代理节点均无法访问该站点",
            summary=f"本地 Wi-Fi 正常，但本机直连、当前节点及备用节点均无法访问 {host}，大概率是目标网站自身维护、封禁或域名已失效，并非本地网络或软件故障。",
            actions=[dict(kind="rotate_ip", label="尝试切换其他节点")],
        )

    if direct_step["ok"] or (proxy_step and proxy_step["ok"]):
        ok_ms = proxy_step["ms"] if (proxy_step and proxy_step["ok"]) else direct_step["ms"]
        return dict(
            level="ok", code="healthy",
            title="连接通路正常",
            summary=f"当前实测 {host} 握手成功（{ok_ms} ms）。若浏览器刚才偶发 ERR_CONNECTION_RESET，通常是瞬时抖动或旧连接被重置，点击刷新或换 IP 即可。",
            actions=[dict(kind="rotate_ip", label="顺手换个更稳的 IP")] if len(nodes) >= 2 else [],
        )

    return dict(
        level="error", code="site_down",
        title="目标站点当前不可达",
        summary=f"本地 Wi-Fi 正常，但无法与 {host} 建立连接，可能是网站服务器异常或网络临时波动。",
        actions=[dict(kind="rotate_ip", label="换个 IP 重试")] if len(nodes) >= 2 else [],
    )


async def diagnose_url(svc, raw_target):
    report = await _diagnose_url(svc, raw_target)
    routing = next((s for s in report["steps"] if s["id"] == "routing"), {})
    if routing.get("channel"):
        # A lower-priority per-host rule cannot override a group. Never offer a
        # main-node switch as a repair for a group route.
        actions = report["verdict"]["actions"]
        actions[:] = [a for a in actions if a["kind"] not in
                      ("switch_node", "bind_node", "rule_proxy", "rule_direct")]
        for action in actions:
            if action["kind"] == "rotate_ip":
                action["label"] = "更换此组 IP"
                action["id"] = routing["channel"]
    # Keep probe facts once. Switching languages must never repeat a network test.
    translations = {lang: _report_labels(report, svc, lang) for lang in messages.LANGUAGES}
    lang = getattr(svc, "appearance", {}).get("lang", "zh")
    labels = translations.get(lang, translations["zh"])
    verdict = report["verdict"]
    verdict.update(title=labels["title"], summary=labels["summary"])
    for action, label in zip(verdict["actions"], labels["actions"]):
        action["label"] = label
    for step, fields in zip(report["steps"], labels["steps"]):
        step.update(fields)
    report["translations"] = translations
    return report


def _report_labels(report, svc, lang):
    verdict = report["verdict"]
    code = verdict["code"]
    actions = []
    for action in verdict["actions"]:
        label = action["label"]
        if lang != "zh":
            key = "group_rotate" if action["kind"] == "rotate_ip" and action.get("id") else action["kind"]
            label = messages.text(lang, key)
            if "index" in action:
                label += " · " + svc.data["nodes"][action["index"]]["name"]
            elif value := action.get("value") or action.get("host"):
                label += " · " + value
        actions.append(label)
    steps = []
    for step in report["steps"]:
        kind = step["id"]
        title, detail = step.get("title", ""), step.get("detail", "")
        if lang != "zh":
            title = messages.text(lang, kind)
            if kind == "routing":
                detail = " · ".join(filter(None, (step.get("action"), step.get("channel"), step.get("bypassHit"))))
                if step.get("action") not in ("DIRECT", "BLOCK"):
                    idx = _route_index(svc, step)
                    nodes = svc.data.get("nodes", [])
                    if idx is not None and 0 <= idx < len(nodes):
                        detail += " → " + nodes[idx]["name"]
            elif kind == "dns":
                detail = messages.text(lang, "poison" if step.get("poisoned") else
                                       "reachable" if step.get("ok") else "resolution")
                if step.get("ips"):
                    detail += " · " + ", ".join(step["ips"])
            else:
                reason = "reachable" if step.get("ok") else step.get("status", "error")
                reason = {"warn": "blocked", "dns": "resolution"}.get(reason, reason)
                detail = messages.text(lang, reason if reason in messages.CATALOG else "error")
        steps.append(dict(title=title, detail=detail))
    return dict(title=verdict["title"] if lang == "zh" else messages.text(lang, code),
                summary=verdict["summary"] if lang == "zh" else messages.text(lang, code + "_help"),
                actions=actions, steps=steps)


async def _diagnose_url(svc, raw_target):
    target = parse_target(raw_target)
    host, port = target["host"], target["port"]
    use_tls = target["scheme"] == "https"
    routing = _classify_route(svc, target)

    if svc.core and (verdict := _ai_verdict(svc, target, routing)):
        return dict(target=target, steps=[routing], verdict=verdict, at=int(time.time()))

    # Run independent local/DNS/direct probes concurrently
    local_net, dns_step, direct_step = await aio.gather(
        probe_local_network(),
        probe_dns(host, port),
        probe_direct(host, port, use_tls=use_tls, timeout=3.0),
    )

    proxy_step = None
    alts = []
    nodes = svc.data.get("nodes", [])
    active_idx = _route_index(svc, routing)
    if active_idx is None:
        active_idx = -1

    if svc.core and svc.port and local_net["ok"]:
        if routing["action"] != "BLOCK":
            proxy_step = await probe_via_local_proxy(svc.port, host, port, use_tls=use_tls, timeout=4.5)
        else:
            proxy_step = dict(id="proxy", ok=False, status="warn", ms=0,
                              title="当前代理通道实测", detail="因命中拦截规则，已跳过通道实测")

        need_alts = (
            (routing["action"] == "DIRECT" and not direct_step["ok"])
            or (proxy_step is not None and not proxy_step["ok"])
        )
        include_active = routing["action"] == "DIRECT"
        if need_alts and (len(nodes) >= 1 if include_active else len(nodes) >= 2) and svc.mode != "follow":
            region = routing["action"][7:] if filters.is_region_action(routing["action"]) else ""
            pool = svc.policy_nodes(svc.data) if hasattr(svc, "policy_nodes") else nodes
            cand_indices = _pick_backup_candidates(pool, active_idx, svc.delays, include_active=include_active, region=region)

            async def test_cand(idx):
                name = nodes[idx]["name"]
                reg = (filters.node_region(name) or ("", ""))[0]
                try:
                    ms = await aio.wait_for(svc.core.delay(idx, target["probeUrl"]), 5.0)
                except Exception:
                    ms = -1
                return dict(index=idx, name=name, region=reg, ok=bool(ms and ms > 0), ms=int(ms) if ms and ms > 0 else -1)

            alts = list(await aio.gather(*(test_cand(i) for i in cand_indices)))

    alt_step = None
    if alts:
        ok_alts = [a for a in alts if a["ok"]]
        if ok_alts:
            best = min(ok_alts, key=lambda a: a["ms"])
            alt_step = dict(id="alternatives", ok=True, status="ok", ms=best["ms"],
                            title="备用节点对照实测",
                            detail=f"测试 {len(alts)} 个备用节点，{len(ok_alts)} 个可用（最快：{best['name']} · {best['ms']} ms）",
                            items=alts)
        else:
            alt_step = dict(id="alternatives", ok=False, status="error", ms=0,
                            title="备用节点对照实测",
                            detail=f"测试 {len(alts)} 个不同备用节点均无法访问该目标",
                            items=alts)

    steps = [local_net, routing, dns_step, direct_step]
    if proxy_step is not None:
        steps.append(proxy_step)
    if alt_step is not None:
        steps.append(alt_step)

    verdict = _build_verdict(svc, target, local_net, routing, dns_step, direct_step, proxy_step, alts)
    return dict(
        target=target,
        steps=steps,
        verdict=verdict,
        at=int(time.time()),
    )


_REASON_LABELS = {
    "reset": "连接被重置（ERR_CONNECTION_RESET）",
    "direct_reset": "直连握手被重置（疑似链路或策略阻断）",
    "direct_failed": "直连建连失败（已尝试代理兜底）",
    "timeout": "连接或握手超时",
    "direct_timeout": "直连超时",
    "refused": "目标端口拒绝连接",
    "unreachable": "网络不可达",
    "resolution": "域名解析失败",
    "protocol": "协议握手异常",
    "denied": "节点已禁用或权限拒绝",
    "other": "连接异常中断",
}

_ERROR_CODES = {
    "reset": "ERR_CONNECTION_RESET",
    "direct_reset": "ERR_CONNECTION_RESET",
    "direct_failed": "ERR_CONNECTION_FAILED",
    "timeout": "ERR_CONNECTION_TIMED_OUT",
    "direct_timeout": "ERR_CONNECTION_TIMED_OUT",
    "refused": "ERR_CONNECTION_REFUSED",
    "unreachable": "ERR_NETWORK_UNREACHABLE",
    "resolution": "ERR_NAME_NOT_RESOLVED",
    "protocol": "ERR_SSL_PROTOCOL_ERROR",
    "denied": "ERR_ACCESS_DENIED",
    "other": "ERR_CONNECTION_ABORTED",
}

_REASON_EXPLAINS_ZH = {
    "reset": "连接在传输或握手过程中被中途关闭（ERR_CONNECTION_RESET），可能涉及目标服务、出口节点、当前网络环境或访问策略。",
    "direct_reset": "直连握手被中途关闭（ERR_CONNECTION_RESET），可能是网络链路限制、访问策略或目标站点的连接中断。",
    "direct_failed": "直连尝试未能在时限内建立连接，可能受本地网络或目标可达性影响。",
    "timeout": "连接或握手在时限内未收到响应（ERR_CONNECTION_TIMED_OUT），可能是节点高延迟、链路抖动或目标服务响应过慢。",
    "direct_timeout": "直连请求超时未响应（ERR_CONNECTION_TIMED_OUT），可能是直连链路拥塞或目标网络不可直接到达。",
    "refused": "目标端口主动拒绝连接（ERR_CONNECTION_REFUSED），可能是目标服务未开放、临时维护或出口访问受限。",
    "unreachable": "无法找到到达目标的可用网络路径（ERR_NETWORK_UNREACHABLE），可能涉及本地网络变动或上游路由异常。",
    "resolution": "域名未能解析出有效 IP 地址（ERR_NAME_NOT_RESOLVED），可能涉及上游 DNS 异常、域名拼写或网络拦截。",
    "protocol": "协议或 TLS 握手未能正常完成（ERR_SSL_PROTOCOL_ERROR），可能是节点协议配置不匹配或中间链路干扰。",
    "denied": "当前出口节点拒绝转发或处于不可用状态（ERR_ACCESS_DENIED），建议检查节点配置或切换其他节点。",
    "other": "连接在完成前意外中断，可能是瞬时网络抖动或上游连接关闭。",
}

_REASON_SUGGESTIONS_ZH = {
    "reset": "可点击「深度排查」确认是目标服务、节点还是分流规则问题；若频繁出现可尝试切换出口节点。",
    "direct_reset": "若已自动恢复可继续正常使用；若未恢复可点击「深度排查」，确认是否需要改走代理。",
    "direct_failed": "若已由代理自动接管通常无需处理；如仍打不开请点击「深度排查」。",
    "timeout": "建议观察是否偶发；若持续超时，可点击「深度排查」对比备用节点延迟。",
    "direct_timeout": "建议点击「深度排查」，判断该地址是否更适合走代理出口。",
    "refused": "若多个节点均出现拒绝连接，疑似目标服务本身异常或维护中，可稍后重试。",
    "unreachable": "请先确认本地 Wi-Fi / 宽带正常，再点击「深度排查」定位具体环节。",
    "resolution": "建议检查 DNS 设置或切换 DoH 上游，也可点击「深度排查」验证本地解析结果。",
    "protocol": "建议切换其他节点对比，或检查订阅中该节点的协议与 TLS 参数。",
    "denied": "建议刷新订阅并切换到其他健康节点。",
    "other": "偶发中断通常刷新页面即可恢复；如持续出现请点击「深度排查」。",
}

INCIDENT_GROUP_WINDOW_SECS = 30
INCIDENT_GROUP_CAPACITY = 48


def _fallback_group_incidents(raw_rows):
    """Fallback 30s-window grouping ONLY for legacy cores that omit count/firstTs."""
    items = [r for r in (raw_rows or ()) if isinstance(r, dict)]
    if not items:
        return []
    # Process oldest -> newest to match Rust core's firstTs + 30s window semantics.
    ordered = list(reversed(items))
    groups = []
    for row in ordered:
        ts = int(row.get("ts", 0))
        key = (
            str(row.get("host", "")),
            int(row.get("port", 443)),
            str(row.get("rule", "")),
            str(row.get("exit", "")),
            str(row.get("stage", "")),
            str(row.get("reason", "other")),
            bool(row.get("recovered")),
            str(row.get("recoveredBy") or ""),
        )
        matched = None
        for idx in range(len(groups) - 1, -1, -1):
            g_key, g = groups[idx]
            if g_key == key and abs(ts - g["firstTs"]) <= INCIDENT_GROUP_WINDOW_SECS:
                matched = groups.pop(idx)[1]
                break
        if matched is not None:
            matched["ts"] = max(matched["ts"], ts)
            matched["elapsedMs"] = int(row.get("elapsedMs", matched["elapsedMs"]))
            matched["count"] += 1
            groups.append((key, matched))
        else:
            if len(groups) >= INCIDENT_GROUP_CAPACITY:
                groups.pop(0)
            entry = dict(row)
            entry["firstTs"] = ts
            entry["count"] = 1
            groups.append((key, entry))
    return [g for _, g in reversed(groups)]


def _severity_for(row, host_exits, exit_hosts):
    reason = row["reason"]
    stage = row["stage"]
    if row["recovered"]:
        return "recovered", "ok"
    if reason == "resolution" or stage == "dns":
        return "dns", "warn"
    target_key = (row["host"], row["port"])
    exits_for_target = host_exits.get(target_key, set())
    if len(exits_for_target) >= 2:
        if reason == "refused" or "DIRECT" in exits_for_target:
            return "target_down", "elevated"
        return "multi_node", "elevated"
    if reason == "refused" and row["count"] >= 3:
        return "target_down", "elevated"
    exit_raw = row["exitRaw"]
    if exit_raw and exit_raw != "DIRECT":
        if len(exit_hosts.get(exit_raw, set())) >= 2 or reason in ("denied", "protocol"):
            return "node_fault", "warn"
    span = max(0, row["ts"] - row["firstTs"])
    if row["count"] >= 3 or (row["count"] >= 2 and span >= 15):
        return "persistent", "warn"
    return "intermittent", "info"


def format_incidents(raw_rows, names, lang="zh", grouped=False):
    rows_in = [r for r in (raw_rows or ()) if isinstance(r, dict)]
    kernel_grouped = any(("count" in r or "firstTs" in r) for r in rows_in)
    if grouped and rows_in and not kernel_grouped:
        rows_in = _fallback_group_incidents(rows_in)
    is_grouped = bool(kernel_grouped or grouped)

    prepared = []
    host_exits = {}
    exit_hosts = {}
    for idx, row in enumerate(rows_in):
        ex = str(row.get("exit", ""))
        rec_by_raw = str(row.get("recoveredBy") or "")
        reason = str(row.get("reason", "other"))
        ts = int(row.get("ts", 0))
        first_ts = int(row.get("firstTs") or ts)
        count = max(1, int(row.get("count", 1)))
        recovered = bool(row.get("recovered"))
        host = str(row.get("host", ""))
        port = int(row.get("port", 443))
        rule = str(row.get("rule", ""))
        stage = str(row.get("stage", ""))
        exit_name = names.get(ex, ex)
        rec_by_name = names.get(rec_by_raw, rec_by_raw) if rec_by_raw else ""

        if not recovered and host:
            if ex:
                host_exits.setdefault((host, port), set()).add(ex)
            if ex and ex != "DIRECT":
                exit_hosts.setdefault(ex, set()).add((host, port))

        if is_grouped:
            inc_id = f"g|{host}:{port}|{rule}|{ex}|{stage}|{reason}|{int(recovered)}|{rec_by_raw}|{first_ts}"
        else:
            inc_id = f"r|{ts}|{host}:{port}|{ex}|{stage}|{reason}|{int(recovered)}|{idx}"

        reason_key = "network" if reason == "unreachable" else ("reset" if reason == "direct_failed" else reason)
        reason_text = (
            _REASON_LABELS.get(reason, reason)
            if lang == "zh" or reason not in _REASON_LABELS
            else messages.text(lang, reason_key if reason_key in messages.CATALOG else "error")
        )
        prepared.append(dict(
            id=inc_id,
            ts=ts,
            firstTs=first_ts,
            count=count,
            grouped=is_grouped,
            host=host,
            port=port,
            rule=rule,
            exit=exit_name,
            exitRaw=ex,
            stage=stage,
            reason=reason,
            errorCode=_ERROR_CODES.get(reason, "ERR_CONNECTION_ABORTED"),
            reasonText=reason_text,
            explain=_REASON_EXPLAINS_ZH.get(reason, _REASON_EXPLAINS_ZH["other"]),
            suggestion=_REASON_SUGGESTIONS_ZH.get(reason, _REASON_SUGGESTIONS_ZH["other"]),
            recovered=recovered,
            recoveredBy=rec_by_name,
            elapsedMs=int(row.get("elapsedMs", 0)),
        ))

    for item in prepared:
        sev, sev_level = _severity_for(item, host_exits, exit_hosts)
        item["severity"] = sev
        item["severityLevel"] = sev_level
        exits_set = host_exits.get((item["host"], item["port"]), set())
        item["affectedExits"] = sorted(names.get(e, e) for e in exits_set) if len(exits_set) >= 2 else []
        item["affectedHostsCount"] = len(exit_hosts.get(item["exitRaw"], set())) if item["exitRaw"] and item["exitRaw"] != "DIRECT" else 0
    return prepared
