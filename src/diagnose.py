"""Read-only one-click network diagnostics and starter routing presets."""
import asyncio as aio
import socket
import time

import bridge as b
import cores
import filters
import inherit
import messages

MODE_LABELS = {"follow": "跟随系统", "local": "本地代理", "system": "系统代理", "tun": "TUN 模式"}

RULE_PRESETS = {
    "cn_smart": {
        "name": "智能分流 + 去广告（推荐）",
        "default": "PROXY",
        "lines": "\n".join([
            "BLOCK geosite:ads",
            "DIRECT geoip:private",
            "DIRECT geosite:private",
            "DIRECT geosite:cn",
            "PROXY geosite:gfw",
            "DIRECT geoip:cn",
        ]),
    },
    "ai_light": {
        "name": "AI 与开发办公轻量模式（其余直连）",
        "default": "DIRECT",
        "lines": "\n".join([
            "BLOCK geosite:ads",
            "PROXY geosite:openai",
            "PROXY geosite:gemini",
            "PROXY geosite:claude",
            "PROXY geosite:ai",
            "PROXY github.com",
        ]),
    },
    "global_clean": {
        "name": "极简全局代理（放行局域网 + 去广告）",
        "default": "PROXY",
        "lines": "\n".join([
            "BLOCK geosite:ads",
            "DIRECT geoip:private",
            "DIRECT geosite:private",
        ]),
    },
}


def detect_rule_preset(lines, default, has_nodes=True):
    norm = [ln.strip() for ln in str(lines or "").splitlines() if ln.strip()]
    cur_default = str(default or "").strip()
    for key, tpl in RULE_PRESETS.items():
        expected_default = tpl["default"] if (tpl["default"] != "PROXY" or has_nodes) else "DIRECT"
        expected_lines = [ln.strip() for ln in tpl["lines"].splitlines() if ln.strip()]
        if norm == expected_lines and cur_default == expected_default:
            return key
    return ""


def has_cn_direct(lines, default):
    if str(default or "").strip().upper() != "PROXY":
        return True
    try:
        parsed = filters.parse_rules(lines or "")
    except ValueError:
        return False
    return any(
        act == "DIRECT" and pat in ("geosite:cn", "geoip:cn", "cn")
        for _, act, pat in parsed
    )


def merge_cn_direct_lines(lines):
    """Preserve user custom rules while ensuring mainland CN & LAN direct protection."""
    existing_raw = [ln for ln in str(lines or "").splitlines() if ln.strip()]
    try:
        parsed = filters.parse_rules(lines or "")
    except ValueError:
        parsed = []
    if not parsed:
        return RULE_PRESETS["cn_smart"]["lines"]
    present = {(act, pat.lower()) for _, act, pat in parsed}
    additions = [
        ("DIRECT", "geoip:private"),
        ("DIRECT", "geosite:private"),
        ("DIRECT", "geosite:cn"),
        ("PROXY", "geosite:gfw"),
        ("DIRECT", "geoip:cn"),
    ]
    out = list(existing_raw)
    for act, pat in additions:
        if (act, pat) not in present:
            out.append(f"{act} {pat}")
    return "\n".join(out)


def _tcp_open(port, timeout=1.2):
    if not port:
        return False
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _udp_dns_ping(port, timeout=1.2):
    # Minimal standard DNS A query for example.com (txid 0x4857)
    pkt = (
        b"\x48\x57\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x07example\x03com\x00\x00\x01\x00\x01"
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(pkt, ("127.0.0.1", int(port)))
            resp, _ = sock.recvfrom(1024)
            return len(resp) >= 12 and resp[:2] == b"\x48\x57"
    except OSError:
        return False


def pick_next_node(nodes, current_idx, delays=None, stats=None):
    """Pick the next best node to rotate to, preferring same-region peers first."""
    count = len(nodes or ())
    if count < 2:
        return None, False
    cur_reg = (filters.node_region(nodes[current_idx].get("name", "")) or (None,))[0] if 0 <= current_idx < count else None
    same = []
    other = []
    for i, n in enumerate(nodes):
        if i == current_idx:
            continue
        reg = (filters.node_region(n.get("name", "")) or (None,))[0]
        (same if cur_reg and reg == cur_reg else other).append(i)

    def rank(i):
        d = (delays or {}).get(i, -1)
        if d and d > 0:
            score = stats.score(i, d) if stats is not None else int(d)
            return (0, score, (i - current_idx) % count)
        if d == -1:
            return (2, 0, (i - current_idx) % count)
        return (1, 0, (i - current_idx) % count)

    if same:
        return min(same, key=rank), True
    return min(other, key=rank), False


async def run(service):
    """Run 5 fast, read-only checks and return structured beginner-friendly results."""
    lang = getattr(service, "appearance", {}).get("lang", "zh")
    d = service.data
    items = []
    nodes = d.get("nodes", [])
    engine = cores.preferred_engine(d.get("engine"))
    engine_label = cores.LABELS.get(engine, engine)

    # 1. Core & local listener
    if not service.core:
        items.append(dict(
            name="代理内核状态",
            status="error",
            detail="转发当前未启动，所有代理和分流规则均未生效。" if lang == "zh" else
                   messages.text(lang, "core_off"),
            fix=dict(op="start", label="一键启动"),
        ))
    else:
        alive = await aio.to_thread(_tcp_open, service.port)
        if alive:
            items.append(dict(
                name="代理内核状态",
                status="ok",
                detail=f"{engine_label} 运行正常 · {MODE_LABELS.get(service.mode, service.mode)} · 监听 127.0.0.1:{service.port}" if lang == "zh" else
                       messages.text(lang, "core_on", engine_label, service.mode, service.port),
            ))
        else:
            items.append(dict(
                name="代理内核状态",
                status="error",
                detail=f"内核进程存在，但本地端口 127.0.0.1:{service.port} 无响应。" if lang == "zh" else
                       messages.text(lang, "core_fail", service.port),
                fix=dict(op="start", label="重新启动"),
            ))

    # 2. System proxy & privileges
    if b.BACKUP.exists() and not service.system:
        items.append(dict(
            name="系统代理与冲突",
            status="error",
            detail="检测到上次异常退出残留的系统代理备份，可能影响联网。" if lang == "zh" else
                   messages.text(lang, "system_backup"),
            fix=dict(op="restore", label="一键恢复代理"),
        ))
    else:
        is_admin = bool(b.WINDOWS and b.ct.windll.shell32.IsUserAnAdmin())
        conflict = None
        try:
            snap = await aio.to_thread(inherit.read_system)
            servers = inherit.parse_servers(snap[0]) if snap and snap[0] else {}
            for srv in servers.values():
                if srv["server"] in ("127.0.0.1", "localhost") and srv["port"] != service.port:
                    if not await aio.to_thread(_tcp_open, srv["port"], 0.6):
                        conflict = srv["port"]
                        break
        except OSError:
            pass
        if conflict is not None:
            items.append(dict(
                name="系统代理与冲突",
                status="warn",
                detail=f"系统代理指向了未监听的本机端口 127.0.0.1:{conflict}，浏览器可能无法联网。" if lang == "zh" else
                       messages.text(lang, "system_port", conflict),
            ))
        else:
            priv = "管理员权限（支持 TUN）" if is_admin else "普通用户权限"
            items.append(dict(
                name="系统代理与冲突",
                status="ok",
                detail=f"无残留系统代理冲突 · {priv}" if lang == "zh" else
                       messages.text(lang, "system_ok") + (" · " + messages.text(lang, "admin" if is_admin else "user_priv") if b.WINDOWS else ""),
            ))

    # 3. Local DNS check
    if engine == "rust" and d.get("dnsMode", "off") != "off" and service.core:
        dns_ok = await aio.to_thread(_udp_dns_ping, d.get("dnsPort", 1053))
        if dns_ok:
            items.append(dict(
                name="本地 DNS 解析",
                status="ok",
                detail=f"Rust 本地 DNS（{d['dnsMode']}）在 127.0.0.1:{d['dnsPort']} 响应正常。" if lang == "zh" else
                       messages.text(lang, "dns_on", d["dnsMode"], d["dnsPort"]),
            ))
        else:
            items.append(dict(
                name="本地 DNS 解析",
                status="warn",
                detail=f"本地 DNS 端口 127.0.0.1:{d['dnsPort']} 未收到应答，请检查端口占用。" if lang == "zh" else
                       messages.text(lang, "dns_fail", d["dnsPort"]),
            ))
    else:
        try:
            await aio.to_thread(socket.getaddrinfo, "localhost", 80)
            items.append(dict(
                name="本地 DNS 解析",
                status="ok",
                detail="系统基础解析正常（未启用独立本地 DNS 监听）。" if lang == "zh" else
                       messages.text(lang, "dns_system"),
            ))
        except OSError:
            items.append(dict(
                name="本地 DNS 解析",
                status="warn",
                detail="系统基础 DNS 解析异常，请检查本机网络连接。" if lang == "zh" else
                       messages.text(lang, "resolution"),
            ))

    # 4. Node connectivity
    if not nodes:
        items.append(dict(
            name="代理节点连通性",
            status="warn" if service.mode == "follow" else "error",
            detail="尚未导入任何代理节点。若需科学分流请先添加订阅或节点链接。" if lang == "zh" else
                   messages.text(lang, "no_nodes"),
            fix=dict(op="go_subs", label="去导入节点"),
        ))
    elif service.core and service.mode != "follow":
        active = service.guard.active if service.guard else d.get("selected", 0)
        active = active if 0 <= active < len(nodes) else 0
        node_name = nodes[active]["name"]
        delay = await service.core.delay(active, d.get("target", ""))
        service.node_stats.record(active, delay)
        if delay and delay > 0:
            service.delays[active] = delay
            fb_hint = " · 已开启单次失败自动换 IP 兜底" if engine == "rust" and d.get("fallback", True) else ""
            items.append(dict(
                name="代理节点连通性",
                status="ok",
                detail=f"当前节点「{node_name}」畅通，实测延迟 {delay} ms{fb_hint}。" if lang == "zh" else
                       messages.text(lang, "node_ok", node_name, delay),
            ))
        else:
            service.delays[active] = -1
            fix = dict(op="rotate", label="一键换个 IP") if len(nodes) >= 2 else dict(op="speed", label="重新测速")
            items.append(dict(
                name="代理节点连通性",
                status="error",
                detail=f"当前节点「{node_name}」探测超时，建议立刻换一个备用节点。" if lang == "zh" else
                       messages.text(lang, "node_fail", node_name),
                fix=fix,
            ))
    else:
        items.append(dict(
            name="代理节点连通性",
            status="ok",
            detail=f"已导入 {len(nodes)} 个节点（当前处于「{MODE_LABELS.get(service.mode, service.mode)}」或未开启独立代理）。" if lang == "zh" else
                   messages.text(lang, "node_count", len(nodes)),
            fix=dict(op="speed", label="全部测速"),
        ))

    # 5. Rules & channels check
    lines = d.get("lines", "")
    default_out = d.get("default", "DIRECT")
    enabled_ch = sum(1 for c in d.get("channels", []) if isinstance(c, dict) and c.get("enabled"))
    try:
        parsed = filters.parse_rules(lines)
        missing_reg = None
        for _, act, _ in parsed:
            if filters.is_region_action(act) and filters.resolve_region(act[7:], nodes) is None:
                missing_reg = filters.REGION_LABELS.get(act[7:], act[7:])
                break
        if missing_reg:
            items.append(dict(
                name="分流规则配置",
                status="warn",
                detail=f"规则里指定了「地区 · {missing_reg}」，但当前节点列表里没有该地区节点。" if lang == "zh" else
                       messages.text(lang, "no_region"),
            ))
        elif default_out == "BLOCK":
            items.append(dict(
                name="分流规则配置",
                status="warn",
                detail="默认出口当前设为「拦截」，未命中规则的普通网站会被全部挡住。" if lang == "zh" else
                       messages.text(lang, "blocked_default"),
                fix=dict(op="preset_cn", label="套用推荐分流"),
            ))
        elif not any(pat in ("geoip:cn", "geosite:cn") for _, _, pat in parsed):
            items.append(dict(
                name="分流规则配置",
                status="warn",
                detail=f"规则语法正常（{len(parsed)} 条），但未配置常用服务直连，建议一键套用推荐分流。" if lang == "zh" else
                       messages.text(lang, "rules_warn", len(parsed)),
                fix=dict(op="preset_cn", label="一键套用常用服务直连"),
            ))
        else:
            items.append(dict(
                name="分流规则配置",
                status="ok",
                detail=f"规则健康（{len(parsed)} 条规则，已启用 {enabled_ch} 个专用频道，默认出口：{default_out}）。" if lang == "zh" else
                       messages.text(lang, "rules_ok", len(parsed), enabled_ch, default_out),
            ))
    except ValueError as exc:
        items.append(dict(
            name="分流规则配置",
            status="error",
            detail=f"分流规则存在语法错误：{exc}" if lang == "zh" else
                   messages.text(lang, "syntax"),
            fix=dict(op="preset_cn", label="重置为推荐规则"),
        ))

    errs = sum(1 for x in items if x["status"] == "error")
    warns = sum(1 for x in items if x["status"] == "warn")
    if errs:
        overall = "error"
        summary = f"发现 {errs} 项异常" + (f"、{warns} 项优化建议" if warns else "") + "，可点击右侧按钮一键修复。"
    elif warns:
        overall = "warn"
        summary = f"核心网络可用，另有 {warns} 项可一键优化的建议。"
    else:
        overall = "ok"
        summary = "全部 5 项检查通过，当前代理与分流状态非常健康！"

    if lang != "zh":
        summary = messages.text(lang, "summary", errs, warns)
        for item, key in zip(items, ("core", "system", "dns", "nodes", "rules")):
            item["name"] = messages.text(lang, key)
            if fix := item.get("fix"):
                fix["label"] = messages.text(lang, "rotate_ip" if fix["op"] == "rotate" else fix["op"])
    return dict(event="diagnose", overall=overall, summary=summary, items=items, time=time.strftime("%H:%M:%S"))
