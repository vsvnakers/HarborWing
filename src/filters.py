"""Address rules shared by preview and core generation."""
from ipaddress import ip_address, ip_network
import re
import hashlib
import json
from urllib.parse import urlsplit
from engine import domain
import nodes as node_mod

REGIONS = (
    ("HK", "香港", ("香港", "🇭🇰", "hong kong", "hongkong", "hong-kong", "hk", "hkg")),
    ("MO", "澳门", ("澳门", "澳門", "🇲🇴", "macau", "macao", "mo", "mfm")),
    ("TW", "台湾", ("台湾", "台灣", "🇹🇼", "taiwan", "tw", "台北", "taipei")),
    ("JP", "日本", ("日本", "🇯🇵", "japan", "jp", "东京", "tokyo", "大阪", "osaka")),
    ("SG", "新加坡", ("新加坡", "狮城", "🇸🇬", "singapore", "sg")),
    ("US", "美国", ("美国", "美國", "🇺🇸", "united states", "america", "usa", "us", "洛杉矶", "硅谷", "纽约", "西雅图", "圣何塞")),
    ("UK", "英国", ("英国", "英國", "🇬🇧", "united kingdom", "britain", "uk", "伦敦", "london")),
    ("KR", "韩国", ("韩国", "韓國", "🇰🇷", "korea", "kr", "首尔", "seoul")),
    ("DE", "德国", ("德国", "德國", "🇩🇪", "germany", "de", "法兰克福", "frankfurt")),
    ("CA", "加拿大", ("加拿大", "🇨🇦", "canada", "ca", "多伦多", "温哥华")),
    ("AU", "澳大利亚", ("澳大利亚", "澳洲", "🇦🇺", "australia", "au", "悉尼", "sydney")),
    ("EU", "欧洲", ("欧洲", "歐洲", "🇪🇺", "europe", "eu", "荷兰", "法国", "瑞士", "芬兰", "瑞典")),
)
REGION_LABELS = {code: label for code, label, _ in REGIONS}
AI_REGIONS = frozenset(("US", "JP", "SG", "TW", "KR", "UK", "DE", "CA", "AU", "EU"))
REGION_LABELS["AI"] = "AI 优选（避开香港）"
_REGION_RES = []
for _code, _label, _kws in REGIONS:
    _parts = [rf"(?<![a-z]){re.escape(k)}(?![a-z])" if k.isascii() and k.isalpha() and len(k) <= 3 else re.escape(k) for k in _kws]
    _REGION_RES.append((_code, _label, re.compile("|".join(_parts), re.I)))


def node_region(name):
    text = str(name or "")
    for code, label, rx in _REGION_RES:
        if rx.search(text):
            return code, label
    return None


def available_regions(nodes):
    buckets = {}
    for idx, node in enumerate(nodes or ()):
        hit = node_region(node.get("name", "") if isinstance(node, dict) else str(node))
        if hit:
            code, label = hit
            buckets.setdefault(code, {"code": code, "label": label, "indices": []})["indices"].append(idx)
    return [buckets[code] for code, _, _ in REGIONS if code in buckets]


def node_id(node):
    data = [node.get(field) for field in ("name", "type", "server", "port")]
    return hashlib.blake2s(json.dumps(data).encode(), digest_size=16).hexdigest()


def eligible(node, code=""):
    if (node.get("disabled") or node.get("enabled") is False
            or node.get("type") == "disabled" or node_mod.is_info_node(node)):
        return False
    if not code:
        return True
    region = (node_region(node.get("name")) or ("",))[0]
    return region in AI_REGIONS if code == "AI" else region == code


def ai_eligible(node):
    return eligible(node, "AI")


def resolve_region(code, nodes, delays=None, stats=None, preferred=None):
    code = str(code or "").upper()
    if code not in REGION_LABELS:
        return None
    matches = [i for i, n in enumerate(nodes or ()) if eligible(n, code)]
    if preferred:
        for i in matches:
            if node_id(nodes[i]) == preferred:
                return i
    if not matches:
        return None
    def rank(i):
        d = (delays or {}).get(i, -1)
        if d and d > 0:
            score = stats.score(i, d) if stats is not None else int(d)
            return (0, score, i)
        return (2 if code == "AI" and i in (delays or {}) else 1, 0, i)
    return min(matches, key=rank)


def is_node_action(act):
    return isinstance(act, str) and len(act) >= 2 and act[0] == "N" and act[1:].isdigit()


def is_region_action(act):
    return isinstance(act, str) and act.startswith("REGION:") and act[7:] in REGION_LABELS


def normalize_action(raw):
    act = str(raw or "").strip().upper()
    if act in ("DIRECT", "PROXY", "BLOCK") or is_node_action(act) or is_region_action(act):
        return act
    return None


def resolve_exit(ex, actions, nodes=(), delays=None, stats=None, strict=True, preferred=None):
    act = normalize_action(ex)
    if act == "DIRECT":
        return "DIRECT"
    if act == "BLOCK":
        return "REJECT"
    if act == "PROXY":
        return actions["PROXY"]
    count = nodes if isinstance(nodes, int) else len(nodes or ())
    if is_node_action(act):
        idx = int(act[1:])
        if 0 <= idx < count:
            return "PIN:"+act if actions.get("strict_exits") else act
        if strict:
            raise ValueError(f"规则指向的节点 {act} 不存在，请重新选择")
        return None
    if is_region_action(act):
        code = act[7:]
        node_list = () if isinstance(nodes, int) else (nodes or ())
        idx = resolve_region(code, node_list, delays=delays, stats=stats, preferred=preferred)
        if code == "AI":
            # Never silently drop an unmatched AI rule into the default route.
            if idx is None:
                return "REJECT"
            return f"AI:N{idx}" if actions.get("strict_exits") else f"N{idx}"
        if idx is not None:
            return f"REGION:N{idx}" if actions.get("strict_exits") else f"N{idx}"
        if strict:
            raise ValueError(f"当前节点列表中没有匹配「{REGION_LABELS[code]}」地区的节点")
        return None
    if strict:
        raise ValueError(f"不支持的分流动作：{ex}")
    return None

def host_of(raw):
    raw=raw.strip()
    if not raw or any(c.isspace() for c in raw):
        raise ValueError("请输入单个域名、网址或 IP")
    try: return str(ip_address(raw))
    except ValueError: pass
    u=urlsplit(raw if "://" in raw else "//"+raw)
    if u.scheme not in ("","http","https") or not u.hostname or u.username is not None:
        raise ValueError("请输入不带凭据的 HTTP(S) 网址或地址")
    _=u.port
    try: return str(ip_address(u.hostname))
    except ValueError: return domain(u.hostname.encode("idna").decode())

GEOIP_TAGS = {"cn", "private", "lan"}
GEOSITE_TAGS = {
    "cn", "direct", "private", "lan", "geolocation-!cn", "!cn", "proxy", "gfw",
    "ads", "category-ads", "category-ads-all",
    "openai", "chatgpt", "gemini", "google-ai", "claude", "anthropic", "ai",
}
_PREVIEW_GEOSITE_DOMAINS = {
    "gfw": ("google.com", "googleapis.com", "googlevideo.com", "youtube.com", "facebook.com",
            "twitter.com", "x.com", "instagram.com", "telegram.org", "wikipedia.org"),
    "proxy": ("google.com", "googleapis.com", "youtube.com", "github.com", "openai.com",
              "x.com", "telegram.org", "wikipedia.org"),
}

_GEMINI_DOMAINS = (
    "gemini.google.com", "gemini.google", "aistudio.google.com", "aistudio.google",
    "generativelanguage.googleapis.com", "alkalimakersuite-pa.clients6.google.com",
    "ai.google.dev", "generativeai.google", "makersuite.google.com",
    "deepmind.com", "deepmind.google", "notebooklm.google.com", "notebooklm.google",
    "bard.google.com", "labs.google", "jules.google.com", "jules.google",
    "opal.google", "opal.withgoogle.com", "codeassist.google.com",
    "geller-pa.googleapis.com", "proactivebackend-pa.googleapis.com",
    "robinfrontend-pa.googleapis.com", "aisandbox-pa.googleapis.com",
    "aiplatform.googleapis.com", "cloudaicompanion.googleapis.com",
    "content-cloudaicompanion.googleapis.com",
)
CLOUD_CODE_DOMAINS = (
    "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com",
    "autopush-cloudcode-pa.googleapis.com", "staging-cloudcode-pa.googleapis.com",
    "cloudcode-pa.sandbox.googleapis.com", "daily-cloudcode-pa.sandbox.googleapis.com",
)
ANTIGRAVITY_DOMAINS = (
    "antigravity.google", "antigravity-unleashed.goog",
    "antigravity-pa.googleapis.com", "daily-antigravity-pa.googleapis.com",
    "autopush-antigravity-pa.googleapis.com",
    "antigravity-auto-updater-release.storage.googleapis.com",
)
# Keep pre-existing Gemini routes as fallback unless the dedicated policy is on.
_GEMINI_DOMAINS += CLOUD_CODE_DOMAINS + ANTIGRAVITY_DOMAINS
_OPENAI_DOMAINS = (
    "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
    "sora.com", "openaicom.imgix.net", "chat.com", "ai.com", "openai.org",
    "openaiapi-site.azureedge.net",
)
_CLAUDE_DOMAINS = (
    "claude.ai", "anthropic.com", "claude.com", "claudeusercontent.com",
    "clau.de", "claude.gg", "claude.new",
)
_OTHER_AI_DOMAINS = (
    "perplexity.ai", "poe.com", "grok.com", "x.ai", "copilot.microsoft.com",
    "mistral.ai", "groq.com", "cohere.com", "huggingface.co",
    "cursor.sh", "cursor.com", "windsurf.com", "codeium.com",
    "deepseek.com", "openrouter.ai", "trae.ai", "kiro.dev",
)
_COPILOT_DOMAINS = (
    "copilot.microsoft.com", "githubcopilot.com", "copilot-proxy.githubusercontent.com",
    "sydney.bing.com", "edgeservices.bing.com", "api.githubcopilot.com",
)
_YOUTUBE_DOMAINS = (
    "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com",
    "youtubei.googleapis.com", "youtube-nocookie.com",
)
_NETFLIX_DOMAINS = (
    "netflix.com", "netflix.net", "nflxext.com", "nflximg.com", "nflximg.net",
    "nflxso.net", "nflxvideo.net", "fast.com",
)
_TIKTOK_DOMAINS = (
    "tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com", "tiktokcdn-eu.com",
    "musical.ly", "byteoversea.com", "ibytedtos.com", "ipstatp.com",
)
_TELEGRAM_DOMAINS = (
    "telegram.org", "telegram.me", "t.me", "telegra.ph", "tdesktop.com",
    "telesco.pe", "tx.me", "cdn-telegram.org", "comments.app",
)
_TWITTER_DOMAINS = (
    "twitter.com", "x.com", "twimg.com", "t.co", "twttr.com", "tweetdeck.com", "pscp.tv",
)
_WHATSAPP_DOMAINS = (
    "whatsapp.com", "whatsapp.net", "wa.me",
)
_BILIBILI_DOMAINS = (
    "bilibili.com", "bilivideo.com", "bilivideo.cn", "hdslb.com",
    "biliapi.com", "biliapi.net", "acgvideo.com", "b23.tv", "mcdn.bilivideo.cn", "szbdyd.com",
)
_DOUYIN_DOMAINS = (
    "douyin.com", "douyinliving.com", "douyincdn.com", "douyinpic.com", "douyinvod.com", "douyinstatic.com",
    "iesdouyin.com", "amemv.com", "snssdk.com", "zijieapi.com",
    "bytegecko.com", "bytefcdnrd.com", "bytegoofy.com", "byted-static.com", "byteeffecttos.com",
    "bytedns.net", "bytednsdoc.com", "byteimg.com", "bytetos.com",
    "zjbyte.net", "zjcdn.com", "volcglb.com", "volccdn.com", "bdurl.net",
    "ixigua.com", "ixiguavideo.com", "toutiaovod.com", "toutiaoapi.com", "pstatp.com",
)
_STEAM_DOMAINS = (
    "steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com",
    "steamserver.net", "steamgames.com", "steam-chat.com", "wmsjsteam.com",
)
_GITHUB_DOMAINS = (
    "github.com", "githubusercontent.com", "githubassets.com", "github.io",
    "github.dev", "ghcr.io", "git.io",
)
_MICROSOFT_DOMAINS = (
    "microsoft.com", "microsoftonline.com", "cloud.microsoft", "msftauth.net", "msauth.net",
    "msn.com", "live.com", "outlook.com", "office.com", "office365.com", "officecdn.microsoft.com",
    "onedrive.com", "sharepoint.com", "bing.com", "azure.com", "windows.com", "windowsupdate.com",
    "msftconnecttest.com", "xbox.com", "xboxlive.com", "msedge.net", "skype.com", "teams.live.com",
)
_APPLE_DOMAINS = (
    "apple.com", "icloud.com", "icloud.com.cn", "apple-cloudkit.com", "apple-cloudkit.cn",
    "cdn-apple.com", "mzstatic.com", "aaplimg.com", "itunes.com", "me.com", "appstore.com",
)
_GOOGLE_DOMAINS = (
    "google.com", "google.com.hk", "googleapis.com", "gstatic.com", "googleusercontent.com",
    "gmail.com", "gvt1.com", "gvt2.com", "android.com", "googleblog.com", "ggpht.com",
)
_DOWNLOAD_DOMAINS = (
    "nyaa.si", "mikanani.me", "dmhy.org", "bangumi.moe", "acgrip.com",
    "1337x.to", "thepiratebay.org", "opentrackr.org", "tracker.openbittorrent.com",
)
_CLOUD_DRIVE_DOMAINS = (
    "quark.cn", "myquark.cn", "uc.cn", "ucweb.com", "uczzd.cn",
    "alicloudccp.com", "aliyundrive.com", "aliyundrive.net", "alipan.com",
    "pan.baidu.com", "baidupcs.com", "baidupcs.cn", "baiduyun.com", "yun.baidu.com",
    "115.com", "115cdn.com", "115cdn.net", "123pan.com", "123pan.cn", "123684.com", "123865.com",
    "cloud.189.cn", "weiyun.com", "xunlei.com", "sandai.net", "xycdn.com",
    "lanzou.com", "lanzoui.com", "lanzoux.com", "lanzouw.com", "jianguoyun.com", "ctfile.com",
)
CHANNEL_PROCESSES = {
    "antigravity": (
        "Antigravity.exe",
        "Antigravity Helper.exe",
        "language_server.exe",
        "language_server_windows_x64.exe",
    ),
    "cloud_drive": (
        "QuarkCloudDrive.exe", "Quark.exe",
        "baidunetdisk.exe", "baidunetdiskhost.exe", "BaiduNetdiskRender.exe", "yundetectservice.exe",
        "aDrive.exe",
        "Thunder.exe", "ThunderStart.exe", "DownloadSDKServer.exe", "Xunlei.exe",
        "115Chrome.exe", "115Desktop.exe", "123pan.exe", "eCloud.exe", "weiyun.exe",
        "qbittorrent.exe", "BitComet.exe", "uTorrent.exe", "aria2c.exe", "Motrix.exe",
        "IDMan.exe", "FDM.exe", "ndm.exe", "NeatDM.exe",
    ),
}
CHANNEL_DOMAINS = {
    "antigravity": ANTIGRAVITY_DOMAINS,
    "gemini": _GEMINI_DOMAINS,
    "openai": _OPENAI_DOMAINS,
    "claude": _CLAUDE_DOMAINS,
    "copilot": _COPILOT_DOMAINS,
    "ai": _OPENAI_DOMAINS + _GEMINI_DOMAINS + _CLAUDE_DOMAINS + _COPILOT_DOMAINS + _OTHER_AI_DOMAINS,
    "youtube": _YOUTUBE_DOMAINS,
    "netflix": _NETFLIX_DOMAINS,
    "tiktok": _TIKTOK_DOMAINS,
    "telegram": _TELEGRAM_DOMAINS,
    "twitter": _TWITTER_DOMAINS,
    "whatsapp": _WHATSAPP_DOMAINS,
    "bilibili": _BILIBILI_DOMAINS,
    "douyin": _DOUYIN_DOMAINS,
    "steam": _STEAM_DOMAINS,
    "github": _GITHUB_DOMAINS,
    "microsoft": _MICROSOFT_DOMAINS,
    "apple": _APPLE_DOMAINS,
    "google": _GOOGLE_DOMAINS,
    "download": _DOWNLOAD_DOMAINS,
    "cloud_drive": _CLOUD_DRIVE_DOMAINS,
}

# Ordered specific-before-broad so e.g. Gemini / YouTube / Copilot match before Google / Microsoft.
DEFAULT_CHANNELS = (
    {"id": "chatgpt", "name": "ChatGPT", "preset": "openai", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "antigravity", "name": "Antigravity", "preset": "antigravity", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "gemini", "name": "Gemini", "preset": "gemini", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "claude", "name": "Claude", "preset": "claude", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "copilot", "name": "Copilot", "preset": "copilot", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "ai", "name": "AI 综合", "preset": "ai", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "youtube", "name": "YouTube", "preset": "youtube", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "netflix", "name": "Netflix", "preset": "netflix", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "tiktok", "name": "TikTok", "preset": "tiktok", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "telegram", "name": "Telegram", "preset": "telegram", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "twitter", "name": "Twitter / X", "preset": "twitter", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "whatsapp", "name": "WhatsApp", "preset": "whatsapp", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "bilibili", "name": "哔哩哔哩", "preset": "bilibili", "domains": "", "exit": "DIRECT", "enabled": False},
    {"id": "douyin", "name": "抖音", "preset": "douyin", "domains": "", "exit": "DIRECT", "enabled": False},
    {"id": "steam", "name": "Steam", "preset": "steam", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "github", "name": "GitHub", "preset": "github", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "microsoft", "name": "微软服务", "preset": "microsoft", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "apple", "name": "苹果服务", "preset": "apple", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "google", "name": "谷歌服务", "preset": "google", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "download", "name": "磁力下载", "preset": "download", "domains": "", "exit": "PROXY", "enabled": False},
    {"id": "cloud_drive", "name": "网盘与下载", "preset": "cloud_drive", "domains": "", "exit": "DIRECT", "enabled": True},
)


def parse_domain_list(text):
    items = []
    for raw in str(text or "").replace(",", "\n").splitlines():
        token = raw.strip()
        if not token or token.startswith("#"):
            continue
        dom = domain(token.removeprefix("*."))
        if dom not in items:
            items.append(dom)
    return items


def channel_domains(ch):
    if not isinstance(ch, dict):
        return ()
    doms = list(CHANNEL_DOMAINS.get(ch.get("preset") or "", ()))
    for d in parse_domain_list(ch.get("domains") or ""):
        if d not in doms:
            doms.append(d)
    return tuple(doms)


def complete_channels(channels):
    """Preserve user order, inserting the opt-in override ahead of older catch-alls."""
    existing = {c.get("id") for c in channels if isinstance(c, dict)}
    for tpl in DEFAULT_CHANNELS:
        if tpl["id"] not in existing:
            if tpl["id"] == "antigravity":
                i = next((i for i, c in enumerate(channels) if isinstance(c, dict)
                          and c.get("preset") in ("gemini", "ai", "google")), len(channels))
                channels.insert(i, dict(tpl))
            else:
                channels.append(dict(tpl))


def compile_channel_matchers(channels):
    """Return [(channel_id, frozenset(domains))] for fast host suffix matching."""
    out = []
    for ch in channels or ():
        if not isinstance(ch, dict) or not ch.get("id"):
            continue
        doms = channel_domains(ch)
        if doms:
            out.append((str(ch["id"]), frozenset(doms)))
    return out


def match_channel_ids(host, matchers):
    """Return tuple of channel IDs whose configured domains match host."""
    h = str(host or "").strip().lower().rstrip(".")
    if not h or not matchers:
        return ()
    parts = h.split(".")
    suffixes = {".".join(parts[i:]) for i in range(len(parts))}
    return tuple(cid for cid, doms in matchers if suffixes & doms)


def compile_channels(channels, actions, nodes, delays=None, stats=None):
    rules = []
    for ch in channels or ():
        if not isinstance(ch, dict) or not ch.get("enabled"):
            continue
        target = resolve_exit(ch.get("exit") or "PROXY", actions, nodes, delays=delays,
                              stats=stats, strict=False, preferred=ch.get("regionNode"))
        if not target and is_region_action(ch.get("exit")):
            target = "REJECT"
        if not target:
            continue
        for proc in CHANNEL_PROCESSES.get(ch.get("preset") or "", ()):
            rules.append(f"PROCESS-NAME,{proc},{target}")
        for d in channel_domains(ch):
            rules.append(f"DOMAIN-SUFFIX,{d},{target}")
    return rules


def normalize(value):
    low = value.strip().lower()
    for prefix in ("proc:", "process:"):
        if low.startswith(prefix):
            name = value.strip()[len(prefix):].strip()
            if not name or any(c in name for c in ",/\\:\t\r\n") or len(name) > 128:
                raise ValueError("请输入不含路径和逗号的进程文件名，例如 proc:chrome.exe")
            return f"proc:{name}"
    if low=="<local>": return low
    if low.startswith("keyword:") and re.fullmatch(r"[a-z0-9._-]{1,128}",low[8:]):
        return low
    if low in ("network:tcp","network:udp"): return low
    if low.startswith("port:") and low[5:].isdecimal() and 1<=int(low[5:])<=65535:
        return "port:"+str(int(low[5:]))
    if low.startswith("geoip:"):
        tag = low[6:].strip()
        if tag not in GEOIP_TAGS:
            import geodata
            if tag not in geodata.dat_tags("geoip"):
                raise ValueError("未知 GEOIP 标签，请检查 geoip.dat")
        return f"geoip:{tag}"
    if low.startswith("geosite:"):
        tag = low[8:].strip()
        if tag not in GEOSITE_TAGS:
            import geodata
            if tag not in geodata.dat_tags("geosite"):
                raise ValueError("未知 GEOSITE 标签，请检查 geosite.dat")
        return f"geosite:{tag}"
    if low.startswith(("keyword:","network:","port:")): raise ValueError("关键词、协议或端口格式无效")
    if "*" in low and "://" not in low:
        if low.startswith("*") and low.endswith("*") and len(low) > 2 and "*" not in low[1:-1]:
            kw = low[1:-1].strip(".")
            if re.fullmatch(r"[a-z0-9._-]{1,128}", kw):
                return f"keyword:{kw}"
        elif low.startswith("*") and not low.startswith("*.") and len(low) > 1 and "*" not in low[1:]:
            body = low[1:].lstrip(".")
            if body and "." not in body and re.fullmatch(r"[a-z0-9_-]{1,128}", body):
                return f"keyword:{body}"
            if body and "." in body:
                return host_of(body)
    if "/" in value and "://" not in value:
        try: return str(ip_network(value,strict=False))
        except ValueError: raise ValueError("请检查 CIDR，网址需带 http:// 或 https://")
    exact=value.startswith("=")
    name=host_of(value.removeprefix("=").removeprefix("*."))
    try:
        ip=ip_address(name)
        return f"{ip}/{ip.max_prefixlen}"
    except ValueError:
        return ("=" if exact else "")+name

def import_ruleset(text, action):
    """Expand a static provider payload into editable, ordered local rules."""
    import yaml
    act=normalize_action(action)
    if not act or not isinstance(text,str) or len(text.encode())>262144:
        raise ValueError("请指定有效出口并导入 256 KiB 以内的规则集")
    text=text.lstrip("\ufeff").strip()
    rows=[s.strip() for s in text.splitlines() if s.strip() and not s.strip().startswith("#")]
    if rows and rows[0].startswith(("payload:", "[", "{", "- ")):
        try:
            if any(isinstance(t,(yaml.tokens.AnchorToken,yaml.tokens.AliasToken)) for t in yaml.scan(text)):
                raise ValueError()
            obj=yaml.safe_load(text)
            rows=obj["payload"] if isinstance(obj,dict) else obj
        except (KeyError,ValueError,yaml.YAMLError,RecursionError):
            raise ValueError("规则集格式错误，请使用无锚点的 payload 列表") from None
    if not isinstance(rows,list) or not 1<=len(rows)<=4096:
        raise ValueError("每次导入 1 至 4096 条规则")
    out={}
    for i,row in enumerate(rows,1):
        try:
            if not isinstance(row,str): raise ValueError()
            fields=[s.strip() for s in row.split(",")]
            if len(fields)==1:
                value=fields[0]
                if value.startswith("+."): value=domain(value[2:])
                elif value.startswith("*."): raise ValueError()
                elif "/" in value: value=str(ip_network(value,strict=False))
                else:
                    try: ip_address(value)
                    except ValueError: value="="+domain(value)
            else:
                kind,value=fields[0].upper(),fields[1]
                if len(fields)>2 and not (len(fields)==3 and fields[2].lower()=="no-resolve"
                                         and kind in ("IP-CIDR","IP-CIDR6","GEOIP")):
                    raise ValueError()
                if kind in ("IP-CIDR","IP-CIDR6"):
                    net=ip_network(value,strict=False)
                    if net.version!=(6 if kind=="IP-CIDR6" else 4): raise ValueError()
                    value=str(net)
                elif kind in ("DOMAIN","DOMAIN-SUFFIX"):
                    value=("=" if kind=="DOMAIN" else "")+domain(value)
                elif kind in ("DOMAIN-KEYWORD","NETWORK","DST-PORT"):
                    value={"DOMAIN-KEYWORD":"keyword","NETWORK":"network","DST-PORT":"port"}[kind]+":"+value
                elif kind in ("PROCESS-NAME","GEOIP","GEOSITE"):
                    value={"PROCESS-NAME":"proc","GEOIP":"geoip","GEOSITE":"geosite"}[kind]+":"+value
                else: raise ValueError()
            out[act+" "+normalize(value)]=None
        except (ValueError,TypeError):
            raise ValueError(f"第 {i} 项不受支持，请检查规则类型、地址或出口字段") from None
    return list(out)


def parse_rules(text):
    rules=[]
    for number,line in enumerate(text.splitlines(),1):
        line=line.strip()
        if not line or line.startswith("#"): continue
        parts=line.split(maxsplit=1)
        act=normalize_action(parts[0]) if len(parts)==2 else None
        if len(parts)!=2 or not act:
            raise ValueError(f"第 {number} 行应为 动作 地址（支持 DIRECT / PROXY / BLOCK / N序号 / REGION:地区码）")
        try: value=normalize(parts[1])
        except ValueError as exc: raise ValueError(f"第 {number} 行 · {exc}") from exc
        rules.append((number,act,value))
    return rules


def lint_rules(text):
    """Detect invalid, duplicate, conflicting, and shadowed rules without mutating input."""
    issues = []
    seen_exact = {}   # (act, norm_val) -> line
    seen_target = {}  # norm_val -> (line, act)
    domain_rules = [] # (line, act, domain)
    for number, raw in enumerate(str(text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(maxsplit=1)
        act = normalize_action(parts[0]) if len(parts) == 2 else None
        if len(parts) != 2 or not act:
            issues.append({"line": number, "kind": "invalid", "target": line[:64], "relatedLine": 0})
            continue
        try:
            val = normalize(parts[1])
        except ValueError:
            issues.append({"line": number, "kind": "invalid", "target": parts[1][:64], "relatedLine": 0})
            continue
        key = val.lower()
        if (act, key) in seen_exact:
            issues.append({"line": number, "kind": "duplicate", "target": val, "relatedLine": seen_exact[(act, key)]})
            continue
        if key in seen_target:
            prev_ln, prev_act = seen_target[key]
            issues.append({"line": number, "kind": "conflict", "target": val, "relatedLine": prev_ln, "prevAction": prev_act, "action": act})
            continue
        is_domain = not key.startswith(("proc:", "geoip:", "geosite:", "port:", "network:", "keyword:")) and key != "<local>" and "/" not in key
        if is_domain:
            try:
                ip_address(key)
                is_domain = False
            except ValueError:
                pass
        if is_domain:
            shadowed_by = None
            for prev_ln, prev_act, prev_dom in domain_rules:
                if key.endswith("." + prev_dom):
                    shadowed_by = (prev_ln, prev_act, prev_dom)
                    break
            if shadowed_by:
                issues.append({
                    "line": number, "kind": "shadowed", "target": val,
                    "relatedLine": shadowed_by[0], "prevTarget": shadowed_by[2],
                })
            domain_rules.append((number, act, key))
        seen_exact[(act, key)] = number
        seen_target[key] = (number, act)
    return issues


def describe_action(act, nodes=(), selected=0, delays=None, stats=None, lang="zh"):
    if lang != "zh":
        ex = resolve_exit(act, {"PROXY": f"N{selected}"}, nodes, delays, stats, strict=False)
        if ex and is_node_action(ex) and 0 <= (idx := int(ex[1:])) < len(nodes):
            return f"{act} → {nodes[idx]['name']}"
        return act + (" → REJECT" if is_region_action(act) or is_node_action(act) else "")
    act = normalize_action(act) or str(act)
    if act == "DIRECT": return "直连"
    if act == "BLOCK": return "拦截"
    if act == "PROXY":
        if nodes and 0 <= selected < len(nodes):
            return f"主节点 · {nodes[selected]['name']}"
        return "主节点代理"
    if is_node_action(act):
        idx = int(act[1:])
        if 0 <= idx < len(nodes):
            return f"指定节点 · {nodes[idx]['name']}"
        return f"缺失节点 ({act})"
    if is_region_action(act):
        code = act[7:]
        label = REGION_LABELS.get(code, code)
        idx = resolve_region(code, nodes, delays=delays, stats=stats)
        if idx is not None:
            return f"地区:{label} → {nodes[idx]['name']}"
        return f"地区:{label}（暂无可用节点）"
    return act


def preview_detail(text, raw, default, channels=(), nodes=(), selected=0, delays=None, stats=None, lang="zh"):
    import messages

    def source(line):
        return messages.text(lang, "line", line) if line else messages.text(lang, "default")

    if raw.strip().lower().startswith(("proc:","process:","network:","port:")):
        target=normalize(raw)
        line,action,_=preview(text,raw,default)
        label=describe_action(action,nodes,selected,delays,stats,lang)
        return f"{target} → {label} · " + source(line) + " · " + messages.text(lang, "single")
    host = host_of(raw)
    for ch in channels or ():
        if not isinstance(ch, dict) or not ch.get("enabled"):
            continue
        doms = list(CHANNEL_DOMAINS.get(ch.get("preset") or "", ())) + parse_domain_list(ch.get("domains") or "")
        if any(host == d or host.endswith("." + d) for d in doms):
            act = ch.get("exit") or "PROXY"
            lbl = describe_action(act, nodes, selected, delays, stats, lang)
            if is_region_action(act):
                idx = resolve_region(act[7:], nodes, delays, stats, ch.get("regionNode"))
                lbl = (REGION_LABELS[act[7:]] if lang == "zh" else act) + " → " + (nodes[idx]["name"] if idx is not None else "REJECT")
            if lang != "zh":
                return f"{host} → {lbl} · {ch.get('preset') or ch.get('name', '')}"
            return f"{host}  →  {lbl}  ·  {ch.get('name', '专用频道')} 频道"
    line, action, target = preview(text, raw, default)
    lbl = describe_action(action, nodes, selected, delays, stats, lang)
    return f"{target}  →  {lbl}  ·  " + source(line)

def preview(text,raw,default):
    if raw.strip().lower().startswith(("proc:","process:","network:","port:")):
        target=normalize(raw)
        for line,action,pattern in parse_rules(text):
            if pattern.lower()==target.lower(): return line,action,pattern
        return None,default,target
    host=host_of(raw)
    for line,action,pattern in parse_rules(text):
        if pattern=="<local>": hit="." not in host and ":" not in host
        elif pattern.startswith("keyword:"): hit=pattern[8:] in host
        elif pattern.startswith(("proc:", "geoip:", "geosite:", "port:", "network:")):
            hit = False
            if pattern.startswith("geoip:"):
                tag = pattern[6:]
                try:
                    ip = ip_address(host)
                    if tag in ("private", "lan"):
                        hit = ip.is_private or ip.is_loopback or ip.is_link_local
                except ValueError:
                    pass
            elif pattern.startswith("geosite:"):
                tag = pattern[8:]
                if tag in ("cn", "direct"):
                    hit = host == "cn" or host.endswith(".cn")
                elif tag in ("private", "lan"):
                    hit = "." not in host or host in ("localhost", "local") or host.endswith(".local")
                elif tag in _PREVIEW_GEOSITE_DOMAINS:
                    hit = any(host == d or host.endswith("." + d) for d in _PREVIEW_GEOSITE_DOMAINS[tag])
        elif "/" in pattern:
            try: hit=ip_address(host) in ip_network(pattern)
            except ValueError: hit=False
        elif pattern.startswith("="): hit=host==pattern[1:]
        else: hit=host==pattern or host.endswith("."+pattern)
        if hit: return line,action,pattern
    return None,default,host

def compile_rules(lines, actions, nodes=(), delays=None, stats=None):
    result=[]
    for _,action,pattern in parse_rules(lines):
        target=resolve_exit(action, actions, nodes, delays=delays, stats=stats, strict=True)
        if pattern=="<local>":
            result.append(f"DOMAIN-REGEX,^[^.]+$,{target}")
        elif pattern.startswith(("keyword:","port:","network:")):
            prefix,value=pattern.split(":",1)
            kind={"keyword":"DOMAIN-KEYWORD","port":"DST-PORT","network":"NETWORK"}[prefix]
            result.append(f"{kind},{value},{target}")
        elif pattern.startswith("proc:"):
            result.append(f"PROCESS-NAME,{pattern[5:]},{target}")
        elif pattern.startswith("geoip:"):
            tag = pattern[6:].upper()
            suffix = ",no-resolve" if tag in ("PRIVATE", "LAN") else ""
            result.append(f"GEOIP,{tag},{target}{suffix}")
        elif pattern.startswith("geosite:"):
            result.append(f"GEOSITE,{pattern[8:]},{target}")
        elif "/" in pattern:
            kind="IP-CIDR6" if ":" in pattern else "IP-CIDR"
            result.append(f"{kind},{pattern},{target},no-resolve")
        elif pattern.startswith("="): result.append(f"DOMAIN,{pattern[1:]},{target}")
        else: result.append(f"DOMAIN-SUFFIX,{pattern},{target}")
    return result

_PRIVATE_CIDRS = (
    "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
)
_PRIVATE_DOMAINS = ("localhost", "local", "lan", "home.arpa", "internal")
_BUILTIN_CN_DOMAINS = (
    "cn", "baidu.com", "bdstatic.com", "qq.com", "weixin.qq.com", "wechat.com", "wework.qq.com", "wx.qq.com",
    "tencent.com", "tencent-cloud.net", "tencent-cloud.com", "gtimg.com", "myqcloud.com", "qcloud.com",
    "wegame.com", "wegame.com.cn", "gcloudsdk.com", "gcloudcs.com", "anticheatexpert.com", "igamecj.com",
    "mihoyo.com", "wmsjsteam.com", "steamcontent.com", "steamserver.net", "battlenet.com.cn", "blizzard.cn",
    "taobao.com", "tmall.com", "alicdn.com", "alipay.com", "alipayobjects.com", "antgroup.com",
    "alibaba.com", "alibaba-inc.com", "aliyun.com", "aliyuncs.com", "1688.com", "amap.com", "autonavi.com",
    "dingtalk.com", "dingtalkapps.com", "dingding.xin", "laiwang.com", "ddurl.to",
    "youku.com", "ykimg.com", "ele.me", "fliggy.com",
    "feishu.cn", "feishu.net", "feishucdn.com", "larkoffice.com", "larksuite.com",
    "volcengine.com", "volccdn.com", "bytetos.com", "byteimg.com", "snssdk.com", "pstatp.com",
    "wps.cn", "wps.com", "kdocs.cn", "wpscdn.cn", "shimo.im", "teambition.com", "sapsf.cn", "sap.cn",
    "jd.com", "360buyimg.com", "bilibili.com", "bilivideo.com", "bilivideo.cn", "biliapi.com", "biliapi.net",
    "acgvideo.com", "szbdyd.com", "hdslb.com", "zhihu.com", "zhimg.com",
    "douyin.com", "douyinliving.com", "douyincdn.com", "douyinpic.com", "douyinvod.com", "douyinstatic.com",
    "iesdouyin.com", "amemv.com", "zijieapi.com", "bytedance.com", "bytegecko.com", "bytefcdnrd.com",
    "bytegoofy.com", "byted-static.com", "byteeffecttos.com", "bytednsdoc.com", "zjbyte.net", "zjcdn.com",
    "bdurl.net", "ixigua.com", "ixiguavideo.com", "toutiao.com", "toutiaovod.com", "toutiaoapi.com",
    "toutiaocdn.com", "toutiaocdn.net", "toutiaostatic.com",
    "163.com", "126.com", "126.net", "netease.com", "weibo.com", "sina.com.cn", "xiaomi.com",
    "mi.com", "huawei.com", "huaweicloud.com", "meituan.com", "pinduoduo.com", "ctrip.com",
    "csdn.net", "gitee.com", "xiaohongshu.com", "xhscdn.com",
    "kuaishou.com", "kwimgs.com", "yximgs.com", "gifshow.com", "ksapisrv.com", "kwaicdn.com", "kwaizt.com",
    "ximalaya.com", "xmcdn.com", "kugou.com", "kuwo.cn",
    "msftconnecttest.com", "msftncsi.com", "windowsupdate.com", "delivery.mp.microsoft.com",
    "microsoftonline.com", "msftauth.net", "msauth.net", "cloud.microsoft", "msedge.net",
    "officecdn.microsoft.com", "steamstatic.com", "dl.steam.clngaa.com", "st.dl.eccdnx.com",
    "st.dl.bscstorage.net",
    "icloud.com.cn", "cdn-apple.com", "mzstatic.com", "aaplimg.com",
    "kunluncan.com", "alikunlun.com", "qiniucdn.com", "clouddn.com", "upyun.com",
    "ksyun.com", "cdngslb.com", "chinanetcenter.com", "wscdns.com", "wswebpic.com", "ourdvs.com",
    "lxdns.com", "trpcdn.net", "bdydns.com", "bdydns.net", "ovscdns.com", "ovscdns.net", "baishancdnx.cn",
    "bytedns.net", "volcglb.com",
    "cdntips.net", "myhuaweicloud.com", "geetest.com", "unionpay.com", "95516.com",
    "cmbchina.com", "abchina.com", "ccb.com", "bankcomm.com", "pingan.com",
    "citicbank.com", "cebbank.com", "psbc.com", "10010.com",
    "deepseek.com", "moonshot.cn", "kimi.ai", "doubao.com", "zhipuai.cn", "bigmodel.cn",
    "qianwen.com", "modelscope.cn", "npmmirror.com",
    "aliyundrive.com", "aliyundrive.net", "alipan.com", "alicloudccp.com",
    "quark.cn", "myquark.cn", "uc.cn", "ucweb.com", "uczzd.cn",
    "baidupcs.com", "baidupcs.cn", "baiduyun.com", "115.com", "115cdn.com", "115cdn.net",
    "123pan.com", "123pan.cn", "123684.com", "123865.com", "weiyun.com",
    "xunlei.com", "sandai.net", "xycdn.com", "jianguoyun.com",
    "gaode.com", "didi.cn", "sf-express.com", "cainiao.com",
    "yuque.com", "chaoxing.com", "cnki.net", "taptap.cn", "taptap.com",
    "huya.com", "msstatic.com", "huyagame.cn", "hycdn.cn",
    "douyu.com", "douyucdn.cn", "douyucdn2.cn", "douyuscdn.com",
    "zhipin.com", "bosszhipin.com", "eastmoney.com", "xueqiu.com", "ithome.com", "smzdm.com",
)
_BUILTIN_ADS_DOMAINS = (
    "doubleclick.net", "googlesyndication.com", "googleadservices.com",
    "adservice.google.com", "pagead2.googlesyndication.com", "adnxs.com", "adsrvr.org",
    "criteo.com", "taboola.com", "outbrain.com", "scorecardresearch.com", "umeng.com",
    "cpro.baidu.com", "pos.baidu.com", "eclick.baidu.com", "gdt.qq.com", "l.qq.com",
    "pangle.io", "pangolin-sdk-toutiao.com",
)
_BUILTIN_CN_CIDRS = (
    "1.0.1.0/24", "1.0.2.0/23", "1.0.8.0/21", "1.2.0.0/16", "14.0.0.0/8", "27.0.0.0/8",
    "36.0.0.0/8", "39.0.0.0/8", "42.0.0.0/8", "47.92.0.0/14", "47.96.0.0/12",
    "47.112.0.0/14", "47.116.0.0/14", "47.120.0.0/15", "49.0.0.0/8", "58.0.0.0/8", "59.0.0.0/8",
    "60.0.0.0/8", "61.0.0.0/8", "101.0.0.0/8", "106.0.0.0/8", "110.0.0.0/7", "112.0.0.0/6",
    "116.0.0.0/6", "120.0.0.0/6", "124.0.0.0/7", "139.128.0.0/9", "140.205.0.0/16",
    "171.0.0.0/8", "175.0.0.0/8", "180.0.0.0/8", "182.0.0.0/7", "202.96.0.0/11", "203.119.0.0/16",
    "218.0.0.0/7", "220.160.0.0/11", "221.0.0.0/8", "222.0.0.0/7",
    "2001:250::/32", "2001:da8::/32", "2400:3200::/32", "2400:da00::/32", "2400:dd00::/32",
    "2402:4e00::/32", "2402:f000::/32", "2408:8000::/20", "2409:8000::/20",
    "240a:4000::/21", "240c::/28", "240d:c000::/20", "240e::/18",
)
_MIHOMO_SITE_ALIASES = {
    "ads": "category-ads-all",
    "category-ads": "category-ads-all",
    "direct": "cn",
    "proxy": "geolocation-!cn",
    "!cn": "geolocation-!cn",
    "lan": "private",
}
_CHANNEL_TAG_MAP = {
    "gemini": "gemini", "google-ai": "gemini",
    "openai": "openai", "chatgpt": "openai",
    "claude": "claude", "anthropic": "claude",
    "ai": "ai",
}


def adapt_rules_for_mihomo(rules, ip_tags=frozenset(), site_tags=frozenset()):
    """Expand HarborWing-specific or offline GeoIP/GeoSite rules so Mihomo never stalls
    downloading MMDB/GeoSite.dat from GitHub during startup."""
    import geodata

    out = []
    seen = set()

    def add(rule):
        if rule not in seen:
            seen.add(rule)
            out.append(rule)

    def add_domains(doms, target):
        for d in doms:
            add(f"DOMAIN-SUFFIX,{d},{target}")

    def add_cidrs(cidrs, target, no_resolve=True):
        suffix = ",no-resolve" if no_resolve else ""
        for c in cidrs:
            kind = "IP-CIDR6" if ":" in c else "IP-CIDR"
            add(f"{kind},{c},{target}{suffix}")

    def text_geo_lines(spec_key, limit=4000):
        spec = geodata.GEO_SPECS.get(spec_key)
        if not spec:
            return []
        f = geodata.GEO_DIR / spec["file"]
        if not f.is_file():
            return []
        items = []
        try:
            for ln in f.read_text("utf8").splitlines():
                s = ln.strip()
                if s and not s.startswith("#"):
                    items.append(s)
                    if len(items) >= limit:
                        break
        except OSError:
            return []
        return items

    for rule in rules or ():
        parts = rule.split(",")
        if len(parts) < 3:
            add(rule)
            continue
        kind, raw_tag, target = parts[0].upper(), parts[1].strip(), parts[2].strip()
        tag = raw_tag.lower()
        if kind == "GEOIP":
            no_res = len(parts) >= 4 and parts[3].strip().lower() == "no-resolve"
            suffix = ",no-resolve" if no_res else ""
            if tag in ("private", "lan"):
                if "private" in ip_tags:
                    add(f"GEOIP,PRIVATE,{target},no-resolve")
                else:
                    add_cidrs(_PRIVATE_CIDRS, target, no_resolve=True)
            elif tag == "cn":
                if "cn" in ip_tags:
                    add(f"GEOIP,CN,{target}{suffix}")
                else:
                    add_cidrs(text_geo_lines("geoip_cn", 6000) or _BUILTIN_CN_CIDRS, target, no_resolve=no_res)
            elif tag in ip_tags:
                add(f"GEOIP,{tag.upper()},{target}{suffix}")
            else:
                raise RuntimeError(
                    f"Mihomo 模式使用 geoip:{tag} 需要先在「分流规则」下载完整 Geo 数据库，或切换到 HarborWing Core 内核"
                )
        elif kind == "GEOSITE":
            if tag in _CHANNEL_TAG_MAP:
                mapped_dat = tag if tag in site_tags else None
                if mapped_dat:
                    add(f"GEOSITE,{mapped_dat},{target}")
                else:
                    add_domains(CHANNEL_DOMAINS[_CHANNEL_TAG_MAP[tag]], target)
            elif tag in ("private", "lan"):
                if "private" in site_tags:
                    add(f"GEOSITE,private,{target}")
                else:
                    add_domains(_PRIVATE_DOMAINS, target)
            elif tag in site_tags:
                add(f"GEOSITE,{tag},{target}")
            elif _MIHOMO_SITE_ALIASES.get(tag) in site_tags:
                add(f"GEOSITE,{_MIHOMO_SITE_ALIASES[tag]},{target}")
            elif tag in ("cn", "direct"):
                add_domains(_BUILTIN_CN_DOMAINS, target)
                add_domains(text_geo_lines("geosite_cn", 12000), target)
            elif tag in ("ads", "category-ads", "category-ads-all"):
                add_domains(text_geo_lines("geosite_ads", 4000) or _BUILTIN_ADS_DOMAINS, target)
            elif tag in ("proxy", "geolocation-!cn", "!cn"):
                add_domains(text_geo_lines("geosite_proxy", 4000) or _PREVIEW_GEOSITE_DOMAINS["proxy"], target)
            elif tag == "gfw":
                add_domains(text_geo_lines("geosite_gfw", 4000) or _PREVIEW_GEOSITE_DOMAINS["gfw"], target)
            else:
                raise RuntimeError(
                    f"Mihomo 模式使用 geosite:{tag} 需要先在「分流规则」下载完整 Geo 数据库，或切换到 HarborWing Core 内核"
                )
        else:
            add(rule)
    return out


def matching(nodes,query,protocol):
    words=query.casefold().split()
    return [i for i,n in enumerate(nodes) if protocol in ("全部",n["type"])
            and all(w in f'{n["name"]} {n["type"]} {n["server"]}:{n["port"]}'.casefold() for w in words)]
