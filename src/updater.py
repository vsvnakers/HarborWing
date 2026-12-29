"""Zero-rate-limit GitHub release checker using the public Atom feed."""
import os
import re
import urllib.request as url
import webbrowser
import xml.etree.ElementTree as ET

REPO = "vsvnakers/HarborWing"
FEED_URL = f"https://github.com/{REPO}/releases.atom"
RELEASES_PREFIX = f"https://github.com/{REPO}/releases"
DEFAULT_VERSION = "0.6.4-beta.4"
MAX_FEED_BYTES = 512 * 1024

_VER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-beta\.(\d+))?$")


def current_version():
    raw = os.environ.get("HARBORWING_VERSION", "").strip()
    return raw.lstrip("v") if raw else DEFAULT_VERSION


def parse_version(tag):
    m = _VER_RE.fullmatch(str(tag or "").strip())
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    beta = m.group(4)
    # Stable release (1, 0) sorts higher than any beta (0, N) of the same major.minor.patch
    return (major, minor, patch, 1 if beta is None else 0, int(beta or 0))


def parse_releases_atom(xml_text):
    root = ET.fromstring(xml_text)
    ns = {"a": "http://www.w3.org/2005/Atom"}
    items = []
    for entry in root.findall("a:entry", ns):
        link_el = entry.find("a:link", ns)
        href = (link_el.attrib.get("href") or "").strip() if link_el is not None else ""
        id_txt = (entry.findtext("a:id", "", ns) or "").strip()
        title = (entry.findtext("a:title", "", ns) or "").strip()
        updated = (entry.findtext("a:updated", "", ns) or "").strip()
        tag = ""
        if "/releases/tag/" in href:
            tag = href.rsplit("/releases/tag/", 1)[-1].strip()
        elif "/" in id_txt:
            tag = id_txt.rsplit("/", 1)[-1].strip()
        ver = parse_version(tag)
        if not ver:
            continue
        items.append({
            "tag": tag if tag.startswith("v") else "v" + tag,
            "ver": ver,
            "beta": ver[3] == 0,
            "title": title or tag,
            "url": href if href.startswith(RELEASES_PREFIX) else f"{RELEASES_PREFIX}/tag/{tag}",
            "updated": updated,
        })
    return items


def summarize_updates(items, cur=None):
    cur_str = (cur or current_version()).lstrip("v")
    cur_ver = parse_version(cur_str) or (0, 0, 0, 0, 0)
    stables = [x for x in items if not x["beta"]]
    betas = [x for x in items if x["beta"]]
    latest_stable = max(stables, key=lambda x: x["ver"]) if stables else None
    latest_beta = max(betas, key=lambda x: x["ver"]) if betas else None
    return {
        "current": "v" + cur_str,
        "latestStable": latest_stable["tag"] if latest_stable else "",
        "stableUrl": latest_stable["url"] if latest_stable else f"{RELEASES_PREFIX}/latest",
        "stableDate": (latest_stable["updated"][:10] if latest_stable and latest_stable["updated"] else ""),
        "hasStableUpdate": bool(latest_stable and latest_stable["ver"] > cur_ver),
        "latestBeta": latest_beta["tag"] if latest_beta else "",
        "betaUrl": latest_beta["url"] if latest_beta else RELEASES_PREFIX,
        "betaDate": (latest_beta["updated"][:10] if latest_beta and latest_beta["updated"] else ""),
        "hasBetaUpdate": bool(latest_beta and latest_beta["ver"] > cur_ver),
    }


def check_updates(proxies=None, cur=None):
    req = url.Request(FEED_URL, headers={"User-Agent": "HarborWing-Updater/1.0"})
    opener = url.build_opener(url.ProxyHandler(proxies or {}))
    with opener.open(req, timeout=10) as resp:
        raw = resp.read(MAX_FEED_BYTES + 1)
    if len(raw) > MAX_FEED_BYTES:
        raise ValueError("更新源响应过大")
    items = parse_releases_atom(raw.decode("utf-8", "replace"))
    return summarize_updates(items, cur=cur)


def open_release_url(target_url):
    target = str(target_url or "").strip() or f"{RELEASES_PREFIX}/latest"
    if not target.startswith(RELEASES_PREFIX):
        raise ValueError("仅允许打开 HarborWing 官方 Release 页面")
    webbrowser.open(target)
    return target
