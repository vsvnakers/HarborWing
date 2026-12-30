"""Transparent per-app shortcut proxy hosting, user env sync, and dev/AI tool proxy integration.
All operations stay strictly inside the current user's profile, keep full backups,
and are 100% reversible with zero admin privileges and zero binary patching."""
import ctypes as ct
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import time

import bridge as b

WINDOWS = b.WINDOWS
if WINDOWS:
    import winreg

STATE_FILE = b.HOME / "apphost.json"
LAUNCHERS_DIR = b.HOME / "launchers"
RUNTIME_PORT_FILE = b.HOME / "runtime-port.txt"
ENV_KEY = r"Environment"
ENV_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
DEFAULT_NO_PROXY = "localhost,127.0.0.1,::1"

CHROMIUM_HINTS = (
    "antigravity", "code", "cursor", "windsurf", "trae", "chrome", "msedge",
    "brave", "discord", "slack", "obsidian", "notion", "postman", "electron",
)
PRIORITY_HINTS = (
    "antigravity", "cursor", "code", "windsurf", "trae", "discord",
    "telegram", "chrome", "msedge", "brave", "obsidian", "steam",
)
SKIP_NAMES = ("uninstall", "uninst", "harborwing", "卸载", "修复", "setup", "installer")


def _default_state():
    return {
        "apps": [],
        "env": {
            "enabled": False,
            "autoClear": True,
            "noProxy": DEFAULT_NO_PROXY,
            "backup": None,
        },
        "tools": {},
    }


def load_state():
    if STATE_FILE.is_file():
        try:
            data = json.loads(STATE_FILE.read_text(encoding="utf8"))
            if isinstance(data, dict):
                base = _default_state()
                if isinstance(data.get("apps"), list):
                    base["apps"] = data["apps"]
                if isinstance(data.get("env"), dict):
                    base["env"].update(data["env"])
                if isinstance(data.get("tools"), dict):
                    base["tools"] = data["tools"]
                return base
        except Exception:
            pass
    return _default_state()


def save_state(state):
    b.HOME.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf8")
    tmp.replace(STATE_FILE)


def set_runtime_port(port):
    b.HOME.mkdir(parents=True, exist_ok=True)
    p = int(port or 0)
    if 1 <= p <= 65535:
        RUNTIME_PORT_FILE.write_text(str(p), encoding="utf8")
    else:
        clear_runtime_port()


def clear_runtime_port():
    try:
        RUNTIME_PORT_FILE.unlink(missing_ok=True)
    except OSError:
        pass


def get_runtime_port(fallback=7890):
    try:
        if RUNTIME_PORT_FILE.is_file():
            raw = RUNTIME_PORT_FILE.read_text(encoding="utf8").strip()
            if raw.isdigit() and 1 <= int(raw) <= 65535:
                return int(raw)
    except OSError:
        pass
    return int(fallback) if fallback is not None else 7890


def is_chromium_exe(exe_path):
    stem = Path(str(exe_path or "")).stem.lower()
    return any(h in stem for h in CHROMIUM_HINTS)


def _vbs_escape(text):
    clean = str(text or "").replace("\r", " ").replace("\n", " ")
    return clean.replace('"', '""')


def build_vbs_script(app):
    """Build a zero-window, fast (~10ms) Windows Script Host proxy wrapper for one app.
    Reads runtime-port.txt dynamically: injects proxy when HarborWing is running,
    and launches the app directly without a dead proxy when HarborWing is stopped."""
    exe = _vbs_escape(app["exe"])
    orig_args = _vbs_escape(app.get("args") or "")
    extra_args = _vbs_escape(app.get("extraArgs") or "")
    workdir = _vbs_escape(app.get("workdir") or str(Path(app["exe"]).parent))
    no_proxy = _vbs_escape(app.get("noProxy") or DEFAULT_NO_PROXY)
    inject_env = bool(app.get("injectEnv", True))
    chromium = bool(app.get("chromium", False))

    lines = [
        "Option Explicit",
        "Dim sh, fso, portFile, port, env, cmd, workdir",
        'Set sh = CreateObject("WScript.Shell")',
        'Set fso = CreateObject("Scripting.FileSystemObject")',
        f'portFile = "{_vbs_escape(str(RUNTIME_PORT_FILE))}"',
        'port = ""',
        "If fso.FileExists(portFile) Then",
        "  On Error Resume Next",
        "  If fso.GetFile(portFile).Size > 0 Then port = Trim(fso.OpenTextFile(portFile, 1).ReadAll)",
        "  On Error GoTo 0",
        "End If",
        f'cmd = """{exe}"""',
    ]
    if orig_args:
        lines.append(f'cmd = cmd & " {orig_args}"')
    lines.append('If port <> "" And IsNumeric(port) Then')
    lines.append("  If CLng(port) > 0 And CLng(port) <= 65535 Then")
    if inject_env:
        lines += [
            '    Set env = sh.Environment("Process")',
            '    env("HTTP_PROXY") = "http://127.0.0.1:" & port',
            '    env("HTTPS_PROXY") = "http://127.0.0.1:" & port',
            '    env("http_proxy") = "http://127.0.0.1:" & port',
            '    env("https_proxy") = "http://127.0.0.1:" & port',
            '    env("ALL_PROXY") = "socks5h://127.0.0.1:" & port',
            '    env("all_proxy") = "socks5h://127.0.0.1:" & port',
            f'    env("NO_PROXY") = "{no_proxy}"',
            f'    env("no_proxy") = "{no_proxy}"',
        ]
    if chromium:
        lines.append(
            '    cmd = cmd & " --proxy-server=""http://127.0.0.1:" & port & """ --proxy-bypass-list=""<-loopback>;localhost;127.0.0.1"""'
        )
    lines += [
        "  End If",
        "End If",
    ]
    if extra_args:
        lines.append(f'cmd = cmd & " {extra_args}"')
    lines += [
        f'workdir = "{workdir}"',
        'If workdir <> "" And fso.FolderExists(workdir) Then sh.CurrentDirectory = workdir',
        "sh.Run cmd, 1, False",
    ]
    return "\r\n".join(lines) + "\r\n"


def _run_ps_json(script, env_extra=None, timeout=15):
    if not WINDOWS:
        raise RuntimeError("快捷方式托管仅支持 Windows 系统")
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or "PowerShell 执行失败").strip()[:160])
    out = (proc.stdout or "").strip()
    return json.loads(out) if out else None


def read_shortcut(lnk_path):
    script = r"""
$ws = New-Object -ComObject WScript.Shell
$s = $ws.CreateShortcut($env:HW_LNK)
[PSCustomObject]@{
  target = $s.TargetPath
  args = $s.Arguments
  workdir = $s.WorkingDirectory
  icon = $s.IconLocation
} | ConvertTo-Json -Compress
"""
    return _run_ps_json(script, {"HW_LNK": str(lnk_path)})


def write_shortcut(lnk_path, target, args="", workdir="", icon=""):
    script = r"""
$ws = New-Object -ComObject WScript.Shell
$s = $ws.CreateShortcut($env:HW_LNK)
$s.TargetPath = $env:HW_TARGET
$s.Arguments = $env:HW_ARGS
$s.WorkingDirectory = $env:HW_WORKDIR
if ($env:HW_ICON) { $s.IconLocation = $env:HW_ICON }
$s.Save()
'{"ok":true}'
"""
    return _run_ps_json(
        script,
        {
            "HW_LNK": str(lnk_path),
            "HW_TARGET": str(target or ""),
            "HW_ARGS": str(args or ""),
            "HW_WORKDIR": str(workdir or ""),
            "HW_ICON": str(icon or ""),
        },
    )


def mac_executable(bundle):
    import plistlib
    if bundle.suffix.lower() != ".app" or not bundle.is_dir():
        raise ValueError("请选择 macOS .app 应用程序")
    try:
        with (bundle / "Contents/Info.plist").open("rb") as f:
            name = plistlib.load(f)["CFBundleExecutable"]
        if not isinstance(name, str) or not name or Path(name).name != name:
            raise ValueError("应用的可执行文件名无效")
        exe = (bundle / "Contents/MacOS" / name).resolve(strict=True)
        if not exe.is_relative_to(bundle.resolve()) or not exe.is_file() or not os.access(exe, os.X_OK):
            raise ValueError("应用的可执行文件无效")
        return exe
    except (OSError, KeyError, plistlib.InvalidFileException) as exc:
        raise ValueError("无法读取应用程序包") from exc


def scan_mac_apps():
    added = {a["exe"] for a in load_state()["apps"]}
    items = []
    for root in (Path("/Applications"), Path.home() / "Applications"):
        for bundle in root.glob("*.app"):
            if "harborwing" in bundle.name.lower():
                continue
            try:
                exe = mac_executable(bundle)
            except ValueError:
                continue
            items.append(dict(name=bundle.stem, exeName=exe.name, shortcut=str(bundle),
                              source=str(root), chromium=is_chromium_exe(exe), alreadyAdded=str(exe) in added))
    return sorted(items, key=lambda item: item["name"].casefold())


def scan_shortcuts():
    """Scan current-user Desktop and Start Menu shortcuts (read-only)."""
    if b.MAC_APP:
        return scan_mac_apps()
    if not WINDOWS:
        return []
    script = r"""
$ws = New-Object -ComObject WScript.Shell
$roots = @(
  [Environment]::GetFolderPath('Desktop'),
  (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs')
) | Where-Object { $_ -and (Test-Path $_) }
$out = @()
$seen = @{}
foreach ($root in $roots) {
  Get-ChildItem -Path $root -Filter '*.lnk' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 220 | ForEach-Object {
    try {
      $s = $ws.CreateShortcut($_.FullName)
      $t = $s.TargetPath
      if ($t -and $t.ToLower().EndsWith('.exe') -and (Test-Path $t)) {
        $key = $_.FullName.ToLower()
        if (-not $seen.ContainsKey($key)) {
          $seen[$key] = $true
          $out += [PSCustomObject]@{
            name = $_.BaseName
            shortcut = $_.FullName
            exe = $t
            args = $s.Arguments
            workdir = $s.WorkingDirectory
            icon = $s.IconLocation
            source = if ($root -eq [Environment]::GetFolderPath('Desktop')) { '桌面' } else { '开始菜单' }
          }
        }
      }
    } catch {}
  }
}
if ($out.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($out) -Compress }
"""
    raw = _run_ps_json(script, timeout=20) or []
    if isinstance(raw, dict):
        raw = [raw]
    state = load_state()
    hosted_shortcuts = {str(a.get("shortcut") or "").lower() for a in state["apps"] if a.get("shortcut")}
    items = []
    for entry in raw:
        name = str(entry.get("name") or "").strip()
        exe = str(entry.get("exe") or "").strip()
        lnk = str(entry.get("shortcut") or "").strip()
        low = (name + " " + Path(exe).stem).lower()
        if not name or not exe or any(k in low for k in SKIP_NAMES):
            continue
        if Path(exe).name.lower() in ("wscript.exe", "cscript.exe", "cmd.exe", "powershell.exe", "pwsh.exe"):
            continue
        prio = 0 if any(h in low for h in PRIORITY_HINTS) else 1
        items.append({
            "name": name,
            "shortcut": lnk,
            "exe": exe,
            "exeName": Path(exe).name,
            "args": str(entry.get("args") or ""),
            "workdir": str(entry.get("workdir") or ""),
            "icon": str(entry.get("icon") or ""),
            "source": str(entry.get("source") or "桌面"),
            "chromium": is_chromium_exe(exe),
            "alreadyAdded": lnk.lower() in hosted_shortcuts,
            "_prio": prio,
        })
    items.sort(key=lambda x: (x["_prio"], x["source"] != "桌面", x["name"].lower()))
    for x in items:
        x.pop("_prio", None)
    return items[:80]


def _make_id(name, exe, shortcut):
    return hashlib.sha256(f"{name}|{exe}|{shortcut}|{time.time_ns()}".encode("utf8")).hexdigest()[:10]


def _wscript_exe():
    sys32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wscript.exe"
    return str(sys32)


def _desktop_dir():
    return Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Desktop"


def _write_launcher_file(app):
    LAUNCHERS_DIR.mkdir(parents=True, exist_ok=True)
    vbs = LAUNCHERS_DIR / f"{app['id']}.vbs"
    vbs.write_text(build_vbs_script(app), encoding="utf-16")
    return vbs


def add_app(name, path, chromium=None, inject_env=True, no_proxy=DEFAULT_NO_PROXY, extra_args="", auto_host=True, create_desktop_lnk=False):
    raw_path = str(path or "").strip().strip('"')
    if not raw_path:
        raise ValueError("请输入软件的 .exe 或 .lnk 快捷方式路径")
    p = Path(raw_path)
    if not b.MAC_APP and not p.is_file():
        raise ValueError("找不到指定的文件，请检查路径是否正确")
    shortcut = ""
    args = ""
    workdir = ""
    icon = ""
    if b.MAC_APP:
        exe = str(mac_executable(p))
        workdir = str(Path(exe).parent)
        display = str(name or p.stem).strip()[:60]
    elif p.suffix.lower() == ".lnk":
        info = read_shortcut(p)
        exe = str((info or {}).get("target") or "").strip()
        if not exe or not Path(exe).is_file():
            raise ValueError("该快捷方式指向的程序无效或不是可执行文件")
        if Path(exe).name.lower() == "wscript.exe":
            raise ValueError("该快捷方式似乎已被托管或指向脚本，请选择原始程序")
        shortcut = str(p)
        args = str(info.get("args") or "")
        workdir = str(info.get("workdir") or str(Path(exe).parent))
        icon = str(info.get("icon") or "")
        display = str(name or p.stem).strip()[:60]
    elif p.suffix.lower() == ".exe":
        exe = str(p.resolve())
        workdir = str(p.resolve().parent)
        display = str(name or p.stem).strip()[:60]
        if create_desktop_lnk and WINDOWS:
            desk = _desktop_dir()
            if desk.is_dir():
                shortcut = str(desk / f"{display} (HarborWing代理).lnk")
    else:
        raise ValueError("仅支持 .exe 可执行程序或 .lnk 快捷方式")

    if not display:
        display = Path(exe).stem
    state = load_state()
    if len(state["apps"]) >= 40:
        raise ValueError("最多托管 40 个应用")
    for existing in state["apps"]:
        if shortcut and str(existing.get("shortcut") or "").lower() == shortcut.lower():
            raise ValueError("该快捷方式已在托管列表中")
        if not shortcut and not existing.get("shortcut") and str(existing.get("exe") or "").lower() == exe.lower():
            raise ValueError("该程序已在托管列表中")

    app = {
        "id": _make_id(display, exe, shortcut),
        "name": display,
        "exe": exe,
        "exeName": Path(exe).name,
        "args": args,
        "workdir": workdir,
        "icon": icon,
        "shortcut": shortcut,
        "createdShortcut": bool(create_desktop_lnk and p.suffix.lower() == ".exe" and shortcut),
        "chromium": is_chromium_exe(exe) if chromium is None else bool(chromium),
        "injectEnv": bool(inject_env),
        "noProxy": str(no_proxy or DEFAULT_NO_PROXY).strip() or DEFAULT_NO_PROXY,
        "extraArgs": str(extra_args or "").strip()[:200],
        "hosted": False,
        "backup": None,
    }
    if b.MAC_APP:
        app["bundle"] = str(p.resolve())
    state["apps"].append(app)
    save_state(state)
    if auto_host and app["shortcut"]:
        toggle_host(app["id"], True)
        state = load_state()
        app = next(a for a in state["apps"] if a["id"] == app["id"])
    return app


def toggle_host(app_id, enable):
    state = load_state()
    app = next((a for a in state["apps"] if a["id"] == app_id), None)
    if not app:
        raise ValueError("未找到对应的托管应用")
    lnk = str(app.get("shortcut") or "").strip()
    if enable:
        if not lnk:
            raise ValueError("该应用没有关联快捷方式，可直接点击「代理启动」或在添加时勾选生成桌面图标")
        lnk_path = Path(lnk)
        if not app.get("createdShortcut") and not lnk_path.is_file():
            raise ValueError("原快捷方式文件已不存在，无法托管")
        if not app.get("backup") and lnk_path.is_file():
            orig = read_shortcut(lnk_path)
            if orig and Path(str(orig.get("target") or "")).name.lower() != "wscript.exe":
                app["backup"] = orig
        vbs = _write_launcher_file(app)
        icon_loc = (app.get("backup") or {}).get("icon") or app.get("icon") or f"{app['exe']},0"
        if icon_loc.startswith(","):
            icon_loc = f"{app['exe']}{icon_loc}"
        write_shortcut(
            lnk_path,
            target=_wscript_exe(),
            args=f'//B //NoLogo "{vbs}"',
            workdir=app.get("workdir") or str(Path(app["exe"]).parent),
            icon=icon_loc,
        )
        app["hosted"] = True
    else:
        vbs = LAUNCHERS_DIR / f"{app['id']}.vbs"
        if lnk and Path(lnk).is_file():
            if app.get("createdShortcut"):
                try:
                    Path(lnk).unlink(missing_ok=True)
                except OSError:
                    pass
            elif app.get("backup"):
                bk = app["backup"]
                write_shortcut(
                    lnk,
                    target=bk.get("target") or app["exe"],
                    args=bk.get("args") or "",
                    workdir=bk.get("workdir") or app.get("workdir") or "",
                    icon=bk.get("icon") or f"{app['exe']},0",
                )
        try:
            vbs.unlink(missing_ok=True)
        except OSError:
            pass
        app["hosted"] = False
    save_state(state)
    return app


def update_app(app_id, chromium=None, inject_env=None, no_proxy=None, extra_args=None):
    state = load_state()
    app = next((a for a in state["apps"] if a["id"] == app_id), None)
    if not app:
        raise ValueError("未找到对应的托管应用")
    if chromium is not None:
        app["chromium"] = bool(chromium)
    if inject_env is not None:
        app["injectEnv"] = bool(inject_env)
    if no_proxy is not None:
        app["noProxy"] = str(no_proxy).strip() or DEFAULT_NO_PROXY
    if extra_args is not None:
        app["extraArgs"] = str(extra_args).strip()[:200]
    if app.get("hosted"):
        _write_launcher_file(app)
    save_state(state)
    return app


def remove_app(app_id):
    state = load_state()
    app = next((a for a in state["apps"] if a["id"] == app_id), None)
    if not app:
        raise ValueError("未找到对应的托管应用")
    if app.get("hosted"):
        toggle_host(app_id, False)
        state = load_state()
    state["apps"] = [a for a in state["apps"] if a["id"] != app_id]
    save_state(state)


def launch_now(app_id, port=None):
    """Launch a hosted app immediately with proxy env vars & optional Chromium flags."""
    state = load_state()
    app = next((a for a in state["apps"] if a["id"] == app_id), None)
    if not app:
        raise ValueError("未找到对应的托管应用")
    exe = Path(app["exe"])
    if b.MAC_APP and mac_executable(Path(app.get("bundle", ""))) != exe:
        raise ValueError("应用路径已更改，请重新添加")
    if not exe.is_file():
        raise ValueError("目标程序文件不存在，请检查是否已卸载或移动")
    active_port = int(port) if port else get_runtime_port(0)
    env = os.environ.copy()
    if active_port and app.get("injectEnv", True):
        http_url = f"http://127.0.0.1:{active_port}"
        socks_url = f"socks5h://127.0.0.1:{active_port}"
        no_proxy = app.get("noProxy") or DEFAULT_NO_PROXY
        env.update({
            "HTTP_PROXY": http_url,
            "HTTPS_PROXY": http_url,
            "http_proxy": http_url,
            "https_proxy": http_url,
            "ALL_PROXY": socks_url,
            "all_proxy": socks_url,
            "NO_PROXY": no_proxy,
            "no_proxy": no_proxy,
        })
    cmd = [str(exe)]
    if app.get("args"):
        cmd.extend(shlex.split(app["args"], posix=not WINDOWS))
    if active_port and app.get("chromium"):
        cmd.extend([
            f"--proxy-server=http://127.0.0.1:{active_port}",
            "--proxy-bypass-list=<-loopback>;localhost;127.0.0.1",
        ])
    if app.get("extraArgs"):
        cmd.extend(shlex.split(app["extraArgs"], posix=not WINDOWS))
    workdir = app.get("workdir")
    cwd = workdir if workdir and Path(workdir).is_dir() else str(exe.parent)
    if b.MAC_APP:
        # Keep PyInstaller and HarborWing runtime state out of child apps.
        env = {k:v for k,v in env.items() if not k.startswith(("_PYI_", "HARBORWING_", "DYLD_"))}
    flags = subprocess.DETACHED_PROCESS if WINDOWS else 0
    subprocess.Popen(cmd, env=env, cwd=cwd, close_fds=True, creationflags=flags)
    return app["name"]


# ==================== User Environment Variables (HKCU\Environment) ====================
def _broadcast_env_change():
    if not WINDOWS:
        return
    try:
        # HWND_BROADCAST=0xFFFF, WM_SETTINGCHANGE=0x001A, SMTO_ABORTIFHUNG=0x0002
        ct.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 1500, None)
    except Exception:
        pass


def set_user_env(enable, port, no_proxy=None, auto_clear=None):
    if not WINDOWS:
        raise RuntimeError("用户级环境变量同步仅支持 Windows 系统")
    state = load_state()
    ecfg = state["env"]
    if no_proxy is not None:
        ecfg["noProxy"] = str(no_proxy).strip() or DEFAULT_NO_PROXY
    if auto_clear is not None:
        ecfg["autoClear"] = bool(auto_clear)
    p = int(port or 7890)
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ENV_KEY, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
        if enable:
            if ecfg.get("backup") is None:
                ecfg["backup"] = {name: b.read(k, name) for name in ENV_VARS}
            vals = {
                "HTTP_PROXY": [f"http://127.0.0.1:{p}", winreg.REG_SZ],
                "HTTPS_PROXY": [f"http://127.0.0.1:{p}", winreg.REG_SZ],
                "ALL_PROXY": [f"socks5h://127.0.0.1:{p}", winreg.REG_SZ],
                "NO_PROXY": [ecfg["noProxy"], winreg.REG_SZ],
            }
            for name, val in vals.items():
                b.write(k, name, val)
            ecfg["enabled"] = True
        else:
            bk = ecfg.get("backup")
            if isinstance(bk, dict):
                for name in ENV_VARS:
                    b.write(k, name, bk.get(name))
            else:
                for name in ENV_VARS:
                    b.write(k, name, None)
            ecfg["backup"] = None
            ecfg["enabled"] = False
    _broadcast_env_change()
    save_state(state)
    return ecfg


# ==================== Dev & AI Tool Proxy Sync ====================
def _ide_configs():
    appdata = Path(os.environ.get("APPDATA", "")) if WINDOWS else Path.home() / ".config"
    if b.MAC_APP:
        appdata = Path.home() / "Library/Application Support"
    return {
        "ide_antigravity": ("Antigravity IDE", appdata / "Antigravity" / "User" / "settings.json"),
        "ide_vscode": ("VS Code", appdata / "Code" / "User" / "settings.json"),
        "ide_cursor": ("Cursor", appdata / "Cursor" / "User" / "settings.json"),
    }


def _npmrc_path():
    return Path.home() / ".npmrc"


def _git_get(key):
    try:
        r = subprocess.run(
            ["git", "config", "--global", "--get", key],
            capture_output=True, text=True, timeout=5,
            creationflags=subprocess.CREATE_NO_WINDOW if WINDOWS else 0,
        )
        return r.stdout.strip() if r.returncode == 0 else None
    except OSError:
        return None


def _git_set(key, value):
    cmd = ["git", "config", "--global", key, value] if value else ["git", "config", "--global", "--unset-all", key]
    r = subprocess.run(
        cmd, capture_output=True, text=True, timeout=5,
        creationflags=subprocess.CREATE_NO_WINDOW if WINDOWS else 0,
    )
    if value and r.returncode != 0:
        raise RuntimeError("写入 Git 全局代理失败，请确认本机已安装 Git")


def _sync_npm(enable, port, prev_backup):
    path = _npmrc_path()
    lines = path.read_text(encoding="utf8").splitlines() if path.is_file() else []
    cur = {}
    kept = []
    for ln in lines:
        s = ln.strip()
        if s.startswith("proxy=") or s.startswith("https-proxy="):
            k, v = s.split("=", 1)
            cur[k.strip()] = v.strip()
        else:
            kept.append(ln)
    if enable:
        backup = prev_backup if prev_backup is not None else cur
        proxy_url = f"http://127.0.0.1:{int(port)}"
        out = kept + [f"proxy={proxy_url}", f"https-proxy={proxy_url}"]
        path.write_text("\n".join(out).strip() + "\n", encoding="utf8")
        return True, backup
    bk = prev_backup or {}
    out = list(kept)
    for k in ("proxy", "https-proxy"):
        if bk.get(k):
            out.append(f"{k}={bk[k]}")
    if out:
        path.write_text("\n".join(out).strip() + "\n", encoding="utf8")
    elif path.is_file():
        path.unlink(missing_ok=True)
    return False, None


def _sync_ide_json(settings_path, enable, port, prev_backup):
    if not settings_path.parent.is_dir():
        raise ValueError(f"未检测到该软件的用户配置目录（{settings_path.parent.name}）")
    data = {}
    if settings_path.is_file():
        raw = settings_path.read_text(encoding="utf8").strip()
        if raw:
            try:
                data = json.loads(raw)
                if not isinstance(data, dict):
                    raise ValueError("配置不是有效的 JSON 对象")
            except ValueError:
                raise ValueError("该软件的 settings.json 含注释或非标准 JSON，为防破坏原配置已跳过，建议使用上方的「原图标托管」") from None
    if enable:
        backup = prev_backup if prev_backup is not None else {
            "http.proxy": data.get("http.proxy"),
            "http.proxySupport": data.get("http.proxySupport"),
        }
        data["http.proxy"] = f"http://127.0.0.1:{int(port)}"
        data["http.proxySupport"] = "override"
        tmp = settings_path.with_suffix(".hw.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=4) + "\n", encoding="utf8")
        tmp.replace(settings_path)
        return True, backup
    bk = prev_backup or {}
    for k in ("http.proxy", "http.proxySupport"):
        if bk.get(k) is None:
            data.pop(k, None)
        else:
            data[k] = bk[k]
    tmp = settings_path.with_suffix(".hw.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=4) + "\n", encoding="utf8")
    tmp.replace(settings_path)
    return False, None


def tool_sync(tool_id, enable, port):
    state = load_state()
    tools = state["tools"]
    entry = tools.get(tool_id) or {"enabled": False, "backup": None}
    p = int(port or 7890)
    if tool_id == "git":
        if enable:
            if entry.get("backup") is None:
                entry["backup"] = {"http.proxy": _git_get("http.proxy"), "https.proxy": _git_get("https.proxy")}
            url = f"http://127.0.0.1:{p}"
            _git_set("http.proxy", url)
            _git_set("https.proxy", url)
            entry["enabled"] = True
        else:
            bk = entry.get("backup") or {}
            _git_set("http.proxy", bk.get("http.proxy"))
            _git_set("https.proxy", bk.get("https.proxy"))
            entry["enabled"] = False
            entry["backup"] = None
    elif tool_id == "npm":
        en, bk = _sync_npm(enable, p, entry.get("backup"))
        entry["enabled"], entry["backup"] = en, bk
    elif tool_id in _ide_configs():
        _, cfg_path = _ide_configs()[tool_id]
        en, bk = _sync_ide_json(cfg_path, enable, p, entry.get("backup"))
        entry["enabled"], entry["backup"] = en, bk
    else:
        raise ValueError("未知的开发工具类型")
    tools[tool_id] = entry
    save_state(state)
    return entry


def sync_active_port(port):
    """Keep runtime-port.txt and any already-enabled env/tools synced when port changes."""
    set_runtime_port(port)
    state = load_state()
    if WINDOWS and state["env"].get("enabled"):
        try:
            set_user_env(True, port)
        except Exception:
            pass
    for tid, info in list(state["tools"].items()):
        if isinstance(info, dict) and info.get("enabled"):
            try:
                tool_sync(tid, True, port)
            except Exception:
                pass


def on_service_stop():
    """Clear runtime port so hosted shortcuts launch apps cleanly without dead proxy,
    and optionally clear HKCU user environment proxy vars."""
    clear_runtime_port()
    state = load_state()
    if WINDOWS and state["env"].get("enabled") and state["env"].get("autoClear", True):
        try:
            set_user_env(False, 0)
        except Exception:
            pass


def public_state():
    """Return UI-safe summary (no raw backup payloads)."""
    state = load_state()
    tools_out = [
        {"id": "git", "name": "Git 全局代理", "desc": "同步 git config --global http/https.proxy", "installed": True,
         "enabled": bool((state["tools"].get("git") or {}).get("enabled"))},
        {"id": "npm", "name": "npm / Node 包管理", "desc": "同步用户目录 .npmrc 代理配置", "installed": True,
         "enabled": bool((state["tools"].get("npm") or {}).get("enabled"))},
    ]
    for tid, (label, path) in _ide_configs().items():
        installed = path.parent.is_dir()
        tools_out.append({
            "id": tid,
            "name": f"{label} 原生设置",
            "desc": "同步 settings.json 的 http.proxy（自动备份）",
            "installed": installed,
            "enabled": bool((state["tools"].get(tid) or {}).get("enabled")),
        })
    apps_out = [
        {
            "id": a["id"],
            "name": a["name"],
            "exeName": a.get("exeName") or Path(a["exe"]).name,
            "hasShortcut": bool(a.get("shortcut")),
            "hosted": bool(a.get("hosted")),
            "chromium": bool(a.get("chromium")),
            "injectEnv": bool(a.get("injectEnv", True)),
            "noProxy": a.get("noProxy") or DEFAULT_NO_PROXY,
            "extraArgs": a.get("extraArgs") or "",
        }
        for a in state["apps"]
    ]
    return {
        "apps": apps_out,
        "env": {
            "enabled": bool(state["env"].get("enabled")),
            "autoClear": bool(state["env"].get("autoClear", True)),
            "noProxy": state["env"].get("noProxy") or DEFAULT_NO_PROXY,
        },
        "tools": tools_out,
    }
