"""macOS desktop configuration and ownership of the primary service's web proxies."""
from contextlib import contextmanager
import json
import os
import secrets

import Security as security
import SystemConfiguration as sc
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import bridge

HEADER = b"HarborWing-mac-v1\0"


def profile_key(create):
    query = {
        security.kSecClass: security.kSecClassGenericPassword,
        security.kSecAttrService: "dev.harborwing.desktop",
        security.kSecAttrAccount: "profile-v1",
    }
    status, result = security.SecItemCopyMatching(
        {**query, security.kSecReturnData: True}, None)
    if status == security.errSecSuccess:
        return bytes(result)
    if status == security.errSecItemNotFound and create:
        key = AESGCM.generate_key(bit_length=256)
        status, _ = security.SecItemAdd({**query, security.kSecValueData: key}, None)
        if status == security.errSecSuccess:
            return key
        if status == security.errSecDuplicateItem:
            return profile_key(False)
    raise RuntimeError(f"无法访问 HarborWing 钥匙串密钥（{status}）")


def protect(data, encrypt):
    if not encrypt and not data.startswith(HEADER):
        raise ValueError("无法识别 macOS 配置文件")
    cipher = AESGCM(profile_key(encrypt))
    if encrypt:
        nonce = secrets.token_bytes(12)
        return HEADER + nonce + cipher.encrypt(nonce, data, HEADER)
    payload = data[len(HEADER):]
    return cipher.decrypt(payload[:12], payload[12:], HEADER)


def read_system():
    prefs = sc.SCDynamicStoreCopyProxies(None)
    if prefs is None:
        raise OSError("无法读取 macOS 代理设置")
    servers = []
    for kind in ("HTTP", "HTTPS", "SOCKS"):
        if prefs.get(kind + "Enable"):
            host = prefs.get(kind + "Proxy", "")
            port = prefs.get(kind + "Port")
            if not host or not port:
                raise OSError("系统代理地址不完整")
            if ":" in host and not host.startswith("["):
                host = "[" + host + "]"
            servers.append(f"{kind.lower()}={host}:{port}")
    bypass = list(prefs.get("ExceptionsList", []))
    if prefs.get("ExcludeSimpleHostnames"):
        bypass.append("<local>")
    return (";".join(servers), ";".join(bypass), bool(prefs.get("ProxyAutoConfigEnable")),
            bool(prefs.get("ProxyAutoDiscoveryEnable")))


def primary_service():
    store = sc.SCDynamicStoreCreate(None, "HarborWing", None, None)
    for family in ("IPv4", "IPv6"):
        state = sc.SCDynamicStoreCopyValue(store, "State:/Network/Global/" + family)
        if state and state.get("PrimaryService"):
            return str(state["PrimaryService"])
    raise RuntimeError("未找到活动网络服务")


@contextmanager
def proxy_settings(service_id):
    status, auth = security.AuthorizationCreate(None, None, 0, None)
    if status:
        raise RuntimeError("无法请求网络设置权限")
    try:
        prefs = sc.SCPreferencesCreateWithAuthorization(None, "HarborWing", None, auth)
        if not prefs or not sc.SCPreferencesLock(prefs, False):
            raise RuntimeError("无法锁定网络设置，请确认授权后重试")
        try:
            service = sc.SCNetworkServiceCopy(prefs, service_id)
            proto = service and sc.SCNetworkServiceCopyProtocol(service, sc.kSCNetworkProtocolTypeProxies)
            if not proto or not sc.SCNetworkProtocolGetEnabled(proto):
                raise RuntimeError("此网络服务的代理设置不可用")
            config = dict(sc.SCNetworkProtocolGetConfiguration(proto) or {})

            def commit():
                if not (sc.SCNetworkProtocolSetConfiguration(proto, config)
                        and sc.SCPreferencesCommitChanges(prefs)
                        and sc.SCPreferencesApplyChanges(prefs)):
                    raise RuntimeError("无法应用系统代理，请检查网络设置权限")

            yield config, commit
        finally:
            sc.SCPreferencesUnlock(prefs)
    finally:
        security.AuthorizationFree(auth, 0)


def system_on(port, backup):
    service_id = primary_service()
    with proxy_settings(service_id) as (config, commit):
        if backup.exists():
            raise RuntimeError("请先恢复上次的系统代理")
        enabled = ("HTTPEnable", "HTTPSEnable", "SOCKSEnable",
                   "ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable")
        servers, _, pac, auto = read_system()
        if servers or pac or auto or any(config.get(key) for key in enabled):
            raise bridge.ProxyOccupied()
        if primary_service() != service_id:
            raise RuntimeError("网络已变更，请重试")
        new = {}
        for kind in ("HTTP", "HTTPS"):
            new.update({kind + "Enable": 1, kind + "Proxy": "127.0.0.1", kind + "Port": port})
        old = {key: config[key] for key in new if key in config}
        temp = backup.with_suffix(".tmp")
        try:
            with temp.open("w", encoding="utf8") as stream:
                json.dump(dict(service=service_id, old=old, new=new), stream)
                stream.flush()
                os.fsync(stream.fileno())
            temp.replace(backup)
        finally:
            temp.unlink(missing_ok=True)
        config.update(new)
        commit()


def restore(backup):
    if not backup.exists():
        return
    record = json.loads(backup.read_text("utf8"))
    with proxy_settings(record["service"]) as (config, commit):
        old, new = record["old"], record["new"]
        # HTTP and HTTPS can be independently replaced by another client.
        conflict = False
        for kind in ("HTTP", "HTTPS"):
            keys = [kind + suffix for suffix in ("Enable", "Proxy", "Port")]
            current = {key: config[key] for key in keys if key in config}
            previous = {key: old[key] for key in keys if key in old}
            if current == previous:
                continue
            if current != {key: new[key] for key in keys}:
                conflict = True
                continue
            for key in keys:
                config.pop(key, None)
            config.update(previous)
        commit()
        if conflict:
            backup.replace(backup.with_name("proxy-conflict.json"))
            raise RuntimeError("已保留其他应用修改的代理，请检查系统网络设置")
        backup.unlink()
