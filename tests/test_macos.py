"""Exercise proxy transactions in memory, without changing the Mac's network."""
from contextlib import nullcontext
from pathlib import Path
import secrets
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import bridge

if sys.platform == "darwin":
    try:
        import mac_platform as mac
    except ImportError:
        mac = None


@unittest.skipUnless(sys.platform == "darwin" and mac, "requires macOS desktop dependencies")
class MacDesktop(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.backup = Path(folder) / "proxy-backup.json"
        self.config = {"HTTPEnable": 0, "HTTPProxy": "old", "ExceptionsList": ["localhost"]}
        self.commit = Mock()
        self.primary = self.enterContext(patch.object(mac, "primary_service", return_value="wifi"))
        self.settings = self.enterContext(patch.object(mac, "proxy_settings",
            side_effect=lambda _: nullcontext((self.config, self.commit))))
        self.snapshot = self.enterContext(patch.object(mac.sc, "SCDynamicStoreCopyProxies", return_value={}))

    def test_restore_original_service_and_absent_fields(self):
        original = self.config.copy()
        mac.system_on(8111, self.backup)
        self.assertEqual(self.config["HTTPSPort"], 8111)
        self.primary.return_value = "ethernet"
        mac.restore(self.backup)
        self.settings.assert_called_with("wifi")
        self.assertEqual(self.config, original)
        self.assertFalse(self.backup.exists())

    def test_existing_proxy_or_pac(self):
        for key in ("ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable", "SOCKSEnable", "HTTPEnable"):
            self.config[key] = 1
            with self.assertRaises(bridge.ProxyOccupied):
                mac.system_on(8111, self.backup)
            self.config[key] = 0
        self.commit.assert_not_called()
        self.assertFalse(self.backup.exists())

    def test_other_client_replaces_https(self):
        mac.system_on(8111, self.backup)
        self.config.update(HTTPSPort=9999, ExceptionsList=["other"])
        with self.assertRaisesRegex(RuntimeError, "已保留"):
            mac.restore(self.backup)
        self.assertEqual(self.config["HTTPEnable"], 0)
        self.assertEqual(self.config["HTTPSPort"], 9999)
        self.assertEqual(self.config["ExceptionsList"], ["other"])
        self.assertTrue(self.backup.with_name("proxy-conflict.json").is_file())

    def test_failed_apply_can_be_retried(self):
        self.commit.side_effect = [RuntimeError(), RuntimeError(), None]
        with self.assertRaises(RuntimeError):
            mac.system_on(8111, self.backup)
        with self.assertRaises(RuntimeError):
            mac.restore(self.backup)
        self.assertTrue(self.backup.exists())
        mac.restore(self.backup)
        self.assertFalse(self.backup.exists())

    def test_proxy_exceptions_update_and_rollback(self):
        original = self.config.copy()
        mac.system_on(8111, self.backup, ["<local>", "*.test"])
        self.assertEqual(self.config["ExceptionsList"], ["*.test"])
        self.assertEqual(self.config["ExcludeSimpleHostnames"], 1)
        mac.update_bypass(self.backup, ["*.example"])
        self.assertEqual(self.config["ExcludeSimpleHostnames"], 0)
        self.assertEqual(self.config["ExceptionsList"], ["*.example"])
        mac.restore(self.backup)
        self.assertEqual(self.config, original)

    def test_exception_conflict_preserves_external_change(self):
        mac.system_on(8111, self.backup, [])
        self.config["ExceptionsList"] = ["outside.test"]
        with self.assertRaises(RuntimeError):
            mac.update_bypass(self.backup, ["ours.test"])
        with self.assertRaises(RuntimeError):
            mac.restore(self.backup)
        self.assertEqual(self.config["ExceptionsList"], ["outside.test"])
        self.assertNotIn("HTTPPort", self.config)

    def test_login_item_only_changes_on_request(self):
        import ServiceManagement as sm
        with patch.object(sm, "SMAppService") as api:
            item = api.mainAppService.return_value
            item.status.side_effect = [sm.SMAppServiceStatusNotRegistered, sm.SMAppServiceStatusEnabled,
                                       sm.SMAppServiceStatusEnabled, sm.SMAppServiceStatusNotRegistered]
            item.registerAndReturnError_.return_value = (True, None)
            item.unregisterAndReturnError_.return_value = (True, None)
            self.assertTrue(mac.set_login(True))
            self.assertFalse(mac.set_login(False))
            item.registerAndReturnError_.assert_called_once()
            item.unregisterAndReturnError_.assert_called_once()

    def test_bundle_launcher_confined_to_macos_executable(self):
        import apphost
        import plistlib
        root = self.backup.parent
        bundle = root / "Example.app"
        exe = bundle / "Contents/MacOS/Example"
        exe.parent.mkdir(parents=True)
        exe.touch(mode=0o700)
        info = bundle / "Contents/Info.plist"
        info.write_bytes(plistlib.dumps({"CFBundleExecutable": "Example"}))
        with patch.multiple(bridge, MAC_APP=True, HOME=root), patch.object(apphost, "STATE_FILE", root/"apps.json"), \
             patch.object(apphost.subprocess, "Popen") as launch:
            app = apphost.add_app("", str(bundle))
            apphost.launch_now(app["id"], 8123)
            self.assertEqual(launch.call_args.args[0], [str(exe.resolve())])
            self.assertEqual(launch.call_args.kwargs["env"]["HTTP_PROXY"], "http://127.0.0.1:8123")
            self.assertNotIn("HARBORWING_CORE", launch.call_args.kwargs["env"])
            info.write_bytes(plistlib.dumps({"CFBundleExecutable": "/bin/sh"}))
            with self.assertRaises(ValueError):
                apphost.launch_now(app["id"], 8123)
            launch.assert_called_once()

    def test_follow(self):
        self.snapshot.return_value = dict(HTTPEnable=1, HTTPProxy="localhost", HTTPPort=8888,
            ExceptionsList=["*.example.org"], ExcludeSimpleHostnames=1)
        self.assertEqual(mac.read_system(), ("http=localhost:8888", "*.example.org;<local>", False, False))

    def test_encrypted_profile(self):
        from cryptography.exceptions import InvalidTag
        with patch.object(mac, "profile_key", return_value=secrets.token_bytes(32)):
            sealed = mac.protect(b"example password", True)
            self.assertNotIn(b"example password", sealed)
            self.assertEqual(mac.protect(sealed, False), b"example password")
            with self.assertRaises(InvalidTag):
                mac.protect(sealed[:-1] + bytes([sealed[-1] ^ 1]), False)


@unittest.skipUnless(sys.platform == "darwin" and mac, "requires macOS desktop dependencies")
class MacTunnel(unittest.IsolatedAsyncioTestCase):
    async def test_descriptor_handoff_and_packet_roundtrip(self):
        import asyncio
        import socket
        import cores
        import mac_tun

        if not cores.rust_binary():
            self.skipTest("build the Rust core first")
        core = cores.RustCore()
        self.addAsyncCleanup(core.stop)
        device, client = socket.socketpair(type=socket.SOCK_DGRAM)
        self.addCleanup(device.close)
        self.addCleanup(client.close)
        client.setblocking(False)
        original = asyncio.create_subprocess_exec
        loop = asyncio.get_running_loop()

        async def launch(command, *args, **kwargs):
            if command != "/usr/bin/osascript":
                return await original(command, *args, **kwargs)
            peer = socket.socket(socket.AF_UNIX)
            peer.connect(args[-2])
            socket.send_fds(peer, [b"utun123"], [device.fileno()])
            peer.setblocking(False)

            async def wait():
                with peer:
                    self.assertEqual(await loop.sock_recv(peer, 1), b"R")
                return 0

            return Mock(wait=wait, returncode=0)

        network = (socket.if_nametoindex("lo0"), ("192.0.2.53",))
        routes = self.enterContext(patch.object(mac_tun, "check_routes"))
        self.enterContext(patch.object(mac_tun, "reachable_families", return_value=(socket.AF_INET,)))
        with patch.object(bridge, "MAC_APP", True), patch.object(mac_tun, "helper_path", return_value="dummy"), \
             patch.object(mac_tun, "network", return_value=network), patch.object(mac_tun, "peer_is_root", return_value=True), \
             patch.object(asyncio, "create_subprocess_exec", launch):
            cfg = bridge.config([], 0, bridge.freeport(), "DIRECT", "", tun=True)
            await core.start(cfg)
            routes.assert_called_with("utun123")
            self.assertEqual(cfg["dns"]["enhanced-mode"], "redir-host")
            metrics = (await core.metrics())["tun"]
            self.assertEqual(metrics, {"enabled": True, "device": "utun123", "outboundIf": network[0]})
            packet = bytes.fromhex("00000002 4500001c 00000000 40010000 ac130001 c0000201 08000000 12340001")
            await loop.sock_sendall(client, packet)
            response = await asyncio.wait_for(loop.sock_recv(client, 100), 2)
            self.assertEqual(response[:4], packet[:4])
            self.assertEqual(response[16:24], packet[20:24] + packet[16:20])
            self.assertEqual(response[24], 0)
            await core.stop()
            self.assertIsNone(core.proc)

    async def test_reject_unprivileged_sender(self):
        import mac_tun
        import socket
        with socket.socket(socket.AF_UNIX) as peer:
            with self.assertRaisesRegex(RuntimeError, "验证"):
                mac_tun.receive_device(peer)


    def test_split_route_conflict_before_and_after_activation(self):
        import mac_tun
        with patch.object(mac_tun.subprocess, "run", return_value=Mock(stdout="  interface: utun4\n")):
            with self.assertRaisesRegex(RuntimeError, "utun4"):
                mac_tun.check_routes()
            with self.assertRaisesRegex(RuntimeError, "未完整生效"):
                mac_tun.check_routes("utun5")
            mac_tun.check_routes("utun4")
