"""Regression tests for grouped kernel incidents, 7-tier severity, legacy compatibility, and active-page gating."""
import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import bridge as b
import clinic
import cores
import service


class TestClinicGroupedIncidents(unittest.IsolatedAsyncioTestCase):
    def test_preserves_kernel_grouped_fields_without_double_counting(self):
        raw = [
            {
                "ts": 1700000120,
                "firstTs": 1700000095,
                "count": 14,
                "host": "api.example.org",
                "port": 443,
                "rule": "MATCH",
                "exit": "N0",
                "stage": "tls_handshake",
                "reason": "reset",
                "recovered": False,
                "recoveredBy": None,
                "elapsedMs": 188,
            },
            {
                "ts": 1700000110,
                "firstTs": 1700000088,
                "count": 5,
                "host": "cdn.example.org",
                "port": 443,
                "rule": "MATCH",
                "exit": "DIRECT",
                "stage": "tls_handshake",
                "reason": "direct_reset",
                "recovered": True,
                "recoveredBy": "N1",
                "elapsedMs": 92,
            },
        ]
        rows = clinic.format_incidents(raw, {"N0": "JP-01", "N1": "SG-02"}, "zh", grouped=True)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["count"], 14)
        self.assertEqual(rows[0]["firstTs"], 1700000095)
        self.assertEqual(rows[0]["ts"], 1700000120)
        self.assertEqual(rows[0]["elapsedMs"], 188)
        self.assertEqual(rows[0]["exit"], "JP-01")
        self.assertEqual(rows[0]["errorCode"], "ERR_CONNECTION_RESET")
        self.assertEqual(rows[0]["severity"], "persistent")
        self.assertTrue(rows[0]["grouped"])
        self.assertIn("可能", rows[0]["explain"])

        self.assertEqual(rows[1]["count"], 5)
        self.assertEqual(rows[1]["recoveredBy"], "SG-02")
        self.assertEqual(rows[1]["severity"], "recovered")
        self.assertEqual(rows[1]["severityLevel"], "ok")

        # Repeated formatting of the same kernel snapshot must keep count identical (never accumulate)
        rows2 = clinic.format_incidents(raw, {"N0": "JP-01", "N1": "SG-02"}, "zh", grouped=True)
        self.assertEqual(rows2[0]["count"], 14)
        self.assertEqual(rows2[0]["id"], rows[0]["id"])

    def test_legacy_core_fallback_groups_within_30s_window_and_caps_48(self):
        # Legacy kernel returns ungrouped rows without count/firstTs
        legacy = [
            {"ts": 1020, "host": "repeat.example", "port": 443, "rule": "MATCH", "exit": "N0",
             "stage": "dial", "reason": "timeout", "recovered": False, "elapsedMs": 310},
            {"ts": 1005, "host": "repeat.example", "port": 443, "rule": "MATCH", "exit": "N0",
             "stage": "dial", "reason": "timeout", "recovered": False, "elapsedMs": 280},
            {"ts": 1000, "host": "repeat.example", "port": 443, "rule": "MATCH", "exit": "N0",
             "stage": "dial", "reason": "timeout", "recovered": False, "elapsedMs": 250},
            # Outside 30s window -> separate group
            {"ts": 950, "host": "repeat.example", "port": 443, "rule": "MATCH", "exit": "N0",
             "stage": "dial", "reason": "timeout", "recovered": False, "elapsedMs": 240},
        ]
        grouped = clinic.format_incidents(legacy, {"N0": "HK-01"}, "zh", grouped=True)
        self.assertEqual(len(grouped), 2)
        self.assertEqual(grouped[0]["count"], 3)
        self.assertEqual(grouped[0]["firstTs"], 1000)
        self.assertEqual(grouped[0]["ts"], 1020)
        self.assertEqual(grouped[0]["elapsedMs"], 310)
        self.assertEqual(grouped[1]["count"], 1)
        self.assertEqual(grouped[1]["firstTs"], 950)

        # Raw mode keeps all 4 ungrouped
        raw_out = clinic.format_incidents(legacy, {"N0": "HK-01"}, "zh", grouped=False)
        self.assertEqual(len(raw_out), 4)
        self.assertTrue(all(r["count"] == 1 for r in raw_out))

        # 60 distinct legacy items cap cleanly at 48 groups
        many = [
            {"ts": 2000 - i, "host": f"h{i}.example", "port": 443, "rule": "MATCH", "exit": "N0",
             "stage": "dial", "reason": "reset", "recovered": False, "elapsedMs": 100}
            for i in range(60)
        ]
        capped = clinic.format_incidents(many, {"N0": "HK-01"}, "zh", grouped=True)
        self.assertEqual(len(capped), 48)

    def test_seven_severity_classifications(self):
        rows = clinic.format_incidents([
            # 1. recovered
            {"ts": 100, "firstTs": 90, "count": 2, "host": "ok.example", "port": 443, "rule": "MATCH",
             "exit": "DIRECT", "stage": "tls_handshake", "reason": "direct_reset", "recovered": True, "recoveredBy": "N0", "elapsedMs": 50},
            # 2. intermittent (single event on a node that only failed this one host)
            {"ts": 101, "firstTs": 101, "count": 1, "host": "once.example", "port": 443, "rule": "MATCH",
             "exit": "N2", "stage": "tls_handshake", "reason": "reset", "recovered": False, "elapsedMs": 120},
            # 3. persistent (repeated on one host & one node)
            {"ts": 120, "firstTs": 100, "count": 6, "host": "flaky.example", "port": 443, "rule": "MATCH",
             "exit": "N3", "stage": "dial", "reason": "timeout", "recovered": False, "elapsedMs": 4000},
            # 4. multi_node (same host failed on N0 and N1)
            {"ts": 110, "firstTs": 100, "count": 3, "host": "shared.example", "port": 443, "rule": "MATCH",
             "exit": "N0", "stage": "tls_handshake", "reason": "reset", "recovered": False, "elapsedMs": 130},
            {"ts": 112, "firstTs": 102, "count": 2, "host": "shared.example", "port": 443, "rule": "MATCH",
             "exit": "N1", "stage": "tls_handshake", "reason": "reset", "recovered": False, "elapsedMs": 140},
            # 5. target_down (refused repeatedly)
            {"ts": 115, "firstTs": 105, "count": 4, "host": "down.example", "port": 443, "rule": "MATCH",
             "exit": "N4", "stage": "dial", "reason": "refused", "recovered": False, "elapsedMs": 80},
            # 6. node_fault (same node N5 failed across >=2 distinct hosts)
            {"ts": 116, "firstTs": 116, "count": 1, "host": "a.example", "port": 443, "rule": "MATCH",
             "exit": "N5", "stage": "dial", "reason": "timeout", "recovered": False, "elapsedMs": 3000},
            {"ts": 117, "firstTs": 117, "count": 1, "host": "b.example", "port": 443, "rule": "MATCH",
             "exit": "N5", "stage": "dial", "reason": "timeout", "recovered": False, "elapsedMs": 3000},
            # 7. dns
            {"ts": 118, "firstTs": 118, "count": 1, "host": "bad-dns.example", "port": 443, "rule": "MATCH",
             "exit": "N6", "stage": "dial", "reason": "resolution", "recovered": False, "elapsedMs": 45},
        ], {f"N{i}": f"Node-{i}" for i in range(7)}, "zh", grouped=True)

        by_host = {(r["host"], r["exitRaw"]): r for r in rows}
        self.assertEqual(by_host[("ok.example", "DIRECT")]["severity"], "recovered")
        self.assertEqual(by_host[("once.example", "N2")]["severity"], "intermittent")
        self.assertEqual(by_host[("flaky.example", "N3")]["severity"], "persistent")
        self.assertEqual(by_host[("shared.example", "N0")]["severity"], "multi_node")
        self.assertEqual(by_host[("shared.example", "N0")]["affectedExits"], ["Node-0", "Node-1"])
        self.assertEqual(by_host[("down.example", "N4")]["severity"], "target_down")
        self.assertEqual(by_host[("a.example", "N5")]["severity"], "node_fault")
        self.assertGreaterEqual(by_host[("a.example", "N5")]["affectedHostsCount"], 2)
        self.assertEqual(by_host[("bad-dns.example", "N6")]["severity"], "dns")

    async def test_rust_core_incidents_grouped_and_legacy_fallback(self):
        rc = object.__new__(cores.RustCore)
        calls = []

        async def fake_request(op, **kw):
            calls.append((op, kw))
            if kw.get("grouped"):
                raise RuntimeError("legacy core unsupported")
            return {"incidents": [{"ts": 10, "host": "a.example", "port": 443, "reason": "reset"}]}

        rc.request = fake_request
        res = await rc.incidents(grouped=True)
        self.assertEqual(calls, [("incidents", {"grouped": True}), ("incidents", {})])
        self.assertEqual(len(res["incidents"]), 1)

    async def test_service_incidents_readonly_and_clinic_lease_gating(self):
        temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        events = []
        rc = object.__new__(cores.RustCore)
        rc.proc = None
        rc.job = None
        inc_calls = []

        async def fake_incidents(grouped=False):
            inc_calls.append(grouped)
            if grouped:
                return {"incidents": [
                    {"ts": 200, "firstTs": 180, "count": 4, "host": "x.example", "port": 443,
                     "rule": "MATCH", "exit": "N0", "stage": "tls_handshake", "reason": "reset",
                     "recovered": False, "elapsedMs": 120}
                ]}
            return {"incidents": [
                {"ts": 200, "host": "x.example", "port": 443, "rule": "MATCH", "exit": "N0",
                 "stage": "tls_handshake", "reason": "reset", "recovered": False, "elapsedMs": 120}
            ]}

        rc.incidents = fake_incidents

        with mock.patch.object(b, "HOME", temp), \
             mock.patch.object(b, "BACKUP", temp / "recovery.json"), \
             mock.patch.object(b, "load", lambda: {}), \
             mock.patch.object(b, "save", lambda data: None), \
             mock.patch.object(b, "autostart_get", lambda: False):
            s = service.Service(events.append)
            try:
                s.core = rc
                s.names = {"N0": "JP-01"}

                # Grouped fetch via execute() must not toggle busy/state
                await s.execute({"cmd": "incidents", "grouped": True})
                evt_g = [e for e in events if e.get("event") == "incidents"][-1]
                self.assertTrue(evt_g["grouped"])
                self.assertTrue(evt_g["kernelGrouped"])
                self.assertEqual(evt_g["capacity"], 48)
                self.assertEqual(evt_g["rows"][0]["count"], 4)
                self.assertEqual(evt_g["rows"][0]["firstTs"], 180)

                # Raw fetch on demand
                await s.execute({"cmd": "incidents", "grouped": False})
                evt_r = [e for e in events if e.get("event") == "incidents"][-1]
                self.assertFalse(evt_r["grouped"])
                self.assertEqual(evt_r["rows"][0]["count"], 1)
                self.assertEqual(inc_calls, [True, False])

                # Clinic view lease lifecycle
                await s.execute({"cmd": "clinicActive", "view": "v1", "active": True})
                self.assertIn("v1", s.clinic_views)
                await s.execute({"cmd": "clinicIdle", "view": "v1"})
                self.assertNotIn("v1", s.clinic_views)
            finally:
                await s.shutdown()


if __name__ == "__main__":
    unittest.main()
