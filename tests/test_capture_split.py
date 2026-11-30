"""
The privilege split (audit #6): packets are parsed by an unprivileged capture
service, and the root helper only relays its events after checking each one
against a fixed schema.

Pinned here: what the helper accepts from the capture socket, who may connect
to it, that the capture process ships its events there and nowhere else, and
the unit files that make the split real (which process holds which privilege).
"""
import asyncio
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("MAZE_GUARD_LOG_FILE", "")

import maze.helper as H                                          # noqa: E402

GOOD = {
    "arp": {"event": "arp", "op": 2, "src": "10.0.0.9", "mac": "AA:BB:CC:00:00:01",
            "dst": "10.0.0.5", "own": True},
    "tcp": {"event": "tcp", "src": "10.0.0.9", "dst": "10.0.0.5", "sport": 4444,
            "dport": 22, "flags": "S", "ttl": 64, "win": 1024,
            "smac": "aa:bb:cc:00:00:01"},
    "tcp6": {"event": "tcp", "src": "fe80::9", "dst": "fe80::5", "sport": 1,
             "dport": 22, "flags": "FPU", "ttl": 64, "win": 0, "v6": True},
    "icmp": {"event": "icmp", "src": "10.0.0.9", "dst": "10.0.0.5", "type": 13,
             "ttl": 64},
    "dhcp": {"event": "dhcp", "src": "10.0.0.1", "mtype": 2, "server": "10.0.0.1",
             "mac": "aa:bb:cc:00:00:02"},
    "dns": {"event": "dns", "src": "10.0.0.5", "dst": "1.1.1.1", "sport": 5555,
            "dport": 53, "outbound": True},
    "ra": {"event": "ra", "src": "fe80::1", "dst": "ff02::1", "lifetime": 1800,
           "prf": 1},
    "throttled": {"event": "throttled", "dropped": 12, "class": "bulk"},
    "error": {"event": "error", "msg": "capture on wlan0: no such device"},
}


class SchemaTests(unittest.TestCase):
    def test_every_event_the_capture_produces_is_accepted(self):
        for name, ev in GOOD.items():
            out = H._valid_capture_event(dict(ev))
            self.assertIsNotNone(out, name)
            self.assertEqual(out["event"], ev["event"], name)

    def test_events_are_rebuilt_not_passed_through(self):
        ev = dict(GOOD["tcp"], payload="<script>", extra={"deep": [1, 2]})
        out = H._valid_capture_event(ev)
        self.assertNotIn("payload", out)
        self.assertNotIn("extra", out)
        self.assertEqual(H._valid_capture_event(GOOD["arp"])["mac"],
                         "aa:bb:cc:00:00:01")

    def test_out_of_schema_events_are_refused(self):
        bad = [
            None, [], "arp", {"event": "shell", "cmd": "id"},
            {"event": "_stats"},                              # internal only
            dict(GOOD["tcp"], src="10.0.0.9; rm -rf /"),
            dict(GOOD["tcp"], sport=70000),
            dict(GOOD["tcp"], ttl=True),
            dict(GOOD["tcp"], flags="S" * 40),
            dict(GOOD["tcp"], flags="<b>"),
            dict(GOOD["arp"], op=7),
            dict(GOOD["arp"], mac="not-a-mac"),
            dict(GOOD["dns"], dport=5353),
            dict(GOOD["ra"], prf=9),
            dict(GOOD["throttled"], **{"class": "anything"}),
            dict(GOOD["error"], msg=["list"]),
            {k: v for k, v in GOOD["icmp"].items() if k != "type"},
        ]
        for ev in bad:
            self.assertIsNone(H._valid_capture_event(ev), repr(ev)[:80])

    def test_free_text_is_one_bounded_line(self):
        out = H._valid_capture_event({"event": "error",
                                      "msg": "x\n\x1b[2J" + "y" * 1000})
        self.assertNotIn("\n", out["msg"])
        self.assertNotIn("\x1b", out["msg"])
        self.assertLessEqual(len(out["msg"]), 200)


class _Reader:
    def __init__(self, lines):
        self._lines = list(lines)

    async def readline(self):
        return self._lines.pop(0) if self._lines else b""


class _Writer:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True

    def get_extra_info(self, _key):
        return None


class RelayTests(unittest.TestCase):
    def setUp(self):
        self._saved = dict(H._CAPTURE)
        self.pushed: list[dict] = []

    def tearDown(self):
        H._CAPTURE.clear()
        H._CAPTURE.update(self._saved)
        H._capture_writer.clear()

    def _relay(self, lines, peer_uid, capture_uid=990):
        writer = _Writer()
        with unittest.mock.patch.object(H, "_peer_uid", lambda _w: peer_uid), \
             unittest.mock.patch.object(H, "_capture_uid", lambda: capture_uid), \
             unittest.mock.patch.object(H, "_push", self.pushed.append):
            asyncio.run(H._handle_capture(_Reader(lines), writer))
        return writer

    def test_only_the_capture_user_may_connect(self):
        """The desktop user (or anything in the maze group) must not be able
        to feed forged packet events straight to the GUI."""
        line = (json.dumps(GOOD["arp"]) + "\n").encode()
        writer = self._relay([line], peer_uid=1000)
        self.assertTrue(writer.closed)
        self.assertEqual(self.pushed, [])

    def test_valid_events_are_relayed_and_invalid_ones_dropped(self):
        lines = [(json.dumps(GOOD["tcp"]) + "\n").encode(),
                 b"not json\n",
                 (json.dumps({"event": "shell", "cmd": "id"}) + "\n").encode(),
                 b"[" * 5000 + b"\n",
                 (json.dumps(GOOD["ra"]) + "\n").encode()]
        with unittest.mock.patch("builtins.print"):
            self._relay(lines, peer_uid=990)
        self.assertEqual([e["event"] for e in self.pushed], ["tcp", "ra"])

    def test_stats_update_the_counters_and_are_not_relayed(self):
        stats = {"event": "_stats", "packets": 1234, "malformed": 2, "dropped": 0,
                 "iface": "lo", "pushed": 10 ** 12}
        self._relay([(json.dumps(stats) + "\n").encode()], peer_uid=990)
        self.assertEqual(self.pushed, [])
        self.assertEqual(H._CAPTURE["packets"], 1234)
        self.assertEqual(H._CAPTURE["iface"], "lo")
        # The relay's own count is not the capture's to set.
        self.assertNotEqual(H._CAPTURE["pushed"], 10 ** 12)

    def test_an_interface_that_does_not_exist_is_ignored(self):
        H._CAPTURE["iface"] = "lo"
        stats = {"event": "_stats", "packets": 1, "iface": "-zone=trusted"}
        self._relay([(json.dumps(stats) + "\n").encode()], peer_uid=990)
        self.assertEqual(H._CAPTURE["iface"], "lo")

    def test_the_connection_state_is_reported(self):
        self._relay([], peer_uid=990)
        self.assertEqual(H._CAPTURE["source"], "service")
        self.assertFalse(H._CAPTURE["connected"])     # it hung up

    def test_capture_is_not_in_process_by_default(self):
        with unittest.mock.patch.object(H, "_owner_uid", 0), \
             unittest.mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MAZE_GUARD_INPROCESS_CAPTURE", None)
            self.assertFalse(H._in_process_capture())


class CaptureProcessTests(unittest.TestCase):
    def test_events_go_to_the_capture_socket(self):
        from maze import capture
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            path = os.path.join(tmp, "c.sock")
            server = socket.socket(socket.AF_UNIX)
            server.bind(path)
            server.listen(1)
            server.settimeout(10)
            sender = capture._Sender(path)
            fake_h = unittest.mock.Mock(_CAPTURE={"packets": 7, "pushed": 1,
                                                  "malformed": 0, "iface": "lo"})
            threading.Thread(target=sender.run, args=(fake_h,), daemon=True).start()
            sender.put(GOOD["arp"])
            conn, _ = server.accept()
            conn.settimeout(5)
            data = b""
            deadline = time.time() + 5
            while data.count(b"\n") < 2 and time.time() < deadline:
                data += conn.recv(65536)
            conn.close()
            server.close()
        events = [json.loads(line) for line in data.splitlines()]
        kinds = [e["event"] for e in events]
        self.assertIn("_stats", kinds)
        self.assertIn("arp", kinds)
        # And the helper would accept what it sent.
        for ev in events:
            if ev["event"] != "_stats":
                self.assertIsNotNone(H._valid_capture_event(ev))

    def test_a_full_queue_drops_instead_of_blocking_the_capture(self):
        from maze import capture
        sender = capture._Sender("/nonexistent")
        with unittest.mock.patch.object(capture, "_QUEUE_MAX", 3):
            sender = capture._Sender("/nonexistent")
            for _ in range(10):
                sender.put({"event": "throttled", "dropped": 1})
        self.assertEqual(sender.dropped, 7)

    def test_it_refuses_to_run_as_root(self):
        from maze import capture
        with unittest.mock.patch.object(capture.os, "getuid", lambda: 0), \
             unittest.mock.patch.object(capture.sys, "argv", ["capture.py"]), \
             unittest.mock.patch("builtins.print"):
            self.assertEqual(capture.main(), 1)


class UnitFileTests(unittest.TestCase):
    """Which process holds which privilege is decided by the unit files."""

    @staticmethod
    def _directives(name: str) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for line in (ROOT / "packaging" / name).read_text().splitlines():
            line = line.strip()
            if not line or line.startswith(("#", "[")) or "=" not in line:
                continue
            key, value = line.split("=", 1)
            out.setdefault(key, []).append(value)
        return out

    def test_the_root_helper_no_longer_captures(self):
        d = self._directives("maze-guard.service")
        caps = " ".join(d["CapabilityBoundingSet"])
        self.assertNotIn("CAP_NET_RAW", caps)
        self.assertNotIn("AF_PACKET", " ".join(d["RestrictAddressFamilies"]))
        self.assertIn("maze-guard-capture.service", " ".join(d.get("Wants", [])))

    def test_the_helper_cannot_write_other_processes_memory(self):
        """CAP_SYS_PTRACE stays (reading /proc/<pid>/fd); a read-only /proc is
        what keeps /proc/<pid>/mem from being writable."""
        d = self._directives("maze-guard.service")
        self.assertIn("/proc", d.get("ReadOnlyPaths", []))
        self.assertIn("/proc/sys/net", d.get("ReadWritePaths", []))

    def test_the_capture_runs_unprivileged_with_one_capability(self):
        d = self._directives("maze-guard-capture.service")
        self.assertEqual(d["User"], ["maze-capture"])
        self.assertEqual(d["AmbientCapabilities"], ["CAP_NET_RAW"])
        self.assertEqual(d["CapabilityBoundingSet"], ["CAP_NET_RAW"])
        self.assertEqual(d["NoNewPrivileges"], ["true"])
        self.assertEqual(d["PartOf"], ["maze-guard.service"])
        self.assertIn("@CAPTURE@", d["ExecStart"][0])

    def test_every_install_path_ships_the_capture_service(self):
        pkgbuild = (ROOT / "packaging" / "PKGBUILD").read_text()
        self.assertIn("maze-guard-capture.service", pkgbuild)
        self.assertIn("u maze-capture", pkgbuild)
        for script in ("install.sh", "scripts/setup-daemon.sh",
                       "packaging/maze-guard.install"):
            self.assertIn("maze-capture", (ROOT / script).read_text(), script)
        self.assertIn("maze-guard-capture.service",
                      (ROOT / "build-pkg.sh").read_text())


class VerdictTests(unittest.TestCase):
    def test_a_missing_capture_service_is_a_failure_not_a_quiet_network(self):
        from maze.core.verify import FAIL, capture_feed

        class Helper:
            async def capture_stats(self):
                return {"packets": 500, "source": "service", "connected": False,
                        "iface": "wlan0", "uptime_s": 60}

        verdict = asyncio.run(capture_feed(Helper(), "helper", 0, "packets"))
        self.assertEqual(verdict.status, FAIL)
        self.assertIn("capture service", verdict.summary)


if __name__ == "__main__":
    unittest.main(verbosity=2)
