"""
Unit tests for the detection, scoring and firewall logic.

No root, no network, no real firewall: everything here runs against injected
packets and a stub helper, so it can run anywhere.

    ./venv/bin/python -m unittest discover -s tests -v
"""
import asyncio
import os
import shutil
import sys
import tempfile
import time
import unittest
import unittest.mock
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

os.environ.setdefault("MAZE_GUARD_LOG_FILE", "")  # never write the real ~/.config/maze/maze.log
from maze.core.events import (                                        # noqa: E402
    Event, EventBus, EventType, ThreatLevel, escalate,
)
from maze.core.incident import IncidentStore                # noqa: E402
from maze.detection.anomaly import AnomalyDetector                    # noqa: E402
from maze.protection.firewall import FirewallManager                  # noqa: E402
from maze.protection.port_scanner import PortScanDetector, _classify  # noqa: E402


def run(coro):
    return asyncio.run(coro)


class CollectingBus(EventBus):
    def __init__(self):
        super().__init__()
        self.events: list[Event] = []
        self.subscribe_all(self._collect)

    async def _collect(self, event: Event) -> None:
        self.events.append(event)

    def of_type(self, event_type: EventType) -> list[Event]:
        return [e for e in self.events if e.type == event_type]


# ── TCP flag classification ──────────────────────────────────────────────────

class TestFlagClassification(unittest.TestCase):
    def test_normal_traffic_is_not_a_technique(self):
        for flags in ("S", "SA", "PA", "A", "FA", "RA", "R"):
            self.assertEqual(_classify(flags), "", f"{flags} misread as stealth")

    def test_stealth_flags_are_named(self):
        self.assertEqual(_classify(""), "null_scan")
        self.assertEqual(_classify("F"), "fin_scan")
        self.assertEqual(_classify("FPU"), "xmas_scan")


# ── port scan detection ──────────────────────────────────────────────────────

class TestPortScanDetector(unittest.TestCase):
    def _detector(self, bus, threshold=25):
        det = PortScanDetector("lo", threshold=threshold)
        det._bus = bus
        det._own_ips = {"10.0.0.1"}
        return det

    def test_breadth_escalates_from_suspicious_to_dangerous(self):
        bus = CollectingBus()
        det = self._detector(bus)

        async def scenario():
            for port in range(2000, 2100):
                await det._process("10.0.0.99", port, "S", "10.0.0.1")
        run(scenario())

        scans = bus.of_type(EventType.PORT_SCAN)
        self.assertEqual([e.level for e in scans],
                         [ThreatLevel.SUSPICIOUS, ThreatLevel.DANGEROUS])
        self.assertEqual(scans[-1].data["technique"], "syn_scan")
        self.assertGreaterEqual(scans[-1].data["unique_ports"], 75)

    def test_heavy_traffic_to_one_port_is_not_a_scan(self):
        bus = CollectingBus()
        det = self._detector(bus)

        async def scenario():
            for _ in range(500):
                await det._process("10.0.0.5", 443, "S", "10.0.0.1")
        run(scenario())
        self.assertEqual(bus.of_type(EventType.PORT_SCAN), [])

    def test_own_and_whitelisted_traffic_is_ignored(self):
        bus = CollectingBus()
        det = self._detector(bus)
        det._whitelist = {"10.0.0.7"}

        async def scenario():
            for port in range(3000, 3100):
                await det._process("10.0.0.1", port, "S", "10.0.0.1")
                await det._process("10.0.0.7", port, "S", "10.0.0.1")
        run(scenario())
        self.assertEqual(bus.events, [])

    def test_stealth_scan_needs_no_volume(self):
        bus = CollectingBus()
        det = self._detector(bus)

        async def scenario():
            for port in (21, 25, 139, 445):
                await det._process("10.0.0.66", port, "FPU", "10.0.0.1")
        run(scenario())

        stealth = bus.of_type(EventType.STEALTH_SCAN)
        self.assertEqual(len(stealth), 1)
        self.assertEqual(stealth[0].level, ThreatLevel.DANGEROUS)
        self.assertEqual(stealth[0].data["technique"], "xmas_scan")

    def test_one_stray_odd_packet_does_not_alert(self):
        bus = CollectingBus()
        det = self._detector(bus)
        run(det._process("10.0.0.66", 80, "F", "10.0.0.1"))
        self.assertEqual(bus.events, [])

    def test_evidence_is_retained_for_the_dossier(self):
        bus = CollectingBus()
        det = self._detector(bus)

        async def scenario():
            for port in range(4000, 4040):
                await det._process("10.0.0.42", port, "S", "10.0.0.1")
        run(scenario())

        ev = det.evidence("10.0.0.42")
        self.assertEqual(ev["unique_ports"], 40)
        self.assertEqual(ev["packets"], 40)
        self.assertIn("syn_scan", ev["techniques"])


# ── anomaly / correlation ────────────────────────────────────────────────────

class TestAnomalyDetector(unittest.TestCase):
    def _detector(self, bus):
        det = AnomalyDetector("lo")
        det._bus = bus
        return det

    def test_arp_sweep_is_reported(self):
        bus = CollectingBus()
        det = self._detector(bus)

        async def scenario():
            for i in range(25):
                await det._on_packet({"event": "arp", "op": 1, "src": "10.0.0.99",
                                      "mac": "aa:bb:cc:dd:ee:01",
                                      "dst": f"10.0.0.{i}"})
        run(scenario())
        self.assertEqual(len(bus.of_type(EventType.ARP_SCAN)), 1)

    def test_a_few_arp_requests_are_normal(self):
        bus = CollectingBus()
        det = self._detector(bus)

        async def scenario():
            for i in range(5):
                await det._on_packet({"event": "arp", "op": 1, "src": "10.0.0.99",
                                      "mac": "aa:bb:cc:dd:ee:01",
                                      "dst": f"10.0.0.{i}"})
        run(scenario())
        self.assertEqual(bus.events, [])

    def test_one_mac_claiming_many_ips_flags_poisoning(self):
        bus = CollectingBus()
        det = self._detector(bus)

        async def scenario():
            for i in range(6):
                await det._on_packet({"event": "arp", "op": 2,
                                      "src": f"10.0.0.{10 + i}",
                                      "mac": "aa:bb:cc:dd:ee:01", "dst": "10.0.0.1"})
        run(scenario())
        anomalies = bus.of_type(EventType.ANOMALY)
        self.assertEqual(len(anomalies), 1)
        self.assertEqual(anomalies[0].data["technique"], "arp_poisoning")

    def test_a_foreign_mac_claiming_our_address_is_dangerous(self):
        """The helper used to drop any ARP naming our own address as 'ours';
        another MAC claiming it is impersonation or a conflict (#9)."""
        bus = CollectingBus()
        det = self._detector(bus)
        det._gw_mac = "02:00:00:00:00:01"

        async def scenario():
            for _ in range(3):
                await det._on_packet({"event": "arp", "op": 2, "own": True,
                                      "src": "10.0.0.5",
                                      "mac": "aa:bb:cc:dd:ee:66",
                                      "dst": "10.0.0.1"})
        run(scenario())
        anomalies = bus.of_type(EventType.ANOMALY)
        self.assertEqual(len(anomalies), 1)
        self.assertEqual(anomalies[0].level, ThreatLevel.DANGEROUS)
        self.assertEqual(anomalies[0].data["technique"], "own_address_claim")
        # Nothing to scan or block: the address is ours.
        self.assertNotIn("ip", anomalies[0].data)
        self.assertNotIn("src", anomalies[0].data)

    def test_the_gateway_answering_for_us_is_proxy_arp_not_an_attack(self):
        bus = CollectingBus()
        det = self._detector(bus)
        det._gw_mac = "02:00:00:00:00:01"

        async def scenario():
            await det._on_packet({"event": "arp", "op": 2, "own": True,
                                  "src": "10.0.0.5", "mac": "02:00:00:00:00:01",
                                  "dst": "10.0.0.7"})
        run(scenario())
        self.assertEqual(bus.events, [])

    def test_second_dhcp_server_is_dangerous(self):
        bus = CollectingBus()
        det = self._detector(bus)

        async def scenario():
            await det._on_packet({"event": "dhcp", "src": "10.0.0.1",
                                  "server": "10.0.0.1", "mtype": 2})
            await det._on_packet({"event": "dhcp", "src": "10.0.0.99",
                                  "server": "10.0.0.99", "mtype": 2})
        run(scenario())
        rogue = bus.of_type(EventType.ROGUE_DHCP)
        self.assertEqual(len(rogue), 1)
        self.assertEqual(rogue[0].level, ThreatLevel.DANGEROUS)

    def test_single_dhcp_server_is_silent(self):
        bus = CollectingBus()
        det = self._detector(bus)

        async def scenario():
            for _ in range(4):
                await det._on_packet({"event": "dhcp", "src": "10.0.0.1",
                                      "server": "10.0.0.1", "mtype": 2})
        run(scenario())
        self.assertEqual(bus.events, [])

    def test_two_techniques_from_one_source_form_a_chain(self):
        bus = CollectingBus()
        det = self._detector(bus)
        bus.subscribe_all(det._on_event)

        async def scenario():
            await bus.emit(Event(type=EventType.PORT_SCAN,
                                 level=ThreatLevel.DANGEROUS,
                                 message="scan", data={"src": "10.0.0.99"}))
            await bus.emit(Event(type=EventType.ARP_SPOOF,
                                 level=ThreatLevel.DANGEROUS,
                                 message="spoof", data={"ip": "10.0.0.99"}))
        run(scenario())

        chains = bus.of_type(EventType.ATTACK_CHAIN)
        self.assertEqual(len(chains), 1)
        self.assertEqual(sorted(chains[0].data["stages"]),
                         ["arp_spoof", "port_scan"])

    def test_a_chain_carries_only_the_frame_macs_of_its_scans(self):
        """The engine verifies a chain's source against the Ethernet sources
        of the joined scans. An ARP event's MAC is a field its sender wrote,
        so it must not vouch for anything (F105)."""
        bus = CollectingBus()
        det = self._detector(bus)
        bus.subscribe_all(det._on_event)

        async def scenario():
            await bus.emit(Event(type=EventType.PORT_SCAN,
                                 level=ThreatLevel.DANGEROUS, message="scan",
                                 data={"src": "10.0.0.99",
                                       "macs": ["AA:BB:CC:00:00:01"]}))
            await bus.emit(Event(type=EventType.ARP_SPOOF,
                                 level=ThreatLevel.DANGEROUS, message="spoof",
                                 data={"ip": "10.0.0.99",
                                       "macs": ["de:ad:be:ef:00:01"]}))
        run(scenario())
        chains = bus.of_type(EventType.ATTACK_CHAIN)
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0].data["macs"], ["aa:bb:cc:00:00:01"])

    def test_a_chain_without_scans_carries_no_frame_mac(self):
        bus = CollectingBus()
        det = self._detector(bus)
        bus.subscribe_all(det._on_event)

        async def scenario():
            await bus.emit(Event(type=EventType.HOST_SWEEP,
                                 level=ThreatLevel.SUSPICIOUS, message="sweep",
                                 data={"src": "10.0.0.50"}))
            await bus.emit(Event(type=EventType.ARP_SCAN,
                                 level=ThreatLevel.SUSPICIOUS, message="arp",
                                 data={"src": "10.0.0.50",
                                       "mac": "02:00:00:00:00:50",
                                       "macs": ["02:00:00:00:00:50"]}))
        run(scenario())
        chains = bus.of_type(EventType.ATTACK_CHAIN)
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0].data["macs"], [])

    def test_unrelated_sources_do_not_form_a_chain(self):
        bus = CollectingBus()
        det = self._detector(bus)
        bus.subscribe_all(det._on_event)

        async def scenario():
            await bus.emit(Event(type=EventType.PORT_SCAN,
                                 level=ThreatLevel.DANGEROUS,
                                 message="scan", data={"src": "10.0.0.98"}))
            await bus.emit(Event(type=EventType.ARP_SPOOF,
                                 level=ThreatLevel.DANGEROUS,
                                 message="spoof", data={"ip": "10.0.0.99"}))
        run(scenario())
        self.assertEqual(bus.of_type(EventType.ATTACK_CHAIN), [])


# ── incident store ───────────────────────────────────────────────────────────

class TestRogueRouterAdvert(unittest.TestCase):
    """The IPv6 MITM: a forged Router Advertisement makes the attacker your
    default router without a lease, a race, or a reply from anyone."""

    def _detector(self, whitelist=None):
        det = AnomalyDetector("test0", whitelist=whitelist or [])
        det._bus = CollectingBus()
        # Past the join burst, where a second router is expected (see
        # test_network_noise for the burst itself).
        det._epoch_started = time.monotonic() - 3600
        return det

    def _ra(self, src, lifetime=1800):
        return {"event": "ra", "src": src, "dst": "ff02::1",
                "lifetime": lifetime, "prf": 0}

    def test_the_first_router_is_the_incumbent(self):
        det = self._detector()
        run(det._on_packet(self._ra("fe80::1")))
        self.assertEqual(det._bus.events, [])

    def test_a_second_router_is_reported(self):
        det = self._detector()
        run(det._on_packet(self._ra("fe80::1")))
        run(det._on_packet(self._ra("fe80::666")))
        events = [e for e in det._bus.events if e.type == EventType.ROGUE_RA]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].level, ThreatLevel.DANGEROUS)
        self.assertEqual(events[0].data["src"], "fe80::666")
        self.assertEqual(events[0].data["technique"], "rogue_ra")

    def test_the_incumbent_re_advertising_is_not_an_alert(self):
        det = self._detector()
        for _ in range(5):
            run(det._on_packet(self._ra("fe80::1")))
        self.assertEqual(det._bus.events, [])

    def test_a_router_withdrawing_itself_is_not_a_new_router(self):
        """Lifetime 0 is how a legitimate router leaves the link."""
        det = self._detector()
        run(det._on_packet(self._ra("fe80::1")))
        run(det._on_packet(self._ra("fe80::2", lifetime=0)))
        self.assertEqual(det._bus.events, [])

    def test_a_whitelisted_router_is_ignored(self):
        det = self._detector(whitelist=["fe80::666"])
        run(det._on_packet(self._ra("fe80::1")))
        run(det._on_packet(self._ra("fe80::666")))
        self.assertEqual(det._bus.events, [])

    def test_an_ipv6_scan_reaches_the_port_detector_unchanged(self):
        """Addresses are opaque strings to the analysis: a v6 source flows
        through the same counting and classification as a v4 one."""
        det = PortScanDetector("test0", threshold=5)
        det._bus = CollectingBus()
        det._own_ips = {"fe80::42"}
        for port in range(1, 20):
            run(det._process("fe80::666", port, "S", "fe80::42"))
        kinds = [e.type for e in det._bus.events]
        self.assertIn(EventType.PORT_SCAN, kinds)
        self.assertEqual(det._bus.events[0].data["src"], "fe80::666")


class TestIncidentStore(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = IncidentStore(data_dir=Path(self._tmp.name))

    def tearDown(self):
        self._tmp.cleanup()

    def _scan_event(self, ip="10.0.0.99"):
        return Event(type=EventType.PORT_SCAN, level=ThreatLevel.DANGEROUS,
                     message="scan", data={"src": ip, "ports": [22, 80],
                                           "packets": 10,
                                           "technique": "syn_scan"})

    def test_event_without_a_source_is_not_filed(self):
        self.assertIsNone(self.store.record(Event(
            type=EventType.MODULE_TOGGLED, level=ThreatLevel.SAFE,
            message="toggled", data={"key": "tls"})))

    def test_severity_rises_with_distinct_techniques(self):
        att = self.store.record(self._scan_event())
        self.assertEqual(att.severity, "medium")
        att = self.store.record(Event(
            type=EventType.ARP_SPOOF, level=ThreatLevel.DANGEROUS,
            message="spoof", data={"ip": "10.0.0.1", "src": "10.0.0.99"}))
        self.assertEqual(att.severity, "high")

    def test_an_impersonation_is_filed_under_the_impersonator(self):
        """An ARP spoof's "ip" is the victim — usually the router. Filing it
        there put the gateway on the Threats page as the attacker."""
        self.assertIsNone(self.store.record(Event(
            type=EventType.ARP_SPOOF, level=ThreatLevel.DANGEROUS,
            message="spoof", data={"ip": "10.0.0.1", "new_mac": "ee:ee:ee:ee:ee:66"})))
        self.assertIsNone(self.store.get("10.0.0.1"))
        att = self.store.record(Event(
            type=EventType.ARP_SPOOF, level=ThreatLevel.DANGEROUS,
            message="spoof", data={"ip": "10.0.0.1", "src": "10.0.0.66",
                                   "mac": "ee:ee:ee:ee:ee:66"}))
        self.assertEqual((att.ip, att.mac), ("10.0.0.66", "ee:ee:ee:ee:ee:66"))
        self.assertIsNone(self.store.get("10.0.0.1"))

    def test_addresses_that_are_not_attackers_are_not_filed(self):
        for kind, data in ((EventType.DNS_LEAK, {"ip": "8.8.8.8"}),
                           (EventType.SSL_STRIP, {"ip": "93.184.216.34", "src": "93.184.216.34"}),
                           (EventType.ANOMALY, {"mac": "ee:ee:ee:ee:ee:66",
                                                "claimed_ips": ["10.0.0.1"],
                                                "technique": "arp_poisoning"})):
            self.assertIsNone(self.store.record(Event(
                type=kind, level=ThreatLevel.DANGEROUS, message="x", data=data)), kind)

    def test_repeats_of_one_technique_count_for_less(self):
        first = self.store.record(self._scan_event()).score()
        for _ in range(5):
            self.store.record(self._scan_event())
        repeated = self.store.get("10.0.0.99").score()
        self.assertGreater(repeated, first)
        self.assertLess(repeated, first * 3)

    def test_score_decays_while_a_source_is_quiet(self):
        att = self.store.record(self._scan_event())
        fresh = att.score()
        att.scored_at = datetime.now() - timedelta(minutes=60)
        self.assertAlmostEqual(att.score(), fresh / 4, delta=1.0)

    def test_recon_enriches_the_dossier(self):
        self.store.record(self._scan_event())
        self.store.attach_recon("10.0.0.99", {
            "mac": "aa:bb:cc:dd:ee:01", "vendor": "VMware",
            "os_hint": "Linux / Unix", "open_ports": [[4444, "Metasploit?"]],
            "risk_score": 40, "findings": ["port 4444 open"],
        })
        att = self.store.get("10.0.0.99")
        self.assertEqual(att.vendor, "VMware")
        self.assertEqual(att.open_ports, [[4444, "Metasploit?"]])

    def test_our_own_responses_are_not_attacker_techniques(self):
        """Blocking and scanning are things WE did — listing them under the
        attacker's techniques described our behaviour as theirs."""
        self.store.record(self._scan_event())
        self.store.record(Event(
            type=EventType.IP_BLOCKED, level=ThreatLevel.DANGEROUS,
            message="Auto-blocked 10.0.0.99", data={"ip": "10.0.0.99"}))
        self.store.record(Event(
            type=EventType.RECON_RESULT, level=ThreatLevel.SUSPICIOUS,
            message="Recon: 10.0.0.99", data={"ip": "10.0.0.99"}))
        att = self.store.get("10.0.0.99")
        self.assertEqual(att.techniques, {"syn_scan"})
        # …but they stay in the timeline, which is the audit trail.
        kinds = {e.kind for e in att.evidence}
        self.assertIn("ip_blocked", kinds)
        self.assertIn("recon_result", kinds)

    def test_port_count_survives_a_truncated_payload(self):
        """The detector sends a bounded sample of ports plus the real count;
        the dossier must report the count, not the size of the sample."""
        self.store.record(Event(
            type=EventType.PORT_SCAN, level=ThreatLevel.DANGEROUS,
            message="scan", data={"src": "10.0.0.99", "ports": [22, 80, 443],
                                  "unique_ports": 75, "technique": "syn_scan"}))
        att = self.store.get("10.0.0.99")
        self.assertEqual(att.ports_probed, 75)
        self.assertEqual(len(att.ports_targeted), 3)
        self.assertIn("Ports probed on us (75)", att.report())
        self.assertIn("sample of 75", att.report())

    def test_port_count_never_goes_backwards(self):
        for unique in (75, 12):
            self.store.record(Event(
                type=EventType.PORT_SCAN, level=ThreatLevel.DANGEROUS,
                message="scan", data={"src": "10.0.0.99", "ports": [22],
                                      "unique_ports": unique}))
        self.assertEqual(self.store.get("10.0.0.99").ports_probed, 75)

    def test_dossiers_survive_a_restart(self):
        self.store.record(self._scan_event())
        self.store.mark_blocked("10.0.0.99")
        reopened = IncidentStore(data_dir=Path(self._tmp.name))
        att = reopened.get("10.0.0.99")
        self.assertIsNotNone(att)
        self.assertTrue(att.blocked)
        self.assertIn("syn_scan", att.techniques)

    def test_evidence_journal_is_appended(self):
        self.store.record(self._scan_event())
        self.assertTrue(self.store.journal_path.exists())
        self.assertIn("10.0.0.99",
                      self.store.journal_path.read_text(encoding="utf-8"))

    def test_report_contains_the_essentials(self):
        self.store.record(self._scan_event())
        report = self.store.get("10.0.0.99").report()
        for expected in ("10.0.0.99", "Techniques", "Timeline", "Severity"):
            self.assertIn(expected, report)

    def test_export_writes_a_file(self):
        self.store.record(self._scan_event())
        out = Path(self._tmp.name) / "report.md"
        self.assertTrue(self.store.export_report("10.0.0.99", out))
        self.assertIn("incident report", out.read_text(encoding="utf-8"))


# ── firewall manager ─────────────────────────────────────────────────────────

class StubHelper:
    def __init__(self, running=True, target="default", zone="public"):
        self.state = {"installed": True, "running": running, "enabled": True,
                      "zone": zone, "target": target, "panic": False}
        self.calls: list[list[str]] = []
        self.accept = True
        self.blocked_ips: list[str] = []
        self.blocked_macs: list[str] = []

    def is_connected(self):
        return True

    async def fw_state(self):
        return dict(self.state)

    async def fw_list(self):
        return {"ips": list(self.blocked_ips), "ports_tcp": [], "ports_udp": [],
                "macs": list(self.blocked_macs)}

    async def fw_list_all(self):
        return f"{self.state['zone']} (default, active)\n"

    async def fw_cmd(self, args):
        self.calls.append(args)
        if not self.accept:
            return False
        for i, arg in enumerate(args):
            if arg == "--set-target=DROP":
                self.state["target"] = "DROP"
            elif arg == "--set-target=default":
                self.state["target"] = "default"
            elif arg in ("--add-rich-rule", "--remove-rich-rule"):
                rule = args[i + 1] if i + 1 < len(args) else ""
                target = (self.blocked_macs if "source mac=" in rule
                          else self.blocked_ips)
                value = rule.split("=", 2)[-1].split(" ")[0] if "=" in rule else ""
                if arg == "--add-rich-rule":
                    if value and value not in target:
                        target.append(value)
                elif value in target:
                    target.remove(value)
        return True

    async def fw_service(self, action):
        self.calls.append(["systemctl", action])
        if not self.accept:
            return False, "unit failed"
        if action == "start":
            self.state["running"] = True
        elif action == "stop":
            self.state["running"] = False
        return True, ""


class DisconnectedHelper(StubHelper):
    def is_connected(self):
        return False


class TestFirewallManager(unittest.TestCase):
    def _manager(self, helper):
        fw = FirewallManager()
        run(fw.start(None, helper=helper))
        return fw

    def test_a_transient_state_failure_keeps_the_last_known_state(self):
        """fw_state answering None (the helper could not read it just now) must
        not flip a running firewall to "Unavailable" or "stopped"."""
        helper = StubHelper(running=True, target="DROP", zone="home")
        fw = self._manager(helper)
        self.assertTrue(fw.state.running)

        async def flaky():
            return None
        helper.fw_state = flaky
        state = run(fw.sync_state())
        self.assertTrue(state.installed)
        self.assertTrue(state.running)
        self.assertEqual(state.zone, "home")

    def test_the_client_tells_an_old_daemon_from_a_failed_read(self):
        from maze.helper_client import HelperClient
        client = HelperClient.__new__(HelperClient)
        for reply, want in (
            ({"ok": True, "data": {"running": True}}, {"running": True}),
            ({"ok": False}, {}),                                           # old daemon: ignores it
            ({"ok": False, "err": "unknown command: fw_state"}, {}),       # old daemon: says so
            ({"ok": False, "err": "could not read the firewalld state"}, None),
            ({"ok": False, "err": "the helper did not answer within 6s"}, None),
            ({"ok": False, "err": "helper not connected"}, None),
        ):
            async def send(cmd, timeout=6.0, _r=reply):
                return dict(_r)
            client._send = send
            self.assertEqual(run(client.fw_state()), want, reply)

    def test_state_reflects_the_backend(self):
        fw = self._manager(StubHelper(running=True, target="DROP", zone="home"))
        self.assertTrue(fw.state.running)
        self.assertEqual(fw.state.zone, "home")
        self.assertTrue(fw.state.incoming_blocked)

    def test_shield_toggles_the_real_zone_not_a_hardcoded_one(self):
        helper = StubHelper(zone="home", target="default")
        fw = self._manager(helper)
        self.assertTrue(run(fw.enable_incoming_block()))
        self.assertTrue(fw.state.incoming_blocked)
        self.assertTrue(run(fw.disable_incoming_block()))
        self.assertFalse(fw.state.incoming_blocked)
        for call in helper.calls:
            if "--zone" in call:
                self.assertEqual(call[call.index("--zone") + 1], "home")

    def test_a_hardware_address_can_be_blocked(self):
        """An IP block is walked around by a DHCP renewal; the MAC is the
        device. firewalld's own parser accepts this rule form."""
        helper = StubHelper()
        fw = self._manager(helper)
        self.assertTrue(run(fw.block_mac("AA:BB:CC:DD:EE:FF")))
        rules = [c[c.index("--add-rich-rule") + 1] for c in helper.calls
                 if "--add-rich-rule" in c]
        self.assertEqual(len(rules), 1)
        self.assertIn("source mac=aa:bb:cc:dd:ee:ff", rules[0])
        self.assertTrue(rules[0].endswith("drop"))

    def test_a_malformed_hardware_address_is_refused(self):
        helper = StubHelper()
        fw = self._manager(helper)
        for bad in ("", "not-a-mac", "aa:bb:cc:dd:ee", "../../etc/passwd"):
            self.assertFalse(run(fw.block_mac(bad)))
        self.assertEqual([c for c in helper.calls if "--add-rich-rule" in c], [])

    def test_unblocking_a_mac_removes_both_rule_spellings(self):
        helper = StubHelper()
        fw = self._manager(helper)
        run(fw.unblock_mac("aa:bb:cc:dd:ee:ff"))
        removed = [c[c.index("--remove-rich-rule") + 1] for c in helper.calls
                   if "--remove-rich-rule" in c]
        self.assertEqual(len(removed), 2)
        self.assertTrue(any("log prefix=MAZE-BLOCK" in r for r in removed))
        self.assertTrue(any("log prefix" not in r for r in removed))

    def test_clearing_rules_also_clears_mac_blocks(self):
        """A 'clear all' that leaves hardware blocks in place is a silent
        block with nothing in the interface admitting to it."""
        helper = StubHelper()
        helper.blocked_macs = ["aa:bb:cc:dd:ee:ff"]
        fw = self._manager(helper)
        run(fw.flush())
        removed = [c[c.index("--remove-rich-rule") + 1] for c in helper.calls
                   if "--remove-rich-rule" in c]
        self.assertTrue(any("source mac=aa:bb:cc:dd:ee:ff" in r for r in removed))

    def test_disable_shield_without_prior_init_still_uses_the_right_zone(self):
        helper = StubHelper(zone="internal", target="DROP")
        fw = FirewallManager()          # no start(), nothing cached
        fw._helper = helper
        self.assertTrue(run(fw.disable_incoming_block()))
        zone_calls = [c[c.index("--zone") + 1] for c in helper.calls
                      if "--zone" in c]
        self.assertEqual(set(zone_calls), {"internal"})

    def test_backend_can_be_started_and_stopped(self):
        helper = StubHelper(running=False)
        fw = self._manager(helper)
        self.assertFalse(fw.state.running)
        self.assertTrue(run(fw.enable_firewall()))
        self.assertTrue(fw.state.running)
        self.assertTrue(run(fw.disable_firewall()))
        self.assertFalse(fw.state.running)

    def test_failures_are_reported_not_swallowed(self):
        helper = StubHelper(running=False)
        helper.accept = False
        fw = self._manager(helper)
        self.assertFalse(run(fw.enable_firewall()))
        self.assertTrue(fw.last_error)

    def test_without_the_helper_nothing_claims_success(self):
        fw = self._manager(DisconnectedHelper())
        self.assertFalse(fw.state.installed)
        self.assertFalse(run(fw.enable_firewall()))
        self.assertFalse(run(fw.block_ip("1.2.3.4")))
        self.assertFalse(run(fw.enable_incoming_block()))
        self.assertIn("helper", fw.last_error)

    def test_block_rules_are_family_correct_and_logged(self):
        helper = StubHelper()
        fw = self._manager(helper)
        run(fw.block_ip("192.168.1.5"))
        run(fw.block_ip("fe80::1"))
        rules = [c[-1] for c in helper.calls if "--add-rich-rule" in c]
        self.assertTrue(rules[0].startswith("rule family=ipv4"))
        self.assertTrue(rules[1].startswith("rule family=ipv6"))
        self.assertIn("log prefix=MAZE-BLOCK", rules[0])


# ── helper-side allowlist ────────────────────────────────────────────────────

class TestHelperRuleAllowlist(unittest.TestCase):
    """The helper runs as root; whatever it accepts is what a maze-group
    member can do to the firewall. These are the boundaries."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        path = Path(__file__).resolve().parent.parent / "maze" / "helper.py"
        spec = importlib.util.spec_from_file_location("maze_helper_mod", path)
        cls.helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.helper)

    def _allowed(self, rule: str) -> bool:
        # _fwc_rule_ok, not the regexes on their own: how much of the internet
        # a CIDR covers is decided by its mask, which no regex can weigh, so
        # that half of the check lives outside the patterns. Testing the
        # patterns directly would pass while the real gate the dispatcher uses
        # said something else.
        return self.helper._fwc_rule_ok(rule)

    def test_maze_block_rules_are_accepted(self):
        for rule in (
            "rule family=ipv4 source address=192.168.1.5 drop",
            "rule family=ipv4 source address=192.168.1.5 "
            "log prefix=MAZE-BLOCK level=info limit value=3/m drop",
            "rule family=ipv6 source address=fe80::1 drop",
            # Hand-typed CIDRs from the Firewall tab. Narrowing the catch-all
            # check must not cost the legitimate wide-ish blocks.
            "rule family=ipv4 source address=10.0.0.0/8 drop",
            "rule family=ipv4 source address=192.168.0.0/16 drop",
            "rule family=ipv4 source address=192.168.1.5/24 drop",
            "rule family=ipv6 source address=2001:db8::/32 drop",
            "rule family=ipv4 port port=23 protocol=tcp drop",
            "rule source mac=aa:bb:cc:dd:ee:ff drop",
            "rule source mac=AA:BB:CC:DD:EE:FF "
            "log prefix=MAZE-BLOCK level=info limit value=3/m drop",
        ):
            self.assertTrue(self._allowed(rule), rule)

    def test_dangerous_rules_are_rejected(self):
        for rule in (
            "rule family=ipv4 source address=0.0.0.0/0 drop",
            "rule family=ipv6 source address=::/0 drop",
            # A /0 is a /0 whatever address is written in front of it, and
            # 0.0.0.0/1 plus 128.0.0.0/1 is the same black-hole in two rules.
            # Refusing the literal strings "0.0.0.0" and "::" caught neither:
            # adding a block needs no authorisation, removing one needs the
            # polkit admin prompt, so these went on silently and stayed.
            "rule family=ipv4 source address=1.2.3.4/0 drop",
            "rule family=ipv4 source address=0.0.0.0/1 drop",
            "rule family=ipv4 source address=128.0.0.0/1 drop",
            "rule family=ipv4 source address=10.0.0.0/7 drop",
            "rule family=ipv6 source address=2000::/0 drop",
            "rule family=ipv6 source address=::/1 drop",
            # Not an address at all — the old pattern's \d{1,3} accepted it.
            "rule family=ipv4 source address=999.1.1.1 drop",
            "rule family=ipv4 source address=1.2.3.4 accept",
            "rule family=ipv4 source address=1.2.3.4 drop accept",
            "rule family=ipv4 source address=1.2.3.4 masquerade",
            "rule family=ipv4 source address=1.2.3.4 "
            "forward-port port=22 protocol=tcp to-port=2222",
            "rule family=ipv4 source address=1.2.3.4 "
            "log prefix=EVIL level=info limit value=3/m drop",
            "rule family=ipv4 source address=1.2.3.4 "
            "log prefix=MAZE-X level=emerg limit value=9999/s drop",
            "rule source mac=aa:bb:cc:dd:ee:ff accept",
            "rule source mac=aa:bb:cc:dd:ee:ff drop accept",
            "rule source mac=not-a-mac drop",
            "rule source mac=aa:bb:cc:dd:ee:ff masquerade",
        ):
            self.assertFalse(self._allowed(rule), rule)

    def test_only_curated_flags_pass(self):
        for flag in ("--panic-on", "--direct", "--remove-service=ssh",
                     "--add-service=ssh", "--set-target=ACCEPT"):
            self.assertNotIn(flag, self.helper._FWC_SAFE_FLAGS)

    def test_default_zone_cannot_be_switched(self):
        """`--set-default-zone trusted` is a one-line firewall bypass available
        to anything running as the desktop user. No feature needs it."""
        self.assertNotIn("--set-default-zone", self.helper._FWC_SAFE_FLAGS)

    def test_state_changing_commands_are_audited(self):
        helper = self.helper
        logged: list[str] = []

        class FakeWriter:
            def get_extra_info(self, _):
                raise OSError("no socket in this test")

        async def spy(args, timeout=10.0):
            return helper._Completed(returncode=0)

        async def up():
            return True

        original = (helper._audit, helper._run, helper._firewalld_active)
        helper._audit = lambda w, what: logged.append(what)
        helper._run, helper._firewalld_active = spy, up
        try:
            asyncio.run(helper._dispatch(
                {"cmd": "fw_service", "action": "stop", "id": 1}, FakeWriter()))
            asyncio.run(helper._dispatch(
                {"cmd": "fw_service", "action": "is-active", "id": 2}, FakeWriter()))
            asyncio.run(helper._dispatch({"cmd": "ping", "id": 3}, FakeWriter()))
        finally:
            helper._audit, helper._run, helper._firewalld_active = original

        # The destructive one is recorded; queries and pings are not.
        self.assertEqual(logged, ["fw_service stop firewalld"])

    def test_service_control_is_limited_to_the_firewall_unit(self):
        self.assertEqual(self.helper._FW_UNIT, "firewalld")
        self.assertNotIn("sshd", self.helper._SVC_ALLOWED)

    def test_packet_handler_emits_the_expected_contract(self):
        """The capture thread is the one piece the detectors cannot work
        without, and it runs as root where nothing else can reach it. Drive it
        with crafted packets and assert what it publishes."""
        try:
            import scapy.all as sa
            from scapy.all import ARP, BOOTP, DHCP, Ether, ICMP, IP, TCP, UDP
        except Exception:
            self.skipTest("scapy is not installed")

        pushed: list[dict] = []
        original_push, original_sniff = self.helper._push, sa.sniff
        self.helper._push = pushed.append
        packets = [
            Ether() / ARP(op=1, psrc="10.0.0.9", hwsrc="aa:bb:cc:00:00:01",
                          pdst="10.0.0.5"),
            Ether() / IP(src="10.0.0.9", dst="10.0.0.5")
            / TCP(dport=22, flags="S"),
            Ether() / IP(src="10.0.0.9", dst="10.0.0.5")
            / TCP(dport=139, flags="FPU"),
            Ether() / IP(src="10.0.0.9", dst="10.0.0.5") / ICMP(type=8),
            Ether() / IP(src="10.0.0.1", dst="255.255.255.255")
            / UDP(sport=67, dport=68) / BOOTP()
            / DHCP(options=[("message-type", "offer"),
                            ("server_id", "10.0.0.1"), "end"]),
            # Ours: must never be reported as somebody else's activity.
            Ether() / IP(src="10.0.0.5", dst="1.1.1.1") / TCP(dport=443, flags="S"),
        ]
        # A wire-parsed DHCP packet numbers its message-type instead of naming
        # it; both encodings have to resolve to the same event.
        packets.append(Ether(bytes(packets[4])))
        try:
            sa.sniff = lambda **kw: [kw["prn"](p) for p in packets]
            self.helper._get_iface_ips = lambda iface: {"10.0.0.5"}
            self.helper._sniff_once("lo", self.helper._PushLimiter(400), 1)
        finally:
            self.helper._push, sa.sniff = original_push, original_sniff
            sa.conf.layers.unfilter()     # process-wide; other tests dissect

        kinds = [p["event"] for p in pushed]
        self.assertEqual(kinds, ["arp", "tcp", "tcp", "icmp", "dhcp", "dhcp"])
        self.assertEqual(pushed[0]["op"], 1)
        self.assertEqual(pushed[1]["flags"], "S")
        self.assertEqual(pushed[2]["flags"], "FPU")
        self.assertEqual(pushed[4]["mtype"], 2)
        self.assertEqual(pushed[5]["mtype"], 2)
        self.assertTrue(all(p.get("src") != "10.0.0.5" for p in pushed))

    def _capture(self, frames: list) -> list[dict]:
        """Feed wire bytes through the real capture path, as sniff() would
        after dissecting them, and return what the helper published."""
        import scapy.all as sa
        pushed: list[dict] = []
        original_push, original_sniff = self.helper._push, sa.sniff
        original_ips = self.helper._get_iface_ips
        self.helper._push = pushed.append
        self.helper._get_iface_ips = lambda iface: {"10.0.0.5"}

        def fake_sniff(**kw):
            # Dissect only now, after _sniff_once has limited the layers.
            for raw in frames:
                kw["prn"](sa.Ether(raw))

        try:
            sa.sniff = fake_sniff
            self.helper._sniff_once("lo", self.helper._PushLimiter(400), 1)
        finally:
            self.helper._push, sa.sniff = original_push, original_sniff
            self.helper._get_iface_ips = original_ips
            sa.conf.layers.unfilter()
        return pushed

    def test_tunnelled_frames_are_not_reported_as_on_link(self):
        """An ARP, DHCP offer or router advertisement inside a tunnel was
        published as seen on this link (F102): any host able to route a UDP
        datagram here could raise ARP-poisoning and rogue-DHCP alerts."""
        try:
            from scapy.all import (ARP, BOOTP, DHCP, IP, IPv6, UDP, Ether)
            from scapy.layers.inet6 import ICMPv6ND_RA
            from scapy.layers.vxlan import VXLAN
        except Exception:
            self.skipTest("scapy is not installed")
        offer = (BOOTP() / DHCP(options=[("message-type", "offer"),
                                         ("server_id", "10.0.0.66"), "end"]))
        outer = Ether() / IP(src="203.0.113.7", dst="10.0.0.5")
        frames = [bytes(f) for f in (
            outer / UDP(sport=68, dport=4789) / VXLAN()
            / Ether() / ARP(op=2, psrc="10.0.0.1", pdst="10.0.0.5",
                            hwsrc="02:00:00:00:00:66"),
            outer / UDP(sport=68, dport=4789) / VXLAN()
            / Ether() / IP(src="10.0.0.66") / UDP(sport=67, dport=68) / offer,
            Ether() / IP(src="203.0.113.7", dst="10.0.0.5", proto=41)
            / IPv6(src="fe80::66", dst="ff02::1") / ICMPv6ND_RA(),
            Ether() / IP(src="203.0.113.7", dst="10.0.0.5", proto=4)
            / IP(src="10.0.0.66", dst="255.255.255.255")
            / UDP(sport=67, dport=68) / offer,
        )]
        self.assertEqual(self._capture(frames), [])

    def test_dissection_stops_at_the_layers_the_handler_reads(self):
        """Application payloads (SMB on 445, DNS on 53, VXLAN on 4789) were
        parsed as root on every admitted packet and never read (F101)."""
        try:
            import scapy.all as sa
            from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, Raw
        except Exception:
            self.skipTest("scapy is not installed")
        seen: list[list[str]] = []
        frames = [bytes(f) for f in (
            Ether() / IP(src="10.0.0.9", dst="10.0.0.5")
            / TCP(sport=139, dport=445, flags="S") / Raw(b"\x00" * 40),
            Ether() / IP(src="10.0.0.5", dst="1.1.1.1")
            / UDP(sport=5555, dport=53) / DNS(qd=DNSQR(qname="example.com")),
        )]
        original_sniff, original_push = sa.sniff, self.helper._push
        original_ips = self.helper._get_iface_ips

        def fake_sniff(**kw):
            for raw in frames:
                pkt, names = sa.Ether(raw), []
                layer = pkt
                while layer:
                    names.append(type(layer).__name__)
                    layer = layer.payload
                seen.append(names)
                kw["prn"](pkt)

        try:
            sa.sniff = fake_sniff
            self.helper._push = lambda _e: None
            self.helper._get_iface_ips = lambda iface: {"10.0.0.5"}
            self.helper._sniff_once("lo", self.helper._PushLimiter(400), 1)
        finally:
            sa.sniff, self.helper._push = original_sniff, original_push
            self.helper._get_iface_ips = original_ips
            sa.conf.layers.unfilter()
        self.assertEqual(seen, [["Ether", "IP", "TCP", "Raw"],
                                ["Ether", "IP", "UDP", "Raw"]])

    def test_arp_claiming_our_address_is_passed_on_unless_it_is_ours(self):
        """A frame naming our address with another MAC is impersonation and
        was silently dropped as our own traffic (#9)."""
        try:
            from scapy.all import ARP, Ether
        except Exception:
            self.skipTest("scapy is not installed")
        ours = "02:00:00:00:00:05"
        frames = [bytes(f) for f in (
            Ether(src=ours) / ARP(op=2, psrc="10.0.0.5", hwsrc=ours,
                                  pdst="10.0.0.1"),
            Ether(src="aa:bb:cc:dd:ee:66")
            / ARP(op=2, psrc="10.0.0.5", hwsrc="aa:bb:cc:dd:ee:66",
                  pdst="10.0.0.1"),
        )]
        saved = self.helper._own_macs
        self.helper._own_macs = lambda: {ours}
        try:
            pushed = self._capture(frames)
        finally:
            self.helper._own_macs = saved
        self.assertEqual(len(pushed), 1)
        self.assertEqual(pushed[0]["mac"], "aa:bb:cc:dd:ee:66")
        self.assertTrue(pushed[0]["own"])

    def test_a_flood_cannot_starve_the_rare_critical_packets(self):
        """One shared 400/s budget let a SYN or who-has flood push a forged
        router advertisement or DHCP offer out as 'throttled' (#4)."""
        limits = self.helper._PushLimits()
        bulk = sum(1 for _ in range(5000) if limits.allow("bulk"))
        arp = sum(1 for _ in range(5000) if limits.allow("arp"))
        self.assertEqual(bulk, limits.BUDGETS["bulk"])
        self.assertEqual(arp, limits.BUDGETS["arp"])
        self.assertTrue(limits.allow("critical"))
        self.assertTrue(limits.allow("arp_reply"))

    def test_one_unreadable_packet_does_not_end_the_capture(self):
        """An exception out of the per-packet handler ended sniff() and left
        the detectors blind through a growing backoff."""
        try:
            import scapy.all as sa
            from scapy.all import ARP, Ether
        except Exception:
            self.skipTest("scapy is not installed")
        pushed: list[dict] = []
        calls = {"n": 0}

        def flaky_push(event):
            calls["n"] += 1
            if calls["n"] == 1:
                raise ValueError("boom")
            pushed.append(event)

        packets = [Ether() / ARP(op=1, psrc=f"10.0.0.{i}", pdst="10.0.0.5")
                   for i in (9, 10)]
        original_sniff, original_push = sa.sniff, self.helper._push
        original_ips = self.helper._get_iface_ips
        try:
            sa.sniff = lambda **kw: [kw["prn"](p) for p in packets]
            self.helper._push = flaky_push
            self.helper._get_iface_ips = lambda iface: {"10.0.0.5"}
            self.helper._sniff_once("lo", self.helper._PushLimiter(400), 1)
        finally:
            sa.sniff, self.helper._push = original_sniff, original_push
            self.helper._get_iface_ips = original_ips
            sa.conf.layers.unfilter()
        self.assertEqual([p["src"] for p in pushed], ["10.0.0.10"])

    def test_slow_command_cannot_freeze_the_helper(self):
        """A hung external command must not take the daemon down with it.

        This is not hypothetical: with firewalld stopped, `firewall-cmd` waits
        on D-Bus activation, and the GUI polls the rule list on a timer. Run
        straight from the coroutine, those calls wedged the event loop so
        completely that even `ping` went unanswered. A REAL child process here
        (sleep), not a stand-in: what is being proved is that the child is
        killed at the deadline, not merely abandoned.
        """
        helper = self.helper
        pid_file = Path(tempfile.mkdtemp()) / "pid"

        async def scenario():
            started = asyncio.get_running_loop().time()
            slow = asyncio.create_task(helper._run(
                ["sh", "-c", f'echo $$ > "{pid_file}"; exec sleep 30'], timeout=0.5))
            # Generous on purpose: the point is that ping is answered AT ALL
            # while a command hangs, not how fast this machine is.
            pong = await asyncio.wait_for(
                helper._dispatch({"cmd": "ping", "id": 1}, None), timeout=5.0)
            result = await slow
            return pong, result, asyncio.get_running_loop().time() - started

        pong, result, elapsed = asyncio.run(scenario())
        self.assertTrue(pong["ok"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("timed out", result.stderr)
        self.assertLess(elapsed, 10.0,
                        "the helper waited for the hung command to finish")
        pid = int(pid_file.read_text())
        self.assertFalse(Path(f"/proc/{pid}").exists(),
                         "the timed-out child is still running")

    def test_an_abandoned_command_dies_with_its_request(self):
        """Stopping the helper cancels in-flight requests; their children must
        die with them. With worker threads they could not be cancelled, and
        `systemctl stop` waited out its timeout and SIGKILLed the helper."""
        helper = self.helper
        pid_file = Path(tempfile.mkdtemp()) / "pid"

        async def scenario():
            task = asyncio.create_task(helper._run(
                ["sh", "-c", f'echo $$ > "{pid_file}"; exec sleep 30'], timeout=60.0))
            for _ in range(100):                     # wait for the child to start
                if pid_file.exists() and pid_file.read_text().strip():
                    break
                await asyncio.sleep(0.02)
            started = asyncio.get_running_loop().time()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            return asyncio.get_running_loop().time() - started

        elapsed = asyncio.run(scenario())
        self.assertLess(elapsed, 2.0)
        pid = int(pid_file.read_text())

        def running() -> bool:
            # A zombie (state Z) has exited; it only waits for its parent — this
            # test's closed event loop — to collect it. The helper's loop keeps
            # running and reaps it.
            try:
                stat = Path(f"/proc/{pid}/stat").read_text()
            except FileNotFoundError:
                return False
            return stat[stat.rindex(")") + 2] != "Z"

        for _ in range(50):
            if not running():
                break
            time.sleep(0.02)
        self.assertFalse(running(), "the cancelled request left its child running")

    def test_sigterm_stops_the_helper_while_the_gui_is_connected(self):
        """The GUI never disconnects, and since Python 3.12 the server's
        shutdown waits for every connection to end on its own — so every
        `systemctl stop/restart maze-guard` with a window open timed out and
        ended in SIGKILL. The helper must hang up on its clients itself."""
        import signal as _signal
        import socket as _socket
        helper = self.helper
        # A short directory: AF_UNIX paths are limited to 108 bytes.
        d = tempfile.mkdtemp(prefix="mg", dir="/tmp")
        sock_path = os.path.join(d, "t.sock")
        saved = (helper._SOCK_DIR, helper._sniff_thread, helper._peer_allowed)
        helper._SOCK_DIR = d
        helper._sniff_thread = lambda iface: None
        helper._peer_allowed = lambda w: True

        async def scenario():
            server = asyncio.create_task(helper._serve(sock_path, "lo"))
            for _ in range(100):
                if os.path.exists(sock_path):
                    break
                await asyncio.sleep(0.02)
            reader, writer = await asyncio.open_unix_connection(sock_path)
            await asyncio.sleep(0.1)                 # connected and idle, like the GUI
            started = asyncio.get_running_loop().time()
            os.kill(os.getpid(), _signal.SIGTERM)    # handled by the helper's loop
            await asyncio.wait_for(server, timeout=5.0)
            elapsed = asyncio.get_running_loop().time() - started
            writer.close()
            return elapsed

        try:
            elapsed = asyncio.run(scenario())
        finally:
            helper._SOCK_DIR, helper._sniff_thread, helper._peer_allowed = saved
            shutil.rmtree(d, ignore_errors=True)
        self.assertLess(elapsed, 2.0)

    def test_a_command_that_cannot_start_is_reported_not_raised(self):
        r = asyncio.run(self.helper._run(["/nonexistent/maze-selftest-cmd"]))
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(r.stderr)

    def test_an_unreadable_firewall_state_is_not_cached_as_not_installed(self):
        """A failed probe used to read as "firewalld is not installed" (the
        GUI's "Unavailable") and that wrong answer was cached."""
        helper = self.helper

        async def failing(args, timeout=10.0):
            return helper._Completed(stderr="timed out after 5.0s")

        saved = (helper._run, helper._fw_unit_installed)
        helper._run, helper._fw_unit_installed = failing, (lambda: True)
        helper._fw_forget()
        try:
            resp = asyncio.run(helper._dispatch({"cmd": "fw_state", "id": 7}, None))
            self.assertFalse(resp["ok"])
            self.assertIn("could not read the firewalld state", resp["err"])
            self.assertTrue(resp["data"]["installed"])
            self.assertIsNone(helper._fw_cached("state"))
        finally:
            helper._run, helper._fw_unit_installed = saved
            helper._fw_forget()

    def test_firewall_commands_are_skipped_when_firewalld_is_down(self):
        helper = self.helper
        original = helper._firewalld_active
        saved_audit, helper._audit = helper._audit, lambda w, s: None
        ran: list[list[str]] = []

        async def scenario():
            async def down():
                return False

            async def spy(args, timeout=10.0):
                ran.append(args)
                return helper._Completed(returncode=0)

            helper._firewalld_active = down
            original_run, helper._run = helper._run, spy
            try:
                return (await helper._dispatch({"cmd": "fw_list_all", "id": 1}, None),
                        await helper._dispatch(
                            {"cmd": "fw_cmd", "id": 2,
                             "args": ["firewall-cmd", "--reload"]}, None))
            finally:
                helper._firewalld_active = original
                helper._run = original_run
                helper._audit = saved_audit

        list_all, fw_cmd = asyncio.run(scenario())
        self.assertEqual(ran, [], "firewall-cmd was invoked against a dead firewalld")
        self.assertIn("not running", list_all.get("err", ""))
        self.assertFalse(fw_cmd["ok"])
        self.assertIn("not running", fw_cmd.get("err", ""))

    # ── consent for protection-disabling requests ─────────────────────────

    def _authz_harness(self, granted: bool):
        """Drive _dispatch with polkit stubbed to grant or refuse."""
        helper = self.helper
        ran: list[list[str]] = []

        async def spy(args, timeout=10.0):
            ran.append(args)
            return helper._Completed(returncode=0)

        async def up():
            return True

        async def verdict(writer, what, action=None, detail=""):
            return (True, "") if granted else (False, "authorisation was declined")

        saved = (helper._run, helper._firewalld_active,
                 helper._authorized, helper._audit)
        helper._run, helper._firewalld_active = spy, up
        helper._authorized, helper._audit = verdict, lambda w, s: None

        def restore():
            (helper._run, helper._firewalld_active,
             helper._authorized, helper._audit) = saved

        return ran, restore

    def test_stopping_the_firewall_requires_consent(self):
        ran, restore = self._authz_harness(granted=False)
        try:
            resp = asyncio.run(self.helper._dispatch(
                {"cmd": "fw_service", "action": "stop", "id": 1}, None))
        finally:
            restore()
        self.assertFalse(resp["ok"])
        self.assertEqual(ran, [], "the firewall was stopped without consent")

    def test_granted_consent_lets_the_stop_through(self):
        ran, restore = self._authz_harness(granted=True)
        try:
            resp = asyncio.run(self.helper._dispatch(
                {"cmd": "fw_service", "action": "stop", "id": 1}, None))
        finally:
            restore()
        self.assertTrue(resp["ok"])
        self.assertEqual(ran, [["systemctl", "stop", "firewalld"]])

    def test_lowering_the_shield_and_unblocking_require_consent(self):
        for args in (["firewall-cmd", "--permanent", "--zone", "public",
                      "--set-target=default"],
                     ["firewall-cmd", "--permanent", "--zone", "public",
                      "--remove-rich-rule",
                      "rule family=ipv4 source address=10.0.0.9 drop"]):
            ran, restore = self._authz_harness(granted=False)
            try:
                resp = asyncio.run(self.helper._dispatch(
                    {"cmd": "fw_cmd", "args": args, "id": 1}, None))
            finally:
                restore()
            self.assertFalse(resp["ok"], args)
            self.assertEqual(ran, [], f"ran without consent: {args}")

    def test_protective_actions_are_never_gated(self):
        """Blocking an attacker, raising the shield and starting the firewall
        must stay friction-free — including the automatic block, which has no
        user present to answer a prompt."""
        for req in (
            {"cmd": "fw_cmd", "id": 1,
             "args": ["firewall-cmd", "--permanent", "--zone", "public",
                      "--add-rich-rule",
                      "rule family=ipv4 source address=10.0.0.9 drop"]},
            {"cmd": "fw_cmd", "id": 2,
             "args": ["firewall-cmd", "--permanent", "--zone", "public",
                      "--set-target=DROP"]},
            {"cmd": "fw_service", "action": "start", "id": 3},
            {"cmd": "fw_cmd", "id": 4, "args": ["firewall-cmd", "--reload"]},
        ):
            # Consent is stubbed to REFUSE; these must succeed anyway, which
            # proves they never consult it.
            ran, restore = self._authz_harness(granted=False)
            try:
                resp = asyncio.run(self.helper._dispatch(req, None))
            finally:
                restore()
            self.assertTrue(resp["ok"], req)
            self.assertTrue(ran, f"never executed: {req}")

    def test_routine_cleanup_is_not_treated_as_a_downgrade(self):
        """Removing Maze Guard's own mDNS/NetBIOS port rules happens on every
        profile change. Prompting for a password there would put a dialog in
        front of an ordinary profile switch, and exposes the user to nothing."""
        needs = self.helper._needs_consent
        for proto, port in (("udp", 5353), ("udp", 137), ("udp", 138)):
            self.assertEqual(needs(
                ["firewall-cmd", "--permanent", "--remove-rich-rule",
                 f"rule family=ipv4 port port={port} protocol={proto} drop"]), "")
        self.assertEqual(needs(["firewall-cmd", "--reload"]), "")
        self.assertEqual(needs(["firewall-cmd", "--permanent", "--zone",
                                "public", "--set-target=DROP"]), "")

    def test_real_downgrades_are_recognised(self):
        needs = self.helper._needs_consent
        self.assertIn("shield", needs(["firewall-cmd", "--permanent", "--zone",
                                       "public", "--set-target=default"]))
        self.assertIn("attacker", needs(
            ["firewall-cmd", "--permanent", "--remove-rich-rule",
             "rule family=ipv4 source address=10.0.0.9 drop"]))
        # A MAC block is an attacker block too (it outlives a DHCP renewal).
        self.assertIn("attacker", needs(
            ["firewall-cmd", "--permanent", "--remove-rich-rule",
             "rule source mac=aa:bb:cc:dd:ee:ff drop"]))

    def test_polkit_subject_is_pinned_against_pid_reuse(self):
        """A bare pid can be recycled between check and act; the subject must
        carry the process start time and uid too."""
        helper = self.helper
        calls: list[list[str]] = []

        async def spy(args, timeout=10.0):
            calls.append(args)
            return helper._Completed(returncode=0)

        saved_run, saved_cred = helper._run, helper._peer_cred
        saved_audit, helper._audit = helper._audit, lambda w, s: None
        helper._run = spy
        helper._peer_cred = lambda w: (4242, 1000)
        try:
            with unittest.mock.patch.object(helper, "_proc_start_time",
                                            return_value=99887766):
                ok, _ = asyncio.run(helper._authorized(None, "stop"))
        finally:
            helper._run, helper._peer_cred = saved_run, saved_cred
            helper._audit = saved_audit

        self.assertTrue(ok)
        self.assertIn("--process", calls[0])
        self.assertEqual(calls[0][calls[0].index("--process") + 1],
                         "4242,99887766,1000")
        self.assertIn("--allow-user-interaction", calls[0])

    def test_consent_is_denied_when_the_caller_cannot_be_identified(self):
        helper = self.helper
        saved = helper._peer_cred
        helper._peer_cred = lambda w: (-1, -1)
        try:
            ok, why = asyncio.run(helper._authorized(None, "stop"))
        finally:
            helper._peer_cred = saved
        self.assertFalse(ok)
        self.assertIn("identify", why)

    def test_push_limiter_caps_the_flood(self):
        limiter = self.helper._PushLimiter(5)
        allowed = sum(1 for _ in range(100) if limiter.allow())
        self.assertEqual(allowed, 5)

    def test_capture_filter_excludes_established_traffic(self):
        # An ACK-bearing packet belongs to a real conversation; admitting those
        # would push ordinary browsing through the whole detection pipeline.
        self.assertIn("tcp[tcpflags] & tcp-ack = 0", self.helper._SNIFF_BPF)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class ThreatLevelDisplayTests(unittest.TestCase):
    """The header shows the worst level seen, not the most recent one.

    Blocking an attacker (DANGEROUS) is now followed by the recon result
    (SUSPICIOUS) a few seconds later; last-event-wins downgraded the header to
    SUSPICIOUS while the firewall block was still in force.
    """

    def test_a_later_lesser_event_does_not_downgrade(self):
        level = escalate(ThreatLevel.SAFE, ThreatLevel.DANGEROUS)
        level = escalate(level, ThreatLevel.SUSPICIOUS)
        self.assertEqual(level, ThreatLevel.DANGEROUS)

    def test_escalation_still_works(self):
        level = escalate(ThreatLevel.SAFE, ThreatLevel.SUSPICIOUS)
        self.assertEqual(escalate(level, ThreatLevel.DANGEROUS),
                         ThreatLevel.DANGEROUS)

    def test_safe_never_overrides_anything(self):
        self.assertEqual(escalate(ThreatLevel.SUSPICIOUS, ThreatLevel.SAFE),
                         ThreatLevel.SUSPICIOUS)
