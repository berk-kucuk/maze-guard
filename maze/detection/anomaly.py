"""
Anomaly and correlation engine.

The other detectors each answer one question in isolation: is this ARP reply a
lie, is this source touching too many ports. This module answers the two
questions none of them can:

* **Is the shape of the traffic itself wrong?** Host discovery — ARP who-has
  storms, ICMP sweeps, the odd probe types (timestamp, address-mask) — never
  trips a per-packet rule, because every individual packet is legitimate. It is
  the *distribution* that gives a scanner away. Same for a second DHCP server
  appearing on a link that had exactly one.

* **Do separate detections describe one attacker?** An ARP spoof and a port
  scan half a minute apart are two rows in an event log. From the same source
  they are one intrusion, and that is worth saying out loud.
"""
import asyncio
import time
from collections import defaultdict
from dataclasses import dataclass, field

from maze.core.events import Event, EventBus, EventType, ThreatLevel
from maze.core.verify import (FAIL, PASS, Verdict, WARN,
                              capture_feed, merge)
from maze.utils.logger import log
from maze.utils.ipaddr import AddressSet
from maze.utils.network_info import link_epoch

# Discovery windows. Deliberately short: a sweep is defined by doing many things
# quickly, and a long window would let ordinary background chatter accumulate
# into something that looks like one.
_DISCOVERY_WINDOW = 60.0
_ARP_SCAN_HOSTS   = 20      # distinct who-has targets from one source
_ICMP_SWEEP_HOSTS = 10      # distinct destinations pinged by one source
_MAC_CLAIM_LIMIT  = 5       # distinct IPs one MAC may answer for ...
_MAC_CLAIM_WINDOW = 300.0   # ... within this many seconds

# Right after joining a network every router on it answers our Router
# Solicitation at once. Two of them in that burst is a dual-router or mesh
# setup far more often than an attack, so it is noted, not alarmed; a router
# that turns up later, on a link that already had one, is the MITM shape.
_RA_LEARN_WINDOW = 30.0

# A source must stay quiet this long before the same anomaly is reported again.
_COOLDOWN = 600.0
# Bounds on per-source state. Every key here comes from a sniffed field an
# on-link attacker chooses freely (ARP psrc/hwsrc/pdst, ICMP src/dst); without
# a ceiling a stream of forged identities grew these tables until the network
# changed. A home or café LAN has nowhere near this many real senders.
_MAX_SOURCES = 2048
_MAX_WINDOW_ITEMS = 1024
_MAX_ALERT_KEYS = 4096

# Two different hostile detections about one source inside this window are
# treated as one campaign.
_CORRELATION_WINDOW = 900.0

# ICMP types that carry no legitimate purpose on a modern network and show up
# almost exclusively in host-discovery tooling.
_RECON_ICMP = {13: "timestamp request", 17: "address-mask request"}

# Event types that count as hostile when correlating.
_HOSTILE = {
    EventType.ARP_SPOOF, EventType.ARP_SCAN, EventType.PORT_SCAN,
    EventType.STEALTH_SCAN, EventType.HOST_SWEEP, EventType.ROGUE_DHCP,
    EventType.ROGUE_RA, EventType.DNS_SPOOF, EventType.SSL_STRIP,
    EventType.ROGUE_AP,
}
# Detections whose "macs" are the Ethernet source addresses of the frames that
# made them. Only these may vouch for a chain's source: an ARP event's MAC is
# the sender-hardware field the sender wrote itself, and the other kinds carry
# none at all.
_FRAME_MAC_KINDS = {EventType.PORT_SCAN.value, EventType.STEALTH_SCAN.value}


@dataclass
class _Window:
    """Set of observations from one source, valid for a fixed period."""
    started: float
    items: set = field(default_factory=set)
    packets: int = 0

    def add(self, item, now: float, window: float) -> None:
        if now - self.started > window:
            self.started = now
            self.items.clear()
            self.packets = 0
        # Every threshold is far below this; past it the count stops growing
        # but the source is already well over any alert limit.
        if len(self.items) < _MAX_WINDOW_ITEMS:
            self.items.add(item)
        self.packets += 1


class AnomalyDetector:
    """Network-shape anomalies plus cross-detector correlation."""

    def __init__(self, interface: str, whitelist: list[str] | None = None):
        self.interface = interface
        self._whitelist = AddressSet.of(whitelist)
        self._bus: EventBus | None = None
        self._helper = None
        self._gw_ip: str = ""
        self._gw_mac: str = ""
        self._epoch: tuple | None = None
        self._epoch_started = time.monotonic()

        self._arp_probes: dict[str, _Window] = {}
        self._icmp_probes: dict[str, _Window] = {}
        self._mac_claims: dict[str, _Window] = {}
        self._dhcp_servers: dict[str, float] = {}
        self._routers: dict[str, float] = {}     # IPv6 RA senders
        self._last_alert: dict[tuple, float] = {}

        # src -> {event_type_value: (last_ts, message, frame_macs)}
        self._hostile: dict[str, dict[str, tuple[float, str, tuple[str, ...]]]] = \
            defaultdict(dict)
        self._chained: dict[str, float] = {}
        self._gw_task: asyncio.Task | None = None
        self._live = False       # whether the packet feed is connected
        self._seen = 0           # packets accepted, for the self-test

    # ── lifecycle ─────────────────────────────────────────────────────────

    async def start(self, bus: EventBus, helper=None) -> None:
        self._bus = bus
        self._helper = helper
        await self._refresh_gateway()
        self._epoch = await asyncio.to_thread(link_epoch, self.interface)
        self._epoch_started = time.monotonic()
        self._live = bool(helper and helper.is_connected())
        if self._live:
            helper.on_event(self._on_packet)
        else:
            log.warning("AnomalyDetector: helper unavailable — "
                        "discovery-sweep detection is degraded")
        bus.subscribe_all(self._on_event)
        self._gw_task = asyncio.create_task(self._gateway_loop())

    def status_detail(self) -> str:
        if not self._live:
            return ("no packet feed — sweeps and rogue DHCP are invisible; "
                    "only cross-detector correlation is running")
        return (f"{len(self._arp_probes)} ARP sources · "
                f"{len(self._dhcp_servers)} DHCP server(s) · "
                f"{len(self._routers)} IPv6 router(s) seen")

    async def verify(self) -> Verdict:
        """Run a synthetic host-discovery sweep through a disposable copy.

        Nothing is sent on the wire and nothing on the system is touched: the
        packets are handed straight to the analysis path, which is the half
        that can silently stop working. Whether real packets are arriving is a
        separate question, answered from the feed counter.
        """
        probe = AnomalyDetector(self.interface)
        fired: list[Event] = []

        class _Sink(EventBus):
            async def emit(self, event):
                fired.append(event)

        probe._bus = _Sink()
        for n in range(_ARP_SCAN_HOSTS + 2):
            await probe._on_arp({"event": "arp", "op": 1, "src": "198.51.100.9",
                                 "mac": "de:ad:be:ef:00:01",
                                 "dst": f"198.51.100.{n + 10}"})
        if not fired:
            alarm = Verdict(FAIL,
                            f"a synthetic {_ARP_SCAN_HOSTS + 2}-host ARP sweep "
                            f"raised nothing — discovery detection is broken")
        else:
            alarm = Verdict(PASS,
                            f"a synthetic ARP sweep raised "
                            f"'{fired[0].type.value}' as it should",
                            [fired[0].message])

        if not self._live:
            feed = Verdict(FAIL,
                           "no packet feed — ARP sweeps, ping sweeps and rogue "
                           "DHCP servers are all invisible; only correlation "
                           "between other detectors still runs")
        else:
            feed = await capture_feed(self._helper, "helper", self._seen,
                                      "discovery packets")
            if self._dhcp_servers:
                feed.evidence.append(f"{len(self._dhcp_servers)} DHCP "
                                     f"server(s) seen on this network")
        return merge(alarm, feed)

    async def stop(self) -> None:
        if self._helper is not None:
            self._helper.off_event(self._on_packet)
        if self._bus is not None:
            self._bus.unsubscribe_all(self._on_event)
        if self._gw_task:
            self._gw_task.cancel()
            self._gw_task = None

    def network_changed(self) -> None:
        """Start over on a new network.

        Nothing here was per-network before: the home router stayed "the"
        DHCP server and "the" IPv6 router forever, so joining any other network
        reported its perfectly ordinary router as a second, rogue one.
        """
        self._arp_probes.clear()
        self._icmp_probes.clear()
        self._mac_claims.clear()
        self._dhcp_servers.clear()
        self._routers.clear()
        self._last_alert.clear()
        self._hostile.clear()
        self._chained.clear()
        self._gw_ip = self._gw_mac = ""
        self._epoch_started = time.monotonic()

    async def _check_epoch(self) -> None:
        """Reset if the link was re-established since we last looked.

        Asked on every DHCP and RA packet, not just from the slow loop: those
        packets arrive in the first seconds on a new network, before any timer
        would have noticed the move.
        """
        try:
            epoch = await asyncio.to_thread(link_epoch, self.interface)
        except Exception:
            return
        if epoch is None or epoch == self._epoch:
            return
        if self._epoch is not None:
            log.info("AnomalyDetector: link re-established — new baseline")
            self.network_changed()
            await self._refresh_gateway()
        self._epoch = epoch

    async def _gateway_loop(self) -> None:
        while True:
            await asyncio.sleep(60)
            try:
                await self._check_epoch()
                await self._refresh_gateway()
            except asyncio.CancelledError:
                raise
            except Exception as exc:     # never let one bad read end the loop
                log.debug(f"AnomalyDetector: gateway check failed — {exc}")

    async def _refresh_gateway(self) -> None:
        try:
            from maze.detection.arp_watch import _get_gateway_info
            gw_ip, gw_mac = await asyncio.to_thread(
                _get_gateway_info, self.interface)
            if gw_ip:
                self._gw_ip = gw_ip
                self._gw_mac = gw_mac or ""
        except Exception:
            pass

    # ── packet feed ───────────────────────────────────────────────────────

    async def _on_packet(self, msg: dict) -> None:
        kind = msg.get("event")
        self._seen += 1
        try:
            if kind == "arp":
                await self._on_arp(msg)
            elif kind == "icmp":
                await self._on_icmp(msg)
            elif kind == "dhcp":
                await self._on_dhcp(msg)
            elif kind == "ra":
                await self._on_router_advert(msg)
        except Exception as exc:
            log.debug(f"anomaly packet handling failed: {exc}")

    async def _on_arp(self, msg: dict) -> None:
        src = msg.get("src", "")
        mac = msg.get("mac", "")
        if not src or src in self._whitelist:
            return

        if msg.get("own"):
            # Another machine's MAC claiming THIS machine's address: the
            # helper only forwards these when the MAC is none of ours. Either
            # an address conflict or someone impersonating us to the gateway
            # so our traffic goes to them (audit #9). The gateway's own MAC is
            # exempt: proxy-ARP on client-isolated WiFi answers for everyone.
            if mac and mac.lower() != self._gw_mac.lower() \
                    and self._may_alert(("ownclaim", mac.lower())):
                await self._emit(Event(
                    type=EventType.ANOMALY, level=ThreatLevel.DANGEROUS,
                    message=(f"Another device ({mac}) is claiming this "
                             f"machine's address {src} — an address conflict, "
                             f"or someone impersonating this machine to "
                             f"intercept its traffic"),
                    # No "ip"/"src": the address is ours, not an attacker's,
                    # and nothing must scan or block it.
                    data={"mac": mac, "claimed_ip": src,
                          "technique": "own_address_claim"},
                ))
            return

        # One MAC answering for a growing list of addresses is what a poisoning
        # tool looks like from the side. Routers do it legitimately via proxy
        # ARP — guest and hotel WiFi with client isolation answer for every
        # client with the router's own MAC — so the gateway is exempt by
        # address *and* by MAC. Claims age out: a host that renumbered a few
        # times over a day is not answering for five addresses at once.
        if int(msg.get("op", 2)) == 2 and mac and src != self._gw_ip \
                and mac.lower() != self._gw_mac.lower():
            now = time.monotonic()
            win = self._window_for(self._mac_claims, mac, now, _MAC_CLAIM_WINDOW)
            win.add(src, now, _MAC_CLAIM_WINDOW)
            claims = win.items
            if len(claims) >= _MAC_CLAIM_LIMIT and self._may_alert(("macclaim", mac)):
                await self._emit(Event(
                    type=EventType.ANOMALY, level=ThreatLevel.DANGEROUS,
                    message=(f"One MAC ({mac}) is answering ARP for "
                             f"{len(claims)} different addresses — consistent "
                             f"with ARP cache poisoning"),
                    # No "ip": every claimed address is a victim, not the
                    # attacker — whose own address this packet does not say.
                    data={"mac": mac, "claimed_ips": sorted(claims)[:20],
                          "technique": "arp_poisoning"},
                ))
            return

        if int(msg.get("op", 2)) != 1:
            return
        target = msg.get("dst", "")
        if not target:
            return
        now = time.monotonic()
        win = self._window_for(self._arp_probes, src, now, _DISCOVERY_WINDOW)
        win.add(target, now, _DISCOVERY_WINDOW)
        if len(win.items) >= _ARP_SCAN_HOSTS and self._may_alert(("arpscan", src)):
            await self._emit(Event(
                type=EventType.ARP_SCAN, level=ThreatLevel.SUSPICIOUS,
                message=(f"Host discovery from {src}: ARP requests for "
                         f"{len(win.items)} addresses in "
                         f"{_DISCOVERY_WINDOW:.0f}s — someone is mapping the "
                         f"network"),
                data={"src": src, "hosts_probed": len(win.items),
                      "packets": win.packets, "technique": "arp_sweep"},
            ))

    async def _on_icmp(self, msg: dict) -> None:
        src = msg.get("src", "")
        if not src or src in self._whitelist:
            return
        icmp_type = int(msg.get("type", 8))

        if icmp_type in _RECON_ICMP and self._may_alert(("icmprecon", src)):
            await self._emit(Event(
                type=EventType.HOST_SWEEP, level=ThreatLevel.SUSPICIOUS,
                message=(f"Recon probe from {src}: ICMP "
                         f"{_RECON_ICMP[icmp_type]} — a fingerprinting "
                         f"technique, not normal traffic"),
                data={"src": src, "icmp_type": icmp_type,
                      "technique": "icmp_recon"},
            ))
            return

        dst = msg.get("dst", "")
        if not dst:
            return
        now = time.monotonic()
        win = self._window_for(self._icmp_probes, src, now, _DISCOVERY_WINDOW)
        win.add(dst, now, _DISCOVERY_WINDOW)
        if len(win.items) >= _ICMP_SWEEP_HOSTS and self._may_alert(("ping", src)):
            await self._emit(Event(
                type=EventType.HOST_SWEEP, level=ThreatLevel.SUSPICIOUS,
                message=(f"Ping sweep from {src}: {len(win.items)} hosts "
                         f"probed in {_DISCOVERY_WINDOW:.0f}s"),
                data={"src": src, "hosts_probed": len(win.items),
                      "packets": win.packets, "technique": "ping_sweep"},
            ))

    async def _on_dhcp(self, msg: dict) -> None:
        """A second DHCP server on the link is a classic MITM setup: hand out a
        lease pointing at yourself as gateway and DNS, and the victim routes
        everything through you."""
        server = msg.get("server") or msg.get("src", "")
        if not server or server in self._whitelist:
            return
        await self._check_epoch()
        now = time.monotonic()
        if server not in self._dhcp_servers:
            self._dhcp_servers[server] = now
            # The first server seen is the incumbent — on a healthy network it
            # is the only one, and it is usually the gateway.
            if len(self._dhcp_servers) == 1:
                return
        if len(self._dhcp_servers) > 1 and self._may_alert(("dhcp", server)):
            others = [s for s in self._dhcp_servers if s != server]
            await self._emit(Event(
                type=EventType.ROGUE_DHCP, level=ThreatLevel.DANGEROUS,
                message=(f"Second DHCP server on this network: {server} "
                         f"(existing: {', '.join(others[:3])}) — a rogue lease "
                         f"can redirect your gateway and DNS"),
                data={"src": server, "ip": server,
                      "known_servers": sorted(self._dhcp_servers),
                      "technique": "rogue_dhcp"},
            ))

    async def _on_router_advert(self, msg: dict) -> None:
        """A second IPv6 router on the link is the v6 MITM.

        A forged Router Advertisement needs no lease, no race and no reply from
        anyone: hosts configure themselves from it and route through whoever
        sent it. It is the same attack as rogue DHCP with none of the timing,
        which is why it gets the same weight.

        A router that withdraws itself (lifetime 0) is not a new router — that
        is how a legitimate one leaves — so it is recorded but never alerted on.
        """
        src = msg.get("src", "")
        if not src or src in self._whitelist:
            return
        await self._check_epoch()
        now = time.monotonic()
        known = src in self._routers
        self._routers[src] = now
        if int(msg.get("lifetime", 0)) == 0:
            return
        if known or len(self._routers) < 2:
            # The first advertiser is the incumbent; on a healthy link it is
            # the only one, and it is the router.
            return
        if not self._may_alert(("ra", src)):
            return
        others = [r for r in self._routers if r != src]
        if now - self._epoch_started < _RA_LEARN_WINDOW:
            await self._emit(Event(
                type=EventType.ANOMALY, level=ThreatLevel.SUSPICIOUS,
                message=(f"More than one IPv6 router on this network: {src} "
                         f"and {', '.join(others[:3])} — normal for mesh or "
                         f"double-router setups; a router appearing later "
                         f"would be reported as rogue"),
                data={"src": src, "ip": src,
                      "known_routers": sorted(self._routers),
                      "technique": "multiple_routers"},
            ))
            return
        await self._emit(Event(
            type=EventType.ROGUE_RA, level=ThreatLevel.DANGEROUS,
            message=(f"Second IPv6 router advertising on this network: {src} "
                     f"(existing: {', '.join(others[:3])}) — a forged router "
                     f"advertisement routes your IPv6 traffic through it"),
            data={"src": src, "ip": src, "known_routers": sorted(self._routers),
                  "lifetime": msg.get("lifetime", 0),
                  "technique": "rogue_ra"},
        ))

    # ── correlation ───────────────────────────────────────────────────────

    async def _on_event(self, event: Event) -> None:
        """Watch the bus for hostile findings and join them up by source."""
        if event.type not in _HOSTILE:
            return
        src = (event.data or {}).get("src") or (event.data or {}).get("ip")
        if not src:
            return
        now = time.monotonic()
        seen = self._hostile[src]
        kind = event.type.value
        frame_macs: tuple[str, ...] = ()
        if kind in _FRAME_MAC_KINDS:
            raw = (event.data or {}).get("macs") or []
            if isinstance(raw, (list, tuple, set)):
                frame_macs = tuple(str(m).lower() for m in raw if m)
        seen[kind] = (now, event.message, frame_macs)
        # Forget stages that have aged out of the campaign window.
        for old, (ts, _msg, _macs) in list(seen.items()):
            if now - ts > _CORRELATION_WINDOW:
                del seen[old]
        if len(seen) < 2:
            return
        if now - self._chained.get(src, 0.0) < _COOLDOWN:
            return
        self._chained[src] = now
        stages = sorted(seen)
        # The frame sources of the joined scans, if any. The engine compares
        # them with the kernel's ARP entry before it blocks or sweeps; a chain
        # with none (only ARP/ICMP/DHCP stages, all forgeable from another
        # host) is reported but not acted on automatically (audit F105).
        macs = sorted({m for _ts, _msg, ms in seen.values() for m in ms})
        await self._emit(Event(
            type=EventType.ATTACK_CHAIN, level=ThreatLevel.DANGEROUS,
            message=(f"Coordinated attack from {src}: "
                     f"{len(stages)} distinct techniques "
                     f"({', '.join(s.replace('_', ' ') for s in stages)}) "
                     f"within {_CORRELATION_WINDOW / 60:.0f} minutes"),
            data={"src": src, "ip": src, "stages": stages, "macs": macs,
                  "technique": "multi_stage"},
        ))

    # ── helpers ───────────────────────────────────────────────────────────

    @staticmethod
    def _window_for(table: dict, key: str, now: float, window: float) -> "_Window":
        """``table[key]``, creating it — but never growing ``table`` past
        _MAX_SOURCES. Expired windows go first, then the oldest."""
        win = table.get(key)
        if win is not None:
            return win
        if len(table) >= _MAX_SOURCES:
            for k in [k for k, w in table.items() if now - w.started > window]:
                del table[k]
            while len(table) >= _MAX_SOURCES:
                oldest = min(table, key=lambda k: table[k].started)
                del table[oldest]
        win = table[key] = _Window(started=now)
        return win

    def _may_alert(self, key: tuple) -> bool:
        now = time.monotonic()
        if now - self._last_alert.get(key, 0.0) < _COOLDOWN:
            return False
        if len(self._last_alert) >= _MAX_ALERT_KEYS:
            for k in [k for k, t in self._last_alert.items() if now - t >= _COOLDOWN]:
                del self._last_alert[k]
            if len(self._last_alert) >= _MAX_ALERT_KEYS:
                # Still full of live cooldowns: drop the oldest half.
                for k in sorted(self._last_alert, key=self._last_alert.get)[:_MAX_ALERT_KEYS // 2]:
                    del self._last_alert[k]
        self._last_alert[key] = now
        return True

    async def _emit(self, event: Event) -> None:
        if self._bus:
            await self._bus.emit(event)
