"""
Maze Guard privileged helper.

Runs as root — normally as a systemd system service (daemon mode) so the GUI
never has to handle a sudo password. Access to its control socket is gated by
the `maze` group (members can connect; everyone else is rejected by both file
permissions and an in-process peer-credential check).
"""
import asyncio
import ipaddress
import json
import os
import re
import shutil
import signal
import time
import socket as _socket
import struct
import subprocess
import sys
import threading
from pathlib import Path

# Fixed, well-known socket living under /run (tmpfs, cleared on reboot).
_SOCK_DIR  = "/run/maze"
_SOCK_PATH = "/run/maze/maze.sock"
_GROUP     = "maze"
# Packet capture runs in a separate, unprivileged service (maze/capture.py,
# maze-guard-capture.service) as this user, and streams its events here. It is
# NOT in the maze group — it reaches only the capture socket, never the
# control socket — and the directory is the helper unit's RuntimeDirectory.
_CAPTURE_DIR  = "/run/maze-capture"
_CAPTURE_SOCK = "/run/maze-capture/capture.sock"
_CAPTURE_USER = "maze-capture"
# firewall-cmd flags that Maze Guard is allowed to use via the helper.
# Anything else (panic-on, --direct, --remove-service=ssh, ...) is rejected,
# so a maze-group member can't brick the system through the socket.
_FWC_SAFE_FLAGS = {
    "--permanent", "--zone", "--add-rich-rule", "--remove-rich-rule",
    "--list-rich-rules", "--list-all", "--reload",
    "--get-default-zone",
    # Zone-target modification: used by incoming-block toggle to drop
    # uninvited traffic while still honouring allowed services in the zone
    # (e.g. maze-connect). Only these two values are permitted.
    "--set-target=DROP", "--set-target=default",
}
# NOT allowed, deliberately: --set-default-zone. Maze Guard never sets the
# default zone — it operates on whatever zone is already active — but leaving
# the flag permitted meant anything running as a maze-group member could say
# `--set-default-zone trusted` and switch the host to accept-everything. A
# full firewall bypass that no feature needed.
# Optional logging clause a block rule may carry. Every auto-block is worth an
# audit trail in the kernel log, but the prefix is pinned to MAZE-* and the rate
# is capped so a client cannot turn this into a log-flood DoS.
_LOG_CLAUSE = r'(?:log prefix=MAZE-[A-Z]{1,10} level=info limit value=[1-9]/m )?'
# Rich rules are matched in FULL against these patterns (never by prefix, which
# would let a client append arbitrary actions like accept/forward-port/masquerade
# after a legal-looking source= clause). The action is locked to `drop`.
#
# The two source-address patterns CAPTURE the address rather than trying to
# judge it. How much of the internet a CIDR block covers is a property of its
# mask, not of its text, and a regex cannot see that: the earlier version
# forbade the literal strings "0.0.0.0" and "::" and so accepted `1.2.3.4/0`
# — which is every address there is — along with `0.0.0.0/1` plus
# `128.0.0.0/1`, two rules that take the machine off the network. The mask is
# checked in _fwc_address_ok() below, with ipaddress doing the parsing.
_FWC_RULE_RES = (
    re.compile(
        r'^rule family=ipv4 source address='
        r'(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?) ' + _LOG_CLAUSE + r'drop$'
    ),
    re.compile(
        r'^rule family=ipv6 source address='
        r'([0-9a-fA-F:]{2,39}(?:/\d{1,3})?) ' + _LOG_CLAUSE + r'drop$'
    ),
    re.compile(
        r'^rule family=ipv[46] port port=\d{1,5} protocol=(?:tcp|udp) '
        + _LOG_CLAUSE + r'drop$'
    ),
    # Blocking by hardware address. An IP is a DHCP lease: a host that renews
    # it walks around an address block, and this application knows that better
    # than most since it says so on the Devices tab. A MAC is only meaningful
    # on the local segment — which is exactly the threat model — and the rule
    # is still locked to `drop` with no catch-all form to abuse.
    re.compile(
        r'^rule source mac=(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2} '
        + _LOG_CLAUSE + r'drop$'
    ),
)

# How broad a single source-address block may be.
#
# Maze Guard itself only ever blocks single hosts (/32, /128 — see
# protection/firewall.py::_ip_rule), but the Firewall tab lets someone type a
# CIDR by hand, and blocking 10.0.0.0/8 or 192.168.0.0/16 is a legitimate thing
# to want. What must not be reachable is the handful of rules that black-hole
# the machine: at /8 it takes 256 of them to cover IPv4 and the first one
# already breaks the user's own connection visibly, whereas /0 and /1 did it in
# one or two, silently, and permanently (--permanent), while UNDOING it needs
# the polkit admin prompt that _needs_consent puts in front of
# --remove-rich-rule. That asymmetry is what made the missing mask check worth
# more than an ordinary input-validation slip.
_MIN_PREFIX_V4 = 8
_MIN_PREFIX_V6 = 32


def _fwc_address_ok(text: str) -> bool:
    """True if a rich-rule source address is a real address, narrow enough.

    ipaddress does the parsing so the mask is judged as a number rather than as
    text: 1.2.3.4/0 and 0.0.0.0/0 are the same network and are both refused,
    which reading the address portion alone could never tell.
    """
    try:
        # strict=False: "192.168.1.5/24" names a host inside a network rather
        # than the network itself, and firewalld accepts that spelling.
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    floor = _MIN_PREFIX_V4 if net.version == 4 else _MIN_PREFIX_V6
    return net.prefixlen >= floor


def _fwc_rule_parse(arg) -> tuple[str, str] | None:
    """("addr", network) / ("mac", mac) / ("port", "") for a rule this helper
    accepts, None for anything else.

    fullmatch, not match: `$` also matches before a trailing newline, so the
    anchored patterns used to accept a rule with one appended.
    """
    if not isinstance(arg, str) or len(arg) > 200:
        return None
    for kind, rx in zip(("addr", "addr", "port", "mac"), _FWC_RULE_RES):
        m = rx.fullmatch(arg)
        if not m:
            continue
        if kind == "addr":
            return (kind, m.group(1)) if _fwc_address_ok(m.group(1)) else None
        if kind == "mac":
            return kind, re.search(r"mac=(\S+)", arg).group(1).lower()
        return kind, ""
    return None


def _fwc_rule_ok(arg: str) -> bool:
    """Full validation of one rich-rule string: shape, then blast radius."""
    return _fwc_rule_parse(arg) is not None


# Zone names accepted after --zone. The full built-in set is allowed because
# this only says *which* zone a rule applies to, and the host's default zone
# could legitimately be any of them. What made "trusted" dangerous was
# --set-default-zone, which could switch the machine into it; with that flag
# gone, naming a zone here grants nothing beyond adding drop rules to it.
_FWC_SAFE_ZONES  = ("public", "home", "drop", "block", "internal", "work",
                    "trusted", "external", "dmz")
_SYSCTL_ALLOWED = {
    # Fingerprint normalisation. Every one of these only changes how this host
    # presents itself; none of them can open a port, grant access or weaken a
    # filter, which is why they are safe to expose on this socket — within
    # these bounds. "Digits only" used to be the whole check, and a TTL or hop
    # limit of 1 is a quiet way to take the machine off the internet: every
    # packet would die at the first router.
    "net.ipv4.ip_default_ttl":     (32, 255),
    "net.ipv6.conf.all.hop_limit": (32, 255),
    "net.ipv4.tcp_timestamps":     (0, 2),
    # net.ipv4.tcp_window_scaling is gone (audit F104). It was kept only so a
    # GUI older than this daemon could restore it; no current client sends
    # it, and leaving it here let anything in the maze group switch window
    # scaling off system-wide — collapsing throughput — without consent.
}

# Bumped whenever the request vocabulary changes, so the GUI can tell a daemon
# that predates a fix from a current one instead of failing obscurely.
PROTOCOL = 3
# 3: fw_batch — several firewall-cmd invocations under one consent prompt.
# systemd units the helper may stop/start (hostname/mDNS hiding).
#
# The .socket unit belongs here as much as the service does: it is configured
# to start the responder again on the first client connection, and clients
# (CUPS, file managers, nss-mdns) connect without being asked. Allowing only
# the service meant the hostname-hiding toggle quietly undid itself.
_SVC_ALLOWED    = {"avahi-daemon", "avahi-daemon.socket"}
_SVC_ACTIONS    = {"stop", "start", "is-active"}
# The firewall backend gets its own command (`fw_service`) rather than riding on
# the generic `svc` one: stopping it is the single most consequential thing a
# maze-group member can ask for, so it is spelled out here, kept to one unit and
# a fixed action set, and logged on every call.
_FW_UNIT        = "firewalld"
_FW_SVC_ACTIONS = {"start", "stop", "restart", "is-active", "is-enabled",
                   "enable", "disable"}
# Actions that leave the host unfiltered, for good or for a while, and so need
# consent. `restart` belongs here as much as `stop`: firewalld removes its
# ruleset when it stops (CleanupOnExit=yes) and only rebuilds it on start, so
# every restart is a window with no filtering — and an unauthenticated one,
# repeated in a loop, kept the firewall down most of the time without ever
# asking. Maze Guard itself only sends start and stop (audit F103).
_FW_SVC_NEEDS_CONSENT = {"stop", "disable", "restart"}

# ── Consent for protection-disabling requests ────────────────────────────────
# Adding protection is unauthenticated; removing it is not. See
# packaging/org.mazeguard.policy for the prompt text and polkit defaults.
_POLKIT_ACTION  = "org.mazeguard.disable-protection"
# Blocks that would cut this machine off its own network (a whole range, the
# gateway, the DNS server) are not "adding protection" and are asked about.
_POLKIT_ACTION_BLOCK = "org.mazeguard.block-network"
_AUTH_TIMEOUT   = 60.0     # the user needs time to read the prompt and type
# Consent prompts are rationed (audit #3). Each one is a pkcheck process held
# for up to _AUTH_TIMEOUT; unrationed, anything in the maze group could open
# dozens at once — exhausting the unit's TasksMax so no firewall command could
# run, and burying the user in dialogs until one got clicked through. One
# prompt is on screen at a time, and after the user declines one there is a
# short pause, so the dialog cannot simply be raised again and again.
_AUTH_COOLDOWN = 5.0
_consent = {"pending": 0, "declined_at": -_AUTH_COOLDOWN}
# firewall-cmd arguments that reduce protection, and therefore need consent.
# Removing a rule is judged by WHAT is being removed, not that a removal is
# happening: dropping a *source address* rule unblocks an attacker, while
# dropping a *port* rule merely undoes Maze Guard's own mDNS/NetBIOS stealth —
# which the app does itself on every profile change, and which exposes the user
# to nothing. Gating both would have put a password prompt in front of an
# ordinary profile switch.
_FWC_LOWERS_SHIELD = "--set-target=default"
_FWC_REMOVE_RULE = "--remove-rich-rule"


def _needs_consent(args: list[str]) -> str:
    """Describe why this command needs authorisation, or "" if it does not.

    Every argument is examined, not the first match: firewall-cmd accepts a
    flag more than once, and checking only the first --remove-rich-rule let a
    harmless port-rule removal carry an attacker-block removal past consent.
    """
    if _FWC_LOWERS_SHIELD in args:
        return "lower the incoming-traffic shield"
    for i, arg in enumerate(args):
        if arg != _FWC_REMOVE_RULE:
            continue
        rule = args[i + 1] if i + 1 < len(args) else ""
        # A block by hardware address is as much an attacker block as one by
        # IP — it is the variant that survives the attacker renewing a DHCP
        # lease — so removing it needs the same consent.
        if "source address=" in str(rule) or "source mac=" in str(rule):
            return "remove a block on an attacker"
    return ""


# Every shape of firewall-cmd invocation Maze Guard actually sends. Anything
# else is refused outright, which makes argument smuggling (a second action
# riding on a legal one, a flag where a rule should be) impossible to express.
_FWC_QUERIES = {"--list-all", "--list-rich-rules", "--get-default-zone", "--reload"}
_FWC_TARGETS = {"--set-target=DROP", "--set-target=default"}
_FWC_MAX_ARGS = 6
# Commands one fw_batch may carry: a flush of every block, both spellings of
# each rule (with and without the log clause), plus the reload.
_FW_BATCH_MAX = 256


def _fwc_check(args, iface_zone: str = "") -> tuple[str, str]:
    """Validate one firewall-cmd request. Returns (error, consent_reason).

    error is "" when the request is acceptable; consent_reason is "" when it
    may run without asking the user. ``iface_zone`` is the zone firewalld has
    bound the capture interface to, when it is not one of the built-in names
    (see _interface_zone); rules may name it as well.
    """
    if (not isinstance(args, list) or not 2 <= len(args) <= _FWC_MAX_ARGS
            or args[0] != "firewall-cmd"
            or not all(isinstance(a, str) for a in args)):
        return "fw_cmd requires firewall-cmd args", ""
    rest = args[1:]
    if len(rest) == 1 and rest[0] in _FWC_QUERIES:
        return "", ""
    i = 0
    permanent = bool(rest) and rest[0] == "--permanent"
    if permanent:
        i += 1
    if i < len(rest) and rest[i] == "--zone":
        if i + 1 >= len(rest) or not (rest[i + 1] in _FWC_SAFE_ZONES
                                      or (iface_zone and rest[i + 1] == iface_zone)):
            return "zone not allowed", ""
        i += 2
    tail = rest[i:]
    if len(tail) == 1 and tail[0] in _FWC_TARGETS:
        return "", _needs_consent(args)
    if len(tail) == 2 and tail[0] in ("--add-rich-rule", _FWC_REMOVE_RULE):
        parsed = _fwc_rule_parse(tail[1])
        if parsed is None:
            return f"disallowed firewall-cmd argument: {tail[1][:80]}", ""
        if tail[0] == _FWC_REMOVE_RULE:
            return "", _needs_consent(args)
        # Blocks only ever go in --permanent (audit MG1). --reload is a query
        # here, free of consent, and it drops every runtime-only rule; a block
        # added without --permanent could be taken away by anyone in the maze
        # group with a reload, past the consent that removing it needs.
        if not permanent:
            return "rules are only added with --permanent", ""
        return "", _block_needs_consent(*parsed)
    bad = next((a for a in rest if a not in _FWC_SAFE_FLAGS
                and a not in _FWC_SAFE_ZONES), rest[-1] if rest else "")
    return f"disallowed firewall-cmd argument: {bad[:80]}", ""


# ── What a block may not silently cut off ─────────────────────────────────────
# Adding a drop rule is "adding protection" and runs without a prompt. Two
# kinds of block are not protection at all, though: one covering a whole range
# rather than one host, and one aimed at this machine's own gateway or DNS
# server — either takes the machine off its network. Maze Guard itself only
# ever blocks single attacking hosts and never infrastructure, so these only
# arrive from a person typing them, who can answer the prompt, or from
# something abusing the socket, which cannot.

def _default_gateways() -> set[str]:
    gws: set[str] = set()
    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            f = line.split()
            if len(f) > 2 and f[1] == "00000000" and f[2] != "00000000":
                gws.add(str(ipaddress.IPv4Address(bytes.fromhex(f[2])[::-1])))
    except Exception:
        pass
    try:
        for line in Path("/proc/net/ipv6_route").read_text().splitlines():
            f = line.split()
            if len(f) > 4 and f[0] == "0" * 32 and f[1] == "00" and f[4] != "0" * 32:
                gws.add(str(ipaddress.IPv6Address(bytes.fromhex(f[4]))))
    except Exception:
        pass
    return gws


def _nameservers() -> set[str]:
    out: set[str] = set()
    for path in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
        try:
            for line in Path(path).read_text().splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    out.add(parts[1].split("%", 1)[0])
        except Exception:
            continue
    return out


def _gateway_macs(gateways: set[str]) -> set[str]:
    macs: set[str] = set()
    try:
        for line in Path("/proc/net/arp").read_text().splitlines()[1:]:
            f = line.split()
            if len(f) >= 4 and f[0] in gateways:
                macs.add(f[3].lower())
    except Exception:
        pass
    return macs


def _block_needs_consent(kind: str, value: str) -> str:
    if kind == "addr":
        net = ipaddress.ip_network(value, strict=False)
        if net.prefixlen < net.max_prefixlen:
            return "block a whole address range"
        infra = _default_gateways() | _nameservers()
        for ip in infra:
            try:
                if ipaddress.ip_address(ip) in net:
                    return "block this machine's gateway or DNS server"
            except ValueError:
                continue
    elif kind == "mac":
        # Gateway AND resolver hardware addresses: an auto-block fooled into
        # naming a local DNS server (Pi-hole, router-as-resolver) would cut the
        # machine off just as surely as blocking the gateway.
        if value in _gateway_macs(_default_gateways() | _nameservers()):
            return "block this machine's gateway or DNS server"
    return ""


SO_PEERCRED = 17

_clients: list[asyncio.StreamWriter] = []
_loop: asyncio.AbstractEventLoop | None = None
_owner_uid: int = 0


def _peer_cred(writer: asyncio.StreamWriter) -> tuple[int, int]:
    """(pid, uid) of the connected client, or (-1, -1) if it cannot be read."""
    try:
        sock = writer.get_extra_info('socket')
        cred = sock.getsockopt(_socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize('3i'))
        pid, uid, _ = struct.unpack('3i', cred)
        return pid, uid
    except Exception:
        return -1, -1


def _peer_uid(writer: asyncio.StreamWriter) -> int:
    return _peer_cred(writer)[1]


def _peer_name(writer: asyncio.StreamWriter) -> str:
    """Describe the caller for the audit log: pid, uid and the program name.

    Membership of the `maze` group is what grants access, so every process
    running as the desktop user qualifies — including one that got there
    without the user's knowledge. Recording *which* program asked is what makes
    an abusive caller identifiable after the fact.
    """
    pid, uid = _peer_cred(writer) if writer is not None else (-1, -1)
    comm = "?"
    try:
        comm = Path(f"/proc/{pid}/comm").read_text().strip()
    except Exception:
        pass
    return f"pid={pid} uid={uid} comm={comm}"


async def _authorized(writer: asyncio.StreamWriter, what: str,
                      action: str = _POLKIT_ACTION,
                      detail: str = "") -> tuple[bool, str]:
    """Ask polkit whether this caller may turn a protection off.

    The socket's group check answers "is this the desktop user?", which is not
    the question that matters for a destructive request — anything running as
    that user, invited or not, passes it. polkit asks the user directly, through
    a dialog the requesting program has no way to answer on their behalf.

    The subject is pinned as pid,start-time,uid rather than a bare pid: a pid
    alone can be recycled between the check and the act, letting an attacker
    inherit somebody else's authorisation.
    """
    pid, uid = _peer_cred(writer)
    if uid == 0:
        return True, ""                      # root already has every privilege
    if pid <= 0:
        return False, "could not identify the calling process"
    if shutil.which("pkcheck") is None:
        return False, ("polkit is not installed, so this cannot be authorised "
                       "here — use: sudo systemctl stop firewalld")

    start = _proc_start_time(pid)
    if start is None:
        return False, "could not identify the calling process"

    if _consent["pending"]:
        _audit(writer, f"REFUSED (another prompt is open): {what}")
        return False, ("another authorisation request is already waiting for "
                       "an answer")
    if time.monotonic() - _consent["declined_at"] < _AUTH_COOLDOWN:
        _audit(writer, f"REFUSED (a prompt was just declined): {what}")
        return False, ("an authorisation request was just declined — try "
                       "again in a few seconds")
    _consent["pending"] += 1
    try:
        # The prompt names exactly what will happen (the policy message
        # expands $(maze_guard_request)). With a generic text, a prompt that a
        # background process raised was indistinguishable from the one the
        # user expected after clicking "Unblock".
        shown = _prompt_text(detail or what)
        r = await _run(
            ["pkcheck", "--action-id", action,
             "--process", f"{pid},{start},{uid}",
             "--detail", "maze_guard_request", shown,
             "--allow-user-interaction"],
            timeout=_AUTH_TIMEOUT,
        )
    finally:
        _consent["pending"] -= 1
    if r.returncode != 0:
        _consent["declined_at"] = time.monotonic()
    if r.returncode == 0:
        _audit(writer, f"authorised: {what}")
        return True, ""
    _audit(writer, f"DENIED (not authorised): {what}")
    err = r.stderr.strip()
    if "not registered" in err:
        # The daemon was updated but its polkit action was not installed. Say
        # that plainly — the raw GDBus error sends people looking in the wrong
        # place entirely.
        return False, ("the Maze Guard polkit action is not installed "
                       "(org.mazeguard.policy) — reinstall the package")
    return False, (err.splitlines()[0] if err else "authorisation was declined")


def _prompt_text(text: str) -> str:
    """What a consent prompt says will happen: one line, printable, bounded.
    Built from validated rules, but kept tidy for the dialog regardless."""
    clean = "".join(c if c.isprintable() else " " for c in str(text))
    clean = " ".join(clean.split())
    return clean if len(clean) <= 300 else clean[:297] + "..."


def _describe_fwc(args: list[str]) -> str:
    """A person-readable account of one validated firewall-cmd request."""
    rest = args[1:]
    zone = rest[rest.index("--zone") + 1] if "--zone" in rest else ""
    on_zone = f" on zone {zone}" if zone else ""
    if _FWC_LOWERS_SHIELD in rest:
        return f"lower the incoming-traffic shield{on_zone}"
    for flag, verb in (("--remove-rich-rule", "unblock"),
                       ("--add-rich-rule", "block")):
        if flag in rest:
            parsed = _fwc_rule_parse(rest[rest.index(flag) + 1]) or ("", "")
            kind, value = parsed
            if kind in ("addr", "mac"):
                return f"{verb} {value}"
            port = re.search(r"port=(\d+) protocol=(\w+)", rest[rest.index(flag) + 1])
            if port:
                return f"{verb} port {port.group(1)}/{port.group(2)}"
    return " ".join(rest)


def _proc_start_time(pid: int) -> int | None:
    """Field 22 of /proc/<pid>/stat — the process's start time in clock ticks.

    Parsed from after the last ')' because the second field is the executable
    name, which may itself contain spaces and parentheses.
    """
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        return int(stat[stat.rindex(")") + 2:].split()[19])
    except Exception:
        return None


def _audit(writer: asyncio.StreamWriter, what: str) -> None:
    """Record a state-changing request in the journal.

    Read-only queries are not logged — they are constant background noise from
    the UI's own polling, and burying the three lines that matter under them
    would defeat the purpose.
    """
    print(f"maze-helper: {what} [{_peer_name(writer)}]",
          file=sys.stderr, flush=True)


def _maze_gid() -> int | None:
    try:
        import grp
        return grp.getgrnam(_GROUP).gr_gid
    except Exception:
        return None


def _peer_allowed(writer: asyncio.StreamWriter) -> bool:
    """
    Decide whether a connecting client may use the helper.

    • Legacy sudo mode (SUDO_UID set): only the invoking user (or root).
    • Daemon mode: any member of the `maze` group (or root). If the group does
      not exist, only root is allowed — the socket is root-only (0600) in that
      case, so this simply keeps the in-process check consistent with it.
    """
    uid = _peer_uid(writer)
    if uid < 0:
        return False
    if uid == 0:
        return True
    if _owner_uid:                       # launched via sudo by a specific user
        return uid == _owner_uid
    gid = _maze_gid()
    if gid is None:
        # No maze group exists → no non-root principal is authorised. The
        # socket is already root-only (0600) in this case; denying here keeps
        # the in-process check and the file permissions in agreement instead
        # of silently trusting every local uid.
        return False
    try:
        import pwd
        pw = pwd.getpwuid(uid)
        return gid in os.getgrouplist(pw.pw_name, pw.pw_gid)
    except Exception:
        return False


# A client that stops reading must not make root's memory grow: past the
# soft limit its push events are dropped, past the hard limit it is cut off.
# The GUI reads continuously and never comes near either.
_PUSH_BUFFER_SOFT = 1 << 20          # 1 MiB queued for one client
_PUSH_BUFFER_HARD = 8 << 20          # 8 MiB: the client is not reading at all
_MAX_CLIENTS = 16
# Connections one process may hold. The GUI needs one; without a per-process
# cap a single process in the maze group took all _MAX_CLIENTS slots and the
# GUI could no longer connect at all (audit #3). This does not stop a caller
# that forks — nothing keyed on the shared desktop uid can — but it makes the
# lockout take sixteen processes instead of one idle loop.
_MAX_PER_PROCESS = 4
_client_pids: dict = {}


def _deliver(data: bytes) -> None:
    """Runs on the event loop: hand one event to every client that keeps up."""
    for w in list(_clients):
        try:
            queued = w.transport.get_write_buffer_size()
            if queued > _PUSH_BUFFER_HARD:
                print("maze-helper: dropping a client that stopped reading "
                      f"({queued} bytes queued)", file=sys.stderr, flush=True)
                w.close()
                if w in _clients:
                    _clients.remove(w)
                continue
            if queued > _PUSH_BUFFER_SOFT:
                continue
            w.write(data)
        except Exception:
            pass


def _push(event: dict) -> None:
    _CAPTURE["pushed"] += 1
    if not _loop or not _clients:
        return
    data = (json.dumps(event) + "\n").encode()
    try:
        _loop.call_soon_threadsafe(_deliver, data)
    except Exception:
        pass


def _own_macs() -> set[str]:
    """Hardware addresses of every interface on this host (lower-case).

    Every one, not just the capture interface's: a bridge or a VM tap carries
    one of our addresses with its own MAC, and that is still us talking.
    """
    macs: set[str] = set()
    try:
        for entry in Path("/sys/class/net").iterdir():
            try:
                mac = (entry / "address").read_text().strip().lower()
            except OSError:
                continue
            if mac and mac != "00:00:00:00:00:00":
                macs.add(mac)
    except OSError:
        pass
    return macs


def _get_iface_ips(iface: str) -> set[str]:
    """Return all IPv4 addresses assigned to iface (to filter own SYN packets)."""
    import re as _re
    own: set[str] = set()
    try:
        out = subprocess.check_output(
            ["ip", "addr", "show", iface], text=True, timeout=3)
        for m in _re.finditer(r'inet (\d+\.\d+\.\d+\.\d+)/', out):
            own.add(m.group(1))
        # IPv6 addresses are ours too. Omitting them meant our own v6 traffic
        # was pushed to the clients as somebody else's.
        for m in _re.finditer(r'inet6 ([0-9a-fA-F:]+)/', out):
            own.add(m.group(1))
    except Exception:
        pass
    return own


# BPF program for the capture thread. Deliberately narrow: everything captured
# here is pushed over the socket and re-examined in the GUI process, so a filter
# that admits ordinary bulk traffic (established TCP, QUIC, DNS) would cost far
# more than it detects. What is admitted, and why:
#
#   arp                     — poisoning (replies) and host discovery (requests)
#   icmp echo/timestamp/mask— ping sweeps and the older recon probe types
#   tcp without ACK         — SYN scans plus the stealth family (FIN, NULL,
#                             XMAS): a scanner has no connection to ACK, so
#                             dropping ACK-bearing packets removes essentially
#                             all normal traffic while keeping every probe
#   udp 67/68               — DHCP, for rogue-server detection
#   udp dst port 53         — plaintext DNS *queries*, for leak/hijack
#                             detection. The one class of packet we want from
#                             this host rather than towards it: a query
#                             escaping the VPN tunnel is the leak, and it is
#                             ours. Only the question is captured — the answer
#                             adds nothing this does not already know, and
#                             admitting it would double the volume.
#   ip6 tcp without ACK     — the same scan detection over IPv6. BPF cannot
#                             use tcp[tcpflags] on v6 (the offset is only
#                             fixed when no extension headers are present), so
#                             the flag byte is read at its literal position:
#                             40 bytes of IPv6 header + 13 into the TCP header.
#   icmp6 type 128/134      — v6 ping sweeps, and Router Advertisements. A
#                             forged RA is the IPv6 MITM: it makes the
#                             attacker your default router, and unlike rogue
#                             DHCP it needs no lease and no race.
_SNIFF_BPF = (
    "arp"
    " or (icmp and (icmp[icmptype] = 8 or icmp[icmptype] = 13"
    " or icmp[icmptype] = 17))"
    " or (tcp and tcp[tcpflags] & tcp-ack = 0 and"
    " (tcp[tcpflags] & (tcp-syn|tcp-fin|tcp-push|tcp-urg) != 0"
    " or tcp[tcpflags] = 0))"
    " or (udp and (port 67 or port 68 or dst port 53))"
    " or (ip6 and tcp and ip6[53] & 0x10 = 0)"
    " or (icmp6 and (ip6[40] = 128 or ip6[40] = 134))"
)
# What the capture has actually done since the daemon started. This exists to
# answer one question the GUI cannot answer for itself: when a detector has
# received no packets, is the network quiet or is the capture dead? The two
# look identical from the client side and mean opposite things — "nobody is
# attacking you" versus "you would not know if they were" — so the counters
# are kept here, where the packets actually arrive, and read back on request.
_CAPTURE = {"packets": 0, "pushed": 0, "malformed": 0, "iface": "",
            "started": 0.0, "source": "", "connected": False}


# Ceilings on packets forwarded to clients per second live in _PushLimits,
# one per class. A scan can arrive far faster than any of this is worth
# reporting individually; past a ceiling we count instead of forward and
# publish the count, so the GUI still learns the true volume without the
# socket becoming the bottleneck.

# DHCP message types we care about: only a server sends OFFER or ACK, so seeing
# one from an unexpected address is what identifies a rogue DHCP server.
_DHCP_TYPES = {"discover": 1, "offer": 2, "request": 3, "decline": 4,
               "ack": 5, "nak": 6, "release": 7, "inform": 8}


class _PushLimiter:
    """Token-bucket-ish limiter over one-second windows."""

    def __init__(self, per_second: int, name: str = ""):
        self._per_second = per_second
        self._name = name
        self._window = 0.0
        self._sent = 0
        self._dropped = 0

    def allow(self, kind: str = "") -> bool:
        # `kind` is accepted so a single limiter can stand in for _PushLimits.
        now = time.monotonic()
        if now - self._window >= 1.0:
            if self._dropped:
                event = {"event": "throttled", "dropped": self._dropped}
                if self._name:
                    event["class"] = self._name
                _push(event)
                self._dropped = 0
            self._window = now
            self._sent = 0
        if self._sent < self._per_second:
            self._sent += 1
            return True
        self._dropped += 1
        return False


class _PushLimits:
    """One budget per class of packet, so cheap noise cannot starve the rare
    packets that matter.

    A single 400/s budget was shared by everything: a SYN flood or an ARP
    who-has storm used it up, and the forged router advertisement, rogue DHCP
    offer or ARP reply sent under its cover was counted as "throttled" and
    never reached a detector (audit #4). Each class now has its own budget;
    the critical one is small because those packets are rare on a healthy
    link, and it is never shared with anything an attacker can send in bulk
    for free.
    """

    BUDGETS = {
        "bulk": 400,        # TCP probes, ICMP, our own DNS queries
        "arp": 200,         # ARP who-has (discovery)
        "arp_reply": 100,   # ARP is-at, and any claim on our own address
        "critical": 50,     # router advertisements, DHCP offers/acks
    }

    def __init__(self):
        self._limiters = {name: _PushLimiter(rate, name)
                          for name, rate in self.BUDGETS.items()}

    def allow(self, kind: str = "bulk") -> bool:
        return self._limiters.get(kind, self._limiters["bulk"]).allow()


def _tcp_flag_str(flags) -> str:
    """Normalise scapy's flag field to a stable short string ('S', 'FPU', '')."""
    try:
        return str(flags)
    except Exception:
        return ""


# The only layers the capture handler reads. Everything above them stays raw
# bytes (audit F101): the BPF filter admits a packet on one header field — a
# TCP flag byte, one UDP port — and scapy used to dissect whatever the rest of
# it claimed to be. The other UDP port, or the TCP port, picked one of the
# parsers scapy.all loads (DNS, NetBIOS/SMB, LDAP, Kerberos, SNMP, VXLAN with a
# whole frame inside, ...), as root, on every such packet that reached the
# interface — firewall or not — and handle() never read any of it.
_DISSECT_LAYERS = (
    ("scapy.layers.l2", ("Ether", "CookedLinux", "Dot1Q", "Dot1AD", "ARP")),
    ("scapy.layers.inet", ("IP", "TCP", "UDP", "ICMP")),
    ("scapy.layers.inet6", ("IPv6", "IPv6ExtHdrFragment", "ICMPv6ND_RA",
                            "ICMPv6EchoRequest")),
    ("scapy.layers.dhcp", ("BOOTP", "DHCP")),
)
# Link-layer headers a frame may start with before its network layer.
_LINK_LAYERS = ("Ether", "CookedLinux", "CookedLinuxV2", "Dot1Q", "Dot1AD")


def _limit_dissection() -> None:
    """Make scapy dissect only _DISSECT_LAYERS. Runs after scapy.all is
    imported, since the filter covers the layers registered at that time."""
    import importlib
    from scapy.config import conf
    try:
        if conf.layers.filtered:
            return
        wanted = []
        for module, names in _DISSECT_LAYERS:
            mod = importlib.import_module(module)
            wanted += [getattr(mod, n) for n in names if hasattr(mod, n)]
        conf.layers.filter(wanted)
    except Exception as exc:
        # A scapy without layer filtering dissects as before: losing the
        # capture would be worse than parsing more than it needs.
        print(f"maze-helper: packet dissection not limited: {exc}",
              file=sys.stderr, flush=True)


def _network_layer(pkt):
    """The layer directly above the frame's own link header(s), or None.

    The handler used to ask scapy's haslayer()/pkt[X], which match a layer at
    ANY depth. An ARP, DHCP or router advertisement wrapped in a tunnel (VXLAN
    in UDP 67/68, IPv6-in-IPv4, IP-in-IP) was then published as if seen on
    this link (audit F102) — forged ARP-poisoning and rogue-DHCP alerts from a
    host that only had to route a datagram here. Only the outermost network
    layer is what this link carried.
    """
    from scapy.packet import NoPayload
    layer = pkt
    while not isinstance(layer, NoPayload) and type(layer).__name__ in _LINK_LAYERS:
        layer = layer.payload
    return None if isinstance(layer, NoPayload) else layer


def _sniff_once(iface: str, limiter: "_PushLimits | _PushLimiter", stop_after: int,
                should_stop=None) -> None:
    from scapy.all import ARP, BOOTP, DHCP, ICMP, IP, IPv6, TCP, UDP, Ether, sniff
    _limit_dissection()

    own_ips: set[str] = _get_iface_ips(iface)
    own_macs: set[str] = _own_macs()
    own_ips_refreshed_at: float = time.monotonic()

    def handle(pkt):
        nonlocal own_ips, own_macs, own_ips_refreshed_at
        _CAPTURE["packets"] += 1
        # Refresh every 60 s — replace (not update) so old-network IPs evict.
        now = time.monotonic()
        if now - own_ips_refreshed_at >= 60:
            own_ips = _get_iface_ips(iface)
            own_macs = _own_macs()
            own_ips_refreshed_at = now
        try:
            _handle_packet(pkt, own_ips)
        except Exception as exc:
            # One malformed packet must not end the capture: an exception out
            # of prn ends sniff(), and the thread then sleeps through a growing
            # backoff with the detectors blind — a blackout anyone on the link
            # could trigger at will.
            _CAPTURE["malformed"] += 1
            if _CAPTURE["malformed"] <= 5:
                print(f"maze-helper: skipped a packet the handler could not "
                      f"read: {exc.__class__.__name__}: {exc}",
                      file=sys.stderr, flush=True)

    def _handle_packet(pkt, own_ips):
        net = _network_layer(pkt)

        if isinstance(net, ARP):
            arp = net
            hwsrc = str(arp.hwsrc or "").lower()
            claims_us = arp.psrc in own_ips
            if claims_us and (not hwsrc or hwsrc in own_macs):
                return                  # our own ARP traffic
            # op 1 = who-has (discovery), op 2 = is-at (the spoofing vector).
            # A frame naming OUR address with somebody else's MAC used to be
            # dropped right here as "ours" — yet that is exactly an attacker
            # impersonating this machine to the gateway (audit #9). It is
            # passed on, marked, under the reply budget.
            kind = "arp_reply" if (claims_us or int(arp.op) == 2) else "arp"
            if not limiter.allow(kind):
                return
            event = {"event": "arp", "op": int(arp.op), "src": arp.psrc,
                     "mac": arp.hwsrc, "dst": arp.pdst}
            if claims_us:
                event["own"] = True
            _push(event)
            return

        if isinstance(net, IPv6):
            _handle_v6(net, own_ips, limiter)
            return

        if not isinstance(net, IP):
            return
        ip = net
        l4 = ip.payload
        src, dst = ip.src, ip.dst

        # DNS is handled before the own-address filter on purpose. Every other
        # packet here is something being done *to* this host, so traffic we
        # sent is noise; a plaintext DNS query is the opposite — the leak that
        # matters is the one leaving this machine, and it carries our address.
        if isinstance(l4, UDP) and int(l4.dport) == 53:
            # Only our own queries. In promiscuous mode we also see the
            # neighbours' DNS, which is neither our business nor our leak.
            if src in own_ips:
                if limiter.allow("bulk"):
                    _push({"event": "dns", "src": src, "dst": dst,
                           "sport": int(l4.sport), "dport": 53,
                           "outbound": True})
            return

        if src in own_ips:          # our own probes are not attacks on us
            return

        if isinstance(l4, TCP):
            if not limiter.allow("bulk"):
                return
            # smac: the frame's sender. The IP source is whatever the sender
            # wrote; the engine compares this against the kernel's ARP entry
            # for that IP before it will auto-block anything.
            smac = pkt.src if isinstance(pkt, Ether) else ""
            _push({"event": "tcp", "src": src, "dst": dst,
                   "sport": int(l4.sport), "dport": int(l4.dport),
                   "flags": _tcp_flag_str(l4.flags), "ttl": int(ip.ttl),
                   "win": int(l4.window),
                   "smac": str(smac or "").lower()})
        elif isinstance(l4, ICMP):
            if not limiter.allow("bulk"):
                return
            _push({"event": "icmp", "src": src, "dst": dst,
                   "type": int(l4.type), "ttl": int(ip.ttl)})
        elif (isinstance(l4, UDP) and isinstance(l4.payload, BOOTP)
              and isinstance(l4.payload.payload, DHCP)):
            mtype = 0
            server = ""
            for opt in l4.payload.payload.options:
                if not isinstance(opt, tuple) or len(opt) < 2:
                    continue
                if opt[0] == "message-type":
                    # scapy hands this back as a number when it parsed the
                    # packet off the wire, but as a name ("offer") when the
                    # option was set symbolically. Accept either.
                    mtype = _DHCP_TYPES.get(str(opt[1]).lower(), 0) \
                        if not isinstance(opt[1], int) else opt[1]
                elif opt[0] == "server_id":
                    server = str(opt[1])
            # 2 = OFFER, 5 = ACK: only a DHCP *server* sends these.
            if mtype in (2, 5) and limiter.allow("critical"):
                _push({"event": "dhcp", "src": src, "mtype": mtype,
                       "server": server,
                       "mac": pkt.src if hasattr(pkt, "src") else ""})

    sniff(iface=iface, filter=_SNIFF_BPF, prn=handle, store=False,
          timeout=stop_after, stop_filter=should_stop)


def _handle_v6(ip6, own_ips: set, limiter: "_PushLimits | _PushLimiter") -> None:
    """Push the IPv6 packets that mean something to a detector.

    ``ip6`` is the frame's outermost IPv6 header, and only what sits directly
    on it is read — see _network_layer for why not haslayer().

    Deliberately narrow, and in the same shape the IPv4 branch uses: the client
    side analyses addresses as opaque strings, so a v6 source flows through the
    scan detector and the dossier without any of them knowing the difference.
    """
    from scapy.all import TCP
    from scapy.layers.inet6 import ICMPv6ND_RA, ICMPv6EchoRequest

    src, dst = str(ip6.src), str(ip6.dst)
    l4 = ip6.payload

    # A Router Advertisement is reported whoever sent it — including ourselves
    # in the pathological case — because the question it answers is "how many
    # routers claim this link", and an answer that hides one is useless.
    if isinstance(l4, ICMPv6ND_RA):
        if limiter.allow("critical"):
            _push({"event": "ra", "src": src, "dst": dst,
                   "lifetime": int(getattr(l4, "routerlifetime", 0)),
                   "prf": int(getattr(l4, "prf", 0))})
        return

    if src in own_ips:
        return

    if isinstance(l4, TCP):
        if not limiter.allow("bulk"):
            return
        _push({"event": "tcp", "src": src, "dst": dst,
               "sport": int(l4.sport), "dport": int(l4.dport),
               "flags": _tcp_flag_str(l4.flags), "ttl": int(ip6.hlim),
               "win": int(l4.window), "v6": True})
    elif isinstance(l4, ICMPv6EchoRequest):
        if limiter.allow("bulk"):
            _push({"event": "icmp", "src": src, "dst": dst,
                   "type": 8, "ttl": int(ip6.hlim), "v6": True})


# How long one capture slice runs before the socket is torn down and rebuilt.
#
# This used to be 60 seconds, which meant roughly 600 open/close cycles in a
# five-hour session — every one of them putting the interface in and out of
# promiscuous mode. On a wired NIC that is only waste. On a USB WiFi adapter it
# is a hazard: tearing a capture down and standing it back up is exactly the
# path where rt2x00usb and friends mishandle a device that vanishes mid-flight,
# and that is not an exotic setup here — an external adapter is the normal way
# to get monitor mode, so it is what much of this audience runs.
#
# Long slices do not cost responsiveness, because `stop_filter` below leaves the
# capture the moment the interface actually changes rather than waiting for the
# slice to end. The timeout is now only a backstop for a link that goes away on
# an interface so quiet that no packet arrives to notice it with.
_SLICE_SECONDS = 600


def _iface_change_detector(current: str):
    """A scapy stop_filter that ends the capture when the link moved.

    Called once per captured packet, so it must be cheap: the answer is cached
    for a second, which on a busy interface turns thousands of resolutions into
    one. Any error means "keep capturing" — losing the capture is worse than a
    late switch, and the slice timeout catches it either way.
    """
    state = {"at": 0.0, "changed": False}

    def stop(_pkt) -> bool:
        now = time.monotonic()
        if now - state["at"] < 1.0:
            return state["changed"]
        state["at"] = now
        try:
            resolved = _resolve_iface(current)
            state["changed"] = bool(resolved and resolved != current)
        except Exception:
            state["changed"] = False
        return state["changed"]

    return stop


def _sniff_thread(iface: str) -> None:
    """Capture forever, surviving link changes.

    The capture is bounded rather than one endless call so the interface can be
    re-resolved. Without that, a WiFi reconnect or a switch to Ethernet left the
    helper sniffing a dead interface and the GUI silently blind — the failure
    mode looked exactly like "no attacks today".

    What bounds it is a `stop_filter` that notices the change, with a long
    timeout behind it; see _SLICE_SECONDS for why not a short timeout alone.
    """
    limiter = _PushLimits()
    current = iface
    backoff = 1.0
    _CAPTURE["started"] = time.monotonic()
    while True:
        if not current:
            # No usable link yet (early boot, cable out, WiFi still joining).
            # Capturing on a guessed name such as "eth0" only produced a
            # "Device does not exist" error on every boot; wait for a real one.
            time.sleep(backoff)
            backoff = min(backoff * 2, 10.0)
            try:
                current = _resolve_iface("")
            except Exception:
                current = ""
            continue
        _CAPTURE["iface"] = current
        try:
            _sniff_once(current, limiter, stop_after=_SLICE_SECONDS,
                        should_stop=_iface_change_detector(current))
            backoff = 1.0
        except Exception as exc:
            _push({"event": "error", "msg": f"capture on {current}: {exc}"})
            time.sleep(backoff)
            backoff = min(backoff * 2, 30.0)
        # Re-resolve between slices so a new link is picked up automatically.
        try:
            resolved = _resolve_iface(current)
            if resolved and resolved != current:
                _push({"event": "iface", "iface": resolved, "was": current})
                current = resolved
        except Exception:
            pass


class _Completed:
    """Stand-in for CompletedProcess when a command had to be given up on."""

    def __init__(self, returncode: int = 124, stdout: str = "", stderr: str = ""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


async def _run(args: list[str], timeout: float = 10.0):
    """Run a command without blocking the event loop, with a hard time limit.

    `subprocess.run` called straight from a coroutine blocks the *entire*
    helper — one slow command and no other client request, not even a ping,
    gets answered. And `firewall-cmd` is not reliably fast: with firewalld
    stopped it sits in D-Bus activation until that times out. Everything the
    helper shells out to goes through here.

    An asyncio subprocess, not `subprocess.run` in a worker thread. The thread
    version could not be cancelled: a hung child held its worker until its own
    timeout, enough of them exhausted the default executor (min(32, cpu+4)
    workers) and then no command ran at all; and on SIGTERM, asyncio.run()
    waited for those threads to finish, so `systemctl stop/restart` sat out its
    10 s stop timeout and SIGKILLed the helper. Here a timeout OR a cancellation
    kills the child and the coroutine returns at once — shutdown included.

    Every way of giving up is written to the journal. A silent failure here
    reached the GUI as a firewall that "is not installed".
    """
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except Exception as exc:
        print(f"maze-helper: could not start {' '.join(args)}: {exc}",
              file=sys.stderr, flush=True)
        return _Completed(stderr=str(exc))
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except (asyncio.TimeoutError, TimeoutError):
        _kill_child(proc)
        await _reap(proc)
        print(f"maze-helper: timed out after {timeout}s: {' '.join(args)}",
              file=sys.stderr, flush=True)
        return _Completed(stderr=f"timed out after {timeout}s")
    except asyncio.CancelledError:
        # The request was abandoned (client gone, helper stopping): the child
        # must not outlive it.
        _kill_child(proc)
        raise
    return _Completed(returncode=proc.returncode,
                      stdout=out.decode(errors="replace"),
                      stderr=err.decode(errors="replace"))


def _kill_child(proc) -> None:
    try:
        proc.kill()
    except ProcessLookupError:
        pass


async def _reap(proc) -> None:
    """Collect a killed child so it does not linger as a zombie."""
    try:
        await asyncio.wait_for(proc.wait(), timeout=2.0)
    except (asyncio.TimeoutError, TimeoutError):
        pass


def _fw_unit_installed() -> bool:
    return any(Path(d, f"{_FW_UNIT}.service").exists()
               for d in ("/etc/systemd/system", "/usr/lib/systemd/system"))


async def _fwc_check_live(args) -> tuple[str, str]:
    """_fwc_check, also accepting the capture interface's own zone when it is
    not a built-in name (asks firewalld only then, and only when running)."""
    err, consent_for = _fwc_check(args)
    if (err == "zone not allowed"
            and _IFACE_NAME_RE.fullmatch(str(_CAPTURE.get("iface") or ""))
            and await _firewalld_active()):
        err, consent_for = _fwc_check(args, await _interface_zone())
    return err, consent_for


# firewalld zone names: letters, digits, '_', '-' and '+', at most 17 chars.
_ZONE_NAME_RE = re.compile(r"[A-Za-z0-9_+-]{1,17}")
_IFACE_NAME_RE = re.compile(r"[A-Za-z0-9_.:@][A-Za-z0-9_.:@-]{0,14}")


async def _interface_zone() -> str:
    """The zone firewalld has bound the capture interface to, or "" for the
    default zone.

    Everything used to be read from and written to the DEFAULT zone. When
    NetworkManager binds the connection to another zone ("home" while the
    default is "public", say), packets arriving on the interface are filtered
    by THAT zone: blocks and the inbound shield went into a zone no traffic
    used, while the interface reported them in force (audit #5).

    Only call while firewalld is running; firewall-cmd waits on D-Bus
    activation otherwise.
    """
    iface = str(_CAPTURE.get("iface") or "")
    if not _IFACE_NAME_RE.fullmatch(iface):
        return ""
    cached = _fw_cached(f"zone:{iface}")
    if cached is not None:
        return cached.get("zone", "")
    r = await _run(["firewall-cmd", f"--get-zone-of-interface={iface}"],
                   timeout=10.0)
    name = r.stdout.strip()
    # "no zone" (exit 2) means unbound: the default zone applies.
    zone = name if r.returncode == 0 and _ZONE_NAME_RE.fullmatch(name) else ""
    _fw_remember(f"zone:{iface}", {"zone": zone})
    return zone


def _list_all_args(zone: str) -> list[str]:
    return ["firewall-cmd", "--list-all"] + ([f"--zone={zone}"] if zone else [])


async def _firewalld_active() -> bool:
    """Cheap, D-Bus-free check that firewalld is up.

    Guards every firewall-cmd call: asking a stopped firewalld anything is not
    an error worth waiting on, it is a question with a known answer.
    """
    r = await _run(["systemctl", "is-active", _FW_UNIT], timeout=5.0)
    return r.stdout.strip() == "active"


# Read-side cache for the firewall queries. Every one of them is one or more
# `firewall-cmd` processes — a Python interpreter start plus a D-Bus round trip
# that firewalld and polkit both have to service — and several GUI widgets ask
# on their own timers. Measured on a laptop with the window open: ~1.2
# firewall-cmd spawns per second, ~40% of a core across helper + firewalld +
# polkit, and a CPU that never cooled below 50 °C. Answers a few seconds old
# are perfectly good for a status widget; anything that CHANGES the firewall
# (fw_cmd, fw_service) drops the cache so the next read is fresh.
_FW_CACHE_TTL = 5.0
_fw_cache: dict[str, tuple[float, dict]] = {}


def _fw_cached(key: str) -> dict | None:
    hit = _fw_cache.get(key)
    if hit and time.monotonic() - hit[0] < _FW_CACHE_TTL:
        return dict(hit[1])
    return None


def _fw_remember(key: str, resp: dict) -> None:
    _fw_cache[key] = (time.monotonic(), dict(resp))


def _fw_forget() -> None:
    _fw_cache.clear()


def _field(req: dict, name: str) -> str:
    """A string field of a request, or "" — never another type. Lists and
    dicts where a string belongs used to reach set lookups and raise."""
    value = req.get(name, "")
    return value if isinstance(value, str) and len(value) <= 256 else ""


async def _dispatch(req: dict, writer: asyncio.StreamWriter) -> dict:
    """Execute one request and return its response envelope."""
    if not isinstance(req, dict):
        return {"id": 0, "ok": False, "err": "request must be a JSON object"}
    cmd    = _field(req, "cmd")
    req_id = req.get("id", 0)
    if not isinstance(req_id, int) or isinstance(req_id, bool):
        req_id = 0
    resp: dict = {"id": req_id, "ok": False}

    if cmd == "ping":
        resp["ok"] = True

    elif cmd == "version":
        resp.update(ok=True, data={"protocol": PROTOCOL})

    elif cmd == "fw_list_all":
        cached = _fw_cached("list_all")
        if cached is not None:
            resp.update(cached)
        elif not await _firewalld_active():
            resp.update(ok=True, data="", err="firewalld is not running")
        else:
            r = await _run(_list_all_args(await _interface_zone()))
            resp.update(ok=(r.returncode == 0 or r.returncode == 252),
                        data=r.stdout)
            _fw_remember("list_all", {k: resp[k] for k in ("ok", "data")})

    elif cmd == "fw_cmd":
        # Only the exact invocation shapes Maze Guard sends are accepted —
        # see _fwc_check. Anything else (panic-on, --direct, a second action
        # smuggled after a legal one) is refused before anything runs.
        args = req.get("args", [])
        err, consent_for = await _fwc_check_live(args)
        if err:
            resp["err"] = err
        else:
            _audit(writer, f"fw_cmd {' '.join(args[1:])}")
            action = (_POLKIT_ACTION_BLOCK if consent_for.startswith("block")
                      else _POLKIT_ACTION)
            allowed, why = ((True, "") if not consent_for else
                            await _authorized(writer, consent_for, action,
                                              _describe_fwc(args)))
            if not allowed:
                resp["err"] = why
            elif not await _firewalld_active():
                resp["err"] = "firewalld is not running"
            else:
                r = await _run(args, timeout=20.0)
                resp.update(ok=(r.returncode == 0 or r.returncode == 252),
                            err=r.stderr.strip())
                _fw_forget()

    elif cmd == "fw_batch":
        # Several firewall-cmd requests — each validated exactly as fw_cmd
        # validates one — under ONE consent prompt per polkit action. Without
        # it, a single user action made of several removals (unblock an
        # address and its MAC, clear every block) could only be done with one
        # prompt per rule, which is why the policy used auth_admin_keep — and
        # that cached consent for every process in the session (audit #2).
        batch = req.get("cmds")
        if not isinstance(batch, list) or not 1 <= len(batch) <= _FW_BATCH_MAX:
            resp["err"] = f"fw_batch takes 1-{_FW_BATCH_MAX} commands"
        else:
            # polkit action -> (why consent is needed, what exactly happens)
            reasons: dict[str, tuple[list[str], list[str]]] = {}
            for args in batch:
                err, consent_for = await _fwc_check_live(args)
                if err:
                    resp["err"] = err
                    break
                if consent_for:
                    action = (_POLKIT_ACTION_BLOCK if consent_for.startswith("block")
                              else _POLKIT_ACTION)
                    why_list, items = reasons.setdefault(action, ([], []))
                    why_list.append(consent_for)
                    items.append(_describe_fwc(args))
            if "err" not in resp:
                for args in batch:
                    _audit(writer, f"fw_batch {' '.join(args[1:])}")
                for action, (why_list, items) in reasons.items():
                    allowed, why = await _authorized(
                        writer, ", ".join(dict.fromkeys(why_list)), action,
                        ", ".join(dict.fromkeys(items)))
                    if not allowed:
                        resp["err"] = why
                        break
            if "err" not in resp:
                if not await _firewalld_active():
                    resp["err"] = "firewalld is not running"
                else:
                    results, errors = [], []
                    for args in batch:
                        r = await _run(args, timeout=20.0)
                        ok = r.returncode == 0 or r.returncode == 252
                        results.append(ok)
                        if not ok and r.stderr.strip():
                            errors.append(r.stderr.strip().splitlines()[0])
                    _fw_forget()
                    resp.update(ok=any(results), data=results,
                                err="; ".join(errors[:3]))

    elif cmd == "fw_list" and (hit := _fw_cached("list")) is not None:
        # One read: checking and then reading again could straddle the TTL,
        # and dict.update(None) raised as an "internal error".
        resp.update(hit)

    elif cmd == "fw_list":
        import re as _re
        data = {"ips": [], "ports_tcp": [], "ports_udp": [], "macs": []}
        r = (await _run(["firewall-cmd", "--list-rich-rules"])
             if await _firewalld_active() else _Completed())
        if r.returncode == 0 or r.returncode == 252:
            ip_re = _re.compile(r'source address="?([^"\s]+)"?')
            mac_re = _re.compile(r'source mac="?((?:[0-9a-fA-F]{2}:){5}'
                                 r'[0-9a-fA-F]{2})"?')
            port_re = _re.compile(r'port port="?(\d+)"? protocol="?(tcp|udp)"?')
            for line in r.stdout.splitlines():
                # Only drop rules are blocks. Anything else in the zone — the
                # user's own accept rules, a forward-port — used to be listed
                # (and counted on the dashboard) as a blocked address or port.
                if not line.rstrip().endswith(" drop"):
                    continue
                m = ip_re.search(line)
                if m:
                    data["ips"].append(m.group(1))
                    continue
                m = mac_re.search(line)
                if m:
                    data["macs"].append(m.group(1).lower())
                    continue
                m = port_re.search(line)
                if m and int(m.group(1)) not in data[f"ports_{m.group(2)}"]:
                    data[f"ports_{m.group(2)}"].append(int(m.group(1)))
        resp.update(ok=True, data=data)
        _fw_remember("list", {"ok": True, "data": data})

    elif cmd == "fw_state" and (hit := _fw_cached("state")) is not None:
        resp.update(hit)

    elif cmd == "fw_state":
        # One round-trip snapshot of everything the UI needs to render
        # an honest firewall widget. Reading these separately from the
        # GUI raced against itself and produced buttons whose label and
        # behaviour disagreed.
        state = {"installed": False, "running": False, "enabled": False,
                 "zone": "", "target": "", "panic": False}
        try:
            # "Installed" from the unit file on disk, not from the probe below:
            # a probe that timed out or failed to start used to make an
            # installed, running firewalld read as "not installed" — the GUI's
            # "Unavailable" — and that wrong answer was then cached.
            state["installed"] = _fw_unit_installed()
            r = await _run(["systemctl", "is-active", _FW_UNIT], timeout=5.0)
            if not r.stdout.strip():
                # systemctl always names a state (active, inactive, failed,
                # ...); nothing at all means the question was never answered.
                raise RuntimeError("could not read the firewalld state: "
                                   + (r.stderr.strip() or f"exit {r.returncode}"))
            state["running"] = r.stdout.strip() == "active"
            r = await _run(["systemctl", "is-enabled", _FW_UNIT], timeout=5.0)
            state["enabled"] = r.stdout.strip() == "enabled"
            if state["running"]:
                # `--list-all` describes the zone and names it on its first
                # line ("public (default, active)"), so a separate zone query
                # is one interpreter start wasted. The zone is the capture
                # interface's when it is bound to one — that is the zone its
                # traffic meets — and the default zone otherwise.
                r = await _run(_list_all_args(await _interface_zone()))
                lines = r.stdout.splitlines()
                if lines:
                    state["zone"] = lines[0].strip().split()[0] if lines[0].strip() else ""
                for line in lines:
                    s = line.strip().lower()
                    if s.startswith("target:"):
                        state["target"] = s.split(":", 1)[1].strip()
                        break
                r = await _run(["firewall-cmd", "--query-panic"])
                state["panic"] = r.stdout.strip() == "yes"
        except Exception as e:
            resp["err"] = str(e)
        # A half-read state is not an answer: say so (ok=False) and cache
        # nothing, so the very next poll asks again instead of the GUI showing
        # a guess until the cache expires.
        resp.update(ok="err" not in resp, data=state)
        if "err" not in resp:
            _fw_remember("state", {"ok": True, "data": state})

    elif cmd == "fw_service":
        action = _field(req, "action")
        if action not in _FW_SVC_ACTIONS:
            resp["err"] = "action not allowed"
        else:
            query = action.startswith("is-")
            if not query:
                _audit(writer, f"fw_service {action} {_FW_UNIT}")
            allowed, why = ((True, "") if action not in _FW_SVC_NEEDS_CONSENT
                            else await _authorized(
                                writer, f"{action} the firewall",
                                detail=f"{action} the firewall (firewalld)"))
            if not allowed:
                resp["err"] = why
            else:
                r = await _run(["systemctl", action, _FW_UNIT], timeout=45.0)
                _fw_forget()
                # is-active/is-enabled report status through their exit code;
                # a non-zero there means "inactive", not "command failed".
                resp.update(ok=(query or r.returncode == 0),
                            data=r.stdout.strip(), err=r.stderr.strip())

    elif cmd == "svc":
        action = _field(req, "action")
        unit   = _field(req, "unit")
        if unit not in _SVC_ALLOWED or action not in _SVC_ACTIONS:
            resp["err"] = "service or action not allowed"
        else:
            if action != "is-active":
                _audit(writer, f"svc {action} {unit}")
            r = await _run(["systemctl", action, unit], timeout=30.0)
            # is-active returns non-zero when inactive — that's not an error,
            # the caller inspects `data` instead.
            resp.update(ok=(action == "is-active" or r.returncode == 0),
                        data=r.stdout.strip(), err=r.stderr.strip())

    elif cmd == "proc_conns":
        # Build the full connection→process map from root so the GUI can
        # attribute connections owned by other users (incl. root daemons),
        # which an unprivileged /proc scan cannot see.
        # Root reads every process's command line; the caller is only entitled
        # to its own. Another user's arguments can carry secrets (a password
        # on a command line, a token in a URL), and hidepid= exists precisely
        # to keep them private — this socket must not be the way around it.
        # Other owners' processes are reported by their program path only.
        caller = _peer_uid(writer) if writer is not None else -1

        def _collect() -> list[dict]:
            from maze.protection.process_map import (
                _read_proc_net_tcp, _build_inode_map, _unwrap_mapped,
                _is_local_peer)
            inode_map = _build_inode_map()
            conns = []
            for entry in _read_proc_net_tcp():
                rip = _unwrap_mapped(entry["remote_ip"])
                if _is_local_peer(rip):
                    continue
                res = inode_map.get(entry["inode"])
                if not res:
                    continue
                pid, name, exe, cmdline = res
                if caller != 0:
                    try:
                        owner = os.stat(f"/proc/{pid}").st_uid
                    except OSError:
                        owner = -2
                    if owner != caller:
                        cmdline = cmdline.split(" ", 1)[0] if cmdline else ""
                conns.append({
                    "pid": pid, "process": name,
                    "exe": exe, "cmdline": cmdline,
                    "local": entry["local"], "remote_ip": rip,
                    "remote_port": entry["remote_port"],
                })
            return conns

        # Walking every /proc/<pid>/fd is not free on a busy machine, and the
        # GUI asks for this on a timer — off the event loop it goes.
        try:
            resp.update(ok=True, data=await asyncio.wait_for(
                asyncio.to_thread(_collect), timeout=15.0))
        except Exception as e:
            resp["err"] = str(e)

    elif cmd == "capture_stats":
        stats = dict(_CAPTURE)
        if stats.get("source") == "service" and not stats.get("connected"):
            # The capture service is not running: say so plainly. Counters
            # from a previous connection would read as "a quiet network".
            stats["error"] = "the packet capture service is not connected"
        stats["uptime_s"] = (round(time.monotonic() - stats["started"], 1)
                             if stats["started"] else 0.0)
        stats.pop("started", None)
        resp.update(ok=True, data=stats)

    elif cmd == "sysctl_get":
        key = _field(req, "key")
        if key not in _SYSCTL_ALLOWED:
            resp["err"] = "disallowed sysctl key"
        else:
            r = await _run(["sysctl", "-n", key], timeout=5.0)
            resp.update(ok=r.returncode == 0, data=r.stdout.strip(),
                        err=r.stderr.strip())

    elif cmd == "sysctl_set":
        key   = _field(req, "key")
        value = req.get("value", "")
        value = str(value) if isinstance(value, (str, int)) and \
            not isinstance(value, bool) else ""
        bounds = _SYSCTL_ALLOWED.get(key)
        if bounds is None:
            resp["err"] = "disallowed sysctl key"
        elif not re.fullmatch(r"[0-9]{1,3}", value) or \
                not bounds[0] <= int(value) <= bounds[1]:
            resp["err"] = (f"invalid sysctl value for {key} "
                           f"(allowed {bounds[0]}–{bounds[1]})")
        else:
            _audit(writer, f"sysctl {key}={value}")
            r = await _run(["sysctl", "-w", f"{key}={value}"], timeout=5.0)
            resp.update(ok=r.returncode == 0, err=r.stderr.strip())

    else:
        resp["err"] = f"unknown command: {cmd}"

    return resp


async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    # Verify the caller is allowed (maze group member / invoking user / root)
    if not _peer_allowed(writer):
        writer.close()
        return
    if len(_clients) >= _MAX_CLIENTS:
        # Each connection holds a task and buffers; the GUI needs one.
        _audit(writer, "refusing connection: too many clients")
        writer.close()
        return
    pid = _peer_cred(writer)[0] if writer is not None else -1
    if pid > 0 and sum(1 for w in _clients
                       if _client_pids.get(id(w)) == pid) >= _MAX_PER_PROCESS:
        _audit(writer, "refusing connection: too many from one process")
        writer.close()
        return

    _clients.append(writer)
    _client_pids[id(writer)] = pid
    # Requests run concurrently, but only a few at a time. Answering them one
    # after another meant a single slow command (a systemctl start, a firewalld
    # that has gone away) stalled every later request on the connection, and the
    # GUI — which polls state on a timer — kept queueing more behind it. The cap
    # keeps a client from spawning unbounded work.
    gate = asyncio.Semaphore(4)
    pending: set[asyncio.Task] = set()
    # The semaphore caps how many requests RUN at once, not how many are
    # created. A client that pipelines lines faster than they are served could
    # sit thousands of tasks in this set waiting their turn — bounded only by
    # how fast it can write. Past this many outstanding, stop reading instead:
    # the socket's own buffer then applies the back-pressure, which is where it
    # belongs. Far above anything the GUI does on a timer.
    _MAX_PENDING = 64

    async def serve(req: dict) -> None:
        async with gate:
            try:
                resp = await _dispatch(req, writer)
            except Exception as exc:
                rid = req.get("id", 0)
                resp = {"id": rid if isinstance(rid, int) else 0, "ok": False,
                        "err": f"internal error: {exc.__class__.__name__}"}
            try:
                writer.write((json.dumps(resp) + "\n").encode())
                await writer.drain()
            except (ConnectionResetError, BrokenPipeError):
                pass

    try:
        while True:
            # readline(), not `async for`: iterating the reader raises
            # ValueError when a line runs past asyncio's 64 KB limit, and that
            # is not one of the exceptions caught below — it escaped as an
            # unretrieved task exception instead of closing the connection.
            # A request that long is malformed by definition; every command
            # this helper takes is a short JSON object.
            try:
                raw = await reader.readline()
            except ValueError:
                _audit(writer, "closing connection: request line too long")
                break
            if not raw:
                break
            line = raw.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except (ValueError, RecursionError):
                # ValueError covers JSONDecodeError and invalid UTF-8; a
                # deeply nested payload raises RecursionError instead, and
                # that used to end the connection handler with a traceback.
                continue
            if not isinstance(req, dict):
                continue
            while len(pending) >= _MAX_PENDING:
                # Wait for room rather than queueing without limit.
                await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
            task = asyncio.create_task(serve(req))
            pending.add(task)
            task.add_done_callback(pending.discard)

    except (asyncio.IncompleteReadError, ConnectionResetError):
        pass
    finally:
        for task in list(pending):
            task.cancel()
        if writer in _clients:
            _clients.remove(writer)
        _client_pids.pop(id(writer), None)
        writer.close()


def _setup_socket_perms(sock_path: str) -> None:
    """Make the socket reachable by the right principals, nobody else."""
    gid = _maze_gid()
    if gid is not None:
        # Daemon mode: root:maze, group can connect.
        try:
            os.chown(sock_path, 0, gid)
            os.chmod(sock_path, 0o660)
            return
        except Exception:
            pass
    # Legacy sudo mode: hand the socket to the invoking user only.
    uid = int(os.environ.get("SUDO_UID", "0"))
    sgid = int(os.environ.get("SUDO_GID", "0"))
    if uid:
        try:
            # Mode first, while root still owns it: chmod on a file someone
            # else owns would need CAP_FOWNER, which the service does not keep.
            os.chmod(sock_path, 0o600)
            os.chown(sock_path, uid, sgid)
            return
        except Exception:
            pass
    # No group and not launched via sudo — leave it owner-only (root).
    os.chmod(sock_path, 0o600)


# ── Events from the capture service ──────────────────────────────────────────
# The capture service parses hostile traffic; if it were compromised, what it
# sends here is the next thing an attacker controls. So nothing is relayed as
# received: each event is rebuilt field by field from a fixed schema, with
# types, ranges and lengths checked, and anything else is dropped. A
# compromised capture can still lie about what it saw — as anyone on the link
# can by sending packets — but it cannot hand a client anything a packet could
# not have produced.

def _cap_ip(value) -> str | None:
    if not isinstance(value, str) or len(value) > 45:
        return None
    try:
        return str(ipaddress.ip_address(value.split("%", 1)[0]))
    except ValueError:
        return None


_CAP_MAC_RE = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")


def _cap_mac(value, allow_empty: bool = True) -> str | None:
    if value == "" and allow_empty:
        return ""
    if isinstance(value, str) and _CAP_MAC_RE.fullmatch(value):
        return value.lower()
    return None


def _cap_int(value, lo: int, hi: int) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if lo <= value <= hi else None


def _valid_capture_event(ev) -> dict | None:
    """The event, rebuilt from the schema, or None if it does not fit."""
    if not isinstance(ev, dict):
        return None
    kind = ev.get("event")
    out: dict = {"event": kind}

    def need(name, value):
        if value is None:
            raise ValueError(name)
        out[name] = value

    try:
        if kind == "arp":
            need("op", _cap_int(ev.get("op"), 1, 2))
            need("src", _cap_ip(ev.get("src")))
            need("mac", _cap_mac(ev.get("mac")))
            need("dst", _cap_ip(ev.get("dst")))
            if ev.get("own") is True:
                out["own"] = True
        elif kind == "tcp":
            need("src", _cap_ip(ev.get("src")))
            need("dst", _cap_ip(ev.get("dst")))
            need("sport", _cap_int(ev.get("sport"), 0, 65535))
            need("dport", _cap_int(ev.get("dport"), 0, 65535))
            flags = ev.get("flags")
            need("flags", flags if isinstance(flags, str)
                 and re.fullmatch(r"[FSRPAUECN]{0,9}", flags) else None)
            need("ttl", _cap_int(ev.get("ttl"), 0, 255))
            need("win", _cap_int(ev.get("win"), 0, 65535))
            if "smac" in ev:
                need("smac", _cap_mac(ev.get("smac")))
            if ev.get("v6") is True:
                out["v6"] = True
        elif kind == "icmp":
            need("src", _cap_ip(ev.get("src")))
            need("dst", _cap_ip(ev.get("dst")))
            need("type", _cap_int(ev.get("type"), 0, 255))
            need("ttl", _cap_int(ev.get("ttl"), 0, 255))
            if ev.get("v6") is True:
                out["v6"] = True
        elif kind == "dhcp":
            need("src", _cap_ip(ev.get("src")))
            need("mtype", _cap_int(ev.get("mtype"), 1, 255))
            server = ev.get("server", "")
            need("server", "" if server == "" else _cap_ip(server))
            need("mac", _cap_mac(ev.get("mac")))
        elif kind == "dns":
            need("src", _cap_ip(ev.get("src")))
            need("dst", _cap_ip(ev.get("dst")))
            need("sport", _cap_int(ev.get("sport"), 0, 65535))
            need("dport", _cap_int(ev.get("dport"), 53, 53))
            out["outbound"] = True
        elif kind == "ra":
            need("src", _cap_ip(ev.get("src")))
            need("dst", _cap_ip(ev.get("dst")))
            need("lifetime", _cap_int(ev.get("lifetime"), 0, 65535))
            need("prf", _cap_int(ev.get("prf"), 0, 3))
        elif kind == "throttled":
            need("dropped", _cap_int(ev.get("dropped"), 0, 10 ** 9))
            name = ev.get("class", "")
            if name:
                need("class", name if name in _PushLimits.BUDGETS else None)
        elif kind in ("error", "iface"):
            for key in (("msg",) if kind == "error" else ("iface", "was")):
                text = ev.get(key, "")
                if not isinstance(text, str):
                    return None
                out[key] = _prompt_text(text)[:200]
        else:
            return None
    except ValueError:
        return None
    return out


def _capture_uid() -> int | None:
    try:
        import pwd
        return pwd.getpwnam(_CAPTURE_USER).pw_uid
    except Exception:
        return None


_capture_writer: list = []         # the one capture connection, if any


async def _handle_capture(reader: asyncio.StreamReader,
                          writer: asyncio.StreamWriter) -> None:
    """Receive the capture service's event stream and relay what is valid."""
    uid = _peer_uid(writer)
    if uid < 0 or (uid != 0 and uid != _capture_uid()):
        writer.close()
        return
    # One capture at a time: a newer connection replaces an older one (a
    # restarted service), rather than two streams doubling every event.
    for old in list(_capture_writer):
        old.close()
    _capture_writer[:] = [writer]
    _CAPTURE.update(connected=True, source="service")
    if not _CAPTURE.get("started"):
        _CAPTURE["started"] = time.monotonic()
    rejected = 0
    try:
        while True:
            try:
                raw = await reader.readline()
            except ValueError:            # a line past the stream limit
                break
            if not raw:
                break
            try:
                ev = json.loads(raw)
            except (ValueError, RecursionError):
                rejected += 1
                continue
            if isinstance(ev, dict) and ev.get("event") == "_stats":
                for key in ("packets", "malformed", "dropped"):
                    value = _cap_int(ev.get(key), 0, 2 ** 62)
                    if value is not None:
                        _CAPTURE[key] = value
                iface = ev.get("iface", "")
                if isinstance(iface, str) and _IFACE_NAME_RE.fullmatch(iface) \
                        and Path("/sys/class/net", iface).exists():
                    _CAPTURE["iface"] = iface
                continue
            event = _valid_capture_event(ev)
            if event is None:
                rejected += 1
                if rejected <= 5:
                    print(f"maze-helper: rejected an event from the capture "
                          f"service: {str(ev)[:120]}", file=sys.stderr, flush=True)
                continue
            _push(event)
    except (ConnectionResetError, asyncio.IncompleteReadError):
        pass
    finally:
        if writer in _capture_writer:
            _capture_writer.remove(writer)
            _CAPTURE["connected"] = False
        writer.close()


def _ensure_capture_dir() -> None:
    """/run/maze-capture: root:maze-capture 0750, so the capture user can reach
    its socket and nothing else can. systemd creates it (RuntimeDirectory=);
    this sets the group, and creates it when run outside systemd."""
    Path(_CAPTURE_DIR).mkdir(parents=True, exist_ok=True)
    try:
        import grp
        gid = grp.getgrnam(_CAPTURE_USER).gr_gid
        os.chown(_CAPTURE_DIR, 0, gid)
        os.chmod(_CAPTURE_DIR, 0o750)
    except Exception:
        os.chmod(_CAPTURE_DIR, 0o700)


async def _serve_capture():
    """Listen for the capture service. Returns the server, or None."""
    try:
        _ensure_capture_dir()
        try:
            os.unlink(_CAPTURE_SOCK)
        except FileNotFoundError:
            pass
        old_umask = os.umask(0o117)
        try:
            server = await asyncio.start_unix_server(_handle_capture, _CAPTURE_SOCK)
        finally:
            os.umask(old_umask)
        import grp
        try:
            os.chown(_CAPTURE_SOCK, 0, grp.getgrnam(_CAPTURE_USER).gr_gid)
            os.chmod(_CAPTURE_SOCK, 0o660)
        except KeyError:
            os.chmod(_CAPTURE_SOCK, 0o600)
        return server
    except Exception as exc:
        print(f"maze-helper: capture socket unavailable: {exc}",
              file=sys.stderr, flush=True)
        _push({"event": "error", "msg": f"capture socket unavailable: {exc}"})
        return None


def _in_process_capture() -> bool:
    """Capture inside this (root) process only in legacy sudo mode, or when
    explicitly asked. The systemd unit gives the helper neither CAP_NET_RAW
    nor AF_PACKET; capture is the capture service's job."""
    return bool(_owner_uid) or os.environ.get("MAZE_GUARD_INPROCESS_CAPTURE") == "1"


def _ensure_sock_dir() -> None:
    """Create /run/maze and make it traversable by the maze group."""
    Path(_SOCK_DIR).mkdir(parents=True, exist_ok=True)
    gid = _maze_gid()
    try:
        if gid is not None:
            os.chown(_SOCK_DIR, 0, gid)
            os.chmod(_SOCK_DIR, 0o750)
        else:
            os.chmod(_SOCK_DIR, 0o755)
    except Exception:
        pass


async def _serve(sock_path: str, iface: str) -> None:
    global _loop
    _loop = asyncio.get_running_loop()

    _ensure_sock_dir()
    try:
        os.unlink(sock_path)
    except FileNotFoundError:
        pass

    # Create socket with restrictive permissions from the start
    old_umask = os.umask(0o177)
    try:
        server = await asyncio.start_unix_server(_handle, sock_path)
    finally:
        os.umask(old_umask)

    _setup_socket_perms(sock_path)

    capture_server = None
    if _in_process_capture():
        _CAPTURE["source"] = "in-process"
        threading.Thread(target=_sniff_thread, args=(iface,), daemon=True).start()
    else:
        # Packets are parsed by the unprivileged capture service; this
        # process only receives its events (audit #6).
        _CAPTURE["source"] = "service"
        _CAPTURE["iface"] = iface
        capture_server = await _serve_capture()

    # systemd: report ready, then keep proving the event loop is alive. The
    # watchdog ping comes from the loop itself, so a helper that is running
    # but wedged stops pinging and is restarted instead of sitting there
    # unresponsive while the GUI waits on it.
    _sd_notify("READY=1")
    watchdog = asyncio.create_task(_watchdog_loop())

    # Stop on SIGTERM by waking this coroutine, not with loop.stop(): under
    # asyncio.run() stopping the loop while the main task is still pending
    # raises "Event loop stopped before Future completed", which systemd then
    # records as status=1/FAILURE on every single shutdown. start_unix_server
    # is already serving; leaving the `async with` closes the socket.
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        _loop.add_signal_handler(sig, stop.set)

    async with server:
        await stop.wait()
        # Hang up on every client before leaving `async with`: since Python
        # 3.12 Server.wait_closed() waits for all connections to end on their
        # own, and the GUI never disconnects. Every `systemctl stop/restart`
        # with a Maze Guard window open sat out the stop timeout and ended in
        # SIGKILL ("State 'stop-sigterm' timed out"). Closing a client ends its
        # _handle loop, which cancels its in-flight requests and, through
        # _run, kills their child processes.
        for w in list(_clients) + list(_capture_writer):
            w.close()
        if capture_server is not None:
            capture_server.close()
        watchdog.cancel()
        _sd_notify("STOPPING=1")


def _sd_notify(message: str) -> bool:
    """Send one sd_notify(3) message. A no-op outside systemd."""
    addr = os.environ.get("NOTIFY_SOCKET", "")
    if not addr:
        return False
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    try:
        with _socket.socket(_socket.AF_UNIX,
                            _socket.SOCK_DGRAM | _socket.SOCK_CLOEXEC) as sock:
            sock.connect(addr)
            sock.sendall(message.encode())
        return True
    except OSError:
        return False


async def _watchdog_loop() -> None:
    try:
        usec = int(os.environ.get("WATCHDOG_USEC", "0"))
    except ValueError:
        usec = 0
    if usec <= 0:
        return
    interval = max(1.0, usec / 1_000_000 / 2)
    while True:
        _sd_notify("WATCHDOG=1")
        await asyncio.sleep(interval)


def _resolve_iface(arg: str) -> str:
    """Use the given interface if it is up, otherwise auto-detect."""
    if arg:
        operstate = Path("/sys/class/net") / arg / "operstate"
        if operstate.exists() and operstate.read_text().strip() in ("up", "unknown"):
            return arg
    # Called about once a second by the capture's stop filter: inserting
    # unconditionally grew sys.path by ~86k entries a day.
    root = str(Path(__file__).parent.parent)
    if root not in sys.path:
        sys.path.insert(0, root)
    try:
        from maze.utils.network_info import get_active_physical_interface
        detected = get_active_physical_interface()
        if detected != "—":
            return detected
    except Exception:
        pass
    # Nothing usable: say so with "" and let the capture wait for a link.
    return ""


if __name__ == "__main__":
    if os.getuid() != 0:
        print("maze helper must run as root", file=sys.stderr)
        sys.exit(1)

    # SUDO_UID is set only in legacy sudo mode; it is absent under systemd,
    # which is how the helper distinguishes daemon mode from sudo mode.
    _owner_uid = int(os.environ.get("SUDO_UID", "0"))
    # The unit runs Python with -I (isolated): no script directory on
    # sys.path, no PYTHON* environment, no user site-packages. The package
    # root is added explicitly — and only it — so `maze.*` imports resolve to
    # the root-owned install and nothing else can shadow a module.
    _root = str(Path(__file__).resolve().parent.parent)
    if _root not in sys.path:
        sys.path.insert(0, _root)
    iface = _resolve_iface(sys.argv[1] if len(sys.argv) > 1 else "")
    asyncio.run(_serve(_SOCK_PATH, iface))
