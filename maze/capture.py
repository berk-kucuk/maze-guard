#!/usr/bin/env python3
"""
Maze Guard packet capture — the unprivileged half of the helper.

Parsing packets is the one job here that takes input straight from the
network, from anyone on the link, so it no longer runs as root (audit #6).
This process runs as the `maze-capture` system user with a single capability,
CAP_NET_RAW, under its own sandbox (packaging/maze-guard-capture.service). It
captures, dissects with scapy, and streams the resulting events — never raw
packets — to the root helper over /run/maze-capture/capture.sock, where each
one is checked against a fixed schema before it reaches any client.

What a compromise of this process gains is what it already has: a raw socket
on the local link. The firewall, systemd units, sysctls and other processes'
memory belong to the helper, which never parses a packet any more.

The capture logic itself (BPF filter, layer limits, outermost-layer checks,
per-class rate limits) lives in maze.helper and is reused unchanged; this
module only replaces where its events go.
"""
import json
import os
import queue
import socket
import sys
import threading
import time
from pathlib import Path

CAPTURE_SOCK = "/run/maze-capture/capture.sock"
# Events waiting for the helper. The capture never blocks on the socket: when
# the helper is slow or away, the oldest work is not worth more than the
# newest, so new events are counted and dropped instead.
_QUEUE_MAX = 10000
_STATS_EVERY = 5.0


class _Sender:
    """Owns the connection to the helper; everything else just enqueues."""

    def __init__(self, path: str):
        self._path = path
        self._queue: "queue.Queue[bytes]" = queue.Queue(maxsize=_QUEUE_MAX)
        self.dropped = 0
        self.connected = False

    def put(self, event: dict) -> None:
        try:
            self._queue.put_nowait((json.dumps(event) + "\n").encode())
        except queue.Full:
            self.dropped += 1

    def run(self, H) -> None:
        backoff = 0.5
        last_stats = 0.0
        while True:
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                    sock.connect(self._path)
                    sock.settimeout(10.0)
                    self.connected = True
                    backoff = 0.5
                    while True:
                        now = time.monotonic()
                        if now - last_stats >= _STATS_EVERY:
                            last_stats = now
                            H._sd_notify("WATCHDOG=1")
                            sock.sendall(_stats_line(H, self))
                        try:
                            line = self._queue.get(timeout=1.0)
                        except queue.Empty:
                            continue
                        sock.sendall(line)
            except OSError:
                self.connected = False
                # The helper may be restarting; keep proving we are alive.
                H._sd_notify("WATCHDOG=1")
                time.sleep(backoff)
                backoff = min(backoff * 2, 5.0)


def _stats_line(H, sender: "_Sender") -> bytes:
    stats = {
        "event": "_stats",
        "packets": int(H._CAPTURE.get("packets", 0)),
        "pushed": int(H._CAPTURE.get("pushed", 0)),
        "malformed": int(H._CAPTURE.get("malformed", 0)),
        "dropped": int(sender.dropped),
        "iface": str(H._CAPTURE.get("iface", "") or ""),
    }
    return (json.dumps(stats) + "\n").encode()


def main() -> int:
    if os.getuid() == 0 and "--allow-root" not in sys.argv:
        print("maze-capture: refusing to run as root — this is the unprivileged "
              "half of the helper (run it as the maze-capture user)",
              file=sys.stderr)
        return 1
    root = str(Path(__file__).resolve().parent.parent)
    if root not in sys.path:
        sys.path.insert(0, root)
    import maze.helper as H

    sender = _Sender(os.environ.get("MAZE_CAPTURE_SOCK", CAPTURE_SOCK))

    def push(event: dict) -> None:
        H._CAPTURE["pushed"] += 1
        sender.put(event)

    # Every event the capture produces goes through H._push; here it leaves
    # for the helper instead of for the helper's own clients.
    H._push = push
    threading.Thread(target=sender.run, args=(H,), daemon=True).start()

    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    iface = H._resolve_iface(args[0] if args else "")
    H._sd_notify("READY=1")
    H._sniff_thread(iface)       # runs until the process is stopped
    return 0


if __name__ == "__main__":
    sys.exit(main())
