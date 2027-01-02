"""Native Linux AF_NETLINK NFCT_DESTROY event listener for zero-loss short-flow accounting.

Zero external tools. Zero custom kernel modules (Zero-OAF).
Listens directly to kernel `NETLINK_NETFILTER` (`NFNLGRP_CONNTRACK_DESTROY`) so even
5ms short-lived TCP/UDP flows deliver their exact final byte counts on teardown.
"""

from __future__ import annotations

import collections
import socket
import struct
import threading
import time
from typing import Deque, List, Optional, Tuple

NETLINK_NETFILTER = 12
NFNLGRP_CONNTRACK_DESTROY = 4  # bitmask 1 << (3 - 1)
NFNL_SUBSYS_CTNETLINK = 1
IPCTNL_MSG_CT_DELETE = 2

_PROTO_NAMES = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmpv6"}

# (src, dst, sport, dport, proto_str, upkts, ubytes, dpkts, dbytes)
DestroyEvent = Tuple[str, str, int, int, str, int, int, int, int]


def _parse_nlattrs(data: bytes) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    off = 0
    n = len(data)
    while off + 4 <= n:
        alen, atype = struct.unpack_from("=HH", data, off)
        if alen < 4 or off + alen > n:
            break
        out[atype & 0x3FFF] = data[off + 4 : off + alen]
        off += (alen + 3) & ~3
    return out


def _parse_tuple(data: bytes) -> Tuple[str, str, int, int, str]:
    attrs = _parse_nlattrs(data)
    src = dst = ""
    proto = 0
    sp = dp = 0
    ip_raw = attrs.get(1)  # CTA_TUPLE_IP
    if ip_raw:
        ip_a = _parse_nlattrs(ip_raw)
        if 1 in ip_a and len(ip_a[1]) == 4:
            src = socket.inet_ntoa(ip_a[1])
        elif 3 in ip_a and len(ip_a[3]) == 16:
            src = socket.inet_ntop(socket.AF_INET6, ip_a[3])
        if 2 in ip_a and len(ip_a[2]) == 4:
            dst = socket.inet_ntoa(ip_a[2])
        elif 4 in ip_a and len(ip_a[4]) == 16:
            dst = socket.inet_ntop(socket.AF_INET6, ip_a[4])
    pr_raw = attrs.get(2)  # CTA_TUPLE_PROTO
    if pr_raw:
        pr_a = _parse_nlattrs(pr_raw)
        if 1 in pr_a and len(pr_a[1]) >= 1:
            proto = pr_a[1][0]
        if 2 in pr_a and len(pr_a[2]) >= 2:
            sp = struct.unpack("!H", pr_a[2][:2])[0]
        if 3 in pr_a and len(pr_a[3]) >= 2:
            dp = struct.unpack("!H", pr_a[3][:2])[0]
    return src, dst, sp, dp, _PROTO_NAMES.get(proto, str(proto))


def _parse_counters(data: bytes) -> Tuple[int, int]:
    attrs = _parse_nlattrs(data)
    pkts = struct.unpack("!Q", attrs[1])[0] if 1 in attrs and len(attrs[1]) == 8 else 0
    byts = struct.unpack("!Q", attrs[2])[0] if 2 in attrs and len(attrs[2]) == 8 else 0
    return pkts, byts


class ConntrackDestroyListener:
    """Background Netlink listener capturing exact final bytes of every destroyed conntrack flow."""

    def __init__(self, maxlen: int = 8192) -> None:
        self._q: Deque[DestroyEvent] = collections.deque(maxlen=maxlen)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._sock: Optional[socket.socket] = None
        self.events_total: int = 0
        self.active: bool = False

    def start(self) -> bool:
        if not hasattr(socket, "AF_NETLINK"):
            return False
        try:
            sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1048576)
            except OSError:
                pass
            sock.bind((0, NFNLGRP_CONNTRACK_DESTROY))
            sock.settimeout(0.5)
            self._sock = sock
            self.active = True
            self._thread = threading.Thread(target=self._run, name="fw-ct-destroy", daemon=True)
            self._thread.start()
            return True
        except OSError:
            self.active = False
            return False

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self.active = False

    def drain(self) -> List[DestroyEvent]:
        if not self._q:
            return []
        with self._lock:
            items = list(self._q)
            self._q.clear()
        return items

    def _run(self) -> None:
        sock = self._sock
        if sock is None:
            return
        while not self._stop.is_set():
            try:
                buf = sock.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                time.sleep(0.2)
                continue
            off = 0
            n = len(buf)
            batch: List[DestroyEvent] = []
            while off + 20 <= n:
                nlen, ntype, _nflags, _nseq, _npid = struct.unpack_from("=IHHII", buf, off)
                if nlen < 20 or off + nlen > n:
                    break
                if (ntype >> 8) == NFNL_SUBSYS_CTNETLINK and (ntype & 0xFF) == IPCTNL_MSG_CT_DELETE:
                    attrs = _parse_nlattrs(buf[off + 20 : off + nlen])
                    t_orig = attrs.get(1)
                    if t_orig:
                        src, dst, sp, dp, proto = _parse_tuple(t_orig)
                        if src and dst and proto in ("tcp", "udp"):
                            up, ub = _parse_counters(attrs[9]) if 9 in attrs else (0, 0)
                            dpk, db = _parse_counters(attrs[10]) if 10 in attrs else (0, 0)
                            if ub + db > 0:
                                batch.append((src, dst, sp, dp, proto, up, ub, dpk, db))
                off += (nlen + 3) & ~3
            if batch:
                with self._lock:
                    self._q.extend(batch)
                    self.events_total += len(batch)
