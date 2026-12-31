"""AF_PACKET passive Layer-7 handshake sniffer for FlowWall.

Captures the first payload bytes of new flows on the LAN bridge (pure stdlib,
no tcpdump/libpcap dependency) and extracts TLS ClientHello (JA3/JA4/ALPN/SNI),
HTTP request headers (Host / User-Agent / Content-Type), QUIC, STUN, WireGuard,
BitTorrent handshake and RTP hints via `l7_inspector.inspect_l7_payload`.

Results are shared with the main daemon through a plain dict keyed by the
conntrack flow key `(src, dst, sport, dport, proto)`.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import threading
import time
from typing import Any, Dict, Tuple

from .l7_inspector import L7PacketMeta, classify_splt, inspect_l7_payload, parse_tls_server_cert

ETH_P_ALL = 0x0003
MAX_PAYLOAD = 2048
_REASM_MAX_FLOWS = 64
_REASM_MAX_BYTES = 4096
_REASM_TTL = 2.0
_VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)


def merge_l7_meta(old: L7PacketMeta, new: L7PacketMeta) -> L7PacketMeta:
    """Keep handshake evidence while filling fields discovered on later packets."""
    generic = {"", "TLS", "QUIC", "HTTP", "TCP", "UDP"}
    if new.l7_proto and (not old.l7_proto or
                         (old.l7_proto.upper() in generic and new.l7_proto.upper() not in generic)):
        old.l7_proto = new.l7_proto
    for field in ("ja3_hash", "ja4_fp", "alpn", "http_method", "http_ctype",
                  "user_agent", "sni_hint", "cert_sha1", "cert_sans", "tcp_fp", "splt_class"):
        if not getattr(old, field) and getattr(new, field):
            setattr(old, field, getattr(new, field))
    return old


class L7Sniffer(threading.Thread):
    """Background thread: raw-socket capture -> L7PacketMeta cache."""

    def __init__(
        self,
        iface: str = "br-lan",
        store: Dict[Any, Tuple[L7PacketMeta, float]] | None = None,
        ttl: float = 180.0,
        max_flows: int = 8192,
    ) -> None:
        super().__init__(daemon=True, name="flowwall-l7")
        self.iface = iface
        self.store: Dict[Any, Tuple[L7PacketMeta, float]] = store if store is not None else {}
        self.ttl = float(ttl)
        self.max_flows = int(max_flows)
        self._stop_evt = threading.Event()
        self.packets = 0
        self.metas = 0
        self.failed = ""
        self._last_prune = 0.0
        # Bounded 2-packet TCP handshake reassembly for split PQ ClientHello / Server Cert
        # (max 64 concurrent flows, 4KB/flow, 2s TTL -> <256KB worst-case RAM)
        self._reasm: Dict[Any, Tuple[bytearray, float]] = {}

    def stop(self) -> None:
        self._stop_evt.set()

    def run(self) -> None:  # noqa: D401
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            bound = False
            if self.iface and self.iface not in ("any", "auto"):
                try:
                    sock.bind((self.iface, ETH_P_ALL))
                    bound = True
                except OSError:
                    bound = False
            if not bound:
                sock.bind(("", ETH_P_ALL))
                self.iface = "any"
            sock.settimeout(1.0)
        except Exception as exc:  # pragma: no cover - depends on kernel perms
            self.failed = f"{type(exc).__name__}: {exc}"
            return
        try:
            while not self._stop_evt.is_set():
                try:
                    data = sock.recv(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not data:
                    continue
                self.packets += 1
                try:
                    self._process_frame(data)
                except Exception:
                    continue
        finally:
            try:
                sock.close()
            except Exception:
                pass

    # ---------------- internals ----------------

    def _process_frame(self, data: bytes) -> None:
        n = len(data)
        if n < 34:
            return
        off = 12
        etype = struct.unpack_from("!H", data, off)[0]
        off += 2
        while etype in _VLAN_TPIDS and n >= off + 4:
            etype = struct.unpack_from("!H", data, off + 2)[0]
            off += 4
        if etype == 0x0800:
            ver = data[off] >> 4
            if ver != 4 or n < off + 20:
                return
            ihl = (data[off] & 0x0F) * 4
            tot_len = struct.unpack_from("!H", data, off + 2)[0]
            ip_proto = data[off + 9]
            src = str(ipaddress.ip_address(data[off + 12 : off + 16]))
            dst = str(ipaddress.ip_address(data[off + 16 : off + 20]))
            l4 = off + ihl
            end = min(n, off + tot_len)
        elif etype == 0x86DD:
            if n < off + 40:
                return
            ip_proto = data[off + 6]
            plen = struct.unpack_from("!H", data, off + 4)[0]
            src = str(ipaddress.ip_address(data[off + 8 : off + 24]))
            dst = str(ipaddress.ip_address(data[off + 24 : off + 40]))
            l4 = off + 40
            end = min(n, off + 40 + plen)
        else:
            return

        if ip_proto == 6:
            proto = "tcp"
            if n < l4 + 20:
                return
            sport, dport = struct.unpack_from("!HH", data, l4)
            doff = (data[l4 + 12] >> 4) * 4
            if doff < 20:
                return
            poff = l4 + doff
        elif ip_proto == 17:
            proto = "udp"
            if n < l4 + 8:
                return
            sport, dport = struct.unpack_from("!HH", data, l4)
            poff = l4 + 8
        else:
            return
        if end <= poff:
            return

        payload = bytes(data[poff : min(end, poff + MAX_PAYLOAD)])
        if not payload:
            return
        plen_real = end - poff
        now = time.time()

        key = (src, dst, sport, dport, proto)
        rkey = (dst, src, dport, sport, proto)
        prev = self.store.get(key)
        rprev = self.store.get(rkey)

        # Server -> Client direction of an already tracked flow:
        # 1) Passively extract TLS Server Certificate (SHA-1 + SANs, nDPI 5.0 Unified FP)
        #    with bounded 4KB reassembly for multi-segment certificate chains
        # 2) Record negative payload length into SPLT sequence (first 16 packets)
        if prev is None and rprev is not None:
            rmeta = rprev[0]
            if proto == "tcp" and not rmeta.cert_sha1:
                cert_buf = payload
                rk = ("srv", rkey)
                if payload[0] == 0x16 and len(payload) >= 5:
                    rec_len = ((payload[3] << 8) | payload[4]) + 5
                    if rec_len > len(payload) and len(self._reasm) < _REASM_MAX_FLOWS:
                        self._reasm[rk] = (bytearray(payload[:_REASM_MAX_BYTES]), now)
                elif rk in self._reasm:
                    buf, bts = self._reasm[rk]
                    if now - bts <= _REASM_TTL and len(buf) < _REASM_MAX_BYTES:
                        buf.extend(payload[: _REASM_MAX_BYTES - len(buf)])
                        cert_buf = bytes(buf)
                    else:
                        self._reasm.pop(rk, None)
                if cert_buf and cert_buf[0] == 0x16:
                    csha, csans = parse_tls_server_cert(cert_buf)
                    if csha:
                        rmeta.cert_sha1 = csha
                        if csans:
                            rmeta.cert_sans = csans
                        self._reasm.pop(rk, None)
            if len(rmeta.splt_lens) < 16:
                if rmeta.splt_last_ts > 0:
                    rmeta.splt_iats.append(min(60000, max(0, int((now - rmeta.splt_last_ts) * 1000))))
                rmeta.splt_last_ts = now
                rmeta.splt_lens.append(-plen_real)
                if len(rmeta.splt_lens) >= 8 and not rmeta.splt_class:
                    rmeta.splt_class = classify_splt(rmeta.splt_lens, rmeta.splt_iats, proto)
            self.store[rkey] = (rmeta, now)
            return

        if prev is not None and prev[0].l7_proto and len(prev[0].splt_lens) >= 8:
            # Limit additional parsing to the first few packets.
            pmeta = prev[0]
            if len(pmeta.splt_lens) < 16:
                if pmeta.splt_last_ts > 0:
                    pmeta.splt_iats.append(min(60000, max(0, int((now - pmeta.splt_last_ts) * 1000))))
                pmeta.splt_last_ts = now
                pmeta.splt_lens.append(plen_real)
                if len(pmeta.splt_lens) >= 8 and not pmeta.splt_class:
                    pmeta.splt_class = classify_splt(pmeta.splt_lens, pmeta.splt_iats, proto)
                self.store[key] = (pmeta, now)
            return

        # Bounded 2-packet ClientHello reassembly (e.g. Chrome X25519MLKEM768 PQ ClientHello > 1500B)
        inspect_buf = payload
        if proto == "tcp" and (prev is None or not prev[0].sni_hint):
            ck = ("cli", key)
            if ck in self._reasm:
                buf, bts = self._reasm.pop(ck)
                if now - bts <= _REASM_TTL and len(buf) < _REASM_MAX_BYTES:
                    buf.extend(payload[: _REASM_MAX_BYTES - len(buf)])
                    inspect_buf = bytes(buf)
            elif len(payload) >= 6 and payload[0] == 0x16 and payload[5] == 0x01:
                rec_len = ((payload[3] << 8) | payload[4]) + 5
                if rec_len > len(payload) and len(self._reasm) < _REASM_MAX_FLOWS:
                    self._reasm[ck] = (bytearray(payload[:_REASM_MAX_BYTES]), now)

        meta = inspect_l7_payload(proto, inspect_buf)
        if not (meta.l7_proto or meta.ja3_hash or meta.ja4_fp or meta.alpn or meta.sni_hint or meta.user_agent):
            # Even if first packet has no L7 header (e.g. mid-stream or encrypted UDP),
            # start a lightweight SPLT tracker so encrypted flows can still be classified!
            if prev is None:
                meta = L7PacketMeta(splt_lens=[plen_real], splt_last_ts=now)
                self.store[key] = (meta, now)
            else:
                pmeta = prev[0]
                if len(pmeta.splt_lens) < 16:
                    if pmeta.splt_last_ts > 0:
                        pmeta.splt_iats.append(min(60000, max(0, int((now - pmeta.splt_last_ts) * 1000))))
                    pmeta.splt_last_ts = now
                    pmeta.splt_lens.append(plen_real)
                    if len(pmeta.splt_lens) >= 8 and not pmeta.splt_class:
                        pmeta.splt_class = classify_splt(pmeta.splt_lens, pmeta.splt_iats, proto)
                    self.store[key] = (pmeta, now)
            return

        # Capture L4 TCP stack fingerprint (ttl_bucket:window_size) for nDPI 5.0 Unified FP
        if proto == "tcp" and etype == 0x0800 and n >= l4 + 16:
            ttl = data[off + 8]
            ttl_b = 64 if ttl <= 64 else (128 if ttl <= 128 else 255)
            win = struct.unpack_from("!H", data, l4 + 14)[0]
            meta.tcp_fp = f"{ttl_b}:{win}"
        meta.splt_lens = [plen_real]
        meta.splt_last_ts = now

        # keep the richer of old/new meta (e.g. QUIC then HTTP on same 5-tuple)
        if prev is not None:
            old = merge_l7_meta(prev[0], meta)
            if old.splt_last_ts > 0 and len(old.splt_lens) < 16:
                old.splt_iats.append(min(60000, max(0, int((now - old.splt_last_ts) * 1000))))
            old.splt_last_ts = now
            old.splt_lens = (old.splt_lens + [plen_real])[:16]
            if len(old.splt_lens) >= 8 and not old.splt_class:
                old.splt_class = classify_splt(old.splt_lens, old.splt_iats, proto)
            meta = old
        self.store[key] = (meta, now)
        self.metas += 1
        if len(self.store) > self.max_flows or now - self._last_prune > 30.0:
            self._prune(now)

    def _prune(self, now: float) -> None:
        self._last_prune = now
        cutoff = now - self.ttl
        dead = [k for k, v in self.store.items() if v[1] < cutoff]
        for k in dead:
            self.store.pop(k, None)
        if self._reasm:
            rcut = now - _REASM_TTL
            for rk in [k for k, v in self._reasm.items() if v[1] < rcut]:
                self._reasm.pop(rk, None)
        if len(self.store) > self.max_flows:
            ordered = sorted(self.store.items(), key=lambda kv: kv[1][1])
            drop = len(ordered) - self.max_flows
            for k, _ in ordered[:drop]:
                self.store.pop(k, None)
