"""Pure-Python OSI Layer-7 Packet Inspector & Offline PCAP/PCAPNG Learner.

Extracts protocol & cryptographic fingerprints directly from packet bytes without
requiring DNS or fixed ports:
- TLS ClientHello: JA3 hash, JA4-style fingerprint, ALPN protocols, cipher suites, extensions, optional SNI
- QUIC Initial / Short header heuristics
- BitTorrent peer handshake (\x13BitTorrent protocol), DHT bencode (d1:ad2:id20: / d1:rd2:id20:), uTP
- WebRTC / STUN Magic Cookie (0x2112A442) & RTP/RTCP voice/video frames
- WireGuard handshake/data message framing, SSH banner, HTTP Method/Content-Type/User-Agent
- Standard-library PCAP & PCAPNG offline parser for signature extraction & learning
"""

from __future__ import annotations

import dataclasses
try:
    import gzip
except ImportError:
    gzip = None  # type: ignore[assignment]
import hashlib
import struct
from typing import Dict, Iterator, List, Optional, Set, Tuple

from .quic_parser import extract_quic_client_hello

# GREASE values per RFC 8701 (ignored when computing JA3 / JA4 fingerprints)
GREASE_VALUES: Set[int] = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}


@dataclasses.dataclass
class L7PacketMeta:
    l7_proto: str = ""             # e.g. 'BitTorrent', 'STUN', 'WireGuard', 'SSH', 'HTTP', 'TLS', 'QUIC', 'wechat'
    ja3_hash: str = ""             # 32-char MD5 JA3 fingerprint
    ja4_fp: str = ""               # Standard FoxIO JA4 fingerprint (t... for TCP, q... for QUIC)
    alpn: str = ""                 # e.g. 'h2', 'h3', 'webrtc', 'mqtt', 'apns-security-v3'
    http_method: str = ""          # GET, POST, PUT, CONNECT...
    http_ctype: str = ""           # Content-Type e.g. video/mp4, application/grpc
    user_agent: str = ""           # HTTP User-Agent
    sni_hint: str = ""             # TLS ClientHello SNI / HTTP Host (L7 packet-extracted)
    cert_sha1: str = ""            # Passive TLS Server Certificate SHA-1 (nDPI 5.0 Unified FP)
    cert_sans: Tuple[str, ...] = ()  # Passive TLS Server Certificate SAN / CN hostnames
    tcp_fp: str = ""               # L4 TCP stack fingerprint (ttl_bucket:win)
    splt_lens: List[int] = dataclasses.field(default_factory=list)   # Signed first-16 payload lengths (+up, -down)
    splt_iats: List[int] = dataclasses.field(default_factory=list)   # First-16 inter-arrival times (ms)
    splt_last_ts: float = 0.0
    splt_class: str = ""           # SPLT encrypted traffic class (realtime_rtc/game_udp/video_stream/bulk_download/lossless_audio)


def parse_tls_client_hello(payload: bytes, transport: str = "t") -> Optional[L7PacketMeta]:
    """Parse a TLS record containing ClientHello on ANY port."""
    if len(payload) < 43:
        return None
    # ContentType = Handshake (0x16), TLS Major = 0x03
    if payload[0] != 0x16 or payload[1] != 0x03:
        return None
    rec_len = struct.unpack("!H", payload[3:5])[0]
    if rec_len < 38:
        return None
    # HandshakeType = ClientHello (0x01)
    if payload[5] != 0x01:
        return None
    hs_len = (payload[6] << 16) | (payload[7] << 8) | payload[8]
    end = min(len(payload), 9 + hs_len)
    if end < 43:
        return None

    client_ver = struct.unpack("!H", payload[9:11])[0]
    pos = 11 + 32  # skip 32-byte Random
    if pos >= end:
        return None
    sid_len = payload[pos]
    pos += 1 + sid_len
    if pos + 2 > end:
        return None

    # Cipher Suites
    cs_len = struct.unpack("!H", payload[pos:pos + 2])[0]
    pos += 2
    if pos + cs_len > end:
        return None
    ciphers: List[int] = []
    for i in range(0, cs_len - 1, 2):
        c = struct.unpack("!H", payload[pos + i:pos + i + 2])[0]
        if c not in GREASE_VALUES:
            ciphers.append(c)
    pos += cs_len

    # Compression Methods
    if pos >= end:
        return None
    comp_len = payload[pos]
    pos += 1 + comp_len

    exts: List[int] = []
    curves: List[int] = []
    ec_formats: List[int] = []
    alpn_list: List[str] = []
    sni = ""
    max_sup_ver = client_ver

    if pos + 2 <= end:
        ext_total = struct.unpack("!H", payload[pos:pos + 2])[0]
        pos += 2
        ext_end = min(end, pos + ext_total)
        while pos + 4 <= ext_end:
            etype, elen = struct.unpack("!HH", payload[pos:pos + 4])
            pos += 4
            edata = payload[pos:pos + elen]
            pos += elen
            if etype in GREASE_VALUES:
                continue
            exts.append(etype)

            if etype == 0x0000 and len(edata) >= 5:  # server_name
                idx = 2
                while idx + 3 <= len(edata):
                    ntype = edata[idx]
                    nlen = struct.unpack("!H", edata[idx + 1:idx + 3])[0]
                    idx += 3
                    if ntype == 0 and idx + nlen <= len(edata):
                        sni = edata[idx:idx + nlen].decode("ascii", errors="ignore").lower()
                        break
                    idx += nlen
            elif etype == 0x000A and len(edata) >= 2:  # supported_groups
                glen = struct.unpack("!H", edata[0:2])[0]
                for i in range(2, min(len(edata) - 1, 2 + glen), 2):
                    g = struct.unpack("!H", edata[i:i + 2])[0]
                    if g not in GREASE_VALUES:
                        curves.append(g)
            elif etype == 0x000B and len(edata) >= 1:  # ec_point_formats
                flen = edata[0]
                for b in edata[1:1 + flen]:
                    ec_formats.append(b)
            elif etype == 0x0010 and len(edata) >= 3:  # ALPN
                idx = 2
                while idx < len(edata):
                    plen = edata[idx]
                    idx += 1
                    if idx + plen <= len(edata):
                        alpn_list.append(edata[idx:idx + plen].decode("ascii", errors="ignore"))
                    idx += plen
            elif etype == 0x002B and len(edata) >= 3:  # supported_versions
                vlen = edata[0]
                for i in range(1, min(len(edata) - 1, 1 + vlen), 2):
                    v = struct.unpack("!H", edata[i:i + 2])[0]
                    if v not in GREASE_VALUES and v > max_sup_ver:
                        max_sup_ver = v

    ja3_raw = (
        f"{client_ver},"
        f"{'-'.join(str(x) for x in ciphers)},"
        f"{'-'.join(str(x) for x in exts)},"
        f"{'-'.join(str(x) for x in curves)},"
        f"{'-'.join(str(x) for x in ec_formats)}"
    )
    ja3_hash = hashlib.md5(ja3_raw.encode("ascii")).hexdigest()

    ver_tag = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}.get(max_sup_ver, "00")
    sni_tag = "d" if sni else "i"
    alpn_first = alpn_list[0] if alpn_list else "00"
    alpn_tag = (alpn_first[0] + alpn_first[-1]).lower() if len(alpn_first) >= 2 else "00"
    cs_hash = hashlib.sha256(",".join(f"{x:04x}" for x in sorted(ciphers)).encode()).hexdigest()[:12]
    ex_hash = hashlib.sha256(",".join(f"{x:04x}" for x in sorted(x for x in exts if x not in (0x0000, 0x0010))).encode()).hexdigest()[:12]
    tr = "q" if (transport or "t").lower() == "q" else "t"
    ja4_fp = f"{tr}{ver_tag}{sni_tag}{min(len(ciphers),99):02d}{min(len(exts),99):02d}{alpn_tag}_{cs_hash}_{ex_hash}"

    return L7PacketMeta(
        l7_proto="QUIC" if tr == "q" else "TLS",
        ja3_hash=ja3_hash,
        ja4_fp=ja4_fp,
        alpn=alpn_first if alpn_list else "",
        sni_hint=sni,
    )


def parse_tls_server_cert(payload: bytes) -> Tuple[str, Tuple[str, ...]]:
    """Passively extract Server Certificate SHA-1 & SAN/CN hostnames from TLS 1.2 Handshake.

    Pure Python (no OpenSSL/_ssl required). Works on server->client TLS records containing
    HandshakeType=0x0b (Certificate), enabling nDPI 5.0-style Unified Fingerprints even when
    DNS is bypassed (DoH/DoT/FakeIP).
    """
    if len(payload) < 20 or payload[0] != 0x16 or payload[1] != 0x03:
        return ("", ())
    pos = 0
    n = len(payload)
    cert_bytes = b""
    while pos + 9 <= n and payload[pos] == 0x16 and payload[pos + 1] == 0x03:
        rlen = struct.unpack("!H", payload[pos + 3 : pos + 5])[0]
        rec_end = min(n, pos + 5 + rlen)
        hpos = pos + 5
        while hpos + 4 <= rec_end:
            htype = payload[hpos]
            hlen = (payload[hpos + 1] << 16) | (payload[hpos + 2] << 8) | payload[hpos + 3]
            hpos += 4
            if htype == 0x0B and hpos + 6 <= rec_end:
                # 3-byte certs_list_len, then 3-byte first cert_len
                c1_len = (payload[hpos + 3] << 16) | (payload[hpos + 4] << 8) | payload[hpos + 5]
                c1_start = hpos + 6
                if c1_len >= 128 and c1_start + min(c1_len, 256) <= n:
                    cert_bytes = payload[c1_start : min(n, c1_start + c1_len)]
                    break
            hpos += hlen
        if cert_bytes:
            break
        pos = rec_end
    if not cert_bytes:
        return ("", ())

    sha1_hex = hashlib.sha1(cert_bytes).hexdigest()[:20]
    # Extract ASN.1 SAN dNSName entries (context-specific primitive tag 0x82 + 1-byte len)
    sans: List[str] = []
    seen_s: Set[str] = set()
    i = 0
    cn = len(cert_bytes)
    while i + 4 < cn and len(sans) < 12:
        if cert_bytes[i] == 0x82:
            dlen = cert_bytes[i + 1]
            if 4 <= dlen <= 80 and i + 2 + dlen <= cn:
                raw_d = cert_bytes[i + 2 : i + 2 + dlen]
                if all(33 <= b <= 126 for b in raw_d):
                    dom = raw_d.decode("ascii", errors="ignore").lower().lstrip("*.")
                    if "." in dom and not dom.replace(".", "").isdigit() and dom not in seen_s:
                        seen_s.add(dom)
                        sans.append(dom)
                        i += 2 + dlen
                        continue
        i += 1
    return (sha1_hex, tuple(sans))


def classify_splt(lens: List[int], iats: List[int], proto: str) -> str:
    """Lightweight SPLT/IAT encrypted-flow classifier (inspired by Sangfor/Fortinet/Huawei DFI).

    Input: signed payload lengths (+client->server, -server->client) and inter-arrival times (ms)
    for the first 8..16 non-zero packets of a flow.
    """
    n = len(lens)
    if n < 8:
        return ""
    up = [x for x in lens if x > 0]
    dn = [-x for x in lens if x < 0]
    if not up and not dn:
        return ""
    abs_l = [abs(x) for x in lens]
    avg_len = sum(abs_l) / n
    big_dn = sum(1 for x in dn if x >= 1150)
    small_all = sum(1 for x in abs_l if x <= 220)
    avg_iat = (sum(iats) / len(iats)) if iats else 0.0
    max_iat = max(iats) if iats else 0
    p = (proto or "").lower()

    # 1. UDP Real-Time Game (frequent ultra-small symmetric packets 28..125B)
    if p == "udp" and len(up) >= 3 and len(dn) >= 3 and avg_len <= 125 and small_all / n >= 0.85 and 8 <= avg_iat <= 120:
        return "game_udp"
    # 2. UDP Real-Time Voice/Video RTC (symmetric medium packets 125..480B, steady pacing)
    if p == "udp" and len(up) >= 3 and len(dn) >= 3 and 70 <= avg_len <= 480 and max_iat <= 250:
        return "realtime_rtc"
    # 3. Lossless Audio / Chunked Media Stream (large downstream chunks separated by >250ms buffer pauses)
    if len(dn) >= 4 and big_dn >= 3 and max_iat >= 260 and (sum(dn) / max(1, sum(up) + sum(dn))) >= 0.80:
        return "lossless_audio"
    # 4. Sustained Bulk Download (>= 80% full-MTU downstream packets with tiny ACKs/requests, continuous)
    if len(dn) >= 6 and big_dn / max(1, len(dn)) >= 0.82 and (sum(dn) / max(1, sum(up) + sum(dn))) >= 0.90:
        return "bulk_download"
    # 5. Video / Short-Video Stream (bursty large downstream >= 1000B interleaved with small control requests)
    if len(dn) >= 5 and big_dn >= 4 and (sum(dn) / max(1, sum(up) + sum(dn))) >= 0.78:
        return "video_stream"
    return ""


_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")


def inspect_l7_payload(proto: str, payload: bytes) -> L7PacketMeta:
    """Port-independent Layer-7 protocol & header fingerprint extraction."""
    if not payload:
        return L7PacketMeta()
    p = (proto or "").lower()
    n = len(payload)

    # 1. BitTorrent Peer Protocol (\x13BitTorrent protocol)
    if n >= 20 and payload[:20] == b"\x13BitTorrent protocol":
        return L7PacketMeta(l7_proto="BitTorrent")

    # 2. BitTorrent DHT / KRPC over UDP (bencoded dict: d1:ad2:id20: / d1:rd2:id20: / d1:qd2:)
    if p == "udp" and n >= 18 and payload[0:1] == b"d" and payload[-1:] == b"e":
        if any(tag in payload[:36] for tag in (b"1:ad2:id20:", b"1:rd2:id20:", b"1:y1:q", b"1:y1:r")):
            return L7PacketMeta(l7_proto="BitTorrent.DHT")

    # 3. STUN / WebRTC (Magic Cookie 0x2112A442 at bytes 4..8, first 2 bits == 0)
    if p == "udp" and n >= 20 and (payload[0] & 0xC0) == 0 and payload[4:8] == b"\x21\x12\xa4\x42":
        return L7PacketMeta(l7_proto="STUN")

    # 4. WireGuard UDP framing (type 1=148B init, type 2=92B resp, type 4>=32B transport with 3 zero reserved bytes)
    if p == "udp" and n >= 32 and payload[1:4] == b"\x00\x00\x00":
        mtype = payload[0]
        if (mtype == 1 and n == 148) or (mtype == 2 and n == 92) or (mtype == 3 and n == 64) or (mtype == 4 and n % 16 == 0):
            return L7PacketMeta(l7_proto="WireGuard")

    # 4b. WeChat MMTLS proprietary framing (\x16\xf1\x03 / \x17\xf1\x03 / \x19\xf1\x03)
    if p == "tcp" and n >= 16 and payload[0] in (0x16, 0x17, 0x19) and payload[1:3] == b"\xf1\x03":
        return L7PacketMeta(l7_proto="wechat")

    # 4c. QQ OICQ binary framing over UDP (0x02 ... 0x03)
    if p == "udp" and n >= 16 and payload[0] == 0x02 and payload[-1] == 0x03 and payload[1] in (0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d):
        return L7PacketMeta(l7_proto="qq")

    # 4d. SMB2/3 (\xfeSMB), MQTT CONNECT, RTSP
    if p == "tcp" and n >= 8 and payload[4:8] == b"\xfeSMB":
        return L7PacketMeta(l7_proto="smb")
    if p == "tcp" and n >= 12 and payload[0] == 0x10 and (b"MQTT" in payload[:14] or b"MQIsdp" in payload[:14]):
        return L7PacketMeta(l7_proto="mqtt", alpn="mqtt")
    if p == "tcp" and payload.startswith((b"OPTIONS rtsp://", b"DESCRIBE rtsp://", b"PLAY rtsp://", b"RTSP/1.0 ")):
        return L7PacketMeta(l7_proto="rtsp")

    # 5. TLS ClientHello (works on TCP/443, TCP/8443, or any non-standard port)
    if p == "tcp" and payload[0] == 0x16 and n >= 43:
        tls = parse_tls_client_hello(payload, transport="t")
        if tls is not None:
            return tls

    # 6. SSH Protocol Banner
    if p == "tcp" and payload.startswith(b"SSH-2.0-"):
        return L7PacketMeta(l7_proto="SSH")

    # 7. QUIC Long Header Initial packet (RFC 9001 v1 / RFC 9369 v2):
    #    Decrypt Initial packet in pure Python to extract real TLS ClientHello (SNI, ALPN, JA3/JA4)!
    if p == "udp" and n >= 64 and (payload[0] & 0xC0) == 0xC0:
        ver = struct.unpack("!I", payload[1:5])[0]
        if ver in (0x00000001, 0x6B3343CF) or (ver & 0xFF000000) == 0xFF000000:
            q_ch = extract_quic_client_hello(payload)
            if q_ch:
                q_meta = parse_tls_client_hello(q_ch, transport="q")
                if q_meta is not None:
                    q_meta.l7_proto = "QUIC"
                    if not q_meta.alpn:
                        q_meta.alpn = "h3"
                    return q_meta
            return L7PacketMeta(l7_proto="QUIC", alpn="h3")

    # 8. HTTP / gRPC / WebSocket on any port
    if p == "tcp" and any(payload.startswith(m) for m in _HTTP_METHODS):
        head = payload[:2048].decode("latin1", errors="ignore")
        lines = head.split("\r\n")
        method = lines[0].split(" ", 1)[0] if lines else ""
        host = ""
        ua = ""
        ctype = ""
        upgrade = ""
        for ln in lines[1:]:
            if ":" not in ln:
                continue
            k, v = ln.split(":", 1)
            kl = k.strip().lower()
            vs = v.strip()
            if kl == "host":
                host = vs.split(":", 1)[0].lower()
            elif kl == "user-agent":
                ua = vs[:160]
            elif kl == "content-type":
                ctype = vs.split(";", 1)[0].strip().lower()
            elif kl == "upgrade":
                upgrade = vs.lower()
        proto_tag = "WebSocket" if upgrade == "websocket" else ("gRPC" if "grpc" in ctype else "HTTP")
        return L7PacketMeta(
            l7_proto=proto_tag,
            http_method=method,
            http_ctype=ctype,
            user_agent=ua,
            sni_hint=host,
        )

    # 9. RTP Voice/Video Media heuristic (UDP version=2 -> first byte 0x80..0x9F, payload >= 24B)
    if p == "udp" and 24 <= n <= 1460 and (payload[0] & 0xC0) == 0x80:
        pt = payload[1] & 0x7F
        if 96 <= pt <= 127 or pt in (0, 8, 9, 18, 111):
            return L7PacketMeta(l7_proto="RTP")

    return L7PacketMeta()


def iter_pcap_l4_payloads(file_path: str) -> Iterator[Tuple[str, str, int, str, int, bytes]]:
    """Pure-Python PCAP & PCAPNG reader yielding (proto, src_ip, sport, dst_ip, dport, payload).

    Supports `.pcap`, `.cap`, `.pcapng`, and `.gz` compressed captures with zero external packages.
    """
    if file_path.endswith(".gz"):
        if gzip is None:
            return
        opener = gzip.open
    else:
        opener = open
    with opener(file_path, "rb") as f:
        data = f.read()

    if len(data) < 24:
        return

    magic = struct.unpack("<I", data[:4])[0]
    raw_frames: List[Tuple[int, bytes]] = []

    if magic in (0xA1B2C3D4, 0xA1B23C4D):
        endian = "<"
    elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
        endian = ">"
    elif magic == 0x0A0D0D0A:
        # PCAPNG Section Header Block
        pos = 0
        link_type = 1
        endian = "<"
        while pos + 12 <= len(data):
            btype = struct.unpack(endian + "I", data[pos:pos + 4])[0]
            if btype == 0x0A0D0D0A and pos + 12 <= len(data):
                bom = data[pos + 8:pos + 12]
                endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(endian + "I", data[pos + 4:pos + 8])[0]
            if blen < 12 or pos + blen > len(data):
                break
            body = data[pos + 8:pos + blen - 4]
            if btype == 0x00000001 and len(body) >= 4:  # Interface Description Block
                link_type = struct.unpack(endian + "H", body[:2])[0]
            elif btype == 0x00000006 and len(body) >= 20:  # Enhanced Packet Block
                cap_len = struct.unpack(endian + "I", body[12:16])[0]
                raw_frames.append((link_type, body[20:20 + cap_len]))
            elif btype == 0x00000003 and len(body) >= 4:  # Simple Packet Block
                raw_frames.append((link_type, body[4:]))
            pos += blen
        endian = ""
    else:
        return

    if endian:
        link_type = struct.unpack(endian + "I", data[20:24])[0]
        pos = 24
        while pos + 16 <= len(data):
            _, _, incl_len, _ = struct.unpack(endian + "IIII", data[pos:pos + 16])
            pos += 16
            if pos + incl_len > len(data):
                break
            raw_frames.append((link_type, data[pos:pos + incl_len]))
            pos += incl_len

    import socket
    for ltype, frame in raw_frames:
        ip_pkt = b""
        if ltype == 1 and len(frame) >= 14:  # Ethernet
            eth_type = struct.unpack("!H", frame[12:14])[0]
            off = 14
            if eth_type == 0x8100 and len(frame) >= 18:  # 802.1Q VLAN
                eth_type = struct.unpack("!H", frame[16:18])[0]
                off = 18
            if eth_type in (0x0800, 0x86DD):
                ip_pkt = frame[off:]
        elif ltype in (101, 228, 229):  # Raw IP
            ip_pkt = frame
        elif ltype == 113 and len(frame) >= 16:  # Linux SLL
            ip_pkt = frame[16:]

        if len(ip_pkt) < 20:
            continue
        ver = ip_pkt[0] >> 4
        if ver == 4 and len(ip_pkt) >= 20:
            ihl = (ip_pkt[0] & 0x0F) * 4
            proto_num = ip_pkt[9]
            src_ip = socket.inet_ntop(socket.AF_INET, ip_pkt[12:16])
            dst_ip = socket.inet_ntop(socket.AF_INET, ip_pkt[16:20])
            l4 = ip_pkt[ihl:]
        elif ver == 6 and len(ip_pkt) >= 40:
            proto_num = ip_pkt[6]
            src_ip = socket.inet_ntop(socket.AF_INET6, ip_pkt[8:24])
            dst_ip = socket.inet_ntop(socket.AF_INET6, ip_pkt[24:40])
            l4 = ip_pkt[40:]
        else:
            continue

        if proto_num == 6 and len(l4) >= 20:  # TCP
            sport, dport = struct.unpack("!HH", l4[:4])
            doff = ((l4[12] >> 4) & 0x0F) * 4
            if doff <= len(l4):
                yield ("tcp", src_ip, sport, dst_ip, dport, l4[doff:])
        elif proto_num == 17 and len(l4) >= 8:  # UDP
            sport, dport = struct.unpack("!HH", l4[:4])
            yield ("udp", src_ip, sport, dst_ip, dport, l4[8:])
