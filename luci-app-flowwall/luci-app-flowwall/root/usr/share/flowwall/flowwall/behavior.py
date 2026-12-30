"""Sangfor-Style 5-Tuple Sliding-Window Packet-Size & Timing Behavioral Engine.

Computes real traffic characteristics directly from conntrack bidirectional
packet & byte deltas (zero DNS / zero TLS decryption required):
- Average upstream & downstream packet sizes (`avg_pkt_up`, `avg_pkt_down`, `avg_pkt`)
- Symmetry (`min(tu, td) / max(tu, td)`)
- Burstiness (`peak_sample_bytes / mean_sample_bytes`)
- Activity ratio (`active_intervals / window_intervals`)
- Sustained directional throughput (`ur_bps`, `dr_bps`)
- Peer Correlation Graph (`PeerGraph`): links encrypted P2P/BT data streams & WebRTC media legs
  to hosts/peers that exhibited handshake or DHT/STUN activity on other ports.
"""

from __future__ import annotations

import collections
import dataclasses
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

FlowKey = Tuple[str, str, int, int, str]  # (src_ip, dst_ip, sport, dport, proto)

AI_APPS = {
    "Gemini", "ChatGPT", "DeepSeek", "Claude", "豆包", "Qwen", "千问",
    "Kimi", "通义千问", "文心一言", "Copilot", "Perplexity", "OpenAI",
    "元宝", "腾讯元宝", "Grok", "Cursor", "Antigravity",
}
IM_APPS = {
    "Telegram", "微信", "QQ", "飞书", "钉钉", "企业微信", "WhatsApp", "Discord",
}
P2P_APPS = {
    "BitTorrent / Motrix", "Motrix", "BitTorrent", "迅雷", "qBittorrent",
}
VIDEO_CATEGORIES = {
    "视频与短剧", "视频", "短视频", "短剧", "直播", "影视点播", "电视投屏", "影音", "网络电视", "视频点播",
}
VIDEO_APPS = {
    "抖音", "快手", "哔哩哔哩", "B站", "爱奇艺", "腾讯视频", "优酷", "芒果TV",
    "YouTube", "Netflix", "Twitch", "虎牙直播", "斗鱼直播", "红果短剧",
    "Emby影音", "Plex", "Jellyfin", "西瓜视频", "腾讯微视", "视频号",
}
MUSIC_CATEGORIES = {
    "音乐", "音频", "音乐电台", "音乐与音频",
}
MUSIC_APPS = {
    "汽水音乐", "网易云音乐", "QQ音乐", "酷狗音乐", "酷我音乐", "Spotify", "Apple Music", "喜马拉雅", "蜻蜓FM",
}
UMBRELLA_SKIP_CLUSTER = {
    "字节监控", "字节基础服务", "字节跳动", "字节视频",
    "华为云服务", "HuaweiCloud", "华为云",
    "阿里服务", "阿里云", "腾讯服务", "腾讯云",
    "Google", "Google服务", "Cloudflare", "Microsoft", "Chinaunicom", "网宿CDN", "Akamai",
}
CALL_PROTOS = ("rtp", "rtcp", "stun", "turn", "webrtc", "voip", "sip", "zoom", "teams", "facetime")
SKIP_CALL_UDP_PORTS = {53, 123, 443, 6881, 6882, 6883, 6884, 6885, 6886, 6887, 6888, 6889, 51413, 16881, 7204}
SKIP_P2P_PORTS = {22, 53, 80, 123, 443, 445, 587, 853, 993, 995, 3389, 5222, 5228, 8080, 8443}


@dataclasses.dataclass
class FlowState:
    start_ts: float
    last_ts: float
    total_u: int = 0
    total_d: int = 0
    pkts_u: int = 0
    pkts_d: int = 0
    # Ring buffer of (dt, u_bytes, d_bytes, u_pkts, d_pkts)
    window: Deque[Tuple[float, int, int, int, int]] = dataclasses.field(
        default_factory=lambda: collections.deque(maxlen=12)
    )
    app: str = ""
    category: str = ""
    layer: str = ""
    action: str = ""
    l7_proto: str = ""


class PeerCorrelationGraph:
    """Tracks multi-port behavioral relationships across 5-tuples without fixed ports."""

    def __init__(self, ttl_sec: int = 600) -> None:
        self.ttl_sec = ttl_sec
        self.p2p_hosts: Dict[str, float] = {}              # lan_ip -> last_ts
        self.p2p_peers: Dict[Tuple[str, str], float] = {}  # (lan_ip, remote_ip) -> last_ts
        self.rtc_peers: Dict[Tuple[str, str], float] = {}  # (lan_ip, remote_ip) -> last_ts
        # Same-/24 CDN cluster correlation: (lan_ip, dst_slash24, dport) -> (app, category, ts)
        self.cdn_clusters: Dict[Tuple[str, str, int], Tuple[str, str, float]] = {}
        # /24 subnets seen serving >=2 distinct apps -> never use for cross-flow correlation!
        self._slash24_apps: Dict[str, Set[str]] = collections.defaultdict(set)
        self._shared_slash24: Set[str] = set()

    @staticmethod
    def _slash24(ip_s: str) -> str:
        if "." in ip_s and not ip_s.startswith(("10.", "192.168.", "198.18.", "198.19.", "127.")):
            parts = ip_s.split(".")
            if len(parts) == 4:
                return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        return ""

    def observe(self, src_ip: str, dst_ip: str, dport: int, app: str, category: str, l7_proto: str, now: float) -> None:
        l7l = (l7_proto or "").lower()
        if app in P2P_APPS or "bittorrent" in l7l or "dht" in l7l or "utp" in l7l:
            self.p2p_hosts[src_ip] = now
            self.p2p_peers[(src_ip, dst_ip)] = now
        elif "stun" in l7l or "webrtc" in l7l or "rtp" in l7l:
            self.rtc_peers[(src_ip, dst_ip)] = now
        if app and app != "未识别" and app not in UMBRELLA_SKIP_CLUSTER:
            s24 = self._slash24(dst_ip)
            if s24 and dport in (80, 443, 8080, 8443):
                apps_set = self._slash24_apps[s24]
                apps_set.add(app)
                if len(apps_set) >= 2:
                    self._shared_slash24.add(s24)
                    # Evict any cached cluster entries on this shared multi-app /24
                    for k in [k for k in self.cdn_clusters if k[1] == s24]:
                        self.cdn_clusters.pop(k, None)
                elif s24 not in self._shared_slash24:
                    self.cdn_clusters[(src_ip, s24, dport)] = (app, category, now)

    def prune(self, now: float) -> None:
        cutoff = now - self.ttl_sec
        self.p2p_hosts = {k: v for k, v in self.p2p_hosts.items() if v >= cutoff}
        self.p2p_peers = {k: v for k, v in self.p2p_peers.items() if v >= cutoff}
        self.rtc_peers = {k: v for k, v in self.rtc_peers.items() if v >= cutoff}
        self.cdn_clusters = {k: v for k, v in self.cdn_clusters.items() if v[2] >= cutoff}

    def infer_unidentified(
        self,
        key: FlowKey,
        features: Dict[str, float],
        cfg: Dict[str, Any],
    ) -> Optional[Tuple[str, str, str]]:
        """Infer app purely from peer graph & packet/flow characteristics (never 'HTTPS'!)."""
        src_ip, dst_ip, sport, dport, proto = key

        # 1. Same-/24 CDN PoP cluster correlation (only on dedicated single-app /24s!)
        s24 = self._slash24(dst_ip)
        if s24 and s24 not in self._shared_slash24 and dport in (80, 443, 8080, 8443):
            c_hit = self.cdn_clusters.get((src_ip, s24, dport))
            if c_hit is not None:
                return (c_hit[0], c_hit[1], "peer_cdn_cluster")

        # 2. WebRTC / VoIP media stream associated with prior STUN/ICE peer
        if proto == "udp" and (src_ip, dst_ip) in self.rtc_peers:
            return ("实时音视频通话 (RTC)", "即时通讯", "peer_rtc")

        # 2. Encrypted P2P / BitTorrent MSE stream correlation
        if cfg.get("bt_correlate", True) and dport not in SKIP_P2P_PORTS and sport not in SKIP_P2P_PORTS:
            if (src_ip, dst_ip) in self.p2p_peers:
                return ("BitTorrent / Motrix", "P2P与下载", "peer_p2p")
            min_b = float(cfg.get("bt_min_bytes_kb", 100)) * 1000.0
            tot = features.get("tu", 0.0) + features.get("td", 0.0)
            avg_pkt = features.get("avg_pkt", 0.0)
            if src_ip in self.p2p_hosts:
                # High-MTU sustained encrypted TCP seeding/leeching or high-port UDP peer probing
                if proto == "tcp" and tot >= min_b and (avg_pkt >= 700 or features.get("sym", 1.0) <= 0.25):
                    return ("BitTorrent / Motrix", "P2P与下载", "behavior_p2p")
                if proto == "udp" and dport > 1024 and features.get("avg_pkt", 9999.0) <= 450:
                    return ("BitTorrent / Motrix", "P2P与下载", "behavior_dht")

        # 3. Pure traffic-characteristic fallback for unknown flows (never outputs 'HTTPS')
        # Symmetric steady small-packet UDP -> Realtime Voice/RTC
        if (
            proto == "udp"
            and dport not in SKIP_CALL_UDP_PORTS
            and features.get("dur", 0.0) >= 6.0
            and features.get("sym", 0.0) >= 0.38
            and 45.0 <= features.get("avg_pkt", 0.0) <= 420.0
            and features.get("active", 0.0) >= 0.65
            and features.get("burst", 9.0) <= 2.8
        ):
            return ("实时音视频通话 (RTC)", "即时通讯", "flow_characteristic")

        return None


class BehavioralEngine:
    """Maintains sliding-window 5-tuple states and classifies fine-grained actions."""

    def __init__(self, max_flows: int = 8192, idle_timeout: int = 120) -> None:
        self.max_flows = max_flows
        self.idle_timeout = idle_timeout
        self.flows: Dict[FlowKey, FlowState] = {}
        self.peers = PeerCorrelationGraph()

    def update_flow(
        self,
        key: FlowKey,
        now: float,
        dt: float,
        u_bytes: int,
        d_bytes: int,
        u_pkts: int = 0,
        d_pkts: int = 0,
    ) -> Tuple[FlowState, Dict[str, float]]:
        st = self.flows.get(key)
        if st is None:
            st = FlowState(start_ts=now, last_ts=now)
            self.flows[key] = st
        st.last_ts = now
        st.total_u += max(0, u_bytes)
        st.total_d += max(0, d_bytes)
        st.pkts_u += max(0, u_pkts)
        st.pkts_d += max(0, d_pkts)
        step = max(0.05, float(dt or 3.0))
        # 亚秒轮询时把多个短 tick 合并进同一个 ~1s 桶，保持窗口时长与速率语义不变
        if st.window and st.window[-1][0] < 1.0:
            _pv = st.window[-1]
            st.window[-1] = (
                _pv[0] + step,
                _pv[1] + max(0, u_bytes),
                _pv[2] + max(0, d_bytes),
                _pv[3] + max(0, u_pkts),
                _pv[4] + max(0, d_pkts),
            )
        else:
            st.window.append((step, max(0, u_bytes), max(0, d_bytes), max(0, u_pkts), max(0, d_pkts)))
        return st, self.compute_features(st, now)

    @staticmethod
    def compute_features(st: FlowState, now: Optional[float] = None) -> Dict[str, float]:
        cur_t = now if now is not None else st.last_ts
        dur = max(1.0, cur_t - st.start_ts)
        win = st.window
        w_dt = sum(x[0] for x in win) or 1.0
        wu = sum(x[1] for x in win)
        wd = sum(x[2] for x in win)
        wpu = sum(x[3] for x in win)
        wpd = sum(x[4] for x in win)

        tot = st.total_u + st.total_d
        tot_pkts = st.pkts_u + st.pkts_d
        sym = (min(st.total_u, st.total_d) / max(st.total_u, st.total_d, 1)) if tot > 0 else 0.0

        vals = [x[1] + x[2] for x in win]
        mean_v = (sum(vals) / len(vals)) if vals else 0.0
        burst = (max(vals) / mean_v) if mean_v > 0 else 1.0
        active = sum(1 for v in vals if v > 0) / max(1, len(vals))

        avg_pkt_u = (st.total_u / st.pkts_u) if st.pkts_u > 0 else (wu / wpu if wpu > 0 else 0.0)
        avg_pkt_d = (st.total_d / st.pkts_d) if st.pkts_d > 0 else (wd / wpd if wpd > 0 else 0.0)
        avg_pkt = (tot / tot_pkts) if tot_pkts > 0 else max(avg_pkt_u, avg_pkt_d)

        return {
            "dur": round(dur, 2),
            "tu": float(st.total_u),
            "td": float(st.total_d),
            "pu": float(st.pkts_u),
            "pd": float(st.pkts_d),
            "ur_bps": round(wu / w_dt, 2),
            "dr_bps": round(wd / w_dt, 2),
            "rate_bps": round((wu + wd) / w_dt, 2),
            "sym": round(sym, 3),
            "burst": round(burst, 2),
            "active": round(active, 2),
            "avg_pkt_u": round(avg_pkt_u, 1),
            "avg_pkt_d": round(avg_pkt_d, 1),
            "avg_pkt": round(avg_pkt, 1),
        }

    def classify_action(
        self,
        *,
        app: str,
        category: str,
        proto: str,
        dport: int,
        l7_proto: str,
        features: Dict[str, float],
        cfg: Dict[str, Any],
        http_ctype: str = "",
    ) -> str:
        """Multi-feature Sangfor-style action scorer using packet size + timing + symmetry."""
        if app == "未识别":
            return "未识别"

        l7l = (l7_proto or "").lower()
        proto_l = (proto or "").lower()
        tu = features["tu"]
        td = features["td"]
        tot = tu + td
        dur = features["dur"]
        ur = features["ur_bps"]
        dr = features["dr_bps"]
        tr = features["rate_bps"]
        sym = features["sym"]
        burst = features["burst"]
        active = features["active"]
        pkt_d = features["avg_pkt_d"]
        pkt_u = features["avg_pkt_u"]
        avg_pkt = features["avg_pkt"]
        ct_l = (http_ctype or "").lower()

        # 1. Voice / Video Call: protocol match OR symmetric small-packet steady UDP
        if any(k in l7l for k in CALL_PROTOS) or app == "实时音视频通话 (RTC)":
            return "语音/视频通话"
        if (
            proto_l == "udp"
            and dport not in SKIP_CALL_UDP_PORTS
            and dur >= 6.0
            and sym >= 0.35
            and active >= 0.6
            and burst < 3.0
            and (avg_pkt == 0 or 40.0 <= avg_pkt <= 550.0)
            and tr >= float(cfg.get("call_min_rate_kb", 2)) * 1000.0
        ):
            return "语音/视频通话"

        # 2. P2P / BitTorrent dedicated actions
        if app in P2P_APPS or "bittorrent" in l7l or "dht" in l7l:
            if (tot <= 8192 and proto_l == "udp") or (0 < avg_pkt <= 260 and tot < 32768):
                return "DHT/信令"
            if tu > td * 2.0:
                return "上传/做种"
            if td >= tu and td >= 4096:
                return "下载"
            return "DHT/信令"

        # 3. AI LLM Conversation vs Large Attachment Upload
        if app in AI_APPS or category == "AI与大模型":
            if tu >= 5 * 1048576 and sym < 0.15 and dur >= 6.0 and (pkt_u == 0 or pkt_u >= 900):
                return "上传/传文件"
            if tot <= 4096 and tu > 0 and td > 0 and (avg_pkt == 0 or avg_pkt <= 320):
                return "保活/心跳"
            return "AI对话/请求"

        # 4. Instant Messaging (IM): distinguish text chat vs file/media transfer via packet size & volume
        if app in IM_APPS or category == "即时通讯":
            if td >= 512000 and sym <= 0.20 and dur >= 3.0 and (pkt_d == 0 or pkt_d >= 800):
                return "接收文件/媒体"
            if tu >= 512000 and sym <= 0.20 and dur >= 3.0 and (pkt_u == 0 or pkt_u >= 800):
                return "发送文件/媒体"
            if tot >= 65536 and tr >= float(cfg.get("chat_rate_kb", 8)) * 1000.0:
                return "即时聊天/媒体"
            return "即时聊天"

        # 5. Streaming Video / Live & Music / Audio:
        #    NEVER mislabel bulk downloads on office/cloud/appstore apps (Microsoft 365,
        #    联想服务, 华为应用市场, 天翼云, 飞牛NAS, 番茄小说) as 视频/直播!
        if "video/" in ct_l or "mpegurl" in ct_l:
            return "视频/直播"
        if "audio/" in ct_l or (
            (category in MUSIC_CATEGORIES or app in MUSIC_APPS)
            and td >= 65536
            and sym <= 0.25
        ):
            return "音乐/音频"
        if (category in VIDEO_CATEGORIES or app in VIDEO_APPS) and td >= 100000 and sym <= 0.25 and (pkt_d == 0 or pkt_d >= 700):
            return "视频/直播"

        # 6. Sustained Upload / File Transfer (high upstream MTU & volume)
        if (
            tu >= 524288
            and dur >= 3.0
            and sym <= 0.25
            and (pkt_u == 0 or pkt_u >= 800)
            and ur >= float(cfg.get("upload_rate_kb", 50)) * 1000.0
        ):
            return "上传/传文件"

        # 7. Sustained Bulk Download (includes app updates, cloud sync, NAS/Office large pulls)
        if category == "P2P与下载" and td >= 65536:
            return "下载"
        if (
            td >= 1048576
            and sym <= 0.22
            and (pkt_d == 0 or pkt_d >= 900)
            and dr >= min(float(cfg.get("download_rate_kb", 400)), 120.0) * 1000.0
        ):
            return "下载"

        # 8. Low-volume sparse small-packet keepalive / heartbeat
        if (tot <= 8192 and tu > 0 and td > 0 and (avg_pkt == 0 or avg_pkt <= 360)) or (
            active < 0.35 and tr < 2000 and tot < 16384
        ):
            return "保活/心跳"

        # 9. Request-response Web / API
        return "网页/API"

    def prune(self, now: float) -> None:
        cutoff = now - self.idle_timeout
        stale = [k for k, st in self.flows.items() if st.last_ts < cutoff]
        for k in stale:
            del self.flows[k]
        if len(self.flows) > self.max_flows:
            ordered = sorted(self.flows.keys(), key=lambda k: self.flows[k].last_ts)
            for k in ordered[: len(self.flows) - int(self.max_flows * 0.8)]:
                del self.flows[k]
        self.peers.prune(now)

    def top_profiles(self, now: float, limit: int = 20) -> List[Dict[str, Any]]:
        ranked = sorted(
            self.flows.items(),
            key=lambda kv: -(kv[1].total_u + kv[1].total_d),
        )[:limit]
        out: List[Dict[str, Any]] = []
        for (src_ip, dst_ip, sport, dport, proto), st in ranked:
            f = self.compute_features(st, now)
            out.append({
                "src": src_ip,
                "dst": dst_ip,
                "sport": sport,
                "dport": dport,
                "proto": proto.upper(),
                "app": st.app or "未识别",
                "category": st.category or "未识别",
                "layer": st.layer or "unknown",
                "action": st.action or "网页/API",
                "dur": int(f["dur"]),
                "sym": f["sym"],
                "burst": f["burst"],
                "active": f["active"],
                "avg_pkt_u": f["avg_pkt_u"],
                "avg_pkt_d": f["avg_pkt_d"],
                "ur_bps": int(f["ur_bps"]),
                "dr_bps": int(f["dr_bps"]),
                "tu": int(f["tu"]),
                "td": int(f["td"]),
            })
        return out
