"""FlowWall Core User-Space Daemon (`flowwalld`).

Zero OAF dependency. Zero custom `.ko` kernel module.
Combines:
1. Bidirectional packet + byte conntrack telemetry (`/proc/net/nf_conntrack`)
2. Optional live nDPI sidecar (`ntopng` REST API if running)
3. Unlimited SignatureDatabase (Aho-Corasick + JA3/JA4/ALPN + L7 + FlowProfile + Radix CIDR + optional Domain)
4. Sangfor-style 5-Tuple Sliding-Window Behavioral & Action Engine
5. Isolated `table inet flowwall` App/Action Policy Enforcer & Unified Firewall Telemetry
"""

from __future__ import annotations

import collections
import ipaddress
import json
import os
import re
import signal
import sqlite3
import subprocess
import time
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from . import voter
from .behavior import BehavioralEngine, FlowKey
from .device_fp import DeviceAnomalyTracker, classify_device, compute_work_fun_ratio
from .enforcer import PolicyEnforcer, UnifiedFirewallCollector
from .learner import AutoLearner
from .sniffer import L7Sniffer
from .sigdb import SignatureDatabase

CONNTRACK_RE = re.compile(
    r"src=(\S+)\s+dst=(\S+)\s+sport=(\d+)\s+dport=(\d+)\s+packets=(\d+)\s+bytes=(\d+)"
    r".*?src=\S+\s+dst=\S+\s+sport=\d+\s+dport=\d+\s+packets=(\d+)\s+bytes=(\d+)"
)

# dnsmasq query log reply line:
#   Dec 29 11:15:18 dnsmasq[4232]: 17543 127.0.0.1/54777 reply www.hbomax.com is 198.18.0.166
DNSQ_REPLY_RE = re.compile(r"reply\s+(\S+)\s+is\s+([0-9a-fA-F:.]+)\s*$")
# dnsmasq log lines share a query id: `dnsmasq[4232]: 32157 127.0.0.1/55494 query[A] host from ...`
# CNAME chains end with `reply <cname-target> is <ip>`, so we must remember the
# originally queried host per query id to keep the real hostname for that IP.
DNSQ_ID_RE = re.compile(r"dnsmasq\[\d+\]:\s+(\d+)\s")
DNSQ_QUERY_RE = re.compile(r"query\[[A-Z]+\]\s+(\S+)")

DEFAULT_CONFIG: Dict[str, Any] = {
    "lan_prefix_v4": "auto",
    "router_ip_v4": "auto",
    "wan_iface": "auto",
    "perf_profile": "auto",  # auto | high | balanced | lite
    "poll_interval_sec": 0.4,
    "publish_interval_sec": 1,
    "db_flush_interval_sec": 60,
    "strict_no_domain": False,
    "bt_correlate": True,
    "online_update_enabled": True,
    "online_schedule": "daily",
    "online_update_hour": 4,
    "auto_learn_enabled": True,
    "auto_learn_interval_min": 10,
    "keep_snapshots": 10,
    "ntopng_url": "http://127.0.0.1:3001",
    "upload_rate_kb": 50,
    "download_rate_kb": 400,
    "video_rate_kb": 120,
    "chat_rate_kb": 8,
    "call_min_rate_kb": 2,
    "bt_min_bytes_kb": 100,
    "dnsq_log_path": "/tmp/dnsq.log",
    "af_active_host_path": "/proc/net/af_active_host",
    "l7_sniff": True,
    "l7_sniff_iface": "br-lan",
    "l7_sniff_ttl_sec": 180,
}

NON_DOMAIN_LAYERS = {
    "payload_ac", "payload_regex", "tls_ja3", "tls_ja4", "http_ua",
    "tls_alpn", "l7_proto", "flow_profile", "ip_cidr", "port",
    "peer_rtc", "peer_p2p", "peer_cdn_cluster", "behavior_p2p", "behavior_dht", "flow_characteristic",
}


# 通用 CDN 域名：所有字节系 App（抖音/红果短剧/汽水音乐/番茄小说/豆包）共用，
# 绝不将此类共享边缘 CDN 的 IP 固着到单个应用，防止 A→B 跨应用串台！
GENERIC_CDN_SUFFIXES = (
    "cdnbuild.net", "cdnhwc1.com", "cdnhwc2.com", "cdnhwc3.com", "dbankcdn.cn", "dbankcdn.com",
    "dsa.cdnbuild.net", "pstatp.com", "byteimg.com", "zijieapi.com", "pglstatp-toutiao.com",
    "bytedns1.com", "bytecdntp.com", "douyinvod.com", "douyinstatic.com", "douyinpic.com",
    "snssdk.com", "fqnovel.com", "fqnovelpic.com",
)
# 这些是「聚合桶」应用，命中它们说明是通用 CDN / 云基础设施兜底，可以被同设备的具体应用或具体域名覆盖
AGGREGATE_CDN_APPS = {
    "字节监控", "字节基础服务", "字节跳动", "字节视频",
    "华为云服务", "HuaweiCloud", "华为云",
    "阿里服务", "阿里云",
    "腾讯服务", "腾讯云",
    "Google", "Google服务",
    "Cloudflare",
    "Microsoft",
    "Chinaunicom", "网宿CDN", "Akamai",
}


class FlowWallDaemon:
    def __init__(
        self,
        config_dir: str = "/etc/flowwall",
        data_dir: str = "/var/lib/flowwall",
        runtime_dir: str = "/tmp/flowwall",
        dry_run: bool = False,
    ) -> None:
        self.config_dir = config_dir
        self.data_dir = data_dir
        self.runtime_dir = runtime_dir
        os.makedirs(self.config_dir, exist_ok=True)
        os.makedirs(self.data_dir, exist_ok=True)
        os.makedirs(self.runtime_dir, exist_ok=True)

        self.cfg_path = os.path.join(self.config_dir, "config.json")
        self._cfg_mtime = 0.0
        self.cfg: Dict[str, Any] = dict(DEFAULT_CONFIG)
        self._detected_router_ip, self._detected_lan_net, self._detected_wan = self._detect_router_network()
        self._hw_arch, self._hw_mem_mb = self._detect_hardware()
        self.reload_config()

        self.sigdb = SignatureDatabase(self.config_dir)
        self.learner = AutoLearner(self.config_dir, self.data_dir, self.sigdb)
        self.behavior = BehavioralEngine()
        self.enforcer = PolicyEnforcer(self.config_dir, dry_run=dry_run, data_dir=self.data_dir)
        self.device_tracker = DeviceAnomalyTracker(data_dir=self.data_dir)

        self.db_path = os.path.join(self.data_dir, "flowwall.db")
        self.db = sqlite3.connect(self.db_path)
        self.db.executescript(
            """
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            CREATE TABLE IF NOT EXISTS hourly_flow(
                h INTEGER,
                app TEXT,
                cat TEXT,
                action TEXT,
                layer TEXT,
                dev TEXT,
                u INTEGER,
                d INTEGER,
                dur_sec INTEGER DEFAULT 0,
                PRIMARY KEY(h, app, cat, action, layer, dev)
            );
            CREATE TABLE IF NOT EXISTS policy_hits(
                ts INTEGER,
                policy_name TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                app TEXT,
                action TEXT
            );
            """
        )
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(hourly_flow)")}
        if "dur_sec" not in cols:
            with self.db:
                self.db.execute("ALTER TABLE hourly_flow ADD COLUMN dur_sec INTEGER DEFAULT 0")

        self.started_at = int(time.time())
        self.layer_bytes: Dict[str, int] = collections.Counter()
        self._rt_ring: Deque[Tuple[float, str, int]] = collections.deque(maxlen=4000)
        self.action_bytes: Dict[str, List[int]] = collections.defaultdict(lambda: [0, 0])
        self.app_action_bytes: Dict[str, Dict[str, List[int]]] = collections.defaultdict(
            lambda: collections.defaultdict(lambda: [0, 0])
        )
        self.pending_db: Dict[Tuple[int, str, str, str, str, str], List[int]] = collections.defaultdict(
            lambda: [0, 0, 0]
        )
        self.app_last_seen: Dict[str, int] = {}
        self.app_last_flow: Dict[str, Tuple[int, str, str, str, int, int]] = {}  # app -> (ts, src, dst, proto, sport, dport)
        self.dev_app_last_seen: Dict[Tuple[str, str], Tuple[int, str, int]] = {}  # (dev, app) -> (ts, action, rate_bps)
        self._term_cache: Tuple[float, Dict[str, Dict[str, str]], Dict[str, str]] = (0.0, {}, {})
        self._router_v6_addrs: Set[str] = self._detect_router_v6_addrs()
        self._prev_ct: Dict[FlowKey, Tuple[int, int, int, int, float]] = {}
        self._ntop_ifid: Optional[int] = None
        self._ntop_cache: Dict[FlowKey, Tuple[str, str]] = {}
        self._ntop_ts = 0.0
        self._clash_cache: Dict[Tuple[str, int, int, str], Tuple[str, str]] = {}
        self._clash_ts = 0.0
        self._clash_secret: Optional[str] = None
        self._dns_ip_cache: Dict[str, Tuple[str, float]] = {}
        self._dnsq_pos: int = 0
        self._dnsq_ts: float = 0.0
        self._dnsq_qid_host: Dict[str, Tuple[str, float]] = {}
        self._af_host_cache: Dict[Tuple[str, str, str, str, str], str] = {}
        self._af_host_ts: float = 0.0
        self._l7_cache: Dict[FlowKey, Tuple[Any, float]] = {}
        self._revote_transitions = collections.Counter()
        self._sniffer: Optional[L7Sniffer] = None
        self._ja3_votes: Dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
        self._ja4_votes: Dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
        self._ja4_ctx_votes: Dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
        self._ja3_owner: Dict[str, str] = {}
        self._ja3_learn_ts: float = 0.0
        self._dev_specific_app: Dict[str, Tuple[str, str, float]] = {}
        # 每台设备最近用过的具体应用（app -> last_ts），用于共享域名的归属仲裁
        self._dev_app_recent: Dict[str, Dict[str, float]] = {}
        # 实时专属服务端 IP（/32）学习与冲突驱逐：单应用独享 IP 自动晋升为纯非域名 ip_cidr 特征，
        # 一旦同 IP 被 ≥2 个具体应用共用立即驱逐进入 _shared_ips，确保零 A→B 误判！
        self._ip_apps: Dict[str, Set[str]] = collections.defaultdict(set)
        self._shared_ips: Set[str] = set()
        self._dedicated_ip: Dict[str, Tuple[str, str, float]] = {}
        # Track top unidentified flows for 1-click attribution in UI: (dst_ip, dport, proto) -> dict
        self._unknown_flows: Dict[Tuple[str, int, str], Dict[str, Any]] = {}
        self._dev_overrides_path = os.path.join(self.config_dir, "device_overrides.json")
        self._dev_overrides_mtime = 0.0
        self._dev_overrides: Dict[str, Dict[str, Any]] = {}
        self._running = True

    @staticmethod
    def _detect_hardware() -> Tuple[str, int]:
        """Detect CPU arch and total RAM (MB) to auto-select optimal performance profile."""
        arch = "unknown"
        mem_mb = 512
        try:
            arch = os.uname().machine
        except Exception:
            pass
        try:
            with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as f:
                for ln in f:
                    if ln.startswith("MemTotal:"):
                        mem_mb = max(64, int(ln.split()[1]) // 1024)
                        break
        except Exception:
            pass
        return arch, mem_mb

    def effective_perf(self) -> Dict[str, Any]:
        """Resolve effective performance profile (high / balanced / lite)."""
        req = str(self.cfg.get("perf_profile") or "auto").lower()
        if req not in ("high", "balanced", "lite"):
            if self._hw_arch in ("x86_64", "amd64") or self._hw_mem_mb >= 900:
                req = "high"
            elif self._hw_mem_mb >= 450:
                req = "balanced"
            else:
                req = "lite"
        if req == "lite":
            return {"profile": "lite", "poll_sec": 2.5, "ui_live_ms": 3000, "l7_sniff": False, "arch": self._hw_arch, "mem_mb": self._hw_mem_mb}
        if req == "balanced":
            return {"profile": "balanced", "poll_sec": 1.0, "ui_live_ms": 1200, "l7_sniff": True, "arch": self._hw_arch, "mem_mb": self._hw_mem_mb}
        return {"profile": "high", "poll_sec": float(self.cfg.get("poll_interval_sec") or 0.4), "ui_live_ms": 350, "l7_sniff": bool(self.cfg.get("l7_sniff", True)), "arch": self._hw_arch, "mem_mb": self._hw_mem_mb}

    def load_device_overrides(self) -> Dict[str, Dict[str, Any]]:
        if not os.path.exists(self._dev_overrides_path):
            return {}
        try:
            mt = os.path.getmtime(self._dev_overrides_path)
            if mt != self._dev_overrides_mtime:
                d = json.load(open(self._dev_overrides_path, "r", encoding="utf-8"))
                if isinstance(d, dict):
                    self._dev_overrides = d
                self._dev_overrides_mtime = mt
        except Exception:
            pass
        return self._dev_overrides

    def reload_config(self) -> None:
        if not os.path.exists(self.cfg_path):
            tmp = self.cfg_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(DEFAULT_CONFIG, f, ensure_ascii=False, indent=2)
            os.replace(tmp, self.cfg_path)
        mt = os.path.getmtime(self.cfg_path)
        if mt != self._cfg_mtime:
            try:
                with open(self.cfg_path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    merged = dict(DEFAULT_CONFIG)
                    merged.update(loaded)
                    self.cfg = merged
                self._cfg_mtime = mt
            except Exception:
                pass

    def poll_ndpi_sidecar(self, now: float) -> Dict[FlowKey, Tuple[str, str]]:
        """Query local ntopng/nDPI sidecar if available (graceful no-op if absent)."""
        if now - self._ntop_ts < 6.0:
            return self._ntop_cache
        self._ntop_ts = now
        base = str(self.cfg.get("ntopng_url") or "").rstrip("/")
        if not base:
            return self._ntop_cache
        try:
            if self._ntop_ifid is None:
                raw_i = subprocess.check_output(
                    ["curl", "-sf", "-m", "1.2", f"{base}/lua/rest/v2/get/ntopng/interfaces.lua"],
                    stderr=subprocess.DEVNULL,
                )
                rsp = json.loads(raw_i).get("rsp") or []
                for it in rsp:
                    if it.get("ifname") == "br-lan" or it.get("name") == "br-lan":
                        self._ntop_ifid = int(it["ifid"])
                        break
                if self._ntop_ifid is None and rsp:
                    self._ntop_ifid = int(rsp[0]["ifid"])
            if self._ntop_ifid is None:
                return self._ntop_cache
            raw = subprocess.check_output(
                ["curl", "-sf", "-m", "1.5", f"{base}/lua/rest/v2/get/flow/active.lua?ifid={self._ntop_ifid}&perPage=500"],
                stderr=subprocess.DEVNULL,
            )
            rows = (json.loads(raw).get("rsp") or {}).get("data") or []
            out: Dict[FlowKey, Tuple[str, str]] = {}
            for fl in rows:
                cli = fl.get("client") or {}
                srv = fl.get("server") or {}
                pr = fl.get("protocol") or {}
                cip, sip = cli.get("ip"), srv.get("ip")
                cp, sp = int(cli.get("port") or 0), int(srv.get("port") or 0)
                l4 = str(pr.get("l4") or "").lower()
                l7 = str(pr.get("l7") or "")
                sname = str(srv.get("name") or "")
                shost = sname if ("." in sname and not sname.replace(".", "").isdigit()) else ""
                if cip and sip and l4:
                    out[(cip, sip, cp, sp, l4)] = (shost, l7)
                    out[(sip, cip, sp, cp, l4)] = (shost, l7)
            self._ntop_cache = out
            for (_, sip, _, _, _), (shost, _) in out.items():
                if shost and not sip.startswith(("10.", "192.168.", "198.18.", "198.19.")):
                    self._dns_ip_cache[sip] = (shost, now)
        except Exception:
            pass
        return self._ntop_cache

    def poll_clash_sidecar(self, now: float) -> Dict[Tuple[str, int, int, str], Tuple[str, str]]:
        """Unwrap OpenClash Fake-IP (198.18.x.x) real remote IP & metadata if Clash API exists."""
        if now - self._clash_ts < 4.0:
            return self._clash_cache
        self._clash_ts = now
        if self._clash_secret is None:
            self._clash_secret = ""
            for p in ("/etc/openclash/config.yaml", "/tmp/etc/openclash/config.yaml"):
                if os.path.exists(p):
                    try:
                        m = re.search(r"^secret:\s*['\"]?([^\s'\"]+)", open(p, encoding="utf-8", errors="ignore").read(), re.M)
                        if m:
                            self._clash_secret = m.group(1)
                            break
                    except Exception:
                        pass
            if not self._clash_secret:
                try:
                    s = subprocess.check_output(["uci", "-q", "get", "openclash.config.dashboard_password"], text=True, timeout=1).strip()
                    self._clash_secret = s
                except Exception:
                    pass
        cmd = ["curl", "-sf", "-m", "1.2", "http://127.0.0.1:9090/connections"]
        if self._clash_secret:
            cmd[1:1] = ["-H", f"Authorization: Bearer {self._clash_secret}"]
        try:
            raw = subprocess.check_output(cmd, stderr=subprocess.DEVNULL)
            conns = json.loads(raw).get("connections") or []
            out: Dict[Tuple[str, int, int, str], Tuple[str, str]] = {}
            for c in conns:
                md = c.get("metadata") or {}
                sip = str(md.get("sourceIP") or "")
                sp = int(md.get("sourcePort") or 0)
                dp = int(md.get("destinationPort") or 0)
                net = str(md.get("network") or "tcp").lower()
                chains = [str(x).lower() for x in (c.get("chains") or [])]
                is_direct = any("direct" in ch for ch in chains)
                # Only unwrap remoteDestination for DIRECT flows! For proxied flows,
                # remoteDestination is the shared proxy server IP and must NEVER be used as real_dst.
                real_dst = str(md.get("remoteDestination") or md.get("destinationIP") or "") if is_direct else ""
                host = str(md.get("host") or md.get("sniffHost") or "").lower()
                if sip and sp and dp:
                    out[(sip, sp, dp, net)] = (real_dst, host)
            self._clash_cache = out
        except Exception:
            pass
        return self._clash_cache

    def poll_dnsq_log(self, now: float) -> None:
        """Tail dnsmasq query log for `reply <host> is <ip>` lines -> fill `_dns_ip_cache`."""
        if now - self._dnsq_ts < 3.0:
            return
        self._dnsq_ts = now
        path = str(self.cfg.get("dnsq_log_path") or "/tmp/dnsq.log")
        try:
            st = os.stat(path)
        except OSError:
            return
        if st.st_size < self._dnsq_pos:
            self._dnsq_pos = 0
        if st.st_size == self._dnsq_pos:
            return
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                f.seek(self._dnsq_pos)
                chunk = f.read(262144)
                self._dnsq_pos = f.tell()
            for line in chunk.splitlines():
                mid = DNSQ_ID_RE.search(line)
                qid = mid.group(1) if mid else ""
                mq = DNSQ_QUERY_RE.search(line)
                if mq and qid:
                    qh = mq.group(1).lower().rstrip(".")
                    if qh and re.search(r"[a-zA-Z]", qh):
                        self._dnsq_qid_host[qid] = (qh, now)
                    continue
                m = DNSQ_REPLY_RE.search(line)
                if not m:
                    continue
                host, ip = m.group(1).lower().rstrip("."), m.group(2)
                if not host or not re.search(r"[a-zA-Z]", host):
                    continue
                # 优先用这次解析最初查询的域名（CNAME 链末尾的 host 往往是 CDN 域名）
                if qid:
                    rec = self._dnsq_qid_host.get(qid)
                    if rec and now - rec[1] <= 120.0:
                        host = rec[0]
                self._dns_ip_cache[ip] = (host, now)
            # prune stale query-id entries
            if len(self._dnsq_qid_host) > 4096:
                cutoff = now - 120.0
                for k in [k for k, v in self._dnsq_qid_host.items() if v[1] < cutoff]:
                    self._dnsq_qid_host.pop(k, None)
        except Exception:
            pass

    def poll_af_host(self, now: float) -> None:
        """Read `/proc/net/af_active_host` (kernel OAF host table) as an extra host source."""
        if now - self._af_host_ts < 4.0:
            return
        self._af_host_ts = now
        path = str(self.cfg.get("af_active_host_path") or "/proc/net/af_active_host")
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()[1:]
        except OSError:
            return
        out: Dict[Tuple[str, str, str, str, str], str] = {}
        for line in lines:
            p = line.split()
            if len(p) < 9:
                continue
            host, _mac, sip, sport, dip, dport, proto = p[0], p[1], p[2], p[3], p[4], p[5], p[6]
            if not host or host == "-" or "." not in host:
                continue
            out[(sip, dip, sport, dport, proto.lower())] = host.lower()
            self._dns_ip_cache.setdefault(dip, (host.lower(), now))
        self._af_host_cache = out

    def maybe_learn_l7fp(self, now: float) -> None:
        """把高纯度专属 JA3/JA4/JA4_CTX 指纹写入 l7fp_learned.json，并自动剔除跨应用共享指纹（防止 A→B 劫持）。"""
        if now - self._ja3_learn_ts < 60.0:
            return
        if not self._ja3_votes and not self._ja4_votes and not self._ja4_ctx_votes:
            return
        self._ja3_learn_ts = now
        path = self.sigdb.l7fp_learned_path
        doc: Dict[str, Any] = {"categories": {}, "apps": [], "shared_ja3s": []}
        try:
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict):
                    doc = d
        except Exception:
            pass
        doc.setdefault("categories", {})
        doc.setdefault("apps", [])
        shared_ja3s = set(str(x).lower() for x in (doc.get("shared_ja3s") or []) if x)
        by_ja3: Dict[str, List[Dict[str, Any]]] = {}
        for a in doc["apps"]:
            for sig in (a.get("signatures") or []):
                if isinstance(sig, dict) and sig.get("type") == "ja3":
                    by_ja3.setdefault(str(sig.get("value", "")).lower(), []).append(a)
        changed = False
        eng = self.sigdb.engine

        def _evict_ja3(jh_low: str) -> None:
            nonlocal changed
            shared_ja3s.add(jh_low)
            for a in list(doc["apps"]):
                before = len(a.get("signatures") or [])
                a["signatures"] = [
                    s for s in (a.get("signatures") or [])
                    if not (isinstance(s, dict) and s.get("type") == "ja3" and str(s.get("value", "")).lower() == jh_low)
                ]
                if len(a["signatures"]) != before:
                    changed = True
            by_ja3.pop(jh_low, None)

        for jh, votes in sorted(self._ja3_votes.items(), key=lambda kv: -sum(kv[1].values()))[:400]:
            jh_low = jh.lower()
            total = sum(votes.values())
            if total < 4:
                continue
            name, cnt = votes.most_common(1)[0]
            purity = cnt * 100.0 / total
            # 冲突检测：只要同一个 JA3 给 ≥2 个具体应用投过票且纯度 < 92%（或次应用 ≥ 3 票），
            # 说明它是浏览器 / OS / SDK 共用指纹，立即驱逐并加入 shared_ja3s 永不再学！
            distinct_specific = [ap for ap, vc in votes.items() if ap not in AGGREGATE_CDN_APPS and vc >= 2]
            if len(distinct_specific) >= 2 and (purity < 92.0 or votes.most_common(2)[1][1] >= 3):
                if jh_low in by_ja3 or jh_low not in shared_ja3s:
                    _evict_ja3(jh_low)
                    changed = True
                continue
            if jh_low in shared_ja3s:
                continue
            if total < 10 or purity < 95.0:
                continue  # 严格要求 ≥10 票且 ≥95% 单应用纯度，杜绝通用 SDK 指纹误学
            if name in AGGREGATE_CDN_APPS:
                continue  # 聚合桶（字节监控/Google服务/Cloudflare…）不学 JA3
            if jh_low in eng.ja3_map or jh_low in by_ja3:
                continue
            info = None
            for aid, a in eng.apps.items():
                if a.get("name") == name:
                    info = (aid, a.get("category") or "auto_learned", a.get("category_name") or "自学习特征")
                    break
            if not info:
                continue
            aid, cid, cname = info
            doc["categories"][cid] = cname
            ent = None
            for a in doc["apps"]:
                if a.get("id") == aid:
                    ent = a
                    break
            if ent is None:
                ent = {"id": aid, "name": name, "category": cid, "priority": 105, "signatures": []}
                doc["apps"].append(ent)
            ent.setdefault("signatures", []).append({"type": "ja3", "value": jh_low})
            by_ja3[jh_low] = [ent]
            changed = True

        # Also learn high-purity JA4 and Cisco-Mercury-style JA4+Destination-Context (ja4_ctx)
        shared_ja4s = set(str(x).lower() for x in (doc.get("shared_ja4s") or []) if x)
        existing_j4 = set()
        for a in doc["apps"]:
            for sig in (a.get("signatures") or []):
                if isinstance(sig, dict) and sig.get("type") in ("ja4", "ja4_ctx"):
                    existing_j4.add((sig.get("type"), str(sig.get("value", "")).lower()))

        for stype, pool, min_votes in (("ja4", self._ja4_votes, 4), ("ja4_ctx", self._ja4_ctx_votes, 3)):
            for fp_key, votes in sorted(pool.items(), key=lambda kv: -sum(kv[1].values()))[:300]:
                fp_low = fp_key.lower()
                total = sum(votes.values())
                if total < 4:
                    continue
                name, cnt = votes.most_common(1)[0]
                purity = cnt * 100.0 / total
                distinct_spec = [ap for ap, vc in votes.items() if ap not in AGGREGATE_CDN_APPS and vc >= 2]
                if len(distinct_spec) >= 2 and (purity < 92.0 or votes.most_common(2)[1][1] >= 3):
                    shared_ja4s.add(fp_low)
                    for a in list(doc["apps"]):
                        before = len(a.get("signatures") or [])
                        a["signatures"] = [
                            s for s in (a.get("signatures") or [])
                            if not (isinstance(s, dict) and s.get("type") == stype and str(s.get("value", "")).lower() == fp_low)
                        ]
                        if len(a["signatures"]) != before:
                            changed = True
                    continue
                if fp_low in shared_ja4s or total < min_votes or purity < 95.0 or name in AGGREGATE_CDN_APPS:
                    continue
                if (stype, fp_low) in existing_j4:
                    continue
                info = None
                for aid, a in eng.apps.items():
                    if a.get("name") == name:
                        info = (aid, a.get("category") or "auto_learned", a.get("category_name") or "自学习特征")
                        break
                if not info:
                    continue
                aid, cid, cname = info
                doc["categories"][cid] = cname
                ent = next((a for a in doc["apps"] if a.get("id") == aid), None)
                if ent is None:
                    ent = {"id": aid, "name": name, "category": cid, "priority": 108, "signatures": []}
                    doc["apps"].append(ent)
                ent.setdefault("signatures", []).append({"type": stype, "value": fp_low})
                existing_j4.add((stype, fp_low))
                changed = True

        if changed:
            doc["apps"] = [a for a in doc["apps"] if a.get("signatures")]
            doc["shared_ja3s"] = sorted(shared_ja3s)[-2000:]
            doc["shared_ja4s"] = sorted(shared_ja4s)[-2000:]
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(doc, f, ensure_ascii=False, indent=2)
            os.replace(tmp, path)
            try:
                self.sigdb.reload(force=True)
            except Exception:
                pass
            try:
                self.learner.refresh_learned_counts(added=1)
            except Exception:
                pass
        self._ja3_votes.clear()
        self._ja4_votes.clear()
        self._ja4_ctx_votes.clear()

    def _detect_lan_iface(self) -> str:
        """Auto-detect LAN bridge/interface for L7 sniffing on any OpenWrt topology (main or bypass)."""
        cfg_if = str(self.cfg.get("l7_sniff_iface") or "").strip()
        if cfg_if and cfg_if not in ("auto", "any") and os.path.exists(f"/sys/class/net/{cfg_if}"):
            return cfg_if
        if os.path.exists("/sys/class/net/br-lan"):
            return "br-lan"
        try:
            uci_if = subprocess.check_output(["uci", "-q", "get", "network.lan.device"], text=True, stderr=subprocess.DEVNULL, timeout=2).strip()
            if uci_if and os.path.exists(f"/sys/class/net/{uci_if}"):
                return uci_if
        except Exception:
            pass
        return "any"

    @staticmethod
    def _detect_router_v6_addrs() -> Set[str]:
        """Collect router's own IPv6 addresses so loopback (::1) and router IPv6 never appear as terminals."""
        addrs: Set[str] = {"::1"}
        try:
            out = subprocess.check_output(["ip", "-6", "-o", "addr", "show"], text=True, stderr=subprocess.DEVNULL, timeout=2)
            for m in re.finditer(r"\binet6\s+([0-9a-fA-F:]+)/\d+", out):
                try:
                    addrs.add(str(ipaddress.ip_address(m.group(1))))
                except ValueError:
                    pass
        except Exception:
            pass
        return addrs

    @staticmethod
    def _detect_router_network() -> Tuple[str, Optional[ipaddress.IPv4Network], str]:
        """Auto-detect router LAN IPv4, LAN CIDR, and default WAN interface on any OpenWrt router."""
        r_ip = ""
        r_net: Optional[ipaddress.IPv4Network] = None
        wan_if = ""
        try:
            out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "dev", "br-lan"], text=True, stderr=subprocess.DEVNULL, timeout=2)
            m = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", out)
            if m:
                r_ip = m.group(1)
                r_net = ipaddress.ip_network(f"{m.group(1)}/{m.group(2)}", strict=False)
        except Exception:
            pass
        if not r_ip:
            try:
                r_ip = subprocess.check_output(["uci", "-q", "get", "network.lan.ipaddr"], text=True, stderr=subprocess.DEVNULL, timeout=2).strip()
                if r_ip:
                    r_net = ipaddress.ip_network(f"{r_ip}/24", strict=False)
            except Exception:
                pass
        try:
            rt = subprocess.check_output(["ip", "-4", "route", "show", "default"], text=True, stderr=subprocess.DEVNULL, timeout=2)
            mw = re.search(r"\bdev\s+(\S+)", rt)
            if mw:
                wan_if = mw.group(1)
        except Exception:
            pass
        return r_ip, r_net, wan_if

    def _is_lan_v4(self, ip_s: str, lan_pref: str) -> bool:
        if lan_pref and lan_pref != "auto":
            return ip_s.startswith(lan_pref)
        if self._detected_lan_net is not None:
            try:
                if ipaddress.IPv4Address(ip_s) in self._detected_lan_net:
                    return True
            except ValueError:
                pass
        # Universal RFC1918 fallback so multi-VLAN / custom LAN subnets work out-of-the-box!
        return ip_s.startswith(("192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.",
                                "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
                                "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31."))

    def parse_conntrack_lines(self, lines: List[str], now: float, dt: float, first: bool = False) -> int:
        """Process `/proc/net/nf_conntrack` lines (also directly unit-testable offline)."""
        lan_pref = str(self.cfg.get("lan_prefix_v4") or "auto")
        router_ip_cfg = str(self.cfg.get("router_ip_v4") or "auto")
        router_ip = self._detected_router_ip if router_ip_cfg in ("", "auto") else router_ip_cfg
        strict_no_dom = bool(self.cfg.get("strict_no_domain", False))
        ndpi_map = self._ntop_cache
        pol_state = self.enforcer.load_state()
        tick_dev_apps: set[Tuple[str, str]] = set()
        tick_sec = max(0.05, min(15.0, float(dt)))
        processed = 0

        for line in lines:
            m = CONNTRACK_RE.search(line)
            if not m:
                continue
            src, dst, sp_s, dp_s, up_s, ub_s, dpkt_s, db_s = m.groups()
            if ":" in src:
                try:
                    s_obj, d_obj = ipaddress.ip_address(src), ipaddress.ip_address(dst)
                    if (
                        s_obj.is_loopback or d_obj.is_loopback
                        or s_obj.is_link_local or d_obj.is_link_local
                        or s_obj.is_multicast or d_obj.is_multicast
                    ):
                        continue
                    src, dst = str(s_obj), str(d_obj)
                    if src in self._router_v6_addrs or dst in self._router_v6_addrs:
                        continue
                except ValueError:
                    continue
            else:
                if (
                    not self._is_lan_v4(src, lan_pref)
                    or (router_ip and src == router_ip)
                    or self._is_lan_v4(dst, lan_pref)
                    or dst.startswith(("224.", "239.", "255.", "127."))
                ):
                    continue

            parts = line.split()
            proto = parts[2].lower() if len(parts) > 2 else "tcp"
            sport, dport = int(sp_s), int(dp_s)
            upkts, ubytes, dpkts, dbytes = int(up_s), int(ub_s), int(dpkt_s), int(db_s)
            key: FlowKey = (src, dst, sport, dport, proto)
            prev = self._prev_ct.get(key)
            self._prev_ct[key] = (ubytes, dbytes, upkts, dpkts, now)
            if first:
                continue

            if prev is not None and ubytes >= prev[0] and dbytes >= prev[1]:
                du = ubytes - prev[0]
                dd = dbytes - prev[1]
                dpu = max(0, upkts - prev[2])
                dpd = max(0, dpkts - prev[3])
            elif prev is not None and (ubytes < prev[0] or dbytes < prev[1]):
                # Genuine 5-tuple reuse with lower counters (new connection)
                du, dd, dpu, dpd = ubytes, dbytes, upkts, dpkts
            else:
                du, dd, dpu, dpd = ubytes, dbytes, upkts, dpkts

            if du + dd <= 0:
                continue

            processed += 1
            st, feats = self.behavior.update_flow(key, now, dt, du, dd, dpu, dpd)
            nhost, nl7 = ndpi_map.get(key, ("", ""))
            real_dst = dst
            if dst.startswith(("198.18.", "198.19.")) or not nhost:
                c_dst, c_host = self._clash_cache.get((src, sport, dport, proto), ("", ""))
                if c_dst and not c_dst.startswith(("198.18.", "198.19.")):
                    real_dst = c_dst
                if not nhost and c_host:
                    nhost = c_host
            if not nhost and real_dst in self._dns_ip_cache:
                cached_h, cached_t = self._dns_ip_cache[real_dst]
                if now - cached_t < 1800:
                    nhost = cached_h
            if not nhost:
                ah = self._af_host_cache.get((src, dst, str(sport), str(dport), proto))
                if not ah:
                    ah = self._af_host_cache.get((src, real_dst, str(sport), str(dport), proto))
                if ah:
                    nhost = ah

            meta_obj = (self._l7_cache.get(key) or (None, 0))[0]
            # L7 SNI 回填：当 DNS 未命中但 TLS ClientHello / QUIC Initial 已解出真实 SNI 时补齐 nhost
            if not nhost and (not strict_no_dom) and meta_obj is not None:
                _sni = (getattr(meta_obj, "sni_hint", "") or "").strip().lower().rstrip(".")
                if _sni and "." in _sni and not re.fullmatch(r"[0-9.]+", _sni) and ":" not in _sni:
                    nhost = _sni
            # 单次多引擎加权投票识别（消除双遍扫描开销 + 杜绝大桶覆盖专属端口/子应用）
            app, cat, layer = voter.identify_voted(
                self.sigdb,
                proto=proto,
                sport=sport,
                dport=dport,
                dst_ip=real_dst,
                l7_meta=meta_obj,
                ndpi_l7=nl7,
                host_hint="" if strict_no_dom else nhost,
                flow_stats=feats,
                strict_no_domain=strict_no_dom,
            )

            # 实时专属服务端 IP (/32) 零域名匹配：如果该公网 IP 已被证实仅由单一具体应用独享
            # （未进入 _shared_ips），在未命中高置信非域名层时直接按纯特征 ip_cidr 识别（且如果
            # 此时存在明确的不同具体应用域名，先做冲突检测避免 A→B 误判）。
            _is_pub_real = (
                bool(real_dst)
                and not real_dst.startswith(("10.", "192.168.", "127.", "198.18.", "198.19.", "fe80:", "::1"))
            )
            if _is_pub_real and layer in ("domain_opt", "unknown") and real_dst not in self._shared_ips:
                _dip = self._dedicated_ip.get(real_dst)
                if _dip is not None and now - _dip[2] <= 3600.0:
                    if layer == "unknown" or _dip[0] == app:
                        app, cat, layer = _dip[0], _dip[1], "ip_cidr"
                    elif app not in AGGREGATE_CDN_APPS and app != _dip[0]:
                        # 冲突！同 IP 出现了第二个不同具体应用，立刻驱逐进 _shared_ips
                        self._shared_ips.add(real_dst)
                        self._dedicated_ip.pop(real_dst, None)

            # 共享域名仲裁：同一域名被多个应用认领（如 fqnovel.com → 番茄小说 / 红果短剧）
            # 时，优先按“该设备最近用过的应用”归属，避免后加载的规则把另一应用全吃掉。
            if not strict_no_dom and nhost and (layer == "domain_opt" or app in AGGREGATE_CDN_APPS):
                try:
                    _cands = self.sigdb.lookup_domain_all(nhost)
                except Exception:
                    _cands = []
                if len(_cands) > 1:
                    # 通配符/精确匹配（depth>=998）比后缀 trie 更精确，先按这一层筛选
                    _hi = [c for c in _cands if c[3] >= 998]
                    _pool = _hi if _hi else _cands
                    _top = max(c[2] for c in _pool)
                    _tied = [c for c in _pool if c[2] == _top]
                    if len(_tied) > 1:
                        _recent = self._dev_app_recent.get(src) or {}
                        _best, _best_ts = None, 0.0
                        for c in _tied:
                            ts = _recent.get(c[0], 0.0)
                            if ts > _best_ts:
                                _best, _best_ts = c, ts
                        if _best is not None and now - _best_ts <= 900.0:
                            app, cat, layer = _best[0], _best[1], "domain_opt"
                        else:
                            # 字节系 fqnovel 共享域行为仲裁：持续大包视频流 -> 红果短剧，小包文本 -> 番茄小说
                            _tied_names = {c[0] for c in _tied}
                            if "红果短剧" in _tied_names and "番茄小说" in _tied_names:
                                if feats.get("td", 0.0) >= 524288 and feats.get("dr_bps", 0.0) >= 60000 and feats.get("avg_pkt_d", 0.0) >= 850:
                                    _pick = next(c for c in _tied if c[0] == "红果短剧")
                                    app, cat, layer = _pick[0], _pick[1], "domain_opt"
                                else:
                                    _pick = next(c for c in _tied if c[0] == "番茄小说")
                                    app, cat, layer = _pick[0], _pick[1], "domain_opt"
                            else:
                                # 设备没有上下文时，取后缀更精确（depth 大）的那个
                                _tied.sort(key=lambda c: -c[3])
                                app, cat, layer = _tied[0][0], _tied[0][1], "domain_opt"
                    else:
                        app, cat, layer = _tied[0][0], _tied[0][1], "domain_opt"

            # 具体域名防误判细化：
            # 1) 绝不覆盖高置信非域名层（port / payload_ac / payload_regex / http_ua），避免把
            #    华为智慧生活(tcp/5683)、Cloudflare Tunnel(tcp/7844) 等专属端口倒退回 domain_opt！
            # 2) 仅当当前命中大桶应用（AGGREGATE_CDN_APPS）或 ip_cidr/tls_ja3/l7_proto 与具体域名
            #    明确冲突（指向不同的非大桶具体应用）时，才以域名纠偏；同应用一律保留非域名层！
            if not strict_no_dom and nhost and layer in ("ip_cidr", "tls_ja3"):
                try:
                    _fc = self.sigdb.lookup_domain_all(nhost)
                except Exception:
                    _fc = []
                _fc = [c for c in _fc if c[0] not in AGGREGATE_CDN_APPS]
                if _fc:
                    _fhi = [c for c in _fc if c[3] >= 998]
                    _fpool = _fhi if _fhi else _fc
                    _ftop = max(c[2] for c in _fpool)
                    _ftied = [c for c in _fpool if c[2] == _ftop]
                    _fbest = None
                    if len(_ftied) > 1:
                        # Shared names cannot displace an already supported specific app.
                        if any(c[0] == app for c in _ftied):
                            _ftied = []
                    if len(_ftied) > 1:
                        _frec = self._dev_app_recent.get(src) or {}
                        _fbest_ts = 0.0
                        for c in _ftied:
                            ts = _frec.get(c[0], 0.0)
                            if ts > _fbest_ts:
                                _fbest, _fbest_ts = c, ts
                        if _fbest is None or (_fbest_ts <= 0 or now - _fbest_ts > 900.0):
                            _ftied.sort(key=lambda c: -c[3])
                            _fbest = _ftied[0]
                    elif _ftied:
                        _fbest = _ftied[0]
                    if _fbest and _fbest[0] and _fbest[0] != app:
                        _a1 = app.lower().replace("服务", "").strip()
                        _a2 = _fbest[0].lower().replace("服务", "").strip()
                        if _a1 == _a2:
                            # 同一应用的不同写法（如 GitHub服务 vs github / Google vs Google服务），保留非域名层！
                            pass
                        else:
                            app, cat, layer = _fbest[0], _fbest[1], "domain_opt"
                            if _is_pub_real:
                                self._shared_ips.add(real_dst)
                                self._dedicated_ip.pop(real_dst, None)

            # 聚合桶（字节监控/阿里服务/华为云服务…）同上：域名能给出具体应用时以域名为主
            if app in AGGREGATE_CDN_APPS and layer != "domain_opt" and not strict_no_dom:
                cand_h = nhost or ""
                if cand_h:
                    try:
                        dom_hit = self.sigdb.lookup_domain_app(cand_h)
                    except Exception:
                        dom_hit = None
                    if dom_hit and dom_hit[0] and dom_hit[0] not in AGGREGATE_CDN_APPS:
                        app, cat, layer = dom_hit[0], dom_hit[1], "domain_opt"

            # JA3/ALPN/UA 指纹反哺：只让**域名层确认**的具体应用给 TLS 指纹投票。
            # 用 IP/端口/协议层命中就投票会把通用客户端指纹（如 NAS 的 0149f47e…）
            # 学成小应用（动态DNS），抢走整台设备的 TLS 流量。
            # 同设备具体应用记忆 + 实时专属服务端 IP (/32) 固着与冲突免疫
            low_host = (nhost or "").lower()
            is_generic_cdn = any(low_host.endswith(sfx) or ("." + sfx) in low_host for sfx in GENERIC_CDN_SUFFIXES)

            if meta_obj is not None and app not in ("未识别",) and app not in AGGREGATE_CDN_APPS:
                w_vote = max(1, min(20, (du + dd) // 4096 + 1))
                jh = getattr(meta_obj, "ja3_hash", "") or ""
                j4 = getattr(meta_obj, "ja4_fp", "") or ""
                if jh and layer in ("domain_opt", "tls_ja3"):
                    self._ja3_votes[jh][app] += w_vote
                if j4 and layer in ("domain_opt", "tls_ja3"):
                    self._ja4_votes[j4][app] += w_vote
                    if _is_pub_real and not is_generic_cdn and real_dst and "." in real_dst and ":" not in real_dst and not real_dst.startswith(("100.64.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.3")):
                        _p = real_dst.split(".")
                        if len(_p) == 4:
                            self._ja4_ctx_votes[f"{j4}@{_p[0]}.{_p[1]}.{_p[2]}.0/24"][app] += w_vote
            if app != "未识别" and not is_generic_cdn:
                self._dev_specific_app[src] = (app, cat, now)
                _dr = self._dev_app_recent.setdefault(src, {})
                _dr[app] = now
                if len(_dr) > 40:
                    _cut = now - 3600.0
                    for _k in [_k for _k, _v in _dr.items() if _v < _cut]:
                        _dr.pop(_k, None)
            # 仅对非共享通用 CDN 的具体非大桶应用公网 IP 记录专属归属；
            # 共享字节 CDN（douyinvod / fqnovel / byteimg 等）绝不按 IP 固着，彻底根治 红果↔番茄、汽水↔抖音 串台！
            if app != "未识别" and _is_pub_real and (not is_generic_cdn) and app not in AGGREGATE_CDN_APPS:
                _aset = self._ip_apps[real_dst]
                _aset.add(app)
                if len(_aset) >= 2:
                    self._shared_ips.add(real_dst)
                    self._dedicated_ip.pop(real_dst, None)
                elif real_dst not in self._shared_ips:
                    self._dedicated_ip[real_dst] = (app, cat, now)
                    if len(self._dedicated_ip) > 8192:
                        _dcut = now - 3600.0
                        for _dk in [k for k, v in self._dedicated_ip.items() if v[2] < _dcut]:
                            self._dedicated_ip.pop(_dk, None)
            # 通用 CDN 兜底命中聚合桶时，用该设备最近的具体应用覆盖（如 汽水音乐 → *.cdnbuild.net）
            if is_generic_cdn and app in AGGREGATE_CDN_APPS and dd >= du:
                hit = self._dev_specific_app.get(src)
                if hit and now - hit[2] <= 120.0:
                    app, cat, layer = hit[0], hit[1], "peer_cdn_cluster"

            if app == "未识别":
                inferred = self.behavior.peers.infer_unidentified((src, real_dst, sport, dport, proto), feats, self.cfg)
                if inferred is not None:
                    app, cat, layer = inferred
                else:
                    uk = (real_dst, dport, proto.upper())
                    ue = self._unknown_flows.get(uk)
                    ua_s = getattr(meta_obj, "user_agent", "") if meta_obj else ""
                    sni_s = getattr(meta_obj, "sni_hint", "") if meta_obj else ""
                    if ue is None:
                        ue = {"dst": real_dst, "dport": dport, "proto": proto.upper(), "bytes": 0, "src": src, "host": nhost or sni_s, "ua": ua_s, "ts": int(now)}
                        self._unknown_flows[uk] = ue
                    ue["bytes"] += du + dd
                    ue["ts"] = int(now)
                    if nhost and not ue["host"]:
                        ue["host"] = nhost
                    if ua_s and not ue["ua"]:
                        ue["ua"] = ua_s
                    if len(self._unknown_flows) > 200:
                        for ok in sorted(self._unknown_flows, key=lambda x: self._unknown_flows[x]["bytes"])[:50]:
                            self._unknown_flows.pop(ok, None)
            else:
                # Evict immediately once this (dst, dport, proto) is recognized on a later packet/tick
                _pu = proto.upper()
                self._unknown_flows.pop((real_dst, dport, _pu), None)
                if dst != real_dst:
                    self._unknown_flows.pop((dst, dport, _pu), None)

            self.behavior.peers.observe(src, real_dst, dport, app, cat, nl7, now)
            action = self.behavior.classify_action(
                app=app,
                category=cat,
                proto=proto,
                dport=dport,
                l7_proto=nl7,
                features=feats,
                cfg=self.cfg,
            ) or ("未识别" if app == "未识别" else "网页/API")

            if st.app and st.app != app:
                transition = ("resolved" if st.app == "未识别" else
                              "lost" if app == "未识别" else "changed")
                self._revote_transitions[transition] += 1
            st.app, st.category, st.layer, st.action, st.l7_proto = app, cat, layer, action, nl7

            # Enforce App / Action blocking policies if matched
            matched_pol = self.enforcer.match_app_policy(
                src_ip=src,
                app=app,
                category=cat,
                action=action,
                state=pol_state,
            )
            if matched_pol is not None:
                if self.enforcer.enforce_flow_block(src, dst, proto, dport, now):
                    with self.db:
                        self.db.execute(
                            "INSERT INTO policy_hits VALUES(?,?,?,?,?,?)",
                            (int(now), str(matched_pol.get("name") or "策略阻断"), src, dst, app, action),
                        )

            # Accumulate telemetry & deduplicated wall-clock usage duration
            self.layer_bytes[layer] += du + dd
            self._rt_ring.append((now, layer, du + dd))
            ab = self.action_bytes[action]
            ab[0] += du
            ab[1] += dd
            if app != "未识别":
                aab = self.app_action_bytes[app][action]
                aab[0] += du
                aab[1] += dd
            dur_inc = 0.0
            if (src, app) not in tick_dev_apps:
                tick_dev_apps.add((src, app))
                dur_inc = tick_sec
            now_i = int(now)
            self.app_last_seen[app] = now_i
            self.dev_app_last_seen[(src, app)] = (now_i, action, int(feats.get("rate_bps", 0)))
            if app != "未识别":
                prevf = self.app_last_flow.get(app)
                if prevf is None or now_i >= prevf[0]:
                    self.app_last_flow[app] = (now_i, src, real_dst, proto.upper(), sport, dport)

            h_bucket = now_i // 3600 * 3600
            pdb = self.pending_db[(h_bucket, app, cat, action, layer, src)]
            pdb[0] += du
            pdb[1] += dd
            pdb[2] += dur_inc

        # Preserve recently-seen conntrack entries for 45s so Linux kernel /proc/net/nf_conntrack
        # lockless seq_file read races never cause long-lived flows to be double-counted!
        if len(self._prev_ct) > 256:
            _ct_cut = now - 45.0
            for _ck in [k for k, v in self._prev_ct.items() if v[4] < _ct_cut]:
                self._prev_ct.pop(_ck, None)
        return processed

    def flush_db(self, now: float) -> None:
        if not self.pending_db:
            return
        rows = [(k[0], k[1], k[2], k[3], k[4], k[5], int(v[0]), int(v[1]), int(round(v[2]))) for k, v in self.pending_db.items()]
        with self.db:
            self.db.executemany(
                """
                INSERT INTO hourly_flow(h,app,cat,action,layer,dev,u,d,dur_sec) VALUES(?,?,?,?,?,?,?,?,?)
                ON CONFLICT(h,app,cat,action,layer,dev)
                DO UPDATE SET u=u+excluded.u, d=d+excluded.d, dur_sec=dur_sec+excluded.dur_sec
                """,
                rows,
            )
            self.db.execute("DELETE FROM hourly_flow WHERE h < ?", (int(now) - 32 * 86400,))
            self.db.execute("DELETE FROM policy_hits WHERE ts < ?", (int(now) - 7 * 86400,))
        self.pending_db.clear()

    def resolve_terminals(self, now: float) -> Tuple[Dict[str, Dict[str, str]], Dict[str, str]]:
        """Map LAN IPv4/IPv6 addresses to unified terminals with friendly names & MACs."""
        if now - self._term_cache[0] < 30.0 and self._term_cache[1]:
            return self._term_cache[1], self._term_cache[2]

        mac_name: Dict[str, str] = {}
        mac_v4: Dict[str, str] = {}
        ip_mac: Dict[str, str] = {}

        # 1. Vantage friendly device aliases (/etc/config/vantage)
        if os.path.isfile("/etc/config/vantage"):
            cur_mac = ""
            cur_nm = ""
            try:
                for raw in open("/etc/config/vantage", "r", encoding="utf-8", errors="ignore"):
                    ln = raw.strip()
                    if ln.startswith("config "):
                        if cur_mac and cur_nm:
                            mac_name[cur_mac] = cur_nm
                        cur_mac, cur_nm = "", ""
                    elif ln.startswith("option mac "):
                        cur_mac = ln.split(None, 2)[2].strip("'\"").lower()
                    elif ln.startswith("option name "):
                        cur_nm = ln.split(None, 2)[2].strip("'\"")
                if cur_mac and cur_nm:
                    mac_name[cur_mac] = cur_nm
            except Exception:
                pass

        # 2. DHCP leases
        if os.path.isfile("/tmp/dhcp.leases"):
            try:
                for ln in open("/tmp/dhcp.leases", "r", encoding="utf-8", errors="ignore"):
                    ps = ln.split()
                    if len(ps) >= 4:
                        mc, ipv4, hn = ps[1].lower(), ps[2], ps[3]
                        ip_mac[ipv4] = mc
                        mac_v4[mc] = ipv4
                        if mc not in mac_name and hn != "*" and len(hn) < 32:
                            mac_name[mc] = hn
            except Exception:
                pass

        # 3. Neighbor table (links IPv6 addresses to IPv4 terminals via MAC)
        try:
            out = subprocess.check_output(["ip", "neigh", "show", "dev", "br-lan"], text=True, stderr=subprocess.DEVNULL, timeout=1.5)
            for ln in out.splitlines():
                ps = ln.split()
                if "lladdr" in ps:
                    idx = ps.index("lladdr")
                    if idx + 1 < len(ps):
                        addr_s, mc = ps[0], ps[idx + 1].lower()
                        if not addr_s.startswith("fe80:"):
                            ip_mac[addr_s] = mc
                            if ":" not in addr_s and mc not in mac_v4:
                                mac_v4[mc] = addr_s
        except Exception:
            pass

        ip_to_canon: Dict[str, str] = {}
        terminals: Dict[str, Dict[str, str]] = {}
        for addr_s, mc in ip_mac.items():
            canon = mac_v4.get(mc, addr_s)
            ip_to_canon[addr_s] = canon
            nm = mac_name.get(mc) or canon
            terminals[canon] = {"ip": canon, "name": nm, "mac": mc}

        self._term_cache = (now, terminals, ip_to_canon)
        return terminals, ip_to_canon

    def build_analytics_windows(self, now: float) -> Tuple[Dict[str, List[Dict[str, Any]]], List[Dict[str, Any]]]:
        """Aggregate per-window (1h / 24h / 7d) app duration & traffic + per-terminal live usage."""
        now_i = int(now)
        terminals_meta, ip_to_canon = self.resolve_terminals(now)
        pol_st = self.enforcer.load_state()
        blocked_set = set(str(x) for x in (pol_st.get("blocked_apps") or []))

        # Combine persisted hourly_flow (last 7d) + unflushed pending_db
        start_31d = (now_i - 31 * 86400) // 3600 * 3600
        raw_rows: List[Tuple[int, str, str, str, str, int, int, int]] = []
        for r in self.db.execute(
            "SELECT h, app, cat, action, dev, u, d, COALESCE(dur_sec, 0) FROM hourly_flow WHERE h >= ?",
            (start_31d,),
        ):
            raw_rows.append((int(r[0]), str(r[1]), str(r[2]), str(r[3]), str(r[4]), int(r[5]), int(r[6]), int(r[7])))
        for (hb, ap, ct, ac, _ly, dv), vals in self.pending_db.items():
            raw_rows.append((hb, ap, ct, ac, dv, vals[0], vals[1], int(round(vals[2]))))

        windows_out: Dict[str, List[Dict[str, Any]]] = {}
        for wkey, secs in (("1h", 3600), ("24h", 86400), ("7d", 7 * 86400), ("31d", 31 * 86400)):
            cutoff = (now_i - secs) // 3600 * 3600
            app_agg: Dict[str, Dict[str, Any]] = {}
            for hb, ap, ct, ac, dv, u_b, d_b, dur_s in raw_rows:
                if hb < cutoff:
                    continue
                canon_dev = ip_to_canon.get(dv, dv)
                dev_label = (terminals_meta.get(canon_dev) or {}).get("name") or canon_dev
                ent = app_agg.get(ap)
                if ent is None:
                    ent = {
                        "app": ap,
                        "category": ct,
                        "up": 0,
                        "down": 0,
                        "dur_sec": 0,
                        "actions": collections.Counter(),
                        "devices": set(),
                    }
                    app_agg[ap] = ent
                ent["up"] += u_b
                ent["down"] += d_b
                ent["dur_sec"] += max(dur_s, 3 if (u_b + d_b > 0 and dur_s == 0) else 0)
                ent["actions"][ac] += u_b + d_b
                ent["devices"].add(dev_label)

            app_list: List[Dict[str, Any]] = []
            for ap, ent in app_agg.items():
                tot_b = ent["up"] + ent["down"]
                act_tot = sum(ent["actions"].values()) or 1
                act_tags = [
                    [ak, round(av * 100.0 / act_tot, 1)]
                    for ak, av in ent["actions"].most_common(4)
                ]
                last_t = self.app_last_seen.get(ap, 0)
                lf = self.app_last_flow.get(ap)
                if lf:
                    lf_ts, lf_src, lf_dst, lf_proto, lf_sp, lf_dp = lf
                    cdev = ip_to_canon.get(lf_src, lf_src)
                    tmeta = terminals_meta.get(cdev) or {}
                    last_flow = {
                        "ts": int(lf_ts),
                        "user": str(tmeta.get("name") or cdev),
                        "mac": str(tmeta.get("mac") or ""),
                        "src": lf_src,
                        "dst": lf_dst,
                        "proto": lf_proto,
                        "sport": int(lf_sp),
                        "dport": int(lf_dp),
                    }
                else:
                    last_flow = None
                app_list.append({
                    "app": ap,
                    "category": ent["category"],
                    "up": ent["up"],
                    "down": ent["down"],
                    "total": tot_b,
                    "dur_sec": ent["dur_sec"],
                    "actions": act_tags,
                    "devices": sorted(ent["devices"])[:6],
                    "active_now": (now_i - last_t) <= 20,
                    "blocked": (ap in blocked_set) or (f"*|{ap}" in blocked_set),
                    "last_flow": last_flow,
                })
            app_list.sort(key=lambda x: (-x["total"], -x["dur_sec"]))
            windows_out[wkey] = app_list

        # Build per-terminal 24h & live active APP view
        cutoff_24h = (now_i - 86400) // 3600 * 3600
        dev_agg: Dict[str, Dict[str, Any]] = {}
        for hb, ap, ct, ac, dv, u_b, d_b, dur_s in raw_rows:
            if hb < cutoff_24h:
                continue
            if dv in self._router_v6_addrs or dv == "::1":
                continue
            cdev = ip_to_canon.get(dv, dv)
            meta = terminals_meta.get(cdev, {"ip": cdev, "name": cdev, "mac": ""})
            dent = dev_agg.get(cdev)
            if dent is None:
                dent = {
                    "ip": cdev,
                    "name": meta["name"],
                    "mac": meta["mac"],
                    "up": 0,
                    "down": 0,
                    "dur_sec": 0,
                    "apps": {},
                }
                dev_agg[cdev] = dent
            dent["up"] += u_b
            dent["down"] += d_b
            inc_d = max(dur_s, 3 if (u_b + d_b > 0 and dur_s == 0) else 0)
            dent["dur_sec"] += inc_d
            a_ent = dent["apps"].get(ap)
            if a_ent is None:
                a_ent = {"app": ap, "category": ct, "up": 0, "down": 0, "dur_sec": 0, "action": ac, "active_now": False, "rate_bps": 0}
                dent["apps"][ap] = a_ent
            a_ent["up"] += u_b
            a_ent["down"] += d_b
            a_ent["dur_sec"] += inc_d
            a_ent["action"] = ac

        for (raw_dev, ap), (seen_ts, last_act, r_bps) in list(self.dev_app_last_seen.items()):
            if now_i - seen_ts > 300:
                continue
            cdev = ip_to_canon.get(raw_dev, raw_dev)
            if cdev in dev_agg and ap in dev_agg[cdev]["apps"]:
                ae = dev_agg[cdev]["apps"][ap]
                if now_i - seen_ts <= 45:
                    ae["active_now"] = True
                    ae["action"] = last_act
                    ae["rate_bps"] = r_bps

        terminals_out: List[Dict[str, Any]] = []
        for cdev, dent in sorted(dev_agg.items(), key=lambda kv: -(kv[1]["up"] + kv[1]["down"])):
            apps_sorted = sorted(
                dent["apps"].values(),
                key=lambda a: (0 if a["active_now"] else 1, -(a["up"] + a["down"])),
            )
            for ae in apps_sorted:
                ae["blocked"] = (ae["app"] in blocked_set) or (f"{cdev}|{ae['app']}" in blocked_set)
            dtype, dicon, dvendor = classify_device(dent["name"], dent["mac"], apps_sorted)
            ov_map = self.load_device_overrides()
            ov = ov_map.get(dent["mac"].lower()) or ov_map.get(dent["ip"]) or {}
            disp_name = str(ov.get("alias") or "").strip() or dent["name"]
            if ov.get("device_type"):
                from .device_fp import DEVICE_TYPE_ICONS
                dtype = str(ov["device_type"])
                dicon = DEVICE_TYPE_ICONS.get(dtype, dicon)
            limit_mbps = float(ov.get("limit_mbps") or 0)
            wf = compute_work_fun_ratio(apps_sorted)
            terminals_out.append({
                "ip": dent["ip"],
                "name": disp_name,
                "mac": dent["mac"],
                "device_type": dtype,
                "device_icon": dicon,
                "vendor": dvendor,
                "limit_mbps": limit_mbps,
                "work_fun": wf,
                "up": dent["up"],
                "down": dent["down"],
                "total": dent["up"] + dent["down"],
                "dur_sec": dent["dur_sec"],
                "apps": apps_sorted[:20],
            })

        try:
            self.device_tracker.observe_terminals(terminals_out, self.enforcer.sec_engine)
        except Exception:
            pass
        return windows_out, terminals_out

    def build_live_recognition(self, now: float, window_sec: float = 15.0) -> Dict[str, Any]:
        """True real-time sliding window (default last 15s) for the `实时` tab."""
        cutoff = now - window_sec
        layers: Dict[str, int] = collections.Counter()
        for ts, ly, b in reversed(self._rt_ring):
            if ts < cutoff:
                break
            layers[ly] += b
        tot = sum(layers.values())
        unk = layers.get("unknown", 0)
        rec = max(0, tot - unk)
        nondom = sum(v for k, v in layers.items() if k in NON_DOMAIN_LAYERS)
        if tot == 0:
            # Fallback to cumulative if completely idle in last 15s
            tot_all = sum(self.layer_bytes.values())
            unk_all = self.layer_bytes.get("unknown", 0)
            rec_all = max(0, tot_all - unk_all)
            nd_all = sum(v for k, v in self.layer_bytes.items() if k in NON_DOMAIN_LAYERS)
            return {
                "total_bytes": 0,
                "non_domain_pct": round(nd_all * 100.0 / tot_all, 2) if tot_all else 100.0,
                "total_pct": round(rec_all * 100.0 / tot_all, 2) if tot_all else 100.0,
                "layers": {},
                "window_sec": int(window_sec),
            }
        return {
            "total_bytes": tot,
            "non_domain_pct": round(nondom * 100.0 / tot, 2),
            "total_pct": round(rec * 100.0 / tot, 2),
            "layers": dict(layers),
            "window_sec": int(window_sec),
        }

    def build_recognition_windows(self, now: float) -> Dict[str, Dict[str, Any]]:
        """Rolling-window recognition stats (live/1h/3h/24h/7d/31d) from persisted hourly_flow."""
        now_i = int(now)
        pend_rows: List[Tuple[int, str, int]] = []
        for (hb, _ap, _ct, _ac, ly, _dv), vals in self.pending_db.items():
            if ly:
                pend_rows.append((int(hb), str(ly), int(vals[0] + vals[1])))

        out: Dict[str, Dict[str, Any]] = {"live": self.build_live_recognition(now, 15.0)}
        for wkey, secs in (("1h", 3600), ("3h", 3 * 3600), ("24h", 86400), ("7d", 7 * 86400), ("31d", 31 * 86400)):
            cutoff = (now_i - secs) // 3600 * 3600
            layers: Dict[str, int] = collections.Counter()
            for r in self.db.execute(
                "SELECT layer, SUM(u+d) FROM hourly_flow WHERE h >= ? GROUP BY layer",
                (cutoff,),
            ):
                if r[0]:
                    layers[str(r[0])] += int(r[1] or 0)
            for hb, ly, b in pend_rows:
                if hb >= cutoff:
                    layers[ly] += b
            tot_b = sum(layers.values())
            unk_b = layers.get("unknown", 0)
            nondom_b = sum(v for k, v in layers.items() if k in NON_DOMAIN_LAYERS)
            out[wkey] = {
                "window": wkey,
                "window_sec": secs,
                "total_bytes": tot_b,
                "non_domain_bytes": nondom_b,
                "domain_opt_bytes": layers.get("domain_opt", 0),
                "unknown_bytes": unk_b,
                "non_domain_pct": round(nondom_b * 100.0 / tot_b, 2) if tot_b > 0 else 0.0,
                "total_pct": round((tot_b - unk_b) * 100.0 / tot_b, 2) if tot_b > 0 else 0.0,
                "layers": dict(layers),
            }
        return out

    def build_status_snapshot(self, now: float) -> Dict[str, Any]:
        tot_b = sum(self.layer_bytes.values())
        unk_b = self.layer_bytes.get("unknown", 0)
        nondom_b = sum(v for k, v in self.layer_bytes.items() if k in NON_DOMAIN_LAYERS)
        rec_b = tot_b - unk_b

        actions_sorted = [
            [
                act,
                vals[0],
                vals[1],
                round((vals[0] + vals[1]) * 100.0 / tot_b, 2) if tot_b > 0 else 0.0,
            ]
            for act, vals in sorted(self.action_bytes.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))
        ]

        by_app: Dict[str, Dict[str, List[Any]]] = {}
        ranked_apps = sorted(
            self.app_action_bytes.items(),
            key=lambda kv: -sum(v[0] + v[1] for v in kv[1].values()),
        )[:25]
        for app_name, amap in ranked_apps:
            app_tot = sum(v[0] + v[1] for v in amap.values())
            if app_tot <= 0:
                continue
            by_app[app_name] = {
                ak: [av[0], av[1], round((av[0] + av[1]) * 100.0 / app_tot, 1)]
                for ak, av in sorted(amap.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))
            }

        recent_hits = [
            {"ts": r[0], "policy": r[1], "src": r[2], "dst": r[3], "app": r[4], "action": r[5]}
            for r in self.db.execute("SELECT ts,policy_name,src_ip,dst_ip,app,action FROM policy_hits ORDER BY ts DESC LIMIT 30")
        ]

        windows_out, terminals_out = self.build_analytics_windows(now)

        unk_filtered = []
        for uk, ue in list(self._unknown_flows.items()):
            if int(now) - int(ue.get("ts") or 0) > 3600:
                self._unknown_flows.pop(uk, None)
                continue
            if ue.get("src") in self._router_v6_addrs or ue.get("dst") in self._router_v6_addrs or ue.get("dst") == "::1":
                self._unknown_flows.pop(uk, None)
                continue
            uh = str(ue.get("host") or "").strip().lower()
            if uh and self.sigdb.lookup_domain_app(uh) is not None:
                self._unknown_flows.pop(uk, None)
                continue
            unk_filtered.append(ue)
        unk_top = sorted(unk_filtered, key=lambda x: -x["bytes"])[:15]

        return {
            "version": "2.2.0",
            "t": int(now),
            "since": self.started_at,
            "zero_oaf": True,
            "config": self.cfg,
            "perf": self.effective_perf(),
            "signatures": self.sigdb.summary(),
            "auto_learn": self.learner.load_state(),
            "unknown_top": unk_top,
            "recognition_windows": self.build_recognition_windows(now),
            "recognition": {
                "total_bytes": tot_b,
                "non_domain_bytes": nondom_b,
                "domain_opt_bytes": self.layer_bytes.get("domain_opt", 0),
                "unknown_bytes": unk_b,
                "non_domain_pct": round(nondom_b * 100.0 / tot_b, 2) if tot_b > 0 else 100.0,
                "total_pct": round(rec_b * 100.0 / tot_b, 2) if tot_b > 0 else 100.0,
                "layers": dict(self.layer_bytes),
                "revote_transitions": dict(self._revote_transitions),
            },
            "actions": {
                "total_bytes": tot_b,
                "distribution": actions_sorted,
                "by_app": by_app,
                "profiles": self.behavior.top_profiles(now, limit=20),
            },
            "app_windows": windows_out,
            "terminals": terminals_out,
            "firewall": UnifiedFirewallCollector.collect(self.enforcer),
            "native_security": self.enforcer.sec_engine.status_summary(),
            "recent_policy_hits": recent_hits,
        }

    def publish_live(self, now: float) -> None:
        """Ultra-fast (~300ms) live active-app + 15s real-time recognition snapshot for MS-level UI refresh."""
        now_i = int(now)
        terminals_meta, ip_to_canon = self._term_cache[1], self._term_cache[2]
        app_devs: Dict[str, Set[str]] = collections.defaultdict(set)
        for (raw_dev, ap), (seen_ts, _act, _rb) in list(self.dev_app_last_seen.items()):
            if now_i - seen_ts <= 30:
                cdev = ip_to_canon.get(raw_dev, raw_dev)
                dname = (terminals_meta.get(cdev) or {}).get("name") or cdev
                app_devs[ap].add(dname)
        active_list: List[Dict[str, Any]] = []
        for ap, seen_ts in sorted(self.app_last_seen.items(), key=lambda kv: -kv[1]):
            if now_i - seen_ts > 20:
                continue
            lf = self.app_last_flow.get(ap)
            last_flow = None
            if lf:
                lf_ts, lf_src, lf_dst, lf_proto, lf_sp, lf_dp = lf
                cdev = ip_to_canon.get(lf_src, lf_src)
                tmeta = terminals_meta.get(cdev) or {}
                last_flow = {
                    "ts": int(lf_ts),
                    "user": str(tmeta.get("name") or cdev),
                    "mac": str(tmeta.get("mac") or ""),
                    "src": lf_src,
                    "dst": lf_dst,
                    "proto": lf_proto,
                    "sport": int(lf_sp),
                    "dport": int(lf_dp),
                }
            active_list.append({
                "app": ap,
                "active_now": True,
                "devices": sorted(app_devs.get(ap) or [])[:6],
                "last_flow": last_flow,
            })
            if len(active_list) >= 16:
                break
        doc = {
            "t": now_i,
            "active_apps": active_list,
            "live_recog": self.build_live_recognition(now, 15.0),
        }
        out_p = os.path.join(self.runtime_dir, "live.json")
        tmp_p = out_p + ".tmp"
        try:
            with open(tmp_p, "w", encoding="utf-8") as f:
                json.dump(doc, f, ensure_ascii=False)
            os.replace(tmp_p, out_p)
        except Exception:
            pass

    def publish(self, now: float) -> Dict[str, Any]:
        self.reload_config()
        self.sigdb.reload(force=False)
        self.behavior.prune(now)
        snap = self.build_status_snapshot(now)
        # Enrich with daemon_running / pid / snapshots / cron so RPCD can serve status in ~3ms (zero Python!)
        snap["daemon_running"] = True
        snap["daemon_pid"] = str(os.getpid())
        snap["snapshots"] = self.sigdb.list_snapshots()
        try:
            cron_p = "/etc/crontabs/root"
            snap["cron"] = [
                ln.strip() for ln in open(cron_p, "r", encoding="utf-8", errors="ignore")
                if "flowwall" in ln and not ln.strip().startswith("#")
            ] if os.path.exists(cron_p) else []
        except Exception:
            snap["cron"] = []
        out_p = os.path.join(self.runtime_dir, "status.json")
        tmp_p = out_p + ".tmp"
        with open(tmp_p, "w", encoding="utf-8") as f:
            json.dump(snap, f, ensure_ascii=False)
        os.replace(tmp_p, out_p)
        rpc_p = os.path.join(self.runtime_dir, "status_rpc.json")
        rpc_tmp = rpc_p + ".tmp"
        try:
            with open(rpc_tmp, "w", encoding="utf-8") as f:
                json.dump(snap, f, ensure_ascii=False)
            os.replace(rpc_tmp, rpc_p)
        except Exception:
            pass
        # Publish full 2,670+ app catalog once per sigdb reload so Tab 3 can search ALL apps in 3ms!
        cat_p = os.path.join(self.runtime_dir, "app_catalog.json")
        sig_ver = getattr(self.sigdb.engine, "compiled_at", 0)
        if not os.path.exists(cat_p) or getattr(self, "_catalog_ver", None) != sig_ver:
            try:
                eng = self.sigdb.engine
                seen_n = {}
                for aid, info in eng.apps.items():
                    nm = str(info.get("name") or "").strip()
                    if not nm or nm == "未识别":
                        continue
                    ct = str(eng.categories.get(info.get("category"), info.get("category")) or "其他")
                    if nm in self.sigdb.aliases:
                        nm, ct = self.sigdb.aliases[nm]
                    pr = int(info.get("priority") or 0)
                    if nm not in seen_n or pr > seen_n[nm][0]:
                        seen_n[nm] = (pr, ct)
                rows = [[nm, v[1]] for nm, v in sorted(seen_n.items(), key=lambda kv: (-kv[1][0], kv[0]))]
                cat_tmp = cat_p + ".tmp"
                with open(cat_tmp, "w", encoding="utf-8") as f:
                    json.dump({"apps": rows}, f, ensure_ascii=False, separators=(",", ":"))
                os.replace(cat_tmp, cat_p)
                self._catalog_ver = sig_ver
            except Exception:
                pass
        # Export FlowWall-native dedicated public IP candidates so AutoLearner works on EVERY
        # clean OpenWrt router without requiring ntopng, OpenClash, AdGuardHome, or dnsq.log!
        cand_p = os.path.join(self.runtime_dir, "native_learn_candidates.json")
        try:
            cands = []
            for ip_s, (anm, acat, ts_seen) in list(self._dedicated_ip.items())[:500]:
                if ip_s not in self._shared_ips and now - ts_seen <= 3600.0 and anm not in AGGREGATE_CDN_APPS:
                    cands.append([ip_s, anm, acat])
            cand_tmp = cand_p + ".tmp"
            with open(cand_tmp, "w", encoding="utf-8") as f:
                json.dump({"t": int(now), "dedicated_ips": cands}, f, ensure_ascii=False, separators=(",", ":"))
            os.replace(cand_tmp, cand_p)
        except Exception:
            pass
        return snap

    def run_forever(self) -> None:
        def _stop(_sig: int, _frm: Any) -> None:
            self._running = False

        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)

        perf_init = self.effective_perf()
        if perf_init.get("l7_sniff", True) and self._sniffer is None:
            try:
                self._sniffer = L7Sniffer(
                    iface=self._detect_lan_iface(),
                    store=self._l7_cache,
                    ttl=float(self.cfg.get("l7_sniff_ttl_sec") or 180),
                )
                self._sniffer.start()
            except Exception:
                self._sniffer = None

        self.enforcer.apply_base_table()
        warmup_ticks = 2
        last_sample = time.time()
        last_pub = 0.0
        last_flush = time.time()
        # Trigger first auto-learn pass ~45s after startup (once real traffic is observed)
        # instead of forcing new users to wait 10 minutes staring at 0!
        _learn_iv = max(600.0, float(self.cfg.get("auto_learn_interval_min", 10)) * 60.0)
        last_learn = time.time() - _learn_iv + 45.0

        while self._running:
            now = time.time()
            dt = max(0.05, now - last_sample)
            last_sample = now

            if self.cfg.get("auto_learn_enabled", True) and now - last_learn >= max(600, float(self.cfg.get("auto_learn_interval_min", 10)) * 60):
                try:
                    self.learner.learn_now()
                except Exception:
                    pass
                last_learn = now

            self.poll_ndpi_sidecar(now)
            self.poll_clash_sidecar(now)
            self.poll_dnsq_log(now)
            self.poll_af_host(now)
            self.maybe_learn_l7fp(now)
            try:
                self.enforcer.sec_engine.poll_system_logs(now, dry_run=self.enforcer.dry_run)
            except Exception:
                pass
            if os.path.exists("/proc/net/nf_conntrack"):
                try:
                    with open("/proc/net/nf_conntrack", "r", encoding="utf-8", errors="ignore") as f:
                        self.parse_conntrack_lines(f.readlines(), now, dt, first=(warmup_ticks > 0))
                    if warmup_ticks > 0:
                        warmup_ticks -= 1
                except Exception:
                    pass

            if now - last_flush >= float(self.cfg.get("db_flush_interval_sec", 60)):
                self.flush_db(now)
                last_flush = now

            if now - last_pub >= float(self.cfg.get("publish_interval_sec", 6)):
                self.publish(now)
                last_pub = now

            self.publish_live(now)
            time.sleep(max(0.15, float(self.effective_perf().get("poll_sec", 0.4))))

        self.flush_db(time.time())

