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
import socket
import sqlite3
import subprocess
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from . import voter
from .behavior import BehavioralEngine, FlowKey
from .ct_events import ConntrackDestroyListener
from .device_fp import DeviceAnomalyTracker, classify_device, compute_work_fun_ratio
from .enforcer import PolicyEnforcer, UnifiedFirewallCollector
from .lan_acct import LanKernelAccountant
from .learner import AutoLearner
from .sniffer import L7Sniffer
from .sigdb import SignatureDatabase
from .updater import get_installed_version

PUBLIC_DNS_IPS = frozenset({
    "223.5.5.5", "223.6.6.6", "119.29.29.29", "119.28.28.28",
    "1.12.12.12", "120.53.53.53", "1.1.1.1", "1.0.0.1",
    "8.8.8.8", "8.8.4.4", "9.9.9.9", "114.114.114.114",
})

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
    "publish_interval_sec": 3,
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
# 这些是「聚合桶」应用，命中它们说明是通用 CDN / 云基础设施兜底，需要本连接的证据才能进一步细分
AGGREGATE_CDN_APPS = {
    "字节监控", "字节基础服务", "字节跳动", "字节视频", "火山引擎",
    "华为云服务", "HuaweiCloud", "华为云",
    "阿里服务", "阿里云",
    "腾讯服务", "腾讯云",
    "Google", "Google服务",
    "Cloudflare",
    "Microsoft",
    "Chinaunicom", "网宿CDN", "Akamai",
}


FAKE_IP_PREFIXES = ("198.18.", "198.19.")
CLASH_TTL = 4.0


def _flow_host(value: Any) -> str:
    h = str(value or "").strip().lower().rstrip(".")
    if not 3 <= len(h) <= 253 or "." not in h or not re.fullmatch(r"[a-z0-9_.-]+", h):
        return ""
    return "" if h.replace(".", "").isdigit() or ".." in h or h.startswith(".") else h


def _clash_index(conns: list) -> Dict[FlowKey, Tuple[str, str]]:
    out: Dict[FlowKey, Tuple[str, str]] = {}

    def add(dst: str, hit: Tuple[str, str]) -> None:
        key = (sip, dst, sp, dp, net)
        # A conflicting key stays blocked for this snapshot, regardless of order.
        out[key] = hit if out.get(key, hit) == hit else ("", "")

    for c in conns:
        md = c.get("metadata") if isinstance(c, dict) else None
        if not isinstance(md, dict):
            continue
        net = str(md.get("network") or "").lower()
        if net not in ("tcp", "udp"):
            continue
        try:
            sp, dp = int(str(md.get("sourcePort"))), int(str(md.get("destinationPort")))
            if not (1 <= sp <= 65535 and 1 <= dp <= 65535):
                continue
            sip = str(ipaddress.ip_address(str(md.get("sourceIP"))))
            dst = str(ipaddress.ip_address(str(md["destinationIP"]))) if md.get("destinationIP") else ""
        except ValueError:
            continue
        host, sniff = _flow_host(md.get("host")), _flow_host(md.get("sniffHost"))
        chains = c.get("chains")
        # Only DIRECT's final endpoint is the destination; a proxy's address is never evidence.
        direct = isinstance(chains, list) and chains and str(chains[0]).upper() == "DIRECT"
        remote = ""
        if direct and md.get("remoteDestination"):
            try:
                remote = str(ipaddress.ip_address(str(md["remoteDestination"])))
            except ValueError:
                pass
        if not dst:
            dst = remote
        real = (remote or dst) if direct else ""
        if real.startswith(FAKE_IP_PREFIXES) or (dst and not dst.startswith(FAKE_IP_PREFIXES) and dst != real):
            real = ""
        if host and sniff and host != sniff:
            if dst:
                add(dst, ("", ""))
            for h in (host, sniff):
                add(h, ("", ""))
            continue
        host = host or sniff
        hit = (real, host)
        if dst:
            add(dst, hit)
        # Some sidecars expose only a resolved/empty destination. A Fake-IP lookup
        # must independently confirm the hostname before consulting this alias.
        if host and not dst.startswith(FAKE_IP_PREFIXES):
            add(host, hit)
    return out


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
            CREATE TABLE IF NOT EXISTS hourly_unknown(
                h INTEGER NOT NULL,
                dst TEXT NOT NULL,
                dport INTEGER NOT NULL,
                proto TEXT NOT NULL,
                host TEXT NOT NULL DEFAULT '',
                src TEXT NOT NULL DEFAULT '',
                bytes INTEGER NOT NULL DEFAULT 0,
                last_ts INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(h, dst, dport, proto)
            );
            CREATE TABLE IF NOT EXISTS hourly_proxy_ledger(
                h INTEGER PRIMARY KEY,
                outer_u INTEGER NOT NULL DEFAULT 0,
                outer_d INTEGER NOT NULL DEFAULT 0,
                inner_u INTEGER NOT NULL DEFAULT 0,
                inner_d INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS hourly_lan_acct(
                h INTEGER PRIMARY KEY,
                up INTEGER NOT NULL DEFAULT 0,
                down INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(hourly_flow)")}
        if "dur_sec" not in cols:
            with self.db:
                self.db.execute("ALTER TABLE hourly_flow ADD COLUMN dur_sec INTEGER DEFAULT 0")

        self.started_at = int(time.time())
        self._pkg_version: str = get_installed_version()
        self.layer_bytes: Dict[str, int] = collections.Counter()
        self._rt_ring: Deque[Tuple[float, str, int]] = collections.deque(maxlen=4000)
        self._wan_mtime = None
        self._wan_windows = {}
        self._wan_live = collections.deque(maxlen=160)
        self.action_bytes: Dict[str, List[int]] = collections.defaultdict(lambda: [0, 0])
        self.app_action_bytes: Dict[str, Dict[str, List[int]]] = collections.defaultdict(
            lambda: collections.defaultdict(lambda: [0, 0])
        )
        self.pending_db: Dict[Tuple[int, str, str, str, str, str], List[int]] = collections.defaultdict(
            lambda: [0, 0, 0]
        )
        # Persisted per-hour unidentified target breakdown: (h, dst, dport, proto) -> [bytes, host, src, last_ts]
        self.pending_unk: Dict[Tuple[int, str, int, str], List[Any]] = {}
        # Dual-ledger proxy accounting per hour: h -> [outer_u, outer_d, inner_u, inner_d]
        self.pending_proxy: Dict[int, List[int]] = collections.defaultdict(lambda: [0, 0, 0, 0])
        # Kernel nftables pure-outbound LAN accounting per hour: h -> [up, down]
        self.pending_lan: Dict[int, List[int]] = collections.defaultdict(lambda: [0, 0])
        self._ct_destroy: ConntrackDestroyListener = ConntrackDestroyListener()
        self._lan_acct: Optional[LanKernelAccountant] = None
        self._lan_acct_ts: float = 0.0
        self.app_last_seen: Dict[str, int] = {}
        self.app_last_flow: Dict[str, Tuple[int, str, str, str, int, int]] = {}  # app -> (ts, src, dst, proto, sport, dport)
        # Most recent sample per source and application. Bound memory even with many IPv6 addresses.
        self.dev_app_last_seen = collections.OrderedDict()
        self._term_cache: Tuple[float, Dict[str, Dict[str, str]], Dict[str, str]] = (0.0, {}, {})
        self._router_v6_addrs: Set[str] = self._detect_router_v6_addrs()
        self._wan_ip_v4: str = self._detect_wan_ipv4(self._detected_wan)
        self._wan_ip_ts: float = time.time()
        self._prev_ct: Dict[FlowKey, Tuple[int, int, int, int, float]] = {}
        self._ntop_ifid: Optional[int] = None
        self._ntop_cache: Dict[FlowKey, Tuple[str, str]] = {}
        self._ntop_ts = 0.0
        self._clash_cache: Dict[FlowKey, Tuple[str, str]] = {}
        self._clash_proxy_ips: Set[str] = set()
        self._clash_proxy_ips_seen: Dict[str, float] = {}
        self._clash_proxy_endpoints: Dict[Tuple[str, int, str], float] = {}
        self._clash_proxies_ts: float = 0.0
        self._clash_proxies_busy: bool = False
        self._clash_proxy_lan_flows: Set[Tuple[str, int, int, str]] = set()
        self._clash_direct_lan_flows: Set[Tuple[str, int, int, str]] = set()
        self._clash_direct_ips: Set[str] = set()
        self._clash_direct_ips_seen: Dict[str, float] = {}
        self._clash_flow_bytes: Dict[Tuple[str, int, int, str], Tuple[int, int]] = {}
        self._prev_clash_self_bytes: Dict[str, Tuple[int, int, float]] = {}
        self._pending_clash_self: List[Tuple[int, int, str, int, str]] = []
        self._prev_clash_bytes: Dict[Tuple[str, int, int, str], Tuple[int, int, float]] = {}
        self._last_in_lan_ts: float = 0.0
        self._clash_ts = 0.0
        self._clash_secret: Optional[str] = None
        self._dns_ip_cache: Dict[str, Tuple[str, float]] = {}
        # Multi-candidate DNS cache: ip -> list of (host, ts) to detect shared CDN IPs
        self._dns_ip_multi: Dict[str, List[Tuple[str, float]]] = {}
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

    def _refresh_clash_proxy_endpoints(self, now: float) -> None:
        """Periodically (every 60s) extract OpenClash proxy (IP, port, proto) endpoints in a background thread."""
        if self._clash_proxies_busy or (0 <= now - self._clash_proxies_ts < 60.0):
            return
        self._clash_proxies_ts = now
        self._clash_proxies_busy = True

        def _worker() -> None:
            try:
                self._scan_clash_proxy_endpoints(time.time())
            finally:
                self._clash_proxies_busy = False

        threading.Thread(target=_worker, name="fw-clash-nodes", daemon=True).start()

    def _scan_clash_proxy_endpoints(self, now: float) -> None:
        found: Set[Tuple[str, int, str]] = set()
        # Scan active OpenClash YAML files for explicit server IPv4 + port pairs (in-memory only)
        yaml_paths = ["/etc/openclash/config.yaml", "/tmp/etc/openclash/config.yaml"]
        try:
            for root_d in ("/etc/openclash/config", "/etc/openclash/custom"):
                if os.path.isdir(root_d):
                    for dp, _dn, fns in os.walk(root_d):
                        for fn in fns:
                            if fn.endswith((".yaml", ".yml")):
                                yaml_paths.append(os.path.join(dp, fn))
        except Exception:
            pass
        ip_re = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
        host_ports: Dict[str, Set[Tuple[int, bool]]] = collections.defaultdict(set)
        seen_paths: Set[str] = set()
        for yp in yaml_paths[:16]:
            if yp in seen_paths or not os.path.isfile(yp):
                continue
            seen_paths.add(yp)
            try:
                txt = open(yp, encoding="utf-8", errors="ignore").read(2_000_000)
                cur_srv = ""
                cur_port = 0
                cur_udp = False
                for line in txt.splitlines():
                    ls = line.strip()
                    if ls.startswith("- "):
                        if cur_srv and cur_port > 0:
                            if ip_re.match(cur_srv):
                                found.add((cur_srv, cur_port, "tcp"))
                                if cur_udp:
                                    found.add((cur_srv, cur_port, "udp"))
                            else:
                                host_ports[cur_srv].add((cur_port, cur_udp))
                        cur_srv, cur_port, cur_udp = "", 0, False
                        ls = ls[2:].strip()
                    if ls.startswith("server:"):
                        val = ls.split(":", 1)[1].strip().strip("'\"")
                        if val and "." in val and not val.startswith(("127.", "10.", "192.168.", "198.18.")):
                            cur_srv = val
                    elif ls.startswith("port:"):
                        try:
                            cur_port = int(ls.split(":", 1)[1].strip().strip("'\""))
                        except ValueError:
                            cur_port = 0
                    elif ls.startswith("udp:"):
                        cur_udp = "true" in ls.lower()
                    elif ls.startswith("type:") and any(t in ls.lower() for t in ("hysteria", "tuic", "wireguard")):
                        cur_udp = True
                if cur_srv and cur_port > 0:
                    if ip_re.match(cur_srv):
                        found.add((cur_srv, cur_port, "tcp"))
                        if cur_udp:
                            found.add((cur_srv, cur_port, "udp"))
                    else:
                        host_ports[cur_srv].add((cur_port, cur_udp))
            except Exception:
                pass
        # Resolve domain-based proxy node hostnames (e.g. airport DDNS/IEPL domains) to real IPv4s
        if host_ports:
            # First reuse already-observed DNS cache for zero latency
            rev_dns: Dict[str, Set[str]] = collections.defaultdict(set)
            for ip_k, (h_k, _ts) in list(self._dns_ip_cache.items()):
                if h_k and not ip_k.startswith(FAKE_IP_PREFIXES):
                    rev_dns[h_k.lower()].add(ip_k)
            for h_srv, pset in list(host_ports.items())[:64]:
                ips = set(rev_dns.get(h_srv.lower(), ()))
                if not ips:
                    try:
                        for info in socket.getaddrinfo(h_srv, None, socket.AF_INET):
                            rip = str(info[4][0])
                            if rip and not rip.startswith(("127.", "10.", "192.168.", "198.18.")):
                                ips.add(rip)
                    except OSError:
                        pass
                for rip in ips:
                    for cp, cudp in pset:
                        found.add((rip, cp, "tcp"))
                        if cudp:
                            found.add((rip, cp, "udp"))
        # Also inspect live sockets owned by the clash/mihomo process so dynamically DNS-resolved
        # airport relay nodes (e.g. proxy-providers / DoH round-robin) are 100% captured!
        wan_v4 = self._wan_ip_v4
        if wan_v4:
            try:
                ns = subprocess.check_output(
                    ["netstat", "-tunap"], stderr=subprocess.DEVNULL, timeout=1.5, text=True
                )
                for line in ns.splitlines():
                    low = line.lower()
                    if "/clash" not in low and "/mihomo" not in low:
                        continue
                    parts = line.split()
                    if len(parts) < 6:
                        continue
                    pr = "tcp" if parts[0].startswith("tcp") else ("udp" if parts[0].startswith("udp") else "")
                    if not pr:
                        continue
                    laddr, raddr = parts[3], parts[4]
                    if not laddr.startswith(wan_v4 + ":") or ":" not in raddr:
                        continue
                    rip, rport_s = raddr.rsplit(":", 1)
                    if (
                        not ip_re.match(rip)
                        or rip.startswith(("127.", "10.", "192.168.", "198.18."))
                        or rip in PUBLIC_DNS_IPS
                        or rip in self._clash_direct_ips
                    ):
                        continue
                    try:
                        rp = int(rport_s)
                    except ValueError:
                        continue
                    if rp > 0:
                        found.add((rip, rp, pr))
            except Exception:
                pass
        for ep in found:
            self._clash_proxy_endpoints[ep] = now
            self._clash_proxy_ips_seen[ep[0]] = now
        _ecut = now - 1800.0
        self._clash_proxy_endpoints = {ep: ts for ep, ts in self._clash_proxy_endpoints.items() if ts >= _ecut}

    def poll_clash_sidecar(self, now: float) -> Dict[FlowKey, Tuple[str, str]]:
        """Cache one bounded-age OpenClash connections snapshot."""
        self._refresh_clash_proxy_endpoints(now)
        if 0 <= now - self._clash_ts < CLASH_TTL:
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
            raw = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=2.0)
            conns = json.loads(raw).get("connections")
            if isinstance(conns, list):
                self._clash_cache = _clash_index(conns)
                p_ips: Set[str] = set()
                d_ips: Set[str] = set()
                c_bytes: Dict[Tuple[str, int, int, str], Tuple[int, int]] = {}
                p_lan: Set[Tuple[str, int, int, str]] = set()
                d_lan: Set[Tuple[str, int, int, str]] = set()
                for c in conns:
                    if not isinstance(c, dict):
                        continue
                    md = c.get("metadata") or {}
                    sip = str(md.get("sourceIP") or "").strip()
                    dip = str(md.get("destinationIP") or "").strip()
                    rd = str(md.get("remoteDestination") or "").strip()
                    net = str(md.get("network") or "").lower()
                    chains = c.get("chains")
                    is_direct = isinstance(chains, list) and chains and str(chains[0]).upper() == "DIRECT"
                    up_b = int(c.get("upload") or 0)
                    dn_b = int(c.get("download") or 0)
                    if is_direct:
                        if rd and "." in rd and not rd.startswith(FAKE_IP_PREFIXES):
                            d_ips.add(rd)
                        if dip and "." in dip and not dip.startswith(FAKE_IP_PREFIXES):
                            d_ips.add(dip)
                    else:
                        if rd and "." in rd and not rd.startswith(FAKE_IP_PREFIXES):
                            p_ips.add(rd)
                    if sip:
                        try:
                            sp_i = int(str(md.get("sourcePort") or 0))
                            dp_i = int(str(md.get("destinationPort") or 0))
                            if sp_i > 0 and dp_i > 0 and net in ("tcp", "udp"):
                                ck_lan = (sip, sp_i, dp_i, net)
                                if is_direct:
                                    d_lan.add(ck_lan)
                                else:
                                    p_lan.add(ck_lan)
                                    c_bytes[ck_lan] = (up_b, dn_b)
                        except (ValueError, TypeError):
                            pass
                    else:
                        # Skip Mihomo/OpenClash chained-proxy (dialer-proxy) outer tunnels (type=="Inner")
                        # whose payload is already counted on the LAN client flow — zero double-counting!
                        ctype = str(md.get("type") or "").lower()
                        if ctype == "inner":
                            continue
                        # Router-internal OpenClash connection (no LAN sourceIP): count delta once under "OpenClash"
                        cid = str(c.get("id") or "")
                        if cid and (up_b + dn_b) > 0:
                            prev_s = self._prev_clash_self_bytes.get(cid)
                            self._prev_clash_self_bytes[cid] = (up_b, dn_b, now)
                            if prev_s is not None and up_b >= prev_s[0] and dn_b >= prev_s[1]:
                                sdu, sdd = up_b - prev_s[0], dn_b - prev_s[1]
                                if sdu + sdd > 0:
                                    try:
                                        dp_i = int(str(md.get("destinationPort") or 443))
                                    except (ValueError, TypeError):
                                        dp_i = 443
                                    self._pending_clash_self.append((sdu, sdd, rd or dip or "proxy", dp_i, net or "tcp"))
                for ip in p_ips:
                    self._clash_proxy_ips_seen[ip] = now
                for ip in d_ips:
                    self._clash_direct_ips_seen[ip] = now
                _pcut = now - 1800.0
                self._clash_proxy_ips_seen = {ip: ts for ip, ts in self._clash_proxy_ips_seen.items() if ts >= _pcut}
                self._clash_direct_ips_seen = {ip: ts for ip, ts in self._clash_direct_ips_seen.items() if ts >= _pcut}
                self._clash_proxy_ips = set(self._clash_proxy_ips_seen.keys())
                self._clash_direct_ips = set(self._clash_direct_ips_seen.keys())
                self._clash_proxy_lan_flows = p_lan
                self._clash_direct_lan_flows = d_lan
                if len(self._prev_clash_self_bytes) > 512:
                    _scut = now - 120.0
                    self._prev_clash_self_bytes = {k: v for k, v in self._prev_clash_self_bytes.items() if v[2] >= _scut}
                self._clash_flow_bytes = c_bytes
            else:
                self._clash_cache = {}
        except (OSError, subprocess.SubprocessError, ValueError, AttributeError, TypeError):
            self._clash_cache = {}
        return self._clash_cache

    def _clash_connection(self, key: FlowKey, now: float, known_host: str, strict: bool) -> Tuple[str, str]:
        if not self._clash_cache or not 0 <= now - self._clash_ts < CLASH_TTL:
            return "", ""
        hit = self._clash_cache.get(key)
        src, dst, sp, dp, net = key
        if hit is None and dst.startswith(FAKE_IP_PREFIXES) and not strict:
            host = known_host
            if not host:
                h, t = self._dns_ip_cache.get(dst, ("", 0))
                if 0 <= now - t <= 60 and not any(
                    x != h and 0 <= now - ts <= 300 for x, ts in self._dns_ip_multi.get(dst, ())
                ):
                    host = _flow_host(h)
            if host:
                hit = self._clash_cache.get((src, host, sp, dp, net))
        if not hit or (known_host and hit[1] and known_host != hit[1]):
            return "", ""
        return hit[0], "" if strict else hit[1]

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
                _ml = self._dns_ip_multi.get(ip)
                if _ml is None:
                    self._dns_ip_multi[ip] = [(host, now)]
                else:
                    _ml = [(h, t) for h, t in _ml if now - t <= 300.0 and h != host]
                    _ml.append((host, now))
                    self._dns_ip_multi[ip] = _ml[-6:]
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
            self._af_host_cache = {}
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

    @staticmethod
    def _detect_wan_ipv4(wan_if: str) -> str:
        if not wan_if:
            return ""
        try:
            out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "dev", wan_if], text=True, stderr=subprocess.DEVNULL, timeout=2)
            m = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)(?:/|\s+)", out)
            if m:
                return m.group(1)
        except Exception:
            pass
        return ""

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
        if now - self._wan_ip_ts > 60.0:
            self._wan_ip_v4 = self._detect_wan_ipv4(self._detected_wan)
            self._wan_ip_ts = now
        wan_ip = self._wan_ip_v4
        strict_no_dom = bool(self.cfg.get("strict_no_domain", False))
        ndpi_map = self._ntop_cache
        pol_state = self.enforcer.load_state()
        tick_dev_apps: set[Tuple[str, str]] = set()
        tick_sec = max(0.05, min(15.0, float(dt)))
        processed = 0
        clash_active = bool(self._clash_proxy_ips or self._clash_direct_ips or self._clash_cache)

        for line in lines:
            m = CONNTRACK_RE.search(line)
            if not m:
                continue
            src, dst, sp_s, dp_s, up_s, ub_s, dpkt_s, db_s = m.groups()
            flow_dir = "out"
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
                if src.startswith(("224.", "239.", "255.", "127.")) or dst.startswith(("224.", "239.", "255.", "127.")):
                    continue
                # Never treat LAN -> router-own-LAN-IP (DNS 53 / LuCI 80 / OpenClash 9090) as internet traffic
                if router_ip and dst == router_ip:
                    continue
                src_lan = self._is_lan_v4(src, lan_pref) and (not router_ip or src != router_ip)
                dst_lan = self._is_lan_v4(dst, lan_pref) and (not router_ip or dst != router_ip)
                if src_lan and not dst_lan:
                    flow_dir = "out"
                elif dst_lan and not src_lan:
                    # External / VPN inbound connection to a LAN device (e.g. VPN RDP -> PC:3389, WAN -> NAS)
                    flow_dir = "in_lan"
                elif wan_ip and dst == wan_ip and not src_lan and (not router_ip or src != router_ip):
                    # External inbound tunnel terminating on router WAN IP (e.g. WireGuard / UDP VPN)
                    flow_dir = "wan_vpn"
                elif wan_ip and src == wan_ip and not dst_lan and (not router_ip or dst != router_ip):
                    # Joint (IP + port + proto + src==wan_ip) match for OpenClash proxy outer tunnels
                    _parts_p = line.split()
                    _proto_p = _parts_p[2].lower() if len(_parts_p) > 2 else "tcp"
                    _dp_p = int(dp_s)
                    if _dp_p in (53, 853) or (dst in PUBLIC_DNS_IPS and _dp_p == 443):
                        flow_dir = "router_out"
                    elif (dst, _dp_p, _proto_p) in self._clash_proxy_endpoints or (
                        dst in self._clash_proxy_ips and dst not in self._clash_direct_ips
                        and _dp_p not in (22, 53, 80, 123, 853, 51820)
                    ):
                        flow_dir = "clash_outer"
                    elif dst in self._clash_direct_ips:
                        # DIRECT relay on router side: never enters outer ledger or app totals!
                        continue
                    elif clash_active and _dp_p not in (22, 53, 123, 853, 51820):
                        continue
                    else:
                        flow_dir = "router_out"
                else:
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
                reused_5t = False
            elif prev is not None and (ubytes < prev[0] or dbytes < prev[1]):
                # Genuine 5-tuple reuse with lower counters (new connection)
                du, dd, dpu, dpd = ubytes, dbytes, upkts, dpkts
                reused_5t = True
            else:
                du, dd, dpu, dpd = ubytes, dbytes, upkts, dpkts
                reused_5t = True

            if flow_dir == "out" and dst.startswith(FAKE_IP_PREFIXES) and self._clash_flow_bytes:
                # Cumulative watermark reconciliation: booked = max(conntrack_total, clash_total)
                # Prevents 1s-conntrack vs 3s-Clash cadence mismatch from ever double-counting a single byte!
                ck = (src, sport, dport, proto)
                cb = self._clash_flow_bytes.get(ck)
                if cb is not None:
                    prev_bk = None if reused_5t else self._prev_clash_bytes.get(ck)
                    wm_u = max(ubytes, cb[0])
                    wm_d = max(dbytes, cb[1])
                    if prev_bk is None:
                        # First time reconciling this flow: only credit the current tick's conntrack delta
                        # and set watermark to max(ubytes, cb) so prior bytes are never retroactively double-booked!
                        self._prev_clash_bytes[ck] = (wm_u, wm_d, now)
                    else:
                        bk_u, bk_d = prev_bk[0], prev_bk[1]
                        du = max(0, wm_u - bk_u)
                        dd = max(0, wm_d - bk_d)
                        self._prev_clash_bytes[ck] = (max(bk_u, wm_u), max(bk_d, wm_d), now)

            if du + dd <= 0:
                continue

            if flow_dir == "clash_outer":
                # Guard: never credit a pre-existing multi-MB proxy tunnel on first sighting (prev is None)
                # when _clash_proxy_endpoints finishes loading asynchronously after warmup_ticks!
                if prev is None and (du + dd) >= 262144:
                    continue
                # Dual-ledger outer proxy accounting (separated up/down, NEVER added directly to hourly_flow!)
                hb_o = int(now) // 3600 * 3600
                pl_o = self.pending_proxy[hb_o]
                pl_o[0] += du
                pl_o[1] += dd
                continue

            if flow_dir == "out":
                # Dual-ledger inner proxy accounting: includes BOTH recognized AND unidentified proxy flows,
                # strictly excludes DIRECT flows!
                ck_in = (src, sport, dport, proto)
                is_lan_proxy = (
                    ck_in in self._clash_proxy_lan_flows
                    or (
                        dst.startswith(FAKE_IP_PREFIXES)
                        and ck_in not in self._clash_direct_lan_flows
                        and bool(self._clash_proxy_lan_flows or self._clash_proxy_ips)
                    )
                )
                if is_lan_proxy:
                    hb_i = int(now) // 3600 * 3600
                    pl_i = self.pending_proxy[hb_i]
                    pl_i[2] += du
                    pl_i[3] += dd

            if flow_dir == "in_lan":
                self._last_in_lan_ts = now
            elif flow_dir == "wan_vpn" and (now - self._last_in_lan_ts) <= 3.0:
                # Inner decrypted LAN flow (e.g. RDP) is already active & counted; skip outer VPN wrapper to prevent 2x!
                continue

            if flow_dir in ("in_lan", "wan_vpn"):
                # Perspective swap: from the local device/router side, reply bytes are upload and orig bytes are download
                du, dd = dd, du
                dpu, dpd = dpd, dpu
                dev_src = dst if flow_dir == "in_lan" else (router_ip or wan_ip)
                peer_dst = src
                src, dst = dev_src, peer_dst
            elif flow_dir == "router_out":
                src = router_ip or wan_ip

            processed += 1
            st, feats = self.behavior.update_flow(key, now, dt, du, dd, dpu, dpd)
            nhost, nl7 = ndpi_map.get(key, ("", ""))
            real_dst = dst
            meta_obj = (self._l7_cache.get(key) or (None, 0))[0]
            # 同一五元组的 SNI、内核 Host、OpenClash 才是连接证据。
            # ntopng 的 server.name 可能来自反查，不用于解包 Fake-IP 或汽水纠偏。
            conn_host = ""
            if not strict_no_dom:
                if meta_obj is not None:
                    conn_host = _flow_host(getattr(meta_obj, "sni_hint", ""))
                if not conn_host and self._af_host_cache:
                    conn_host = _flow_host(self._af_host_cache.get((src, dst, sp_s, dp_s, proto)))
            if self._clash_cache and (dst.startswith(FAKE_IP_PREFIXES) or not conn_host):
                c_dst, c_host = self._clash_connection(key, now, conn_host, strict_no_dom)
                if c_dst and dst.startswith(FAKE_IP_PREFIXES):
                    real_dst = c_dst
                conn_host = conn_host or c_host
                if not conn_host and not strict_no_dom and real_dst != dst and self._af_host_cache:
                    conn_host = _flow_host(self._af_host_cache.get((src, real_dst, sp_s, dp_s, proto)))
            nhost = conn_host or nhost
            # 4) DNS 缓存兜底：仅当该 IP 近期无多应用共享冲突（或 TTL<=300s 唯一归属）时才采信，
            #    避免共享 CDN IP 上 B 应用覆盖 A 应用的 DNS 缓存导致误判！
            if not nhost and real_dst in self._dns_ip_cache:
                _cands_dns = [(h, t) for h, t in (self._dns_ip_multi.get(real_dst) or []) if now - t <= 300.0]
                if len(_cands_dns) > 1:
                    # Multiple distinct domains recently resolved to this IP (shared CDN!):
                    # pick candidate only if all share the same 2-label root or match this device's recent app
                    _roots = {".".join(h.split(".")[-2:]) for h, _ in _cands_dns}
                    if len(_roots) == 1:
                        nhost = _cands_dns[-1][0]
                    else:
                        _rec_dev = self._dev_app_recent.get(src) or {}
                        _best_h, _best_dt = "", 0.0
                        for _dh, _dt in _cands_dns:
                            _da = self.sigdb.lookup_domain_app(_dh)
                            if _da and _rec_dev.get(_da[0], 0.0) > _best_dt:
                                _best_h, _best_dt = _dh, _rec_dev[_da[0]]
                        if _best_h and now - _best_dt <= 300.0:
                            nhost = _best_h
                else:
                    cached_h, cached_t = self._dns_ip_cache[real_dst]
                    if now - cached_t < 300.0:
                        nhost = cached_h
            low_host = (nhost or "").lower().rstrip(".")
            qishui_host = low_host == "qishui.com" or low_host.endswith(".qishui.com")
            # A DNS/reverse-name hint alone must not vote for a music stream on a shared IP.
            if qishui_host and not conn_host:
                nhost = ""
            is_generic_cdn = bool(low_host) and any(
                low_host == sfx or low_host.endswith("." + sfx) or ("." + sfx + ".") in low_host
                for sfx in GENERIC_CDN_SUFFIXES
            )
            shared_host = is_generic_cdn or qishui_host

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
            if _is_pub_real and shared_host and real_dst in self._dedicated_ip:
                self._shared_ips.add(real_dst)
                self._dedicated_ip.pop(real_dst, None)
            if _is_pub_real and not shared_host and layer in ("domain_opt", "unknown") and real_dst not in self._shared_ips:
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
            if not strict_no_dom and nhost and not qishui_host and (layer == "domain_opt" or app in AGGREGATE_CDN_APPS):
                try:
                    _cands = self.sigdb.lookup_domain_all(nhost)
                except Exception:
                    _cands = []
                if len(_cands) > 1:
                    # 严格按「全匹配(999) > 通配符(998) > 最长后缀(depth最大) > 优先级」分层筛选
                    _max_d = max(c[3] for c in _cands)
                    _pool = [c for c in _cands if c[3] == _max_d]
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

            # 汽水只纠正本连接上的弱命中。保留已识别的具体应用、端口、载荷和 UA。
            if (not strict_no_dom and qishui_host and conn_host
                and (app == "未识别" or app in AGGREGATE_CDN_APPS)
                and layer in ("tls_ja3", "tls_ja4", "tls_cert", "tls_alpn", "domain_opt",
                              "ip_cidr", "l7_proto", "peer_cdn_cluster", "unknown")):
                _qm = self.sigdb.lookup_domain_app(conn_host)
                if _qm and _qm[0] == "汽水音乐":
                    app, cat, layer = _qm[0], _qm[1], "domain_opt"

            # 具体域名防误判细化：
            # 1) 绝不覆盖高置信非域名层（port / payload_ac / payload_regex / http_ua），避免把
            #    华为智慧生活(tcp/5683)、Cloudflare Tunnel(tcp/7844) 等专属端口倒退回 domain_opt！
            # 2) 仅当当前命中大桶应用（AGGREGATE_CDN_APPS）或 ip_cidr/tls_ja3/l7_proto 与具体域名
            #    明确冲突（指向不同的非大桶具体应用）时，才以域名纠偏；同应用一律保留非域名层！
            if not strict_no_dom and nhost and not qishui_host and layer in ("ip_cidr", "tls_ja3", "l7_proto"):
                try:
                    _fc = self.sigdb.lookup_domain_all(nhost)
                except Exception:
                    _fc = []
                _fc = [c for c in _fc if c[0] not in AGGREGATE_CDN_APPS]
                if _fc:
                    # 严格按「全匹配(999) > 通配符(998) > 最长后缀(depth最大) > 优先级」分层筛选
                    _fmax_d = max(c[3] for c in _fc)
                    _fpool = [c for c in _fc if c[3] == _fmax_d]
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
            if app in AGGREGATE_CDN_APPS and not qishui_host and layer != "domain_opt" and not strict_no_dom:
                cand_h = nhost or ""
                if cand_h:
                    try:
                        dom_hit = self.sigdb.lookup_domain_app(cand_h)
                    except Exception:
                        dom_hit = None
                    if dom_hit and dom_hit[0] and dom_hit[0] not in AGGREGATE_CDN_APPS:
                        app, cat, layer = dom_hit[0], dom_hit[1], "domain_opt"

            # Inbound / VPN tunnel direct labeling when standard DPI didn't match a specific app
            if flow_dir == "in_lan" and app == "未识别":
                if dport == 3389:
                    app, cat, layer = "远程桌面RDP", "办公与协作", "port"
                elif dport == 22:
                    app, cat, layer = "SSH远程连接", "系统与网络", "port"
                elif real_dst.startswith(("10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.3", "100.64.")):
                    app, cat, layer = "VPN/内网穿透", "安全与代理", "port"
            elif flow_dir == "wan_vpn" and app == "未识别":
                if proto == "udp" or dport in (443, 500, 1194, 4500, 51820, 51903):
                    app, cat, layer = "VPN/隧道", "安全与代理", "port"
            elif flow_dir == "router_out" and app == "未识别":
                if dport in (53, 853) or (real_dst in PUBLIC_DNS_IPS and dport == 443):
                    app, cat, layer = "DNS服务", "系统与网络", "port"
                elif proto == "udp" or dport in (443, 8443, 7844, 51820) or dport >= 10000:
                    app, cat, layer = ("OpenClash" if self._clash_proxy_ips else "VPN/隧道"), "安全与代理", "l7_proto"

            # 共享 CDN 只用于本连接，不反哺设备记忆、指纹、IP 或 /24 关联。
            can_learn = (not shared_host and app != "未识别"
                         and app not in AGGREGATE_CDN_APPS)
            if meta_obj is not None and can_learn:
                w_vote = max(1, min(20, (du + dd) // 4096 + 1))
                jh = getattr(meta_obj, "ja3_hash", "") or ""
                j4 = getattr(meta_obj, "ja4_fp", "") or ""
                if jh and layer in ("domain_opt", "tls_ja3"):
                    self._ja3_votes[jh][app] += w_vote
                if j4 and layer in ("domain_opt", "tls_ja3"):
                    self._ja4_votes[j4][app] += w_vote
                    if _is_pub_real and real_dst and "." in real_dst and ":" not in real_dst and not real_dst.startswith(("100.64.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.3")):
                        _p = real_dst.split(".")
                        if len(_p) == 4:
                            self._ja4_ctx_votes[f"{j4}@{_p[0]}.{_p[1]}.{_p[2]}.0/24"][app] += w_vote
            if can_learn:
                _dr = self._dev_app_recent.setdefault(src, {})
                _dr[app] = now
                if len(_dr) > 40:
                    _cut = now - 3600.0
                    for _k in [_k for _k, _v in _dr.items() if _v < _cut]:
                        _dr.pop(_k, None)
            # 仅对非共享通用 CDN 的具体非大桶应用公网 IP 记录专属归属；
            # 共享字节 CDN（douyinvod / fqnovel / byteimg 等）绝不按 IP 固着，彻底根治 红果↔番茄、汽水↔抖音 串台！
            if can_learn and _is_pub_real:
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

            if app == "未识别":
                inferred = self.behavior.peers.infer_unidentified((src, real_dst, sport, dport, proto), feats, self.cfg)
                if inferred is not None and not (shared_host and inferred[2] == "peer_cdn_cluster"):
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

            peer_app = "未识别" if shared_host or app == "汽水音乐" else app
            self.behavior.peers.observe(src, real_dst, dport, peer_app, cat, nl7, now)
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
            self._remember_app_flow(now_i, src, app, action, int(feats.get("rate_bps", 0)),
                                    real_dst, proto, sport, dport)

            h_bucket = now_i // 3600 * 3600
            pdb = self.pending_db[(h_bucket, app, cat, action, layer, src)]
            pdb[0] += du
            pdb[1] += dd
            pdb[2] += dur_inc
            if app == "未识别":
                _puk = (h_bucket, real_dst, dport, proto.upper())
                _puv = self.pending_unk.get(_puk)
                _uh = nhost or (getattr(meta_obj, "sni_hint", "") if meta_obj else "") or ""
                if _puv is None:
                    self.pending_unk[_puk] = [du + dd, _uh, src, now_i]
                else:
                    _puv[0] += du + dd
                    if _uh and not _puv[1]:
                        _puv[1] = _uh
                    _puv[3] = now_i

        # Record router-internal OpenClash connections (sourceIP == "", e.g. node checks / rule sync / DoH)
        # These have NO LAN counterpart, so counting their per-connection deltas is 100% zero double-counting!
        if self._pending_clash_self:
            self_batch = self._pending_clash_self
            self._pending_clash_self = []
            oc_src = router_ip or wan_ip or "127.0.0.1"
            oc_app, oc_cat, oc_act, oc_layer = "OpenClash", "安全与代理", "代理隧道", "l7_proto"
            now_i = int(now)
            h_bucket = now_i // 3600 * 3600
            for sdu, sdd, sdst, sdp, sproto in self_batch:
                if sdu + sdd <= 0:
                    continue
                self.layer_bytes[oc_layer] += sdu + sdd
                self._rt_ring.append((now, oc_layer, sdu + sdd))
                ab = self.action_bytes[oc_act]
                ab[0] += sdu
                ab[1] += sdd
                aab = self.app_action_bytes[oc_app][oc_act]
                aab[0] += sdu
                aab[1] += sdd
                dur_inc = tick_sec if (oc_src, oc_app) not in tick_dev_apps else 0.0
                tick_dev_apps.add((oc_src, oc_app))
                self.app_last_seen[oc_app] = now_i
                self._remember_app_flow(
                    now_i, oc_src, oc_app, oc_act,
                    int((sdu + sdd) * 8 / max(0.5, tick_sec)),
                    sdst, sproto, 0, sdp,
                )
                pdb = self.pending_db[(h_bucket, oc_app, oc_cat, oc_act, oc_layer, oc_src)]
                pdb[0] += sdu
                pdb[1] += sdd
                pdb[2] += dur_inc
                processed += 1

        # Preserve recently-seen conntrack entries for 45s so Linux kernel /proc/net/nf_conntrack
        # lockless seq_file read races never cause long-lived flows to be double-counted!
        if len(self._prev_ct) > 256:
            _ct_cut = now - 45.0
            for _ck in [k for k, v in self._prev_ct.items() if v[4] < _ct_cut]:
                self._prev_ct.pop(_ck, None)
        if len(self._prev_clash_bytes) > 256:
            _cb_cut = now - 45.0
            for _ck in [k for k, v in self._prev_clash_bytes.items() if v[2] < _cb_cut]:
                self._prev_clash_bytes.pop(_ck, None)
        return processed

    def flush_db(self, now: float) -> None:
        if not self.pending_db and not self.pending_unk and not self.pending_proxy and not self.pending_lan:
            return
        rows = [(k[0], k[1], k[2], k[3], k[4], k[5], int(v[0]), int(v[1]), int(round(v[2]))) for k, v in self.pending_db.items()]
        urows = [(k[0], k[1], k[2], k[3], str(v[1] or ""), str(v[2] or ""), int(v[0]), int(vals[3])) for k, vals in self.pending_unk.items() for v in (vals,)]
        prows = [(int(h), int(v[0]), int(v[1]), int(v[2]), int(v[3])) for h, v in self.pending_proxy.items() if sum(v) > 0]
        lrows = [(int(h), int(v[0]), int(v[1])) for h, v in self.pending_lan.items() if (v[0] + v[1]) > 0]
        with self.db:
            if rows:
                self.db.executemany(
                    """
                    INSERT INTO hourly_flow(h,app,cat,action,layer,dev,u,d,dur_sec) VALUES(?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(h,app,cat,action,layer,dev)
                    DO UPDATE SET u=u+excluded.u, d=d+excluded.d, dur_sec=dur_sec+excluded.dur_sec
                    """,
                    rows,
                )
            if urows:
                self.db.executemany(
                    """
                    INSERT INTO hourly_unknown(h,dst,dport,proto,host,src,bytes,last_ts) VALUES(?,?,?,?,?,?,?,?)
                    ON CONFLICT(h,dst,dport,proto)
                    DO UPDATE SET bytes=bytes+excluded.bytes,
                                  host=CASE WHEN excluded.host != '' THEN excluded.host ELSE host END,
                                  last_ts=MAX(last_ts, excluded.last_ts)
                    """,
                    urows,
                )
            if prows:
                self.db.executemany(
                    """
                    INSERT INTO hourly_proxy_ledger(h,outer_u,outer_d,inner_u,inner_d) VALUES(?,?,?,?,?)
                    ON CONFLICT(h)
                    DO UPDATE SET outer_u=outer_u+excluded.outer_u,
                                  outer_d=outer_d+excluded.outer_d,
                                  inner_u=inner_u+excluded.inner_u,
                                  inner_d=inner_d+excluded.inner_d
                    """,
                    prows,
                )
            if lrows:
                self.db.executemany(
                    """
                    INSERT INTO hourly_lan_acct(h,up,down) VALUES(?,?,?)
                    ON CONFLICT(h)
                    DO UPDATE SET up=up+excluded.up, down=down+excluded.down
                    """,
                    lrows,
                )
            self.db.execute("DELETE FROM hourly_flow WHERE h < ?", (int(now) - 32 * 86400,))
            self.db.execute("DELETE FROM hourly_unknown WHERE h < ?", (int(now) - 32 * 86400,))
            self.db.execute("DELETE FROM hourly_proxy_ledger WHERE h < ?", (int(now) - 32 * 86400,))
            self.db.execute("DELETE FROM hourly_lan_acct WHERE h < ?", (int(now) - 32 * 86400,))
            self.db.execute("DELETE FROM policy_hits WHERE ts < ?", (int(now) - 7 * 86400,))
        self.pending_db.clear()
        self.pending_unk.clear()
        self.pending_proxy.clear()
        self.pending_lan.clear()

    def _query_lan_acct(self, cutoff: int) -> Tuple[int, int]:
        lu = ld = 0
        try:
            r = self.db.execute(
                "SELECT COALESCE(SUM(up),0), COALESCE(SUM(down),0) FROM hourly_lan_acct WHERE h >= ?",
                (cutoff,),
            ).fetchone()
            if r:
                lu, ld = int(r[0]), int(r[1])
        except Exception:
            pass
        for hb, vals in self.pending_lan.items():
            if hb >= cutoff:
                lu += int(vals[0])
                ld += int(vals[1])
        return lu, ld

    def _query_proxy_ledger(self, cutoff: int) -> Dict[str, Any]:
        """Window-level dual-ledger subtraction (separated up/down, preserves signed anomalies)."""
        ou = od = iu = id_ = 0
        try:
            r = self.db.execute(
                "SELECT COALESCE(SUM(outer_u),0), COALESCE(SUM(outer_d),0), COALESCE(SUM(inner_u),0), COALESCE(SUM(inner_d),0) FROM hourly_proxy_ledger WHERE h >= ?",
                (cutoff,),
            ).fetchone()
            if r:
                ou, od, iu, id_ = int(r[0]), int(r[1]), int(r[2]), int(r[3])
        except Exception:
            pass
        for hb, vals in self.pending_proxy.items():
            if hb >= cutoff:
                ou += int(vals[0])
                od += int(vals[1])
                iu += int(vals[2])
                id_ += int(vals[3])
        du = ou - iu
        dd = od - id_
        enc_u = max(0, du)
        enc_d = max(0, dd)
        return {
            "outer_u": ou, "outer_d": od,
            "inner_u": iu, "inner_d": id_,
            "signed_diff_u": du, "signed_diff_d": dd,
            "enc_u": enc_u, "enc_d": enc_d, "enc_total": enc_u + enc_d,
            "negative_anomaly": bool(du < 0 or dd < 0),
        }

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

        if self._detected_router_ip and self._detected_router_ip not in terminals:
            terminals[self._detected_router_ip] = {"ip": self._detected_router_ip, "name": "路由器本机", "mac": ""}

        self._term_cache = (now, terminals, ip_to_canon)
        return terminals, ip_to_canon

    def _remember_app_flow(self, ts, src, app, action, rate, dst, proto, sport, dport):
        flow = (ts, src, dst, proto.upper(), sport, dport)
        key = (src, app)
        seen = self.dev_app_last_seen
        seen[key] = (ts, action, rate, flow)
        seen.move_to_end(key)
        if len(seen) > 4096:
            seen.popitem(last=False)
        self.app_last_flow[app] = flow

    @staticmethod
    def _flow_details(flow, terminals_meta, ip_to_canon):
        if not flow:
            return None
        ts, src, dst, proto, sport, dport = flow
        dev = ip_to_canon.get(src, src)
        meta = terminals_meta.get(dev) or {}
        return {"ts": int(ts), "user": str(meta.get("name") or dev),
                "mac": str(meta.get("mac") or ""), "src": src, "dst": dst,
                "proto": proto, "sport": int(sport), "dport": int(dport)}

    def _recent_device_apps(self, now_i, ip_to_canon, age):
        # Most recent first, so multiple addresses of one client never duplicate a row.
        found = set()
        for (src, app), sample in reversed(self.dev_app_last_seen.items()):
            elapsed = now_i - sample[0]
            if elapsed < 0 or elapsed > age:
                continue
            key = (ip_to_canon.get(src, src), app)
            if key not in found:
                found.add(key)
                yield key, sample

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
                ent["dur_sec"] += max(0, dur_s)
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
                last_flow = self._flow_details(self.app_last_flow.get(ap), terminals_meta, ip_to_canon)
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
            # Append window-level OpenClash encryption/proxy overhead (does NOT count toward concrete app recognition!)
            pl = self._query_proxy_ledger(cutoff)
            if pl["enc_total"] > 0:
                app_list.append({
                    "app": "OpenClash 加密",
                    "category": "安全与代理",
                    "up": pl["enc_u"],
                    "down": pl["enc_d"],
                    "total": pl["enc_total"],
                    "dur_sec": 0,
                    "actions": [["代理封装/差额", 100.0]],
                    "devices": ["路由器本机"],
                    "active_now": bool(self._clash_proxy_ips),
                    "blocked": False,
                    "is_proxy_overhead": True,
                    "tooltip": "代理隧道附加流量及暂未归属的代理差额",
                    "proxy_ledger": pl,
                    "last_flow": None,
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
            inc_d = max(0, dur_s)
            dent["dur_sec"] += inc_d
            a_ent = dent["apps"].get(ap)
            if a_ent is None:
                a_ent = {"app": ap, "category": ct, "up": 0, "down": 0, "dur_sec": 0, "action": ac, "active_now": False, "rate_bps": 0}
                dent["apps"][ap] = a_ent
            a_ent["up"] += u_b
            a_ent["down"] += d_b
            a_ent["dur_sec"] += inc_d
            a_ent["action"] = ac

        for (cdev, ap), (seen_ts, last_act, r_bps, flow) in self._recent_device_apps(now_i, ip_to_canon, 300):
            if cdev in dev_agg and ap in dev_agg[cdev]["apps"]:
                ae = dev_agg[cdev]["apps"][ap]
                ae["last_flow"] = self._flow_details(flow, terminals_meta, ip_to_canon)
                if now_i - seen_ts <= 20:
                    ae.update(active_now=True, action=last_act, rate_bps=r_bps)

        terminals_out: List[Dict[str, Any]] = []
        for cdev, dent in sorted(dev_agg.items(), key=lambda kv: -(kv[1]["up"] + kv[1]["down"])):
            apps_sorted = sorted(
                dent["apps"].values(),
                key=lambda a: (-(a["up"] + a["down"]), -a["dur_sec"], a["app"]),
            )
            for ae in apps_sorted:
                ae["blocked"] = (ae["app"] in blocked_set or f"*|{ae['app']}" in blocked_set
                                 or f"{cdev}|{ae['app']}" in blocked_set)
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
            # Keep both rankings independent. Extra active rows are for controls only.
            extra_active = [a for a in apps_sorted[20:] if a["active_now"]]
            extra_active.sort(key=lambda a: -a["last_flow"]["ts"])
            duration_top = sorted(apps_sorted, key=lambda a: -a["dur_sec"])[:20]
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
                "unknown_bytes": sum(a["up"] + a["down"] for a in apps_sorted if a["app"] == "未识别"),
                "unknown_dur_sec": sum(a["dur_sec"] for a in apps_sorted if a["app"] == "未识别"),
                "apps": apps_sorted[:20] + extra_active[:16],
                "duration_apps": [{k: a[k] for k in ("app", "category", "dur_sec", "up", "down", "last_flow") if k in a}
                                  for a in duration_top if a["dur_sec"] > 0],
            })

        try:
            self.device_tracker.observe_terminals(terminals_out, self.enforcer.sec_engine)
        except Exception:
            pass
        return windows_out, terminals_out

    def _read_wan_windows(self, now, path="/tmp/vt-flow/.wan_hourly.json"):
        """Reuse the WAN collector's hourly deltas; never add conntrack to interface bytes."""
        try:
            meta = os.stat(path)
            if meta.st_size > 262144 or not -3 <= now - meta.st_mtime <= 45:
                raise ValueError("stale WAN history")
            stamp = (meta.st_mtime_ns, meta.st_ino, int(now)//3600)
            if stamp == self._wan_mtime:
                return self._wan_windows
            with open(path, encoding="utf-8") as f:
                h = json.load(f)
            dev, since = h["dev"], int(h["since"])
            if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,14}", dev) or not 0 < since <= now+3:
                raise ValueError("WAN metadata")
            rows = sorted((int(k), int(v[0]), int(v[1])) for k,v in h["hours"].items())
            if not rows or any(u < 0 or d < 0 or t%3600 for t,u,d in rows):
                raise ValueError("WAN buckets")
            since = max(since, rows[0][0])
            result = {}
            for name, hours in (("1h",1),("3h",3),("24h",24),("7d",168),("31d",744)):
                start = int(now)//3600*3600 - hours*3600
                up = sum(u for t,u,d in rows if start <= t <= now)
                down = sum(d for t,u,d in rows if start <= t <= now)
                result[name] = dict(dev=dev, since=max(start,since), complete=since<=start,
                                    up=up, down=down, total=up+down, t=int(meta.st_mtime))
            self._wan_mtime, self._wan_windows = stamp, result
        except (OSError, TypeError, ValueError, KeyError, AttributeError, IndexError, OverflowError):
            self._wan_mtime, self._wan_windows = None, {}
            self._wan_live.clear()
        return self._wan_windows

    @staticmethod
    def _apply_wan(report, wan):
        # Attach WAN exit totals & coverage purely as reference metadata; NEVER dump WAN/L2/tunnel
        # overhead into `unknown` or degrade true sampled application recognition rate!
        if not wan:
            return report
        total = wan["total"]
        sampled = report["total_bytes"]
        unmatched = report["unknown_bytes"]
        missing = max(0, total - sampled)
        excess = max(0, sampled - total)
        cov = round(sampled * 100.0 / total, 1) if total > 0 else 0.0
        mismatch = bool(total > 0 and sampled > total * 1.05)
        report.update(wan=wan, sampled_bytes=sampled, sampled_unknown_bytes=unmatched,
                      unsampled_bytes=missing, excess_bytes=excess,
                      signed_diff_bytes=total - sampled,
                      wan_coverage_pct=cov, wan_mismatch=mismatch)
        return report

    def _live_wan(self, now, seconds):
        info = self._wan_windows.get("24h")
        if not info or now-info["t"] > 45:
            self._wan_live.clear()
            return None
        dev = info["dev"]
        ring = self._wan_live
        try:
            if not ring or ring[-1][0] != now:
                with open("/sys/class/net/" + dev + "/statistics/tx_bytes") as tx:
                    up = int(tx.read())
                with open("/sys/class/net/" + dev + "/statistics/rx_bytes") as rx:
                    down = int(rx.read())
                if ring and (ring[-1][1]!=dev or up<ring[-1][2] or down<ring[-1][3] or now<ring[-1][0]):
                    ring.clear()
                ring.append((now,dev,up,down))
            while len(ring)>1 and ring[1][0] <= now-seconds:
                ring.popleft()
            if ring[0][0] > now-seconds or now-seconds-ring[0][0] > 4:
                return None
            up, down = ring[-1][2]-ring[0][2], ring[-1][3]-ring[0][3]
            return dict(dev=dev, since=ring[0][0], up=up, down=down, total=up+down, complete=True)
        except (OSError,ValueError):
            ring.clear()
            return None

    def build_live_recognition(self, now: float, window_sec: float = 15.0) -> Dict[str, Any]:
        """True real-time sliding window (default last 15s) for the `实时` tab."""
        wan = self._live_wan(now, window_sec)
        cutoff = wan["since"] if wan else now - window_sec
        layers: Dict[str, int] = collections.Counter()
        for ts, ly, b in reversed(self._rt_ring):
            if ts <= cutoff:
                break
            layers[ly] += b
        tot = sum(layers.values())
        unk = layers.get("unknown", 0)
        rec = max(0, tot - unk)
        nondom = sum(v for k, v in layers.items() if k in NON_DOMAIN_LAYERS)
        return self._apply_wan({
            "total_bytes": tot,
            "non_domain_bytes": nondom,
            "unknown_bytes": unk,
            "non_domain_pct": round(nondom * 100.0 / tot, 2) if tot else 0.0,
            "total_pct": round(rec * 100.0 / tot, 2) if tot else 0.0,
            "layers": dict(layers),
            "window_sec": int(window_sec),
        }, wan)

    def build_recognition_windows(self, now: float) -> Dict[str, Dict[str, Any]]:
        """Rolling-window recognition stats (live/1h/3h/24h/7d/31d) from persisted hourly_flow."""
        now_i = int(now)
        pend_rows: List[Tuple[int, str, int]] = []
        for (hb, _ap, _ct, _ac, ly, _dv), vals in self.pending_db.items():
            if ly:
                pend_rows.append((int(hb), str(ly), int(vals[0] + vals[1])))

        wan_windows = self._read_wan_windows(now)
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
            pl = self._query_proxy_ledger(cutoff)
            enc_b = pl["enc_total"]
            grand_b = tot_b + enc_b
            lan_u, lan_d = self._query_lan_acct(cutoff)
            lan_tot = lan_u + lan_d
            lan_obj = None
            if lan_tot > 0:
                lan_obj = {
                    "up": lan_u,
                    "down": lan_d,
                    "total": lan_tot,
                    "app_coverage_pct": round(tot_b * 100.0 / lan_tot, 1),
                    "signed_diff_bytes": lan_tot - tot_b,
                }
            out[wkey] = {
                "window": wkey,
                "window_sec": secs,
                "total_bytes": grand_b,
                "app_total_bytes": tot_b,
                "proxy_overhead_bytes": enc_b,
                "proxy_overhead_pct": round(enc_b * 100.0 / grand_b, 2) if grand_b > 0 else 0.0,
                "proxy_ledger": pl,
                "lan_kernel": lan_obj,
                "non_domain_bytes": nondom_b,
                "domain_opt_bytes": layers.get("domain_opt", 0),
                "unknown_bytes": unk_b,
                "non_domain_pct": round(nondom_b * 100.0 / grand_b, 2) if grand_b > 0 else 0.0,
                "total_pct": round((tot_b - unk_b) * 100.0 / grand_b, 2) if grand_b > 0 else 0.0,
                "layers": dict(layers),
            }
            self._apply_wan(out[wkey], wan_windows.get(wkey))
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

        # Build persisted per-window unknown targets (1h / 24h / 7d / 31d) so every
        # unidentified flow survives restarts and reconciles 100% with the window total!
        now_i = int(now)
        start_31d = (now_i - 31 * 86400) // 3600 * 3600
        unk_raw: List[Tuple[int, str, int, str, str, str, int, int]] = []
        try:
            for r in self.db.execute(
                "SELECT h, dst, dport, proto, host, src, bytes, last_ts FROM hourly_unknown WHERE h >= ?",
                (start_31d,),
            ):
                unk_raw.append((int(r[0]), str(r[1]), int(r[2]), str(r[3]), str(r[4] or ""), str(r[5] or ""), int(r[6] or 0), int(r[7] or 0)))
        except Exception:
            pass
        for (hb, udst, udp, upr), vals in self.pending_unk.items():
            unk_raw.append((hb, udst, udp, upr, str(vals[1] or ""), str(vals[2] or ""), int(vals[0]), int(vals[3])))

        unknown_windows: Dict[str, List[Dict[str, Any]]] = {}
        r_ip = self._detected_router_ip
        for wkey, secs in (("1h", 3600), ("24h", 86400), ("7d", 7 * 86400), ("31d", 31 * 86400)):
            cutoff = (now_i - secs) // 3600 * 3600
            agg: Dict[Tuple[str, int, str], Dict[str, Any]] = {}
            for hb, udst, udp, upr, uhost, usrc, ubytes, uts in unk_raw:
                if hb < cutoff or ubytes <= 0:
                    continue
                if usrc in self._router_v6_addrs or udst in self._router_v6_addrs or udst == "::1" or (r_ip and udst == r_ip):
                    continue
                if uhost and self.sigdb.lookup_domain_app(uhost) is not None:
                    continue
                uk = (udst, udp, upr)
                ent = agg.get(uk)
                if ent is None:
                    ent = {"dst": udst, "dport": udp, "proto": upr, "bytes": 0, "src": usrc, "host": uhost, "ua": "", "ts": uts}
                    agg[uk] = ent
                ent["bytes"] += ubytes
                if uhost and not ent["host"]:
                    ent["host"] = uhost
                if uts > ent["ts"]:
                    ent["ts"] = uts
            unknown_windows[wkey] = sorted(agg.values(), key=lambda x: -x["bytes"])

        # Also keep live in-memory _unknown_flows pruned for instant 1-click attribution
        for uk, ue in list(self._unknown_flows.items()):
            if now_i - int(ue.get("ts") or 0) > 3600 or ue.get("dst") == "::1" or (r_ip and ue.get("dst") == r_ip):
                self._unknown_flows.pop(uk, None)
                continue
            uh = str(ue.get("host") or "").strip().lower()
            if uh and self.sigdb.lookup_domain_app(uh) is not None:
                self._unknown_flows.pop(uk, None)

        unk_top = unknown_windows.get("24h") or sorted(self._unknown_flows.values(), key=lambda x: -x["bytes"])[:50]

        return {
            "version": self._pkg_version,
            "t": int(now),
            "since": self.started_at,
            "zero_oaf": True,
            "config": self.cfg,
            "perf": self.effective_perf(),
            "signatures": self.sigdb.summary(),
            "auto_learn": self.learner.load_state(),
            "unknown_top": unk_top,
            "unknown_windows": unknown_windows,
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
        seen = self.dev_app_last_seen
        while seen and now_i - next(iter(seen.values()))[0] > 300:
            seen.popitem(last=False)
        terminal_live = {}
        for (dev, app), (ts, action, rate, flow) in self._recent_device_apps(now_i, ip_to_canon, 20):
            if app == "未识别":
                continue
            name = (terminals_meta.get(dev) or {}).get("name") or dev
            app_devs[app].add(name)
            entries = terminal_live.setdefault(dev, [])
            if len(entries) < 16:
                entries.append({"app": app, "active_now": True, "seen": ts,
                                "action": action, "rate_bps": rate, "devices": [name],
                                "last_flow": self._flow_details(flow, terminals_meta, ip_to_canon)})
        active_list: List[Dict[str, Any]] = []
        for ap, seen_ts in sorted(self.app_last_seen.items(), key=lambda kv: -kv[1]):
            if ap == "未识别" or now_i - seen_ts > 20:
                continue
            last_flow = self._flow_details(self.app_last_flow.get(ap), terminals_meta, ip_to_canon)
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
            "active_by_terminal": terminal_live,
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
        # Start native AF_NETLINK NFCT_DESTROY listener (zero-loss short connections) & nftables LAN kernel counter
        try:
            self._ct_destroy.start()
        except Exception:
            pass
        try:
            lan_cidr = str(self._detected_lan_net) if self._detected_lan_net is not None else ""
            if lan_cidr:
                self._lan_acct = LanKernelAccountant(self._detect_lan_iface(), lan_cidr)
                self._lan_acct.setup()
        except Exception:
            self._lan_acct = None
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
                        ct_lines = f.readlines()
                    # Merge zero-loss NFCT_DESTROY final byte counts for flows that ended between polls
                    d_evts = self._ct_destroy.drain()
                    if d_evts and warmup_ticks <= 0:
                        for d_src, d_dst, d_sp, d_dp, d_pr, d_up, d_ub, d_dpk, d_db in d_evts:
                            d_key = (d_src, d_dst, d_sp, d_dp, d_pr)
                            # Guard: never dump historical multi-MB totals of a pre-existing flow never seen in _prev_ct
                            if d_key not in self._prev_ct and (d_ub + d_db) >= 2_097_152:
                                continue
                            fam = "ipv6     10" if ":" in d_src else "ipv4     2"
                            pnum = "6" if d_pr == "tcp" else "17"
                            ct_lines.append(
                                f"{fam} {d_pr} {pnum} 0 src={d_src} dst={d_dst} sport={d_sp} dport={d_dp} "
                                f"packets={d_up} bytes={d_ub} src={d_dst} dst={d_src} sport={d_dp} dport={d_sp} "
                                f"packets={d_dpk} bytes={d_db}\n"
                            )
                    self.parse_conntrack_lines(ct_lines, now, dt, first=(warmup_ticks > 0))
                    if d_evts and warmup_ticks <= 0:
                        for d_src, d_dst, d_sp, d_dp, d_pr, *_ in d_evts:
                            self._prev_ct.pop((d_src, d_dst, d_sp, d_dp, d_pr), None)
                            self._prev_clash_bytes.pop((d_src, d_sp, d_dp, d_pr), None)
                    if warmup_ticks > 0:
                        warmup_ticks -= 1
                except Exception:
                    pass

            if self._lan_acct is not None and self._lan_acct.active and (now - self._lan_acct_ts >= 3.0):
                self._lan_acct_ts = now
                lu_d, ld_d = self._lan_acct.poll_delta()
                if lu_d + ld_d > 0:
                    hb_l = int(now) // 3600 * 3600
                    pl_l = self.pending_lan[hb_l]
                    pl_l[0] += lu_d
                    pl_l[1] += ld_d

            if now - last_flush >= float(self.cfg.get("db_flush_interval_sec", 60)):
                self.flush_db(now)
                last_flush = now

            if now - last_pub >= float(self.cfg.get("publish_interval_sec", 6)):
                self.publish(now)
                last_pub = now

            self.publish_live(now)
            time.sleep(max(0.15, float(self.effective_perf().get("poll_sec", 0.4))))

        self._ct_destroy.stop()
        self.flush_db(time.time())

