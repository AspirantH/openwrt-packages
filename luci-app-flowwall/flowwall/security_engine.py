"""FlowWall Native Integrated Security Engine (Built-in banIP + Gately All-in-One).

Zero external dependency (no banIP or Gately package required on target routers!).
Provides 4 native defenses inside isolated `table inet flowwall`:
1. Threat Intelligence IP/CIDR Feeds (Spamhaus DROP, FireHOL L1, Feodo C2, Blocklist.de)
2. Honeypot Decoy Ports (e.g. 23, 2323, 3389, 5900, 1433, 6379) -> log + drop + auto-ban
3. SSH Brute-Force Guard (parses logread failures -> auto-ban external attacker IP)
4. Port-Scan & SYN Flood Rate Limiter (nftables dynamic meter -> log + drop)

Hardened Anti-Lockout Guarantee:
- Unconditionally exempts RFC1918 private LANs (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16),
  loopback, link-local, and user-configured whitelist/protected CIDRs.
"""

from __future__ import annotations

import collections
import ipaddress
import json
import os
import re
import subprocess
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

THREAT_FEEDS: Dict[str, Tuple[str, str]] = {
    "spamhaus_drop": ("Spamhaus DROP 恶意网段", "https://www.spamhaus.org/drop/drop.txt"),
    "feodo": ("Feodo Tracker 僵尸网络 C2", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"),
    "blocklist_ssh": ("Blocklist.de SSH 暴破源", "https://lists.blocklist.de/lists/ssh.txt"),
    "firehol_l1": ("FireHOL Level 1 综合威胁库", "https://iplists.firehol.org/files/firehol_level1.netset"),
    "emerging_threats": ("EmergingThreats 失陷主机", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"),
}

DEFAULT_SECURITY_CONFIG: Dict[str, Any] = {
    "native_enabled": True,
    "threat_intel_enabled": True,
    "threat_feeds": ["spamhaus_drop", "feodo", "blocklist_ssh"],
    "threat_max_entries": 8000,
    "honeypot_enabled": True,
    "honeypot_ports": [23, 2323, 3389, 5900, 1433, 6379],
    "ssh_guard_enabled": True,
    "ssh_max_fails": 5,
    "ssh_window_sec": 300,
    "scan_guard_enabled": True,
    "scan_rate_per_sec": 45,
    "auto_ban_hours": 24,
}

# Strictly never ban RFC1918 / loopback / link-local / multicast
ALWAYS_SAFE_CIDRS = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)

SSH_FAIL_RE = re.compile(
    r"(?:Failed password|Bad password attempt|Invalid user|Login attempt for nonexistent user).*?(?:from\s+)([0-9a-fA-F:.]+)",
    re.I,
)
FW_LOG_SRC_RE = re.compile(r"SRC=([0-9a-fA-F:.]+)")
FW_LOG_DPT_RE = re.compile(r"DPT=(\d+)")


def is_safe_internal_ip(ip_or_cidr: str, extra_protected: Sequence[str] = ()) -> bool:
    """Return True if IP/CIDR is private, loopback, link-local, or explicitly protected."""
    try:
        net = ipaddress.ip_network(ip_or_cidr.strip(), strict=False)
    except ValueError:
        return True
    if net.is_private or net.is_loopback or net.is_link_local or net.is_multicast or net.is_reserved:
        return True
    first = net.network_address
    for cidr in list(ALWAYS_SAFE_CIDRS) + list(extra_protected):
        try:
            if first in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


class NativeSecurityEngine:
    """Self-contained banIP + Gately security engine for FlowWall."""

    def __init__(self, config_dir: str = "/etc/flowwall", data_dir: str = "/var/lib/flowwall") -> None:
        self.config_dir = config_dir
        self.data_dir = data_dir
        os.makedirs(config_dir, exist_ok=True)
        os.makedirs(data_dir, exist_ok=True)
        self.sec_cfg_path = os.path.join(config_dir, "security.json")
        self.feeds_cache_path = os.path.join(data_dir, "threat_feeds.json")
        self.events_path = os.path.join(data_dir, "security_events.jsonl")
        self.autoban_path = os.path.join(data_dir, "auto_bans.json")
        self._ssh_fails: Dict[str, List[float]] = collections.defaultdict(list)
        self._seen_log_hashes: collections.deque[int] = collections.deque(maxlen=2048)
        self._seen_log_set: Set[int] = set()
        self._last_poll_ts: float = 0.0

    def load_config(self) -> Dict[str, Any]:
        cfg = dict(DEFAULT_SECURITY_CONFIG)
        if os.path.exists(self.sec_cfg_path):
            try:
                d = json.load(open(self.sec_cfg_path, "r", encoding="utf-8"))
                if isinstance(d, dict):
                    cfg.update(d)
            except Exception:
                pass
        return cfg

    def save_config(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        cfg = self.load_config()
        for k in DEFAULT_SECURITY_CONFIG:
            if k in updates:
                cfg[k] = updates[k]
        # Sanitize decoy ports
        clean_ports: List[int] = []
        raw_ports = cfg.get("honeypot_ports") or []
        if isinstance(raw_ports, str):
            raw_ports = [x.strip() for x in re.split(r"[,\s]+", raw_ports) if x.strip()]
        for p in raw_ports:
            try:
                pi = int(p)
                if 1 <= pi <= 65535 and pi not in (22, 53, 80, 443):
                    clean_ports.append(pi)
            except ValueError:
                continue
        cfg["honeypot_ports"] = sorted(set(clean_ports))[:32]
        cfg["ssh_max_fails"] = max(2, min(50, int(cfg.get("ssh_max_fails") or 5)))
        cfg["scan_rate_per_sec"] = max(10, min(500, int(cfg.get("scan_rate_per_sec") or 45)))
        cfg["auto_ban_hours"] = max(1, min(720, int(cfg.get("auto_ban_hours") or 24)))
        tmp = self.sec_cfg_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.sec_cfg_path)
        return cfg

    def load_threat_cache(self) -> Dict[str, Any]:
        if not os.path.exists(self.feeds_cache_path):
            return {"updated_ts": 0, "feeds": {}, "v4": [], "v6": [], "total": 0}
        try:
            d = json.load(open(self.feeds_cache_path, "r", encoding="utf-8"))
            if isinstance(d, dict):
                return d
        except Exception:
            pass
        return {"updated_ts": 0, "feeds": {}, "v4": [], "v6": [], "total": 0}

    def update_threat_feeds(self, extra_protected: Sequence[str] = ()) -> Dict[str, Any]:
        """Download and compile selected open-source threat intelligence IP/CIDR feeds."""
        cfg = self.load_config()
        chosen = [f for f in (cfg.get("threat_feeds") or []) if f in THREAT_FEEDS]
        if not chosen:
            chosen = ["spamhaus_drop", "feodo"]
        max_n = int(cfg.get("threat_max_entries") or 8000)

        v4_set: Set[str] = set()
        v6_set: Set[str] = set()
        feed_stats: Dict[str, int] = {}

        for fk in chosen:
            _label, url = THREAT_FEEDS[fk]
            cnt = 0
            try:
                r = subprocess.run(
                    ["curl", "-fsSL", "--max-time", "20", url],
                    capture_output=True,
                    text=True,
                    timeout=25,
                )
                if r.returncode != 0:
                    feed_stats[fk] = -1
                    continue
                for raw_ln in r.stdout.splitlines():
                    ln = raw_ln.split("#", 1)[0].split(";", 1)[0].strip()
                    if not ln:
                        continue
                    tok = ln.split()[0]
                    if is_safe_internal_ip(tok, extra_protected):
                        continue
                    try:
                        net = ipaddress.ip_network(tok, strict=False)
                        if net.version == 4 and len(v4_set) < max_n:
                            v4_set.add(str(net))
                            cnt += 1
                        elif net.version == 6 and len(v6_set) < 2000:
                            v6_set.add(str(net))
                            cnt += 1
                    except ValueError:
                        continue
                feed_stats[fk] = cnt
            except Exception:
                feed_stats[fk] = -1

        doc = {
            "updated_ts": int(time.time()),
            "feeds": feed_stats,
            "v4": sorted(v4_set),
            "v6": sorted(v6_set),
            "total": len(v4_set) + len(v6_set),
        }
        tmp = self.feeds_cache_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False)
        os.replace(tmp, self.feeds_cache_path)
        return {
            "ok": doc["total"] > 0,
            "total": doc["total"],
            "feeds": feed_stats,
            "message": f"威胁情报更新完成：共加载 {doc['total']} 条外部恶意 IP/网段（已自动豁免内网）",
        }

    def load_auto_bans(self, now: Optional[float] = None) -> Dict[str, Dict[str, Any]]:
        cur = now if now is not None else time.time()
        if not os.path.exists(self.autoban_path):
            return {}
        try:
            d = json.load(open(self.autoban_path, "r", encoding="utf-8"))
            if isinstance(d, dict):
                return {ip: rec for ip, rec in d.items() if float(rec.get("expires_at", 0)) > cur}
        except Exception:
            pass
        return {}

    def _save_auto_bans(self, bans: Dict[str, Dict[str, Any]]) -> None:
        tmp = self.autoban_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(bans, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.autoban_path)

    def record_event(self, kind: str, src_ip: str, port: str, detail: str, ts: Optional[int] = None) -> None:
        ev = {
            "ts": int(ts or time.time()),
            "kind": kind,  # honeypot | ssh_fail | autoban | scan
            "ip": src_ip,
            "port": port,
            "detail": detail,
        }
        try:
            with open(self.events_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(ev, ensure_ascii=False) + "\n")
            # Trim file if > 1MB
            if os.path.getsize(self.events_path) > 1048576:
                lines = open(self.events_path, "r", encoding="utf-8", errors="ignore").readlines()[-2500:]
                with open(self.events_path + ".tmp", "w", encoding="utf-8") as f:
                    f.writelines(lines)
                os.replace(self.events_path + ".tmp", self.events_path)
        except Exception:
            pass

    def remove_auto_ban(self, ip_str: str, dry_run: bool = False) -> Tuple[bool, str]:
        ip_s = ip_str.strip()
        bans = self.load_auto_bans()
        if ip_s not in bans:
            return False, f"自动封禁列表中未找到 {ip_s}"
        bans.pop(ip_s, None)
        self._save_auto_bans(bans)
        if not dry_run:
            try:
                addr = ipaddress.ip_address(ip_s)
                set_name = "autoban_v4" if addr.version == 4 else "autoban_v6"
                subprocess.run(["nft", "delete", "element", "inet", "flowwall", set_name, f"{{ {ip_s} }}"], capture_output=True, timeout=3)
            except Exception:
                pass
        return True, f"已从自动封禁中解封 {ip_s}"

    def add_auto_ban(self, ip_str: str, reason: str, port: str = "-", extra_protected: Sequence[str] = (), dry_run: bool = False) -> bool:
        if is_safe_internal_ip(ip_str, extra_protected):
            return False
        cfg = self.load_config()
        hours = int(cfg.get("auto_ban_hours") or 24)
        now = time.time()
        bans = self.load_auto_bans(now)
        is_new = ip_str not in bans
        bans[ip_str] = {
            "ip": ip_str,
            "reason": reason,
            "ts": int(now),
            "expires_at": int(now + hours * 3600),
        }
        self._save_auto_bans(bans)
        if is_new:
            self.record_event("autoban", ip_str, port, f"自动封禁 {hours}h: {reason}", int(now))
            if not dry_run:
                try:
                    addr = ipaddress.ip_address(ip_str)
                    set_name = "autoban_v4" if addr.version == 4 else "autoban_v6"
                    subprocess.run(
                        ["nft", "add", "element", "inet", "flowwall", set_name, f"{{ {ip_str} timeout {hours}h }}"],
                        capture_output=True,
                        timeout=3,
                    )
                except Exception:
                    pass
        return is_new

    def poll_system_logs(self, now: float, extra_protected: Sequence[str] = (), dry_run: bool = False) -> int:
        """Scan recent logread lines for SSH brute-force, Honeypot hits, and Port-Scan hits."""
        if now - self._last_poll_ts < 10.0:
            return 0
        self._last_poll_ts = now
        cfg = self.load_config()
        if not cfg.get("native_enabled", True):
            return 0
        try:
            r = subprocess.run(["logread", "-l", "160"], capture_output=True, text=True, timeout=3)
            if r.returncode != 0:
                return 0
            lines = r.stdout.splitlines()
        except Exception:
            return 0

        events_added = 0
        ssh_win = float(cfg.get("ssh_window_sec") or 300)
        ssh_max = int(cfg.get("ssh_max_fails") or 5)

        for ln in lines:
            h = hash(ln)
            if h in self._seen_log_set:
                continue
            if len(self._seen_log_hashes) == self._seen_log_hashes.maxlen:
                old_h = self._seen_log_hashes.popleft()
                self._seen_log_set.discard(old_h)
            self._seen_log_hashes.append(h)
            self._seen_log_set.add(h)

            if "FW_HONEYPOT:" in ln and cfg.get("honeypot_enabled", True):
                ms = FW_LOG_SRC_RE.search(ln)
                md = FW_LOG_DPT_RE.search(ln)
                if ms:
                    sip = ms.group(1)
                    dpt = f"TCP/{md.group(1)}" if md else "TCP"
                    if not is_safe_internal_ip(sip, extra_protected):
                        self.record_event("honeypot", sip, dpt, f"命中原生蜜罐诱饵端口 {dpt}", int(now))
                        self.add_auto_ban(sip, f"蜜罐诱饵 {dpt}", dpt, extra_protected, dry_run=dry_run)
                        events_added += 1
                continue

            if "FW_SCAN:" in ln and cfg.get("scan_guard_enabled", True):
                ms = FW_LOG_SRC_RE.search(ln)
                md = FW_LOG_DPT_RE.search(ln)
                if ms:
                    sip = ms.group(1)
                    dpt = f"TCP/{md.group(1)}" if md else "TCP"
                    if not is_safe_internal_ip(sip, extra_protected):
                        self.record_event("scan", sip, dpt, f"高频端口扫描 / SYN 泛洪拦截", int(now))
                        self.add_auto_ban(sip, "高频端口扫描", dpt, extra_protected, dry_run=dry_run)
                        events_added += 1
                continue

            if cfg.get("ssh_guard_enabled", True):
                ms = SSH_FAIL_RE.search(ln)
                if ms:
                    sip = ms.group(1)
                    if not is_safe_internal_ip(sip, extra_protected):
                        self.record_event("ssh_fail", sip, "TCP/22", "SSH 登录认证失败", int(now))
                        events_added += 1
                        arr = [t for t in self._ssh_fails[sip] if now - t <= ssh_win]
                        arr.append(now)
                        self._ssh_fails[sip] = arr
                        if len(arr) >= ssh_max:
                            self.add_auto_ban(sip, f"SSH暴破 ({len(arr)}次失败)", "TCP/22", extra_protected, dry_run=dry_run)
                            self._ssh_fails[sip] = []

        return events_added

    def recent_events(self, days: int = 1, limit: int = 100) -> Dict[str, Any]:
        cutoff = int(time.time()) - max(1, days) * 86400
        out: List[Dict[str, Any]] = []
        counts = collections.Counter()
        if os.path.exists(self.events_path):
            try:
                for raw in open(self.events_path, "r", encoding="utf-8", errors="ignore"):
                    raw = raw.strip()
                    if not raw:
                        continue
                    try:
                        ev = json.loads(raw)
                    except Exception:
                        continue
                    if int(ev.get("ts", 0)) >= cutoff:
                        counts[ev.get("kind", "other")] += 1
                        out.append(ev)
            except Exception:
                pass
        out.reverse()
        return {
            "counts": dict(counts),
            "events": out[:limit],
        }

    def status_summary(self) -> Dict[str, Any]:
        cfg = self.load_config()
        tc = self.load_threat_cache()
        ab = self.load_auto_bans()
        ev = self.recent_events(days=1, limit=50)
        return {
            "config": cfg,
            "available_feeds": [[k, v[0]] for k, v in THREAT_FEEDS.items()],
            "threat_count": int(tc.get("total") or 0),
            "threat_updated_ts": int(tc.get("updated_ts") or 0),
            "threat_feeds_stats": tc.get("feeds") or {},
            "autoban_count": len(ab),
            "auto_bans": sorted(ab.values(), key=lambda x: -int(x.get("ts", 0)))[:50],
            "counts_24h": ev["counts"],
            "recent_events": ev["events"],
        }
