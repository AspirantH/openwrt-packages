"""Zero-Panic Isolation Policy Enforcer & Unified Firewall Adapter (FlowWall + banIP + Gately).

Safety Guarantees:
1. Never loads or touches any kernel `.ko` module (`oaf.ko` is completely unused).
2. Uses a dedicated, isolated nftables table `table inet flowwall` — never edits `fw4`, `banip`, or `gately` tables!
3. Hardcoded anti-lockout guard: refuses to block RFC1918 LAN management gateway/subnet or loopback IPs.
4. Supports dry-run rendering so policies can be tested offline without executing `nft`.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from .security_engine import NativeSecurityEngine

NFT_TABLE_NAME = "flowwall"


def is_protected_ip(ip_str: str, lan_cidrs: Sequence[str] = ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fe80::/10")) -> bool:
    """Prevent accidental self-lockout of router management or LAN devices."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return True
    if addr.is_loopback or addr.is_link_local or addr.is_multicast:
        return True
    for cidr in lan_cidrs:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


from typing import Sequence


class PolicyEnforcer:
    """Manages isolated `table inet flowwall` rules for App/Action blocking & IP black/whitelists."""

    def __init__(self, config_dir: str, dry_run: bool = False, data_dir: str = "/var/lib/flowwall") -> None:
        self.config_dir = config_dir
        self.data_dir = data_dir
        self.dry_run = dry_run or (shutil.which("nft") is None)
        self.policy_path = os.path.join(config_dir, "policies.json")
        os.makedirs(config_dir, exist_ok=True)
        self._applied_endpoints: Dict[Tuple[str, str, int, str], float] = {}
        self.sec_engine = NativeSecurityEngine(config_dir=config_dir, data_dir=data_dir)

    def load_state(self) -> Dict[str, Any]:
        default = {
            "enabled": True,
            "protected_cidrs": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fe80::/10"],
            "whitelist_ips": [],
            "blacklist_ips": [],
            "blocked_apps": [],  # Quick 1-click blocked apps: ["抖音", ...] or "src_ip|app"
            "app_policies": [],  # [{id, enabled, name, src_ip, app, action, weekdays, time_range}]
        }
        if not os.path.exists(self.policy_path):
            return default
        try:
            with open(self.policy_path, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                default.update(d)
        except Exception:
            pass
        return default

    def save_state(self, state: Dict[str, Any]) -> None:
        tmp = self.policy_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.policy_path)

    def render_nft_script(self, state: Optional[Dict[str, Any]] = None) -> str:
        """Render atomic nftables script for isolated `table inet flowwall`."""
        st = state or self.load_state()
        protected = st.get("protected_cidrs") or ["127.0.0.0/8", "10.172.100.0/24"]
        wl4, wl6, bl4, bl6 = [], [], [], []

        for ip_s in (st.get("whitelist_ips") or []):
            try:
                net = ipaddress.ip_network(ip_s.strip(), strict=False)
                (wl4 if net.version == 4 else wl6).append(str(net))
            except ValueError:
                continue

        for item in (st.get("blacklist_ips") or []):
            ip_s = item["ip"] if isinstance(item, dict) else str(item)
            first_ip = ip_s.split("/")[0].strip()
            if is_protected_ip(first_ip, protected):
                continue
            try:
                net = ipaddress.ip_network(ip_s.strip(), strict=False)
                (bl4 if net.version == 4 else bl6).append(str(net))
            except ValueError:
                continue

        wl4_el = f"elements = {{ {', '.join(sorted(set(wl4)))} }}" if wl4 else ""
        wl6_el = f"elements = {{ {', '.join(sorted(set(wl6)))} }}" if wl6 else ""
        bl4_el = f"elements = {{ {', '.join(sorted(set(bl4)))} }}" if bl4 else ""
        bl6_el = f"elements = {{ {', '.join(sorted(set(bl6)))} }}" if bl6 else ""

        # Native Integrated Security Engine (built-in banIP + Gately all-in-one)
        scfg = self.sec_engine.load_config()
        native_on = bool(scfg.get("native_enabled", True))
        threat_on = native_on and bool(scfg.get("threat_intel_enabled", True))
        hp_on = native_on and bool(scfg.get("honeypot_enabled", True))
        scan_on = native_on and bool(scfg.get("scan_guard_enabled", True))
        hp_ports = [int(p) for p in (scfg.get("honeypot_ports") or []) if 1 <= int(p) <= 65535]
        scan_rate = max(10, int(scfg.get("scan_rate_per_sec") or 45))

        tc = self.sec_engine.load_threat_cache() if threat_on else {"v4": [], "v6": []}
        th4 = tc.get("v4") or []
        th6 = tc.get("v6") or []
        th4_el = f"elements = {{ {', '.join(th4[:8000])} }}" if th4 else ""
        th6_el = f"elements = {{ {', '.join(th6[:2000])} }}" if th6 else ""

        ab_map = self.sec_engine.load_auto_bans() if native_on else {}
        ab4, ab6 = [], []
        now_s = int(time.time())
        for ip_k, rec in ab_map.items():
            rem = max(60, int(rec.get("expires_at", now_s + 3600)) - now_s)
            try:
                addr = ipaddress.ip_address(ip_k)
                (ab4 if addr.version == 4 else ab6).append(f"{ip_k} timeout {rem}s")
            except ValueError:
                continue
        ab4_el = f"elements = {{ {', '.join(ab4[:2000])} }}" if ab4 else ""
        ab6_el = f"elements = {{ {', '.join(ab6[:500])} }}" if ab6 else ""

        hp_rule = ""
        if hp_on and hp_ports:
            plist = ", ".join(str(p) for p in sorted(set(hp_ports)))
            hp_rule = (
                f'        ct state new ip saddr != {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8 }} '
                f'tcp dport {{ {plist} }} tcp flags & (fin|syn|rst|ack) == syn log prefix "FW_HONEYPOT: " limit rate 5/second counter drop comment "FlowWall Native Honeypot"'
            )
        scan_rule = ""
        if scan_on:
            scan_rule = (
                f'        ct state new ip saddr != {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8 }} '
                f'tcp flags & (fin|syn|rst|ack) == syn meter fw_syn_scan {{ ip saddr limit rate over {scan_rate}/second burst {scan_rate + 20} packets }} '
                f'log prefix "FW_SCAN: " counter drop comment "FlowWall Native Anti-Scan"'
            )

        # Per-device bandwidth rate limits from device_overrides.json (limit_mbps -> kbytes/second)
        dev_limit_rules: List[str] = []
        ov_path = os.path.join(self.config_dir, "device_overrides.json")
        if os.path.exists(ov_path):
            try:
                ov_doc = json.load(open(ov_path, "r", encoding="utf-8"))
                if isinstance(ov_doc, dict):
                    for dk, rec in ov_doc.items():
                        if not isinstance(rec, dict):
                            continue
                        mbps = float(rec.get("limit_mbps") or 0)
                        ip_v = str(rec.get("ip") or dk).strip()
                        if mbps <= 0:
                            continue
                        try:
                            a_obj = ipaddress.ip_address(ip_v)
                        except ValueError:
                            continue
                        # Convert Mbps -> kbytes/second (1 Mbps = 125 KB/s)
                        kbps = max(64, int(round(mbps * 125.0)))
                        burst_kb = max(128, kbps)
                        family = "ip" if a_obj.version == 4 else "ip6"
                        dev_limit_rules.append(
                            f'        {family} daddr {ip_v} limit rate over {kbps} kbytes/second burst {burst_kb} kbytes counter drop comment "FlowWall Limit Down {ip_v}"'
                        )
                        dev_limit_rules.append(
                            f'        {family} saddr {ip_v} limit rate over {kbps} kbytes/second burst {burst_kb} kbytes counter drop comment "FlowWall Limit Up {ip_v}"'
                        )
            except Exception:
                pass

        lines = [
            f"table inet {NFT_TABLE_NAME}",
            f"delete table inet {NFT_TABLE_NAME}",
            f"table inet {NFT_TABLE_NAME} {{",
            "    set whitelist_v4 {",
            "        type ipv4_addr; flags interval;",
            f"        {wl4_el}" if wl4_el else "",
            "    }",
            "    set whitelist_v6 {",
            "        type ipv6_addr; flags interval;",
            f"        {wl6_el}" if wl6_el else "",
            "    }",
            "    set blacklist_v4 {",
            "        type ipv4_addr; flags interval;",
            f"        {bl4_el}" if bl4_el else "",
            "    }",
            "    set blacklist_v6 {",
            "        type ipv6_addr; flags interval;",
            f"        {bl6_el}" if bl6_el else "",
            "    }",
            "    set threat_v4 {",
            "        type ipv4_addr; flags interval; auto-merge;",
            f"        {th4_el}" if th4_el else "",
            "    }",
            "    set threat_v6 {",
            "        type ipv6_addr; flags interval; auto-merge;",
            f"        {th6_el}" if th6_el else "",
            "    }",
            "    set autoban_v4 {",
            "        type ipv4_addr; flags dynamic, timeout;",
            "        timeout 24h;",
            f"        {ab4_el}" if ab4_el else "",
            "    }",
            "    set autoban_v6 {",
            "        type ipv6_addr; flags dynamic, timeout;",
            "        timeout 24h;",
            f"        {ab6_el}" if ab6_el else "",
            "    }",
            "    set app_block_flows_v4 {",
            "        type ipv4_addr . ipv4_addr . inet_proto . inet_service;",
            "        flags dynamic, timeout;",
            "        timeout 3m;",
            "    }",
            "    set app_block_flows_v6 {",
            "        type ipv6_addr . ipv6_addr . inet_proto . inet_service;",
            "        flags dynamic, timeout;",
            "        timeout 3m;",
            "    }",
            "    chain input {",
            "        type filter hook input priority -5; policy accept;",
            "        iifname \"lo\" accept",
            "        ct state established,related accept",
            "        ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8 } accept",
            "        ip6 saddr { ::1/128, fe80::/10, fc00::/7 } accept",
            "        ip saddr @whitelist_v4 accept",
            "        ip6 saddr @whitelist_v6 accept",
            '        ip saddr @blacklist_v4 counter drop comment "FlowWall IP Ban v4"',
            '        ip6 saddr @blacklist_v6 counter drop comment "FlowWall IP Ban v6"',
            '        ip saddr @autoban_v4 counter drop comment "FlowWall Auto-Ban v4"' if native_on else "",
            '        ip6 saddr @autoban_v6 counter drop comment "FlowWall Auto-Ban v6"' if native_on else "",
            '        ip saddr @threat_v4 counter drop comment "FlowWall Threat-Intel v4"' if threat_on else "",
            '        ip6 saddr @threat_v6 counter drop comment "FlowWall Threat-Intel v6"' if threat_on else "",
            hp_rule,
            scan_rule,
            "    }",
            "    chain forward {",
            "        type filter hook forward priority -5; policy accept;",
            "        ip saddr @whitelist_v4 accept",
            "        ip daddr @whitelist_v4 accept",
            "        ip6 saddr @whitelist_v6 accept",
            "        ip6 daddr @whitelist_v6 accept",
            '        ip saddr . ip daddr . meta l4proto . th dport @app_block_flows_v4 counter reject with icmpx type admin-prohibited comment "FlowWall App/Action Policy v4"',
            '        ip6 saddr . ip6 daddr . meta l4proto . th dport @app_block_flows_v6 counter reject with icmpx type admin-prohibited comment "FlowWall App/Action Policy v6"',
            "        ct state established,related accept",
            '        ip saddr @blacklist_v4 counter drop comment "FlowWall Ban Forward Src v4"',
            '        ip daddr @blacklist_v4 counter drop comment "FlowWall Ban Forward Dst v4"',
            '        ip6 saddr @blacklist_v6 counter drop comment "FlowWall Ban Forward Src v6"',
            '        ip6 daddr @blacklist_v6 counter drop comment "FlowWall Ban Forward Dst v6"',
            '        ip saddr @autoban_v4 counter drop comment "FlowWall Auto-Ban Fwd v4"' if native_on else "",
            '        ip saddr @threat_v4 counter drop comment "FlowWall Threat-Intel Fwd v4"' if threat_on else "",
            *dev_limit_rules,
            "    }",
            "}",
        ]
        return "\n".join(ln for ln in lines if ln != "") + "\n"

    def apply_base_table(self) -> Tuple[bool, str]:
        st = self.load_state()
        if not st.get("enabled", True):
            return self.teardown_table()
        script = self.render_nft_script(st)
        if self.dry_run:
            return True, "dry-run: rendered isolated table inet flowwall"
        try:
            subprocess.run(["nft", "-f", "-"], input=script, text=True, check=True, capture_output=True, timeout=30)
            return True, "已加载隔离表 table inet flowwall"
        except Exception as exc:
            # Fail-open safety: ensure broken table never blocks router traffic
            self.teardown_table()
            return False, f"nft 应用失败，已自动回退放行: {exc}"

    def teardown_table(self) -> Tuple[bool, str]:
        if self.dry_run:
            return True, "dry-run: table inet flowwall removed"
        subprocess.run(["nft", "delete", "table", "inet", NFT_TABLE_NAME], capture_output=True, timeout=5)
        return True, "已移除 table inet flowwall，所有流量无损直通"

    def match_app_policy(
        self,
        *,
        src_ip: str,
        app: str,
        category: str,
        action: str,
        now_struct: Optional[time.struct_time] = None,
        state: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Check if an identified flow violates an active App or Action policy."""
        st = state or self.load_state()
        if not st.get("enabled", True):
            return None
        # Check 1-click quick app blacklist first (global "app" or per-device "src_ip|app")
        quick_blocked = set(str(x) for x in (st.get("blocked_apps") or []))
        if app in quick_blocked or f"*|{app}" in quick_blocked:
            return {"id": "quick_global", "name": f"一键拉黑禁网 ({app})", "src_ip": "*", "app": app, "action": "*"}
        if f"{src_ip}|{app}" in quick_blocked:
            return {"id": "quick_dev", "name": f"终端禁网 ({src_ip} -> {app})", "src_ip": src_ip, "app": app, "action": "*"}

        tm = now_struct or time.localtime()
        cur_hm = f"{tm.tm_hour:02d}:{tm.tm_min:02d}"
        cur_wday = str(tm.tm_wday + 1)  # 1=Mon .. 7=Sun

        for pol in (st.get("app_policies") or []):
            if not pol.get("enabled", True):
                continue
            p_src = str(pol.get("src_ip") or "*").strip()
            if p_src not in ("*", "all", "") and p_src != src_ip:
                try:
                    if ipaddress.ip_address(src_ip) not in ipaddress.ip_network(p_src, strict=False):
                        continue
                except ValueError:
                    continue
            p_app = str(pol.get("app") or "*").strip()
            if p_app not in ("*", "all", "") and p_app not in (app, category):
                continue
            p_act = str(pol.get("action") or "*").strip()
            if p_act not in ("*", "all", "") and p_act != action:
                continue
            wdays = str(pol.get("weekdays") or "*").strip()
            if wdays not in ("*", "all", "") and cur_wday not in wdays.split(","):
                continue
            trange = str(pol.get("time_range") or "").strip()
            if "-" in trange:
                t_start, t_end = [x.strip() for x in trange.split("-", 1)]
                if t_start <= t_end:
                    if not (t_start <= cur_hm <= t_end):
                        continue
                else:  # overnight e.g. 23:00-07:00
                    if not (cur_hm >= t_start or cur_hm <= t_end):
                        continue
            return pol
        return None

    def enforce_flow_block(self, src_ip: str, dst_ip: str, proto: str, dport: int, now: float) -> bool:
        """Dynamically add 4-tuple to `@app_block_flows_v4` / `@app_block_flows_v6` with 3m auto-expiry."""
        if dport <= 0:
            return False
        is_v6 = (":" in src_ip) or (":" in dst_ip)
        if is_v6 and ((":" not in src_ip) or (":" not in dst_ip)):
            return False
        ekey = (src_ip, dst_ip, dport, proto.lower())
        if ekey in self._applied_endpoints and 0 <= now - self._applied_endpoints[ekey] < 25.0:
            return True
        if self.dry_run:
            return True
        set_name = "app_block_flows_v6" if is_v6 else "app_block_flows_v4"
        elem = f"{{ {src_ip} . {dst_ip} . {proto.lower()} . {dport} timeout 3m }}"
        try:
            r = subprocess.run(
                ["nft", "add", "element", "inet", NFT_TABLE_NAME, set_name, elem],
                capture_output=True,
                timeout=3,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        if r.returncode == 0:
            if len(self._applied_endpoints) >= 4096:
                self._applied_endpoints = {
                    k: t for k, t in self._applied_endpoints.items() if 0 <= now - t < 25.0
                }
                if len(self._applied_endpoints) >= 4096:
                    self._applied_endpoints.pop(next(iter(self._applied_endpoints)))
            self._applied_endpoints[ekey] = now
            return True
        return False

    def toggle_block_app(self, app_name: str, src_ip: str = "*", block: bool = True) -> Tuple[bool, str, List[str]]:
        """One-click block or unblock an application from accessing the Internet."""
        app_s = str(app_name or "").strip()
        src_s = str(src_ip or "*").strip() or "*"
        if not app_s or app_s == "未识别":
            return False, "无效的应用名称", []
        st = self.load_state()
        cur = [str(x) for x in (st.get("blocked_apps") or []) if str(x).strip()]
        entry = app_s if src_s in ("*", "all") else f"{src_s}|{app_s}"
        if block:
            if entry not in cur:
                cur.append(entry)
            msg = f"已拉黑「{app_s}」" + ("" if src_s in ("*", "all") else f"（终端 {src_s}）") + "，已阻止其访问互联网"
        else:
            cur = [x for x in cur if x != entry and not (src_s in ("*", "all") and x == f"*|{app_s}")]
            msg = f"已解除「{app_s}」联网限制"
        st["blocked_apps"] = cur
        st["enabled"] = True
        self.save_state(st)
        self.apply_base_table()
        return True, msg, cur

    def ban_ip(self, ip_str: str, reason: str = "手动封禁") -> Tuple[bool, str]:
        st = self.load_state()
        first_ip = ip_str.split("/")[0].strip()
        if is_protected_ip(first_ip, st.get("protected_cidrs") or []):
            return False, f"安全保护生效：禁止封禁内网/管理地址 {ip_str}"
        try:
            net = str(ipaddress.ip_network(ip_str.strip(), strict=False))
        except ValueError:
            return False, f"无效 IP 或网段: {ip_str}"

        bl: List[Dict[str, Any]] = [
            (x if isinstance(x, dict) else {"ip": str(x), "reason": "", "ts": int(time.time())})
            for x in (st.get("blacklist_ips") or [])
        ]
        if not any(x.get("ip") == net for x in bl):
            bl.insert(0, {"ip": net, "reason": reason, "ts": int(time.time())})
        st["blacklist_ips"] = bl
        self.save_state(st)
        self.apply_base_table()
        return True, f"已封禁 {net}"

    def unban_ip(self, ip_str: str) -> Tuple[bool, str]:
        st = self.load_state()
        try:
            net = str(ipaddress.ip_network(ip_str.strip(), strict=False))
        except ValueError:
            net = ip_str.strip()
        before = len(st.get("blacklist_ips") or [])
        st["blacklist_ips"] = [
            x for x in (st.get("blacklist_ips") or [])
            if (x.get("ip") if isinstance(x, dict) else str(x)) not in (net, ip_str.strip())
        ]
        self.save_state(st)
        self.apply_base_table()
        removed = before - len(st["blacklist_ips"])
        return (removed > 0), (f"已解封 {net}" if removed else f"未找到封禁项 {net}")


class UnifiedFirewallCollector:
    """Aggregates FlowWall + banIP + Gately firewall telemetry into one unified view."""

    @staticmethod
    def collect(enforcer: PolicyEnforcer) -> Dict[str, Any]:
        st = enforcer.load_state()
        fw_drops = 0
        banip_drops = 0
        banip_sets = 0
        gately_drops = 0
        gately_banned = 0

        if shutil.which("nft"):
            # 1. FlowWall counters
            r_fw = subprocess.run(["nft", "list", "table", "inet", NFT_TABLE_NAME], capture_output=True, text=True, timeout=3)
            if r_fw.returncode == 0:
                for m in re.finditer(r"counter packets (\d+) bytes \d+ (?:drop|reject)", r_fw.stdout):
                    fw_drops += int(m.group(1))

            # 2. banIP counters & active sets
            r_ban = subprocess.run(["nft", "list", "table", "inet", "banIP"], capture_output=True, text=True, timeout=4)
            if r_ban.returncode == 0:
                banip_sets = len(re.findall(r"\bset\s+[\w.-]+\s*\{", r_ban.stdout))
                for m in re.finditer(r"counter packets (\d+) bytes \d+ (?:drop|reject)", r_ban.stdout):
                    banip_drops += int(m.group(1))

            # 3. Gately Guard nftables counters
            for tbl in ("inet gately", "ip gately", "inet gately_guard"):
                family, tname = tbl.split(" ", 1)
                r_gt = subprocess.run(["nft", "list", "table", family, tname], capture_output=True, text=True, timeout=3)
                if r_gt.returncode == 0:
                    for m in re.finditer(r"counter packets (\d+) bytes \d+ (?:drop|reject)", r_gt.stdout):
                        gately_drops += int(m.group(1))

        # Optional Gately SQLite DB inspection if installed on router
        for db_p in ("/opt/gately/data/gately.db", "/etc/gately/gately.db", "/var/lib/gately/gately.db"):
            if os.path.exists(db_p):
                try:
                    con = sqlite3.connect(f"file:{db_p}?mode=ro", uri=True, timeout=1.5)
                    tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                    for tname in ("bans", "guard_bans", "ip_bans"):
                        if tname in tables:
                            gately_banned = max(gately_banned, con.execute(f"SELECT COUNT(*) FROM {tname}").fetchone()[0])
                    con.close()
                except Exception:
                    pass

        fw_ban_count = len(st.get("blacklist_ips") or [])
        return {
            "total_intercepts": fw_drops + banip_drops + gately_drops,
            "total_active_bans": fw_ban_count + gately_banned,
            "flowwall": {
                "enabled": bool(st.get("enabled", True)),
                "intercepts": fw_drops,
                "blacklist_count": fw_ban_count,
                "whitelist_count": len(st.get("whitelist_ips") or []),
                "policy_count": len(st.get("app_policies") or []),
                "blacklist": (st.get("blacklist_ips") or [])[:50],
                "whitelist": (st.get("whitelist_ips") or [])[:50],
                "blocked_apps": st.get("blocked_apps") or [],
                "policies": st.get("app_policies") or [],
            },
            "banip": {
                "detected": banip_sets > 0 or os.path.exists("/etc/init.d/banip"),
                "sets": banip_sets,
                "intercepts": banip_drops,
            },
            "gately": {
                "detected": gately_drops > 0 or gately_banned > 0 or os.path.exists("/opt/gately"),
                "banned_ips": gately_banned,
                "intercepts": gately_drops,
            },
        }
