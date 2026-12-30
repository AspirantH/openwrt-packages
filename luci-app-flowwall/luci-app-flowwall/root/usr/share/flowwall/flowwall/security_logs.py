"""Separated banIP & Gately Attack Log Collector + Offline MMDB GeoIP Resolver.

Provides homepage `安全监控`-style analytics independently for:
1. Gately Guard / Trap / WAF (`/etc/gately/timeline/*.jsonl`, `/etc/gately/guard/bans.json`, `nft inet gately pre`)
2. banIP Threat Feeds & Dropbear SSH (`/etc/local-sec/events.db`, `nft inet banIP`)
"""

from __future__ import annotations

import collections
try:
    import ctypes as ct
except ImportError:
    ct = None  # type: ignore[assignment]
import datetime
import glob
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple


class GeoIPResolver:
    """Lightweight ctypes reader for local `city.mmdb` / `country.mmdb` (zero external pip deps)."""

    def __init__(self) -> None:
        self._ok = False
        self._lib: Any = None
        self._mm: Any = None
        self._cache: Dict[str, str] = {}

        mmdb_candidates = [
            "/etc/local-sec/city.mmdb",
            "/etc/gately/geoip/city.mmdb",
            "/etc/gately/geoip/country.mmdb",
        ]
        mmdb_path = next((p for p in mmdb_candidates if os.path.isfile(p)), "")
        if not mmdb_path or ct is None:
            return

        try:
            lib = ct.CDLL("libmaxminddb.so")

            class _Entry(ct.Structure):
                _fields_ = [("db", ct.c_void_p), ("offset", ct.c_uint32)]

            class _Result(ct.Structure):
                _fields_ = [("found", ct.c_bool), ("entry", _Entry), ("bits", ct.c_uint16)]

            lib.MMDB_lookup_string.restype = _Result
            mm = ct.create_string_buffer(2048)
            if lib.MMDB_open(mmdb_path.encode("utf-8"), 1, mm) == 0:
                self._lib = lib
                self._mm = mm
                self._ok = True
        except Exception:
            self._ok = False

    def lookup(self, addr: str) -> str:
        if not addr:
            return "未知"
        cached = self._cache.get(addr)
        if cached is not None:
            return cached
        try:
            ip_obj = ipaddress.ip_address(addr.strip())
            if not ip_obj.is_global:
                self._cache[addr] = "内网 / 保留地址"
                return "内网 / 保留地址"
        except ValueError:
            return "未知"

        if not self._ok:
            return "未知"

        try:
            a, b = ct.c_int(), ct.c_int()
            r = self._lib.MMDB_lookup_string(self._mm, addr.encode("utf-8"), ct.byref(a), ct.byref(b))
            if not r.found or a.value or b.value:
                self._cache[addr] = "未知"
                return "未知"

            def _val(*keys: str) -> str:
                buf = ct.create_string_buffer(128)
                if self._lib.MMDB_get_value(ct.byref(r.entry), buf, *[k.encode("utf-8") for k in keys], None):
                    return ""
                n = ct.c_uint32.from_buffer(buf, 40).value
                if not buf.raw[0] or not (0 < n < 200) or ct.c_uint32.from_buffer(buf, 44).value != 2:
                    return ""
                return ct.string_at(ct.c_void_p.from_buffer(buf, 16).value, n).decode("utf-8", "replace")

            parts: List[str] = []
            for path in [("country",), ("subdivisions", "0"), ("city",)]:
                v = _val(*path, "names", "zh-CN") or _val(*path, "names", "en")
                if v and v not in parts:
                    parts.append(v)
            res = " · ".join(parts) or "未知"
            if len(self._cache) > 4096:
                self._cache.clear()
            self._cache[addr] = res
            return res
        except Exception:
            return "未知"


_GEO = GeoIPResolver()


def _parse_iso_local_ts(s: str) -> int:
    m = re.match(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})", str(s or ""))
    if not m:
        return int(time.time())
    try:
        dt = datetime.datetime.strptime(f"{m.group(1)} {m.group(2)}", "%Y-%m-%d %H:%M:%S")
        return int(time.mktime(dt.timetuple()))
    except Exception:
        return int(time.time())


def _build_panel_stats(
    events: List[Tuple[int, str, str, str, str, str]],
    now: int,
    days: int,
    extra_drop_total: int = 0,
) -> Dict[str, Any]:
    """Build homepage `安全监控`-compatible structure from (ts, kind, ip, region, port_or_svc, detail)."""
    step = max(1, days) * 3600
    start = now - days * 86400
    bars = [0] * 24

    cnt: Dict[str, int] = collections.Counter()
    ip_counts: Dict[str, Tuple[int, str]] = {}
    port_counts: Dict[str, int] = collections.Counter()
    by_kind_ip: Dict[str, Dict[str, List[Any]]] = {
        "k1": {}, "k2": {}, "k3": {}, "k4": {}
    }
    recent_by_kind: Dict[str, List[List[Any]]] = {
        "all": [], "k1": [], "k2": [], "k3": [], "k4": []
    }

    # Sort newest first
    events_sorted = sorted((e for e in events if e[0] >= start), key=lambda x: -x[0])

    for ts, kind, addr, region, svc, detail in events_sorted:
        cnt[kind] += 1
        b_idx = int((ts - start) // step)
        if 0 <= b_idx < 24 and kind in ("k1", "k2", "k3"):
            bars[b_idx] += 1

        if kind in ("k1", "k2", "k3") and addr and addr != "-":
            prev_c, prev_r = ip_counts.get(addr, (0, region or "未知"))
            ip_counts[addr] = (prev_c + 1, prev_r or region or "未知")
            if svc and svc != "-":
                port_counts[svc] += 1

        if addr and addr != "-" and kind in by_kind_ip:
            ent = by_kind_ip[kind].get(addr)
            if ent is None:
                by_kind_ip[kind][addr] = [addr, region or "未知", 1, ts]
            else:
                ent[2] += 1
                if ts > ent[3]:
                    ent[3] = ts

        row = [ts, kind, addr, region or "未知", svc or "-", detail or "-"]
        if len(recent_by_kind["all"]) < 120 and kind in ("k1", "k2", "k3"):
            recent_by_kind["all"].append(row)
        if kind in recent_by_kind and len(recent_by_kind[kind]) < 100:
            recent_by_kind[kind].append(row)

    if extra_drop_total > cnt["k2"]:
        cnt["k2"] = extra_drop_total

    top_ips = [
        [ip_s, reg, c]
        for ip_s, (c, reg) in sorted(ip_counts.items(), key=lambda kv: -kv[1][0])[:8]
    ]
    top_ports = [
        [prt, c]
        for prt, c in port_counts.most_common(8)
    ]
    detail_top = {
        k: sorted(v.values(), key=lambda x: -x[2])[:30]
        for k, v in by_kind_ip.items()
    }

    return {
        "ts": now,
        "days": days,
        "cnt": dict(cnt),
        "bars": bars,
        "top_ips": top_ips,
        "top_ports": top_ports,
        "recent": recent_by_kind,
        "detail_top": detail_top,
    }


def collect_separated_security_logs(days: int = 1) -> Dict[str, Any]:
    """Collect separated Gately and banIP attack logs & analytics for the Firewall tab."""
    days = max(1, min(30, int(days or 1)))
    now = int(time.time())
    start = now - days * 86400

    # ==================================================================
    # 1. GATELY ATTACK LOGS & STATS
    #    k1 = 蜜罐诱饵捕获 (trap)
    #    k2 = Gately 网络拦截 (nft pre-hook drops)
    #    k3 = Guard 封禁恶意 IP (bans.json / guard.banned)
    #    k4 = WAF / 扫描与暴破告警 (waf / portscan / jail)
    # ==================================================================
    gately_events: List[Tuple[int, str, str, str, str, str]] = []
    seen_gately: set[str] = set()
    gately_running = False
    gately_nft_drops = 0

    if shutil.which("nft"):
        r_gt = subprocess.run(["nft", "list", "chain", "inet", "gately", "pre"], capture_output=True, text=True, timeout=3)
        if r_gt.returncode == 0:
            gately_running = True
            for m in re.finditer(r"counter packets (\d+) bytes \d+ drop", r_gt.stdout):
                gately_nft_drops += int(m.group(1))
    if not gately_running and os.path.exists("/etc/gately"):
        p_out = subprocess.run("pgrep -f gately", shell=True, capture_output=True, text=True).stdout.strip()
        gately_running = bool(p_out)

    # Parse /etc/gately/timeline/timeline-*.jsonl
    for tl_path in sorted(glob.glob("/etc/gately/timeline/timeline-*.jsonl"))[-7:]:
        try:
            with open(tl_path, "r", encoding="utf-8", errors="ignore") as f:
                for ln in f:
                    if not ln.startswith("{"):
                        continue
                    obj = json.loads(ln)
                    ts = _parse_iso_local_ts(obj.get("time") or "")
                    if ts < start:
                        continue
                    mod = str(obj.get("module") or "").lower()
                    act = str(obj.get("action") or "").lower()
                    title = str(obj.get("title") or "")
                    msg = str(obj.get("message") or title)
                    data = obj.get("data") or {}
                    ip_s = str(data.get("ip") or "").strip()
                    if not ip_s:
                        m_ip = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", msg)
                        if m_ip:
                            ip_s = m_ip.group(1)
                    if not ip_s:
                        continue

                    m_port = re.search(r"端口\s*(\d+)", msg) or re.search(r":(\d{2,5})\b", msg)
                    if "诱饵" in msg or "trap" in act:
                        svc = f"诱饵/{m_port.group(1)}" if m_port else "诱饵蜜罐"
                        kind = "k1"
                    elif "waf" in mod or "waf" in act or "扫描" in msg or "scan" in act or "暴破" in msg:
                        svc = f"WAF/{m_port.group(1)}" if m_port else (mod.upper() or "WAF/IPS")
                        kind = "k4"
                    elif "ban" in act or "封禁" in title:
                        svc = f"Guard/{m_port.group(1)}" if m_port else "Guard封禁"
                        kind = "k3"
                    else:
                        continue

                    uid = f"{ts}-{ip_s}-{kind}-{svc}"
                    if uid in seen_gately:
                        continue
                    seen_gately.add(uid)
                    clean_detail = msg.replace(ip_s + "：", "").replace(ip_s + ":", "").strip() or title
                    gately_events.append((ts, kind, ip_s, _GEO.lookup(ip_s), svc, clean_detail[:80]))
        except Exception:
            continue

    # Also merge /etc/gately/guard/bans.json so active bans & trap hits are complete
    bans_json = "/etc/gately/guard/bans.json"
    gately_active_bans = 0
    if os.path.isfile(bans_json):
        try:
            gd = json.load(open(bans_json, "r", encoding="utf-8"))
            bans_list = gd.get("bans") or []
            gately_active_bans = len(bans_list)
            for b in bans_list:
                raw_k = str(b.get("key") or "").strip()
                if not raw_k:
                    continue
                ip_s = raw_k.split("/", 1)[0]
                ts = _parse_iso_local_ts(b.get("created") or "")
                if ts < start:
                    continue
                reason = str(b.get("reason") or b.get("source") or "Gately Guard")
                src_t = str(b.get("source") or "guard").lower()
                m_port = re.search(r"端口\s*(\d+)", reason)
                svc = (f"诱饵/{m_port.group(1)}" if ("诱饵" in reason and m_port) else f"Guard/{src_t}")
                # Record in k3 (Guard bans), and if trap not yet in k1, also record trap hit
                uid3 = f"ban-{ts}-{ip_s}"
                if uid3 not in seen_gately:
                    seen_gately.add(uid3)
                    gately_events.append((ts, "k3", ip_s, _GEO.lookup(ip_s), svc, reason[:80]))
                if ("诱饵" in reason or src_t == "trap") and f"{ts}-{ip_s}-k1-{svc}" not in seen_gately:
                    seen_gately.add(f"{ts}-{ip_s}-k1-{svc}")
                    gately_events.append((ts, "k1", ip_s, _GEO.lookup(ip_s), svc, reason[:80]))
                elif src_t not in ("trap", "manual", "") and f"waf-{ts}-{ip_s}" not in seen_gately:
                    seen_gately.add(f"waf-{ts}-{ip_s}")
                    gately_events.append((ts, "k4", ip_s, _GEO.lookup(ip_s), svc, reason[:80]))
        except Exception:
            pass

    gately_panel = _build_panel_stats(gately_events, now, days, extra_drop_total=gately_nft_drops)
    gately_panel["active"] = gately_running
    gately_panel["active_bans_total"] = gately_active_bans

    # ==================================================================
    # 2. BANIP & SSH ATTACK LOGS & STATS
    #    k1 = SSH 登录失败 (fail)
    #    k2 = banIP 网络拦截 (drop)
    #    k3 = banIP 新增封禁 IP (ban)
    #    k4 = SSH 登录成功 (ok)
    # ==================================================================
    banip_events: List[Tuple[int, str, str, str, str, str]] = []
    banip_running = False
    banip_sets = 0
    banip_nft_drops = 0

    if shutil.which("nft"):
        r_bi = subprocess.run(["nft", "list", "table", "inet", "banIP"], capture_output=True, text=True, timeout=4)
        if r_bi.returncode == 0:
            banip_sets = len(re.findall(r"\bset\s+[\w.-]+\s*\{", r_bi.stdout))
            banip_running = banip_sets > 0
            for m in re.finditer(r"counter packets (\d+) bytes \d+ (?:drop|reject)", r_bi.stdout):
                banip_nft_drops += int(m.group(1))

    ev_db = "/etc/local-sec/events.db"
    if os.path.isfile(ev_db):
        try:
            con = sqlite3.connect(f"file:{ev_db}?mode=ro", uri=True, timeout=2.0)
            kmap = {"fail": "k1", "drop": "k2", "ban": "k3", "ok": "k4"}
            cur = con.execute(
                "SELECT t, k, addr, region, service, detail FROM events "
                "WHERE t >= ? AND service NOT LIKE 'Gately%' AND detail NOT LIKE 'Gately%' "
                "ORDER BY t DESC LIMIT 35000",
                (start,),
            )
            for t_v, k_v, addr_v, reg_v, svc_v, det_v in cur:
                mk = kmap.get(str(k_v))
                if not mk:
                    continue
                banip_events.append((int(t_v), mk, str(addr_v), str(reg_v or _GEO.lookup(str(addr_v))), str(svc_v or "-"), str(det_v or "-")))
            con.close()
        except Exception:
            pass

    banip_panel = _build_panel_stats(banip_events, now, days, extra_drop_total=0)
    banip_panel["active"] = banip_running
    banip_panel["sets"] = banip_sets
    banip_panel["nft_packets_total"] = banip_nft_drops

    return {
        "days": days,
        "ts": now,
        "gately": gately_panel,
        "banip": banip_panel,
    }
