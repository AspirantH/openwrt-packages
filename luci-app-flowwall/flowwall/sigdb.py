"""Unlimited Signature Database, Hot-Compiler, Snapshot Manager & PCAP Learner.

No limits on:
- Category count (dynamic dictionary keyed by string slug/name)
- Application count (dynamic dictionary keyed by app_id)
- Signature length (arbitrary byte/string/regex length)
- Signature count per application (compiled into single Aho-Corasick + Radix + Suffix Trie)

Priority order ("Feature & Traffic Characteristics First, Domain Optional Last"):
1. Payload Byte / Mixed / ASCII Signatures (Aho-Corasick O(L) multi-pattern engine)
2. TLS JA3 / JA4 / ALPN / HTTP User-Agent & Content-Type Signatures
3. nDPI / L7 Protocol Signatures (port-independent)
4. Peer & Behavioral Flow Characteristics (handled in behavior.py + flow_profile rules)
5. Official IPv4/IPv6 CIDR / ASN Network Ownership (Radix Trie, zero DNS required)
6. Port Heuristics (non-generic service ports only; never falls back to 'HTTPS' or 'TLS'!)
7. Optional Domain Suffix / Exact Hints (disabled automatically when strict_no_domain=True)
"""

from __future__ import annotations

import collections
import copy
import json
import os
import re
import shutil
import time
from typing import Any, Dict, List, Optional, Tuple

from .l7_inspector import L7PacketMeta, inspect_l7_payload, iter_pcap_l4_payloads
from .matcher import (
    AhoCorasickAutomaton,
    RadixCIDRMatcher,
    ReversedDomainTrie,
    parse_hex_or_ascii,
)

# Forbidden lazy fallback names — FlowWall never pollutes app stats with generic transport names
FORBIDDEN_GENERIC_APPS = {
    "https", "https加密流量", "tls", "ssl", "http", "http网页",
    "quic", "quic加密流量", "tcp", "udp", "unknown",
}

# Umbrella / shared-cloud / multi-app parent buckets that should ALWAYS be refined
# to a more specific child app (e.g. Google服务 -> Gemini, Cloudflare -> Cloudflare Tunnel / ChatGPT)
# whenever a specific non-umbrella domain/SNI or dedicated service port is available.
UMBRELLA_APPS = {
    "字节监控", "字节基础服务", "字节跳动", "字节视频",
    "华为云服务", "HuaweiCloud", "华为云",
    "阿里服务", "阿里云",
    "腾讯服务", "腾讯云",
    "Google", "Google服务",
    "Cloudflare",
    "Microsoft",
    "Chinaunicom", "网宿CDN", "Akamai",
}


# Built-in default app name consolidation (user_rules.json can override any entry).
# Merges duplicate / case-variant / fragmented generic vendor buckets cleanly,
# while keeping distinct flagship apps separate.
BUILTIN_APP_ALIASES: Dict[str, Tuple[str, str]] = {
    # Google 碎片基础服务 -> Google服务（保留 Gemini / YouTube / Google Play / Gmail / Drive / Maps 独立）
    "Google": ("Google服务", "云服务与基础设施"),
    "谷歌": ("Google服务", "云服务与基础设施"),
    "Google网页服务": ("Google服务", "云服务与基础设施"),
    "Google Cloud": ("Google服务", "云服务与基础设施"),
    "Google Registry": ("Google服务", "云服务与基础设施"),
    "Google Trust Services": ("Google服务", "云服务与基础设施"),
    "Googlefcm": ("Google服务", "云服务与基础设施"),
    "Google加密DNS": ("Google服务", "云服务与基础设施"),
    "GoogleCall": ("Google服务", "云服务与基础设施"),
    "Google学术": ("Google服务", "云服务与基础设施"),
    "GoogleClassroom": ("Google服务", "云服务与基础设施"),
    "Google Docs": ("Google服务", "云服务与基础设施"),
    "Google Chat": ("Google服务", "云服务与基础设施"),
    "Google Meet": ("Google服务", "云服务与基础设施"),
    # Microsoft 重复项清洗（保留 OneDrive / Edge / Teams / Xbox / Outlook / Bing / MSN 独立）
    "Microsoft": ("Microsoft / M365", "办公与协作"),
    "Microsoft 365": ("Microsoft / M365", "办公与协作"),
    "Microsoft PKI": ("Microsoft / M365", "办公与协作"),
    "Azure云服务": ("Microsoft / M365", "办公与协作"),
    "windows更新": ("Windows更新", "系统与网络"),
    "微软Bing": ("Bing搜索", "办公与协作"),
    "MSN": ("MSN资讯", "办公与协作"),
    "Teams/Skype": ("Microsoft Teams", "办公与协作"),
    "TeamsCall": ("Microsoft Teams", "办公与协作"),
    "远程桌面 (RDP)": ("远程桌面RDP", "办公与协作"),
    "RDP 远程桌面": ("远程桌面RDP", "办公与协作"),
    "RDP": ("远程桌面RDP", "办公与协作"),
    "动态DNS": ("DDNS服务", "系统与网络"),
    "DDNS": ("DDNS服务", "系统与网络"),
    "DuckDNS": ("DDNS服务", "系统与网络"),
    "Dynu": ("DDNS服务", "系统与网络"),
    "动态域名": ("DDNS服务", "系统与网络"),
    "测速服务": ("Speedtest", "系统与网络"),
    "Openspeedtest": ("Speedtest", "系统与网络"),
    "境外测速与流媒体": ("Speedtest", "系统与网络"),
    # GitHub 大小写与子域重复清洗
    "github": ("GitHub", "办公与协作"),
    "GitHub服务": ("GitHub", "办公与协作"),
    "GitHub网页": ("GitHub", "办公与协作"),
    "GithubActions": ("GitHub", "办公与协作"),
    "GithubPackages": ("GitHub", "办公与协作"),
    "Github Copilot": ("GitHub Copilot", "AI与大模型"),
    "GithubCopilot": ("GitHub Copilot", "AI与大模型"),
    # 华为 / Apple / 阿里 / 腾讯 / 百度 / 字节 / Cloudflare 重复项清洗
    "华为云": ("华为云服务", "云服务与基础设施"),
    "HuaweiCloud": ("华为云服务", "云服务与基础设施"),
    "Huawei DEV": ("华为云服务", "云服务与基础设施"),
    "Apple App Store / iCloud": ("Apple服务", "云服务与基础设施"),
    "Apple Store": ("Apple服务", "云服务与基础设施"),
    "Apple云服务": ("Apple服务", "云服务与基础设施"),
    "Apple PKI": ("Apple服务", "云服务与基础设施"),
    "Apple Update": ("Apple服务", "云服务与基础设施"),
    "苹果官网": ("Apple服务", "云服务与基础设施"),
    "Apple音乐": ("Apple Music", "音乐与流媒体"),
    "AppleTVPlus": ("Apple TV+", "视频与短剧"),
    "AliCloud": ("阿里服务", "云服务与基础设施"),
    "阿里CDN": ("阿里服务", "云服务与基础设施"),
    "腾讯服务补充": ("腾讯服务", "云服务与基础设施"),
    "Tencent DEV": ("腾讯服务", "云服务与基础设施"),
    "Tencentvideo": ("腾讯视频", "视频与短剧"),
    "百度": ("百度服务", "云服务与基础设施"),
    "百度静态资源": ("百度服务", "云服务与基础设施"),
    "Tiktok": ("TikTok", "视频与短剧"),
    "字节监控": ("字节基础服务", "云服务与基础设施"),
    "Cloudflare CN": ("Cloudflare", "云服务与基础设施"),
    "Cloudflare Ipfs": ("Cloudflare", "云服务与基础设施"),
    "Cloudflare加密DNS": ("Cloudflare", "云服务与基础设施"),
}


class CompiledEngine:
    """Immutable compiled snapshot of all unlimited signatures for lock-free hot-swap."""

    def __init__(self) -> None:
        self.categories: Dict[str, str] = {}            # cat_id -> display_name
        self.apps: Dict[str, Dict[str, Any]] = {}       # app_id -> {name, category, icon, ...}
        self.ac = AhoCorasickAutomaton()
        self.cidr = RadixCIDRMatcher()
        self.domains = ReversedDomainTrie()
        self.l7_map: Dict[str, str] = {}                # lower l7 proto -> app_id
        self.ja3_map: Dict[str, str] = {}               # ja3 md5 -> app_id
        self.ja4_map: Dict[str, str] = {}               # exact ja4 -> app_id
        self.ja4_ctx_map: Dict[Tuple[str, str], str] = {}  # (ja4, dst_prefix) -> app_id (Cisco Mercury style)
        self.cert_sha1_map: Dict[str, str] = {}         # passive TLS server cert sha1 -> app_id (nDPI 5.0)
        self.ja4_prefix_map: List[Tuple[str, str]] = [] # (ja4_prefix, app_id)
        self.alpn_map: Dict[str, str] = {}              # lower alpn -> app_id
        self.ua_ac = AhoCorasickAutomaton()             # HTTP User-Agent AC automaton
        self.regex_rules: List[Tuple[re.Pattern[bytes], str, int]] = []
        # Positional byte-offset rules: (proto, port_lo, port_hi, [(offset, byte_val), ...], app_id, prio)
        self.offset_rules: List[Tuple[str, int, int, List[Tuple[int, int]], str, int]] = []
        self.port_map: Dict[Tuple[str, int], str] = {}  # (proto, port) -> app_id
        self.port_ranges: List[Tuple[str, int, int, str]] = []
        self.flow_profiles: List[Dict[str, Any]] = []   # behavioral flow_profile rules
        self.total_signatures: int = 0
        self.sig_breakdown: Dict[str, int] = collections.Counter()
        self.compiled_at: float = time.time()


class SignatureDatabase:
    """Manages builtin + user + learned signature sets with atomic snapshots and hot-reload."""

    def __init__(self, base_dir: str) -> None:
        self.base_dir = base_dir
        self.sig_dir = os.path.join(base_dir, "signatures")
        self.snap_dir = os.path.join(base_dir, "snapshots")
        os.makedirs(self.sig_dir, exist_ok=True)
        os.makedirs(self.snap_dir, exist_ok=True)

        self.builtin_path = os.path.join(self.sig_dir, "builtin.json")
        self.custom_path = os.path.join(self.sig_dir, "custom.json")
        self.learned_path = os.path.join(self.sig_dir, "learned.json")
        self.private_imported_path = os.path.join(self.sig_dir, "private_imported.json")
        self.auto_learned_path = os.path.join(self.sig_dir, "auto_learned.json")
        self.l7fp_learned_path = os.path.join(self.sig_dir, "l7fp_learned.json")
        self.ai_learned_path = os.path.join(self.sig_dir, "ai_learned.json")
        self.user_rules_path = os.path.join(base_dir, "user_rules.json")
        self.aliases: Dict[str, Tuple[str, str]] = {}

        self._mtimes: Dict[str, float] = {}
        self.engine: CompiledEngine = CompiledEngine()
        self.reload(force=True)

    def _read_json(self, path: str) -> Dict[str, Any]:
        if not os.path.exists(path):
            return {"categories": {}, "apps": []}
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {"categories": {}, "apps": []}

    def _write_json_atomic(self, path: str, data: Dict[str, Any]) -> None:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)

    def create_snapshot(self, tag: str = "manual") -> str:
        ts = time.strftime("%Y%m%d_%H%M%S")
        sdir = os.path.join(self.snap_dir, f"{ts}_{tag}")
        os.makedirs(sdir, exist_ok=True)
        for p in (self.builtin_path, self.custom_path, self.learned_path, self.private_imported_path, self.auto_learned_path, self.ai_learned_path):
            if os.path.exists(p):
                shutil.copy2(p, os.path.join(sdir, os.path.basename(p)))
        # Keep latest 20 snapshots
        snaps = sorted(os.listdir(self.snap_dir))
        for old in snaps[:-20]:
            shutil.rmtree(os.path.join(self.snap_dir, old), ignore_errors=True)
        return sdir

    def list_snapshots(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        if not os.path.exists(self.snap_dir):
            return out
        for name in sorted(os.listdir(self.snap_dir), reverse=True):
            sp = os.path.join(self.snap_dir, name)
            if not os.path.isdir(sp):
                continue
            sz = sum(os.path.getsize(os.path.join(sp, fn)) for fn in os.listdir(sp) if os.path.isfile(os.path.join(sp, fn)))
            mt = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(sp)))
            out.append({"name": name, "mtime": mt, "size_kb": round(sz / 1024.0, 1)})
        return out[:20]

    def rollback_latest(self, snap_name: str = "") -> Tuple[bool, str]:
        snaps = sorted(d for d in os.listdir(self.snap_dir) if os.path.isdir(os.path.join(self.snap_dir, d)))
        if not snaps:
            return False, "暂无可用快照"
        chosen = snap_name if (snap_name and snap_name in snaps) else snaps[-1]
        latest = os.path.join(self.snap_dir, chosen)
        for fn in ("builtin.json", "custom.json", "learned.json", "private_imported.json", "auto_learned.json", "ai_learned.json"):
            src = os.path.join(latest, fn)
            if os.path.exists(src):
                shutil.copy2(src, os.path.join(self.sig_dir, fn))
        self.reload(force=True)
        return True, f"已回滚至快照 {chosen}（共 {self.engine.total_signatures} 条特征）"

    def reload(self, force: bool = False) -> bool:
        """Hot-compile all signature files if modified. Returns True if recompiled."""
        cur_mtimes: Dict[str, float] = {}
        for p in (self.builtin_path, self.custom_path, self.learned_path, self.private_imported_path, self.auto_learned_path, self.l7fp_learned_path, self.ai_learned_path, self.user_rules_path):
            cur_mtimes[p] = os.path.getmtime(p) if os.path.exists(p) else 0.0
        if not force and cur_mtimes == self._mtimes:
            return False

        eng = CompiledEngine()
        for p in (self.builtin_path, self.learned_path, self.private_imported_path, self.auto_learned_path, self.l7fp_learned_path, self.ai_learned_path, self.custom_path):
            doc = self._read_json(p)
            for cid, cname in (doc.get("categories") or {}).items():
                eng.categories[str(cid)] = str(cname)
            for app in (doc.get("apps") or []):
                self._compile_app_into(eng, app)

        aliases_map: Dict[str, Tuple[str, str]] = dict(BUILTIN_APP_ALIASES)
        if os.path.exists(self.user_rules_path):
            try:
                ur = json.load(open(self.user_rules_path, "r", encoding="utf-8"))
                for old_n, pair in (ur.get("aliases") or {}).items():
                    if isinstance(pair, list) and len(pair) >= 2 and str(pair[0]).strip():
                        aliases_map[str(old_n).strip()] = (str(pair[0]).strip(), str(pair[1]).strip() or "系统与网络")
                for dom_k, pair in (ur.get("domains") or {}).items():
                    if isinstance(pair, list) and len(pair) >= 2 and str(pair[0]).strip():
                        aname, cname = str(pair[0]).strip(), str(pair[1]).strip() or "自定义"
                        self._compile_app_into(eng, {
                            "id": "ur_" + aname.lower(),
                            "name": aname,
                            "category": "ur_" + cname,
                            "priority": 180,
                            "signatures": [{"type": "domain", "value": str(dom_k).lower()}],
                        })
                        eng.categories["ur_" + cname] = cname
            except Exception:
                pass
        self.aliases = aliases_map

        eng.ac.build()
        eng.ua_ac.build()
        eng.ja4_prefix_map.sort(key=lambda item: -len(item[0]))
        self.engine = eng
        self._mtimes = cur_mtimes
        return True

    def _compile_app_into(self, eng: CompiledEngine, app: Dict[str, Any]) -> None:
        app_id = str(app.get("id") or app.get("name") or "").strip()
        name = str(app.get("name") or app_id).strip()
        if not app_id or name.lower() in FORBIDDEN_GENERIC_APPS:
            return
        cat_id = str(app.get("category") or "other").strip()
        if cat_id not in eng.categories:
            eng.categories[cat_id] = cat_id

        prior = eng.apps.get(app_id, {})
        eng.apps[app_id] = {
            "id": app_id,
            "name": name,
            "category": cat_id,
            "category_name": eng.categories.get(cat_id, cat_id),
            "priority": int(app.get("priority", prior.get("priority", 100))),
            "sig_count": prior.get("sig_count", 0),
        }
        prio = eng.apps[app_id]["priority"]

        for sig in (app.get("signatures") or []):
            if isinstance(sig, str):
                # Compact shorthand: "type:value"
                if ":" not in sig:
                    continue
                stype, sval = sig.split(":", 1)
                sdict: Dict[str, Any] = {"type": stype.strip(), "value": sval.strip()}
            elif isinstance(sig, dict):
                sdict = sig
            else:
                continue

            stype = str(sdict.get("type") or "").strip().lower()
            sval = str(sdict.get("value") or "").strip()
            sprio = int(sdict.get("priority", prio))
            if not stype or (not sval and stype != "flow_profile"):
                continue

            try:
                if stype in ("payload_ascii", "payload_hex", "payload_mixed"):
                    raw = parse_hex_or_ascii(stype, sval)
                    if raw:
                        eng.ac.add_pattern(raw, app_id, sprio)
                        eng.sig_breakdown["payload_ac"] += 1
                        eng.total_signatures += 1
                        eng.apps[app_id]["sig_count"] += 1
                elif stype == "user_agent":
                    raw = sval.lower().encode("utf-8")
                    eng.ua_ac.add_pattern(raw, app_id, sprio)
                    eng.sig_breakdown["user_agent"] += 1
                    eng.total_signatures += 1
                    eng.apps[app_id]["sig_count"] += 1
                elif stype == "regex":
                    eng.regex_rules.append((re.compile(sval.encode("latin1")), app_id, sprio))
                    eng.sig_breakdown["regex"] += 1
                    eng.total_signatures += 1
                    eng.apps[app_id]["sig_count"] += 1
                elif stype == "l7_proto":
                    eng.l7_map[sval.lower()] = app_id
                    eng.sig_breakdown["l7_proto"] += 1
                    eng.total_signatures += 1
                    eng.apps[app_id]["sig_count"] += 1
                elif stype == "ja3":
                    eng.ja3_map[sval.lower()] = app_id
                    eng.sig_breakdown["ja3"] += 1
                    eng.total_signatures += 1
                    eng.apps[app_id]["sig_count"] += 1
                elif stype == "ja4":
                    eng.ja4_map[sval.lower()] = app_id
                    eng.sig_breakdown["ja4"] += 1
                    eng.total_signatures += 1
                    eng.apps[app_id]["sig_count"] += 1
                elif stype == "ja4_ctx" and "@" in sval:
                    j4_p, dst_p = sval.lower().split("@", 1)
                    eng.ja4_ctx_map[(j4_p.strip(), dst_p.strip())] = app_id
                    eng.sig_breakdown["ja4"] += 1
                    eng.total_signatures += 1
                    eng.apps[app_id]["sig_count"] += 1
                elif stype == "cert_sha1":
                    eng.cert_sha1_map[sval.lower()] = app_id
                    eng.sig_breakdown["cert_sha1"] += 1
                    eng.total_signatures += 1
                    eng.apps[app_id]["sig_count"] += 1
                elif stype == "ja4_prefix":
                    eng.ja4_prefix_map.append((sval.lower(), app_id))
                    eng.sig_breakdown["ja4"] += 1
                    eng.total_signatures += 1
                    eng.apps[app_id]["sig_count"] += 1
                elif stype == "alpn":
                    eng.alpn_map[sval.lower()] = app_id
                    eng.sig_breakdown["alpn"] += 1
                    eng.total_signatures += 1
                    eng.apps[app_id]["sig_count"] += 1
                elif stype == "cidr":
                    eng.cidr.add_cidr(sval, app_id, sprio)
                    eng.sig_breakdown["cidr"] += 1
                    eng.total_signatures += 1
                    eng.apps[app_id]["sig_count"] += 1
                elif stype == "port":
                    # e.g. "udp/7204" or "tcp/50001-50018"
                    pr, pspec = sval.lower().split("/", 1)
                    if "-" in pspec:
                        lo, hi = pspec.split("-", 1)
                        eng.port_ranges.append((pr, int(lo), int(hi), app_id))
                    else:
                        eng.port_map[(pr, int(pspec))] = app_id
                    eng.sig_breakdown["port"] += 1
                    eng.total_signatures += 1
                    eng.apps[app_id]["sig_count"] += 1
                elif stype == "flow_profile":
                    prof = copy.deepcopy(sdict)
                    prof["app_id"] = app_id
                    prof["priority"] = sprio
                    eng.flow_profiles.append(prof)
                    eng.sig_breakdown["flow_profile"] += 1
                    eng.total_signatures += 1
                    eng.apps[app_id]["sig_count"] += 1
                elif stype == "byte_offset":
                    # Format: value="00:16|01:f1|02:03", optional proto="tcp", dport="80" or "20000-25000"
                    pairs: List[Tuple[int, int]] = []
                    for tok in sval.split("|"):
                        if ":" not in tok:
                            continue
                        off_s, hx_s = tok.split(":", 1)
                        pairs.append((int(off_s.strip()), int(hx_s.strip(), 16)))
                    if pairs:
                        b_proto = str(sdict.get("proto") or "").lower()
                        dp_s = str(sdict.get("dport") or "").strip()
                        lo_p, hi_p = 0, 65535
                        if dp_s:
                            if "-" in dp_s:
                                a_p, b_p = dp_s.split("-", 1)
                                lo_p, hi_p = int(a_p), int(b_p)
                            elif dp_s.isdigit():
                                lo_p = hi_p = int(dp_s)
                        eng.offset_rules.append((b_proto, lo_p, hi_p, pairs, app_id, sprio))
                        eng.sig_breakdown["byte_offset"] += 1
                        eng.total_signatures += 1
                        eng.apps[app_id]["sig_count"] += 1
                elif stype == "host_keyword":
                    eng.domains.add_keyword(sval, app_id, sprio)
                    eng.sig_breakdown["domain_opt"] += 1
                    eng.total_signatures += 1
                    eng.apps[app_id]["sig_count"] += 1
                elif stype in ("domain", "domain_exact"):
                    eng.domains.add_domain(sval, app_id, suffix=(stype == "domain"), priority=sprio)
                    eng.sig_breakdown["domain_opt"] += 1
                    eng.total_signatures += 1
                    eng.apps[app_id]["sig_count"] += 1
                elif stype == "domain_glob":
                    eng.domains.add_glob(sval, app_id, priority=sprio)
                    eng.sig_breakdown["domain_opt"] += 1
                    eng.total_signatures += 1
                    eng.apps[app_id]["sig_count"] += 1
            except Exception:
                continue

    def lookup_domain_all(self, host: str) -> List[Tuple[str, str, int, int]]:
        """All apps claiming `host`: [(app_name, category, priority, suffix_depth)] best first.

        Shared infrastructure domains (fqnovel.com claimed by both 番茄小说 and 红果短剧)
        return several candidates so the caller can arbitrate with per-device context.
        """
        if not host:
            return []
        eng = self.engine
        try:
            cands = eng.domains.lookup_all(str(host))
        except Exception:
            return []
        out: List[Tuple[str, str, int, int]] = []
        seen = set()
        for aid, prio, depth in cands:
            info = eng.apps.get(aid)
            if not info:
                continue
            nm = info.get("name") or ""
            ct = eng.categories.get(info.get("category"), info.get("category")) or ""
            if nm in self.aliases:
                nm, ct = self.aliases[nm]
            if not nm or nm in seen:
                continue
            seen.add(nm)
            out.append((nm, ct, int(prio), int(depth)))
        return out

    def lookup_domain_app(self, host: str) -> Optional[Tuple[str, str]]:
        """Resolve a hostname straight to (app_name, category) via the domain trie.

        Used to let a specific domain rule win over an aggregate bucket hit
        (e.g. `*-luna.douyinvod.com` -> 汽水音乐 beats a shared JA3/CIDR -> 字节监控).
        """
        if not host:
            return None
        eng = self.engine
        try:
            aid = eng.domains.lookup(str(host))
        except Exception:
            return None
        if not aid:
            return None
        info = eng.apps.get(aid)
        if not info:
            return None
        nm = info.get("name") or ""
        ct = eng.categories.get(info.get("category"), info.get("category")) or ""
        if nm in self.aliases:
            nm, ct = self.aliases[nm]
        if not nm:
            return None
        return (nm, ct)

    def identify(
        self,
        *,
        proto: str = "",
        sport: int = 0,
        dport: int = 0,
        dst_ip: str = "",
        payload: bytes = b"",
        l7_meta: Optional[L7PacketMeta] = None,
        ndpi_l7: str = "",
        host_hint: str = "",
        flow_stats: Optional[Dict[str, float]] = None,
        strict_no_domain: bool = False,
    ) -> Tuple[str, str, str]:
        """Identify (app_name, category_name, matched_layer) without generic HTTPS fallbacks.

        Returns ('未识别', '未识别', 'unknown') only when every layer misses.
        """
        eng = self.engine
        proto_l = (proto or "").lower()
        meta = l7_meta or (inspect_l7_payload(proto_l, payload) if payload else L7PacketMeta())

        def _resolve(aid: str, layer: str) -> Optional[Tuple[str, str, str]]:
            info = eng.apps.get(aid)
            if not info:
                return None
            nm = info["name"]
            ct_nm = eng.categories.get(info["category"], info["category"])
            if nm in self.aliases:
                nm, ct_nm = self.aliases[nm]
            return (nm, ct_nm, layer)

        def _refine_umbrella(res: Tuple[str, str, str]) -> Tuple[str, str, str]:
            """If an umbrella/shared-cloud app matched via JA3/L7/CIDR, refine via specific domain/SNI."""
            if strict_no_domain or res[0] not in UMBRELLA_APPS:
                return res
            cand_host = host_hint or meta.sni_hint
            if not cand_host:
                return res
            dom_aid = eng.domains.lookup(cand_host)
            if dom_aid:
                dom_res = _resolve(dom_aid, "domain_opt")
                if dom_res and dom_res[0] not in UMBRELLA_APPS:
                    return dom_res
            return res

        # Layer 1: Raw Payload Positional Byte-Offset, Aho-Corasick & Regex Signatures
        if payload:
            plen = len(payload)
            for b_proto, lo_p, hi_p, pairs, aid, _ in eng.offset_rules:
                if b_proto and b_proto != proto_l:
                    continue
                if lo_p > 0 and not (lo_p <= dport <= hi_p or lo_p <= sport <= hi_p):
                    continue
                matched_all = True
                for off, bval in pairs:
                    idx = off if off >= 0 else (plen + off)
                    if idx < 0 or idx >= plen or payload[idx] != bval:
                        matched_all = False
                        break
                if matched_all:
                    res = _resolve(aid, "payload_ac")
                    if res:
                        return _refine_umbrella(res)
            ac_hit = eng.ac.search_best(payload)
            if ac_hit:
                res = _resolve(ac_hit[0], "payload_ac")
                if res:
                    return _refine_umbrella(res)
            for rx, aid, _ in eng.regex_rules:
                if rx.search(payload):
                    res = _resolve(aid, "payload_regex")
                    if res:
                        return _refine_umbrella(res)

        # Layer 2: Cryptographic & Header Fingerprints (JA3 / JA4 / ALPN / User-Agent)
        if meta.ja3_hash and meta.ja3_hash in eng.ja3_map:
            res = _resolve(eng.ja3_map[meta.ja3_hash], "tls_ja3")
            if res:
                return _refine_umbrella(res)
        if meta.ja4_fp:
            ja4 = meta.ja4_fp.lower()
            exact = eng.ja4_map.get(ja4)
            if exact:
                res = _resolve(exact, "tls_ja4")
                if res:
                    return _refine_umbrella(res)
            for pref, aid in eng.ja4_prefix_map:
                if ja4.startswith(pref):
                    res = _resolve(aid, "tls_ja4")
                    if res:
                        return _refine_umbrella(res)
        if meta.user_agent:
            ua_hit = eng.ua_ac.search_best(meta.user_agent.lower().encode("utf-8"))
            if ua_hit:
                res = _resolve(ua_hit[0], "http_ua")
                if res:
                    return _refine_umbrella(res)
        if meta.alpn and meta.alpn.lower() in eng.alpn_map:
            res = _resolve(eng.alpn_map[meta.alpn.lower()], "tls_alpn")
            if res:
                return _refine_umbrella(res)

        # Layer 3: L7 Protocol Fingerprints (local L7 parser + external nDPI/ntopng)
        for cand_proto in (ndpi_l7, meta.l7_proto):
            if not cand_proto:
                continue
            for part in reversed([p.strip().lower() for p in cand_proto.split(".") if p.strip()]):
                if part in FORBIDDEN_GENERIC_APPS:
                    continue
                aid = eng.l7_map.get(part)
                if aid:
                    res = _resolve(aid, "l7_proto")
                    if res:
                        return _refine_umbrella(res)

        # Layer 4: Behavioral Flow-Characteristic Rules (packet size, symmetry, burstiness)
        if flow_stats and eng.flow_profiles:
            for prof in eng.flow_profiles:
                if self._match_flow_profile(prof, proto_l, sport, dport, flow_stats):
                    res = _resolve(prof["app_id"], "flow_profile")
                    if res:
                        return _refine_umbrella(res)

        # Layer 5a: Dedicated Non-Web Service Ports (checked before broad cloud CIDRs so
        # e.g. tcp/7844 -> Cloudflare Tunnel beats 198.41.128.0/17 -> Cloudflare, and
        # tcp/5683 -> 华为智慧生活 (IoT) beats generic cloud CIDRs; never matches 80/443/53!)
        for pnum in (dport, sport):
            if pnum <= 0 or pnum in (53, 80, 443, 8080, 8443):
                continue
            aid = eng.port_map.get((proto_l, pnum))
            if aid:
                res = _resolve(aid, "port")
                if res:
                    return _refine_umbrella(res)
            for rproto, lo, hi, raid in eng.port_ranges:
                if rproto == proto_l and lo <= pnum <= hi:
                    res = _resolve(raid, "port")
                    if res:
                        return _refine_umbrella(res)

        # Layer 5b: Official IPv4/IPv6 CIDR / ASN Radix Trie (100% DNS-independent!)
        if dst_ip:
            cidr_hit = eng.cidr.lookup(dst_ip)
            if cidr_hit:
                res = _resolve(cidr_hit[0], "ip_cidr")
                if res:
                    return _refine_umbrella(res)

        # Layer 7: Optional Domain Suffix/Exact Hint (can be turned OFF via strict_no_domain)
        if not strict_no_domain:
            cand_host = host_hint or meta.sni_hint
            if cand_host:
                aid = eng.domains.lookup(cand_host)
                if aid:
                    res = _resolve(aid, "domain_opt")
                    if res:
                        return res

        return ("未识别", "未识别", "unknown")

    @staticmethod
    def _match_flow_profile(
        prof: Dict[str, Any],
        proto: str,
        sport: int,
        dport: int,
        st: Dict[str, float],
    ) -> bool:
        req_proto = str(prof.get("proto") or "").lower()
        if req_proto and req_proto != proto:
            return False
        if "exclude_ports" in prof:
            excl = {int(x) for x in prof["exclude_ports"]}
            if sport in excl or dport in excl:
                return False
        checks = (
            ("min_dur", st.get("dur", 0.0) >= float(prof.get("min_dur", 0.0))),
            ("min_sym", st.get("sym", 0.0) >= float(prof.get("min_sym", 0.0))),
            ("max_sym", st.get("sym", 0.0) <= float(prof.get("max_sym", 1.0))),
            ("min_avg_pkt", st.get("avg_pkt", 0.0) >= float(prof.get("min_avg_pkt", 0.0))),
            ("max_avg_pkt", st.get("avg_pkt", 99999.0) <= float(prof.get("max_avg_pkt", 99999.0))),
            ("min_active", st.get("active", 0.0) >= float(prof.get("min_active", 0.0))),
            ("max_burst", st.get("burst", 1.0) <= float(prof.get("max_burst", 9999.0))),
            ("min_rate_bps", st.get("rate_bps", 0.0) >= float(prof.get("min_rate_bps", 0.0))),
        )
        return all(ok for key, ok in checks if key in prof)

    # ------------------------------------------------------------------
    # Dynamic CRUD for Unlimited Categories, Applications & Signatures
    # ------------------------------------------------------------------
    def upsert_custom_app(
        self,
        *,
        app_id: str,
        name: str,
        category_id: str,
        category_name: str = "",
        signatures: List[Any],
        priority: int = 120,
        replace_signatures: bool = False,
    ) -> Dict[str, Any]:
        if name.strip().lower() in FORBIDDEN_GENERIC_APPS:
            raise ValueError("禁止使用 HTTPS/TLS/HTTP 等笼统协议名称作为兜底应用名")
        self.create_snapshot("before_upsert")
        doc = self._read_json(self.custom_path)
        cats = doc.setdefault("categories", {})
        cats[category_id] = category_name or cats.get(category_id) or category_id
        apps: List[Dict[str, Any]] = doc.setdefault("apps", [])

        target = next((a for a in apps if str(a.get("id")) == app_id), None)
        if target is None:
            target = {"id": app_id, "name": name, "category": category_id, "priority": priority, "signatures": []}
            apps.append(target)
        else:
            target["name"] = name
            target["category"] = category_id
            target["priority"] = priority

        if replace_signatures:
            target["signatures"] = list(signatures)
        else:
            existing = {json.dumps(s, sort_keys=True, ensure_ascii=False) for s in target.get("signatures", [])}
            for s in signatures:
                key = json.dumps(s, sort_keys=True, ensure_ascii=False)
                if key not in existing:
                    target.setdefault("signatures", []).append(s)
                    existing.add(key)

        self._write_json_atomic(self.custom_path, doc)
        self.reload(force=True)
        return self.engine.apps.get(app_id, {"id": app_id, "name": name})

    def get_user_rules(self) -> Dict[str, Any]:
        if os.path.exists(self.user_rules_path):
            try:
                d = json.load(open(self.user_rules_path, "r", encoding="utf-8"))
                return {"aliases": d.get("aliases") or {}, "domains": d.get("domains") or {}}
            except Exception:
                pass
        return {"aliases": {}, "domains": {}}

    def save_user_rules(self, aliases: Dict[str, Any], domains: Dict[str, Any]) -> Dict[str, Any]:
        clean_a: Dict[str, List[str]] = {}
        clean_d: Dict[str, List[str]] = {}
        for k, v in (aliases or {}).items():
            ks = str(k).strip()
            if ks and isinstance(v, list) and len(v) >= 2 and str(v[0]).strip():
                if str(v[0]).strip().lower() not in FORBIDDEN_GENERIC_APPS:
                    clean_a[ks] = [str(v[0]).strip(), str(v[1]).strip() or "系统与网络"]
        for k, v in (domains or {}).items():
            ks = str(k).strip().lower().lstrip("*.").rstrip(".")
            if ks and "." in ks and isinstance(v, list) and len(v) >= 2 and str(v[0]).strip():
                if str(v[0]).strip().lower() not in FORBIDDEN_GENERIC_APPS:
                    clean_d[ks] = [str(v[0]).strip(), str(v[1]).strip() or "系统与网络"]
        self._write_json_atomic(self.user_rules_path, {"aliases": clean_a, "domains": clean_d})
        self.reload(force=True)
        return {
            "ok": True,
            "aliases_count": len(clean_a),
            "domains_count": len(clean_d),
            "message": f"已保存 {len(clean_a)} 条应用改名/合并规则、{len(clean_d)} 条自定义映射规则（已秒级热生效）",
        }

    def delete_custom_app(self, app_id: str) -> bool:
        doc = self._read_json(self.custom_path)
        apps = doc.get("apps") or []
        kept = [a for a in apps if str(a.get("id")) != app_id]
        if len(kept) == len(apps):
            return False
        self.create_snapshot("before_delete")
        doc["apps"] = kept
        self._write_json_atomic(self.custom_path, doc)
        self.reload(force=True)
        return True

    def learn_from_pcap(self, pcap_path: str, commit_app_id: str = "", commit_name: str = "", commit_cat: str = "learned") -> Dict[str, Any]:
        """Extract non-domain L7 fingerprints (JA3, JA4, ALPN, User-Agent, L7 magic, server CIDR) from PCAP."""
        ja3_counts: Dict[str, int] = collections.Counter()
        ja4_counts: Dict[str, int] = collections.Counter()
        alpn_counts: Dict[str, int] = collections.Counter()
        ua_counts: Dict[str, int] = collections.Counter()
        proto_counts: Dict[str, int] = collections.Counter()
        dst_ips: Dict[str, int] = collections.Counter()
        sni_Reference: Dict[str, int] = collections.Counter()
        total_pkts = 0

        for proto, _, _, dst_ip, _, payload in iter_pcap_l4_payloads(pcap_path):
            total_pkts += 1
            if not payload:
                continue
            meta = inspect_l7_payload(proto, payload)
            if meta.l7_proto:
                proto_counts[meta.l7_proto] += 1
            if meta.ja3_hash:
                ja3_counts[meta.ja3_hash] += 1
            if meta.ja4_fp:
                ja4_counts[meta.ja4_fp] += 1
            if meta.alpn:
                alpn_counts[meta.alpn] += 1
            if meta.user_agent:
                ua_counts[meta.user_agent] += 1
            if meta.sni_hint:
                sni_Reference[meta.sni_hint] += 1
            if dst_ip and not dst_ip.startswith(("10.", "192.168.", "172.16.", "127.", "fe80:", "224.", "239.")):
                dst_ips[dst_ip] += 1

        candidates: List[Dict[str, Any]] = []
        for h, cnt in ja3_counts.most_common(10):
            candidates.append({"type": "ja3", "value": h, "hits": cnt})
        for ua, cnt in ua_counts.most_common(10):
            candidates.append({"type": "user_agent", "value": ua, "hits": cnt})
        for ip_s, cnt in dst_ips.most_common(10):
            if ":" not in ip_s:
                prefix = ".".join(ip_s.split(".")[:3]) + ".0/24"
                candidates.append({"type": "cidr", "value": prefix, "hits": cnt})

        committed = False
        if commit_app_id and candidates:
            sigs = [{"type": c["type"], "value": c["value"]} for c in candidates]
            self.upsert_custom_app(
                app_id=commit_app_id,
                name=commit_name or commit_app_id,
                category_id=commit_cat,
                category_name="自学习应用",
                signatures=sigs,
            )
            committed = True

        return {
            "packets": total_pkts,
            "protocols": dict(proto_counts.most_common(15)),
            "ja3": dict(ja3_counts.most_common(10)),
            "ja4": dict(ja4_counts.most_common(10)),
            "alpn": dict(alpn_counts.most_common(10)),
            "user_agents": dict(ua_counts.most_common(10)),
            "sni_reference_only": dict(sni_Reference.most_common(10)),
            "candidate_signatures": candidates,
            "committed": committed,
        }

    def summary(self) -> Dict[str, Any]:
        eng = self.engine
        return {
            "category_count": len(eng.categories),
            "app_count": len(eng.apps),
            "signature_count": eng.total_signatures,
            "ac_pattern_count": eng.ac.pattern_count,
            "ac_max_pattern_len": eng.ac.max_pattern_length,
            "cidr_count": eng.cidr.count,
            "domain_opt_count": eng.domains.count,
            "breakdown": dict(eng.sig_breakdown),
            "categories": eng.categories,
            "limits": {
                "max_categories": "unlimited",
                "max_apps": "unlimited",
                "max_pattern_length": "unlimited",
                "max_signatures_per_app": "unlimited",
            },
        }
