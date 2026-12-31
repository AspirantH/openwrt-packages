"""Continuous Multi-Track Signature Auto-Learner & Upstream Updater for FlowWall.

Brings continuous, unattended signature growth to FlowWall (inspired by dpi-updater,
upgraded to Zero-OAF & Unlimited Non-Domain + CNAME Dual-Track Learning):

1. Track A (Non-Domain L7 Protocol Auto-Learn):
   Discovers new nDPI L7 application sub-protocols from live ntopng flows and registers
   `l7_proto` signatures automatically.
2. Track B (Non-Domain Server /24 & /48 CIDR Auto-Learn):
   When live L7 / payload DPI or verified active sessions confirm a dedicated public IP
   belongs to a specific non-CDN application, learns its `/24` (IPv4) or `/48` (IPv6) CIDR
   so future encrypted flows hit instantaneously on Packet #1 with zero DNS!
3. Track C (Generalized CNAME & Active Tunnel Attribution):
   Harvests CNAME chains from `/tmp/dnsq.log`, AdGuardHome `querylog.json`, and active
   OpenClash / ntopng sessions, attributing opaque CNAME targets across ALL 1,700+ apps
   in `SignatureDatabase` (no 4,000-entry hard cap!).
4. Track D (Upstream Online Sync with Pre-Snapshot & Auto-Rollback):
   Syncs upstream open-source GeoSite + nDPI definitions with multi-mirror fallback.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from .sigdb import FORBIDDEN_GENERIC_APPS, SignatureDatabase

# Multi-tenant cloud / generic CDN apps whose IPs are shared across many unrelated apps
# (we NEVER auto-pin a /24 CIDR solely to these generic cloud umbrellas if another app shares it,
#  and we only learn dedicated app CIDRs for concrete end-user applications!)
SHARED_INFRA_KEYWORDS = (
    "cdn", "cloud", "阿里云", "腾讯云", "华为云", "百度智能云", "京东云",
    "火山引擎", "cloudflare", "akamai", "fastly", "网宿", "代理", "节点",
)

# Generic shared-CDN host suffixes: many unrelated apps share these IPs, so pinning them
# to a single app (/32 CIDR) hijacks traffic from every other app on the same CDN.
CDN_HOST_KEYWORDS = (
    "cdnbuild.net", "cdnhwc1.com", "cdnhwc2.com", "cdnhwc3.com", "dbankcdn.cn", "dbankcdn.com",
    "queniubg.com", "queniuck.com", "queniuuf.com", "zijieapi.com", "pglstatp-toutiao.com",
    "ctlcdn.cn", "douyinvod.com", "douyinpic.com", "bytedns1.com", "pstatp.com",
    "byteimg.com", "snssdk.com", "bytecdntp.com", "byteimgfvs.com", "douyincdn.com",
)

UPSTREAM_GEOSITE_MIRRORS = [
    ("Loyalsoldier GeoSite (jsDelivr)", "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat"),
    ("Loyalsoldier GeoSite (Fastly)", "https://fastly.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat"),
]


class AutoLearner:
    """Manages `/etc/flowwall/signatures/auto_learned.json` and `/var/lib/flowwall/learn_state.json`."""

    def __init__(self, config_dir: str, data_dir: str, sigdb: SignatureDatabase) -> None:
        self.config_dir = config_dir
        self.data_dir = data_dir
        self.sigdb = sigdb
        os.makedirs(self.data_dir, exist_ok=True)
        self.auto_sig_path = os.path.join(self.sigdb.sig_dir, "auto_learned.json")
        self.state_path = os.path.join(self.data_dir, "learn_state.json")
        self.log_path = os.path.join(self.data_dir, "updater.log")

    def log(self, message: str) -> None:
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] {message}\n"
        try:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(line)
            if os.path.getsize(self.log_path) > 262144:
                lines = open(self.log_path, "r", encoding="utf-8", errors="ignore").readlines()[-600:]
                with open(self.log_path + ".tmp", "w", encoding="utf-8") as f:
                    f.writelines(lines)
                os.replace(self.log_path + ".tmp", self.log_path)
        except Exception:
            pass

    def get_logs(self, limit: int = 120) -> List[str]:
        if not os.path.isfile(self.log_path):
            return []
        try:
            with open(self.log_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.read().splitlines()
            return lines[-limit:]
        except Exception:
            return []

    def sync_cron(self, cfg: Dict[str, Any]) -> Dict[str, Any]:
        cron_p = "/etc/crontabs/root"
        if not os.path.exists(os.path.dirname(cron_p)):
            return {"ok": True, "cron": [], "message": "本地测试环境跳过 cron 写入"}
        lines: List[str] = []
        if os.path.isfile(cron_p):
            for ln in open(cron_p, "r", encoding="utf-8", errors="ignore"):
                s = ln.strip()
                if s and "# flowwall-online" not in s and "# flowwall-learn" not in s:
                    lines.append(s)
        added_cron: List[str] = []
        if cfg.get("online_update_enabled", True):
            sched = str(cfg.get("online_schedule") or "daily")
            hr = max(0, min(23, int(cfg.get("online_update_hour", 4))))
            if sched == "6h":
                expr = "35 */6 * * *"
            elif sched == "12h":
                expr = "35 */12 * * *"
            elif sched == "3d":
                expr = f"35 {hr} */3 * *"
            elif sched == "weekly":
                expr = f"35 {hr} * * 0"
            else:
                expr = f"35 {hr} * * *"
            c_ln = f"{expr} /usr/bin/flowwall-ctl update-online >/dev/null 2>&1 # flowwall-online"
            lines.append(c_ln)
            added_cron.append(c_ln)
        # The daemon schedules learning. Avoid a second concurrent cron job.
        try:
            with open(cron_p + ".tmp", "w", encoding="utf-8") as f:
                for ln in lines:
                    f.write(ln + "\n")
            os.replace(cron_p + ".tmp", cron_p)
            subprocess.run(["/etc/init.d/cron", "reload"], capture_output=True, timeout=5)
            self.log(f"自动化计划已同步: {' | '.join(added_cron) if added_cron else '已停用定时任务'}")
        except Exception as exc:
            return {"ok": False, "cron": added_cron, "message": str(exc)}
        return {"ok": True, "cron": added_cron, "message": "自动化更新与自学习定时计划已生效"}

    def _count_disk_learned(self) -> Tuple[int, int]:
        """Fast mtime-cached count of (non_domain_sigs, domain_sigs) across auto_learned + l7fp_learned."""
        l7fp_p = getattr(self.sigdb, "l7fp_learned_path", os.path.join(self.sigdb.sig_dir, "l7fp_learned.json"))
        ai_p = getattr(self.sigdb, "ai_learned_path", os.path.join(self.sigdb.sig_dir, "ai_learned.json"))
        try:
            mt1 = os.path.getmtime(self.auto_sig_path) if os.path.exists(self.auto_sig_path) else 0.0
            mt2 = os.path.getmtime(l7fp_p) if os.path.exists(l7fp_p) else 0.0
            mt3 = os.path.getmtime(ai_p) if os.path.exists(ai_p) else 0.0
        except OSError:
            mt1 = mt2 = mt3 = 0.0
        cache = getattr(self, "_disk_cnt_cache", None)
        if cache is not None and cache[0] == (mt1, mt2, mt3):
            return cache[1], cache[2]
        tot_nondom = 0
        tot_dom = 0
        if mt1 > 0:
            try:
                d = json.load(open(self.auto_sig_path, "r", encoding="utf-8"))
                for a in (d.get("apps") or []):
                    for s in (a.get("signatures") or []):
                        if isinstance(s, dict):
                            if s.get("type") in ("domain", "domain_exact"):
                                tot_dom += 1
                            else:
                                tot_nondom += 1
            except Exception:
                pass
        if mt2 > 0:
            try:
                l7d = json.load(open(l7fp_p, "r", encoding="utf-8"))
                for a in (l7d.get("apps") or []):
                    tot_nondom += len(a.get("signatures") or [])
            except Exception:
                pass
        if mt3 > 0:
            try:
                aid = json.load(open(ai_p, "r", encoding="utf-8"))
                for a in (aid.get("apps") or []):
                    for s in (a.get("signatures") or []):
                        if isinstance(s, dict):
                            if s.get("type") in ("domain", "domain_exact"):
                                tot_dom += 1
                            else:
                                tot_nondom += 1
            except Exception:
                pass
        self._disk_cnt_cache = ((mt1, mt2, mt3), tot_nondom, tot_dom)
        return tot_nondom, tot_dom

    def refresh_learned_counts(self, added: int = 0) -> None:
        """Sync learn_state.json immediately when L7 fingerprint auto-learning writes new rules."""
        tot_nondom, tot_dom = self._count_disk_learned()
        tot = tot_nondom + tot_dom
        st = self.load_state()
        if tot == st.get("total_learned_sigs") and added <= 0:
            return
        st["last_learn_ts"] = int(time.time())
        st["last_learn_ok"] = True
        if added > 0:
            st["last_learn_added"] = int(added)
        st["total_learned_sigs"] = tot
        st["learned_non_domain"] = tot_nondom
        st["learned_cname_domains"] = tot_dom
        st["last_learn_msg"] = (
            f"自学习完成: 累计 {tot} 条 "
            f"(非域名 CIDR/L7/JA4 特征 {tot_nondom} 条 · CNAME溯源 {tot_dom} 条)"
            + (f"，本次新增 +{added} 条" if added > 0 else "")
        )
        self.save_state(st)

    def load_state(self) -> Dict[str, Any]:
        default = {
            "auto_learn_enabled": True,
            "learn_interval_min": 10,
            "last_learn_ts": 0,
            "last_learn_ok": True,
            "last_learn_added": 0,
            "last_learn_msg": "等待首次自学习",
            "total_learned_sigs": 0,
            "learned_non_domain": 0,
            "learned_cname_domains": 0,
            "last_online_ts": 0,
            "last_online_ok": True,
            "last_online_msg": "尚未执行在线同步",
        }
        if os.path.exists(self.state_path):
            try:
                with open(self.state_path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict):
                    default.update(d)
            except Exception:
                pass
        disk_nd, disk_dom = self._count_disk_learned()
        if disk_nd + disk_dom > 0 and (disk_nd + disk_dom != int(default.get("total_learned_sigs") or 0)):
            default["learned_non_domain"] = disk_nd
            default["learned_cname_domains"] = disk_dom
            default["total_learned_sigs"] = disk_nd + disk_dom
        return default

    def save_state(self, st: Dict[str, Any]) -> None:
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.state_path)

    def _load_auto_doc(self) -> Dict[str, Any]:
        if os.path.exists(self.auto_sig_path):
            try:
                with open(self.auto_sig_path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict):
                    return d
            except Exception:
                pass
        return {"categories": {"auto_learned": "自学习特征"}, "apps": []}

    def _save_auto_doc(self, doc: Dict[str, Any]) -> None:
        tmp = self.auto_sig_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.auto_sig_path)

    @staticmethod
    def _is_public_unicast(ip_s: str) -> Optional[str]:
        """Return exact `/32` (IPv4) or `/128` (IPv6) CIDR if `ip_s` is a global public unicast IP.

        Using exact host prefixes (`/32` / `/128`) prevents false attribution across
        shared regional ISP / CDN `/24` edge pools (e.g. China Unicom 58.144.x.0/24).
        """
        try:
            addr = ipaddress.ip_address(ip_s.strip())
        except ValueError:
            return None
        if not addr.is_global or addr.is_multicast or addr.is_loopback or addr.is_private:
            return None
        if addr.version == 4 and str(addr).startswith(("198.18.", "198.19.", "100.64.")):
            return None
        return f"{addr}/32" if addr.version == 4 else f"{addr}/128"

    @staticmethod
    def _is_shared_cdn_host(host: str) -> bool:
        low = (host or "").strip().lower().rstrip(".")
        if not low:
            return False
        return any(k in low for k in CDN_HOST_KEYWORDS)

    def _cdn_dns_ips(self) -> Set[str]:
        """Cached set of public IPs that dnsmasq resolved to a shared-CDN hostname."""
        now = time.time()
        cache = getattr(self, "_cdn_ip_cache", None)
        if cache is not None and now - cache[1] < 300.0:
            return cache[0]
        ips: Set[str] = set()
        path = "/tmp/dnsq.log"
        try:
            st = os.stat(path)
            if st.st_size > 0:
                with open(path, "rb") as f:
                    f.seek(max(0, st.st_size - 512 * 1024))
                    chunk = f.read().decode("utf-8", errors="ignore")
                for line in chunk.splitlines():
                    m = re.search(r"reply\s+(\S+)\s+is\s+([0-9.]+)\s*$", line)
                    if m and self._is_shared_cdn_host(m.group(1)):
                        ips.add(m.group(2))
        except Exception:
            pass
        self._cdn_ip_cache = (ips, now)
        return ips

    @staticmethod
    def _is_shared_infra(app_name: str) -> bool:
        low = app_name.lower()
        return any(k in low for k in SHARED_INFRA_KEYWORDS)

    def learn_now(
        self,
        live_ntop_flows: Optional[List[Dict[str, Any]]] = None,
        live_clash_conns: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Run one multi-track local auto-learning pass and hot-reload SignatureDatabase."""
        self.sigdb.reload(force=False)
        eng = self.sigdb.engine

        doc = self._load_auto_doc()
        cats: Dict[str, str] = doc.setdefault("categories", {"auto_learned": "自学习特征"})
        apps_list: List[Dict[str, Any]] = doc.setdefault("apps", [])
        app_by_name: Dict[str, Dict[str, Any]] = {str(a.get("name")): a for a in apps_list if a.get("name")}

        existing_sigs: Set[Tuple[str, str, str]] = set()
        cidr_owner: Dict[str, str] = {}
        shared_cidrs: Set[str] = set(doc.get("shared_cidrs") or [])
        for a in apps_list:
            aname = str(a.get("name") or "")
            for s in (a.get("signatures") or []):
                if isinstance(s, dict):
                    st_t = str(s.get("type") or "")
                    sv_v = str(s.get("value") or "")
                    existing_sigs.add((aname, st_t, sv_v))
                    if st_t == "cidr":
                        cidr_owner[sv_v] = aname

        added_nondom = 0
        added_dom = 0

        def _evict_shared_cidr(cval: str) -> None:
            shared_cidrs.add(cval)
            owner = cidr_owner.pop(cval, None)
            if owner and owner in app_by_name:
                ent = app_by_name[owner]
                ent["signatures"] = [
                    s for s in (ent.get("signatures") or [])
                    if not (isinstance(s, dict) and s.get("type") == "cidr" and s.get("value") == cval)
                ]
                existing_sigs.discard((owner, "cidr", cval))

        def _add_learned_sig(app_name: str, cat_id: str, cat_name: str, stype: str, sval: str) -> bool:
            if not app_name or app_name == "未识别" or app_name.strip().lower() in FORBIDDEN_GENERIC_APPS:
                return False
            if stype == "cidr":
                if sval in shared_cidrs:
                    return False
                if sval.split("/")[0] in self._cdn_dns_ips():
                    shared_cidrs.add(sval)
                    return False
                prev_owner = cidr_owner.get(sval)
                if prev_owner and prev_owner != app_name:
                    # Multi-app shared CDN IP detected! Evict from static CIDR pinning to prevent cross-app false positives
                    _evict_shared_cidr(sval)
                    return False
            key = (app_name, stype, sval)
            if key in existing_sigs:
                return False
            # Skip if already natively matched in builtin/learned compiled engine
            if stype == "l7_proto" and sval.lower() in eng.l7_map:
                return False
            if stype == "domain" and eng.domains.lookup(sval) is not None:
                return False

            cats[cat_id] = cat_name or cats.get(cat_id) or "自学习特征"
            entry = app_by_name.get(app_name)
            if entry is None:
                aid = "auto_" + re.sub(r"[^\w]+", "_", app_name.lower()).strip("_")
                if not aid or aid == "auto":
                    aid = f"auto_{abs(hash(app_name)) % 1000000}"
                entry = {
                    "id": aid,
                    "name": app_name,
                    "category": cat_id,
                    "priority": 108,
                    "signatures": [],
                }
                apps_list.append(entry)
                app_by_name[app_name] = entry
            entry.setdefault("signatures", []).append({"type": stype, "value": sval})
            existing_sigs.add(key)
            if stype == "cidr":
                cidr_owner[sval] = app_name
            return True

        # ------------------------------------------------------------------
        # Track 0: FlowWall-native live L7 sniffer dedicated public IPs
        #          (works on ANY clean OpenWrt router with ZERO ntopng/OpenClash/dnsq.log!)
        # ------------------------------------------------------------------
        native_cand_p = "/tmp/flowwall/native_learn_candidates.json"
        if os.path.exists(native_cand_p):
            try:
                nc = json.load(open(native_cand_p, "r", encoding="utf-8"))
                for row in (nc.get("dedicated_ips") or []):
                    if not isinstance(row, list) or len(row) < 3:
                        continue
                    sip, anm, acat = str(row[0]), str(row[1]), str(row[2])
                    if not anm or anm == "未识别" or self._is_shared_infra(anm):
                        continue
                    cidr_c = self._is_public_unicast(sip)
                    if cidr_c:
                        if _add_learned_sig(anm, "auto_learned", acat or "自学习特征", "cidr", cidr_c):
                            added_nondom += 1
            except Exception:
                pass
        elif os.path.exists("/tmp/flowwall/status.json"):
            try:
                st_doc = json.load(open("/tmp/flowwall/status.json", "r", encoding="utf-8"))
                for a in ((st_doc.get("app_windows") or {}).get("24h") or [])[:60]:
                    anm = str(a.get("app") or "")
                    acat = str(a.get("category") or "自学习特征")
                    lf = a.get("last_flow") or {}
                    sip = str(lf.get("dst") or "")
                    if not anm or anm == "未识别" or self._is_shared_infra(anm):
                        continue
                    cidr_c = self._is_public_unicast(sip)
                    if cidr_c:
                        if _add_learned_sig(anm, "auto_learned", acat, "cidr", cidr_c):
                            added_nondom += 1
            except Exception:
                pass

        # ------------------------------------------------------------------
        # Track 1 & 2: Harvest live ntopng L7 protocols + dedicated server CIDRs
        # ------------------------------------------------------------------
        ntop_rows = live_ntop_flows
        if ntop_rows is None:
            ntop_rows = self._fetch_ntopng_flows()

        for fl in ntop_rows:
            srv = fl.get("server") or {}
            pr = fl.get("protocol") or {}
            sip = str(srv.get("ip") or "")
            sname = str(srv.get("name") or "").strip().lower().rstrip(".")
            l7_raw = str(pr.get("l7") or "")

            parts = [p.strip() for p in l7_raw.split(".") if p.strip()]
            specific_l7 = ""
            for p in reversed(parts):
                if p.lower() not in FORBIDDEN_GENERIC_APPS and p.lower() not in ("dns", "ntp", "icmp", "icmpv6", "mdns", "ssdp", "tooearly", "http_proxy", "http_connect"):
                    specific_l7 = p
                    break

            # Track 1: New nDPI L7 protocol tag not yet in FlowWall!
            if specific_l7 and specific_l7.lower() not in eng.l7_map:
                if _add_learned_sig(specific_l7, "auto_l7", "nDPI七层自学习", "l7_proto", specific_l7.lower()):
                    added_nondom += 1

            # Track 2: Learn dedicated public /24 or /48 CIDR from confirmed L7 / SNI app!
            cidr_cand = self._is_public_unicast(sip)
            if cidr_cand:
                matched_app_id = eng.l7_map.get(specific_l7.lower()) if specific_l7 else None
                if not matched_app_id and sname and "." in sname and not sname.replace(".", "").isdigit():
                    matched_app_id = eng.domains.lookup(sname)
                if matched_app_id and matched_app_id in eng.apps:
                    ainfo = eng.apps[matched_app_id]
                    if self._is_shared_cdn_host(sname):
                        continue
                    if not self._is_shared_infra(ainfo["name"]):
                        if _add_learned_sig(ainfo["name"], ainfo["category"], ainfo["category_name"], "cidr", cidr_cand):
                            added_nondom += 1

        # ------------------------------------------------------------------
        # Track 2b: Harvest OpenClash active connections (real remote IP CIDRs & sniffed hosts)
        # ------------------------------------------------------------------
        clash_rows = live_clash_conns if live_clash_conns is not None else self._fetch_clash_conns()
        for c in clash_rows:
            md = c.get("metadata") or {}
            host = str(md.get("host") or md.get("sniffHost") or "").strip().lower().rstrip(".")
            rdst = str(md.get("remoteDestination") or md.get("destinationIP") or "").strip()
            if host and "." in host:
                aid = eng.domains.lookup(host)
                if aid and aid in eng.apps:
                    ainfo = eng.apps[aid]
                    # If remoteDestination is a real public IP (not proxy server IP — check rule/chains)
                    chains = [str(x).lower() for x in (c.get("chains") or [])]
                    if any("direct" in ch for ch in chains):
                        if self._is_shared_cdn_host(host):
                            continue
                        cidr_c = self._is_public_unicast(rdst)
                        if cidr_c and not self._is_shared_infra(ainfo["name"]):
                            if _add_learned_sig(ainfo["name"], ainfo["category"], ainfo["category_name"], "cidr", cidr_c):
                                added_nondom += 1

        # ------------------------------------------------------------------
        # Track 3: Generalized CNAME-chain attribution across ALL 1,700+ apps
        #          (from /tmp/dnsq.log AND AdGuardHome querylog.json)
        # ------------------------------------------------------------------
        for orig_q, cname_t, resolved_ip in self._harvest_dns_cnames():
            aid = eng.domains.lookup(orig_q)
            if not aid or aid not in eng.apps:
                continue
            ainfo = eng.apps[aid]
            # Learn opaque CNAME target domain (if 2+ labels and not already known)
            if cname_t and "." in cname_t and eng.domains.lookup(cname_t) is None:
                # Register 3-label or full CNAME host so we don't over-claim an entire shared CDN root!
                labels = cname_t.split(".")
                learn_dom = ".".join(labels[-3:]) if len(labels) >= 3 else cname_t
                if not self._is_shared_infra(learn_dom):
                    if _add_learned_sig(ainfo["name"], ainfo["category"], ainfo["category_name"], "domain", learn_dom):
                        added_dom += 1
            # Learn dedicated public IP /24 CIDR for non-CDN apps!
            if resolved_ip and not self._is_shared_infra(ainfo["name"]):
                cidr_c = self._is_public_unicast(resolved_ip)
                if cidr_c:
                    if _add_learned_sig(ainfo["name"], ainfo["category"], ainfo["category_name"], "cidr", cidr_c):
                        added_nondom += 1

        doc["shared_cidrs"] = sorted(shared_cidrs)[-2000:]
        doc["apps"] = [a for a in apps_list if a.get("signatures")]
        total_added = added_nondom + added_dom
        self._save_auto_doc(doc)
        self.sigdb.reload(force=True)

        # Count totals in auto_learned.json + l7fp_learned.json (JA3/JA4/JA4_CTX)
        tot_nondom = 0
        tot_dom = 0
        for a in apps_list:
            for s in (a.get("signatures") or []):
                if isinstance(s, dict):
                    if s.get("type") in ("domain", "domain_exact"):
                        tot_dom += 1
                    else:
                        tot_nondom += 1
        l7fp_p = getattr(self.sigdb, "l7fp_learned_path", os.path.join(self.config_dir, "signatures", "l7fp_learned.json"))
        if os.path.exists(l7fp_p):
            try:
                l7d = json.load(open(l7fp_p, "r", encoding="utf-8"))
                for a in (l7d.get("apps") or []):
                    tot_nondom += len(a.get("signatures") or [])
            except Exception:
                pass

        st = self.load_state()
        st["last_learn_ts"] = int(time.time())
        st["last_learn_ok"] = True
        st["last_learn_added"] = total_added
        st["total_learned_sigs"] = tot_nondom + tot_dom
        st["learned_non_domain"] = tot_nondom
        st["learned_cname_domains"] = tot_dom
        st["last_learn_msg"] = (
            f"自学习完成: 累计 {tot_nondom + tot_dom} 条 "
            f"(非域名 CIDR/L7 特征 {tot_nondom} 条 · CNAME溯源 {tot_dom} 条)，"
            f"本次新增 +{total_added} 条"
        )
        self.save_state(st)
        if total_added > 0 or st.get("last_learn_logged", 0) == 0:
            self.log(st["last_learn_msg"] + f" · 当前引擎总特征 {self.sigdb.engine.total_signatures} 条")
            st["last_learn_logged"] = int(time.time())
            self.save_state(st)
        return {
            "ok": True,
            "added": total_added,
            "added_non_domain": added_nondom,
            "added_domain": added_dom,
            "total_learned": tot_nondom + tot_dom,
            "learned_non_domain": tot_nondom,
            "learned_cname_domains": tot_dom,
            "total_engine_signatures": self.sigdb.engine.total_signatures,
            "message": st["last_learn_msg"],
        }

    def update_online(self) -> Dict[str, Any]:
        """Sync latest upstream open-source signatures + run local auto-learn with pre-snapshot safety."""
        before_count = self.sigdb.engine.total_signatures
        snap_dir = self.sigdb.create_snapshot("pre_online_update")
        source_used = ""

        try:
            # If router has build_ext_domains.py, refresh upstream GeoSite -> convert cleanly into FlowWall learned.json
            gs_tmp = "/tmp/flowwall_geosite.dat"
            downloaded = False
            for label, url in UPSTREAM_GEOSITE_MIRRORS:
                r = subprocess.run(
                    ["curl", "-fsSL", "--max-time", "35", "-o", gs_tmp, url],
                    capture_output=True,
                )
                if r.returncode == 0 and os.path.exists(gs_tmp) and os.path.getsize(gs_tmp) > 100000:
                    downloaded = True
                    source_used = label
                    break

            if downloaded and os.path.exists("/etc/local-sec/build_ext_domains.py"):
                # Build into a temporary JSON or refresh ext_domains without touching OAF
                subprocess.run(["/usr/bin/python3", "/etc/local-sec/build_ext_domains.py", gs_tmp], capture_output=True, timeout=90)
            if os.path.exists(gs_tmp):
                os.remove(gs_tmp)

            # Import open-source nDPI L7 + GeoSite definitions into FlowWall's learned.json
            self.import_ext_catalog("/etc/local-sec/ext_domains.json")
            learn_res = self.learn_now()
            self.sigdb.reload(force=True)
            after_count = self.sigdb.engine.total_signatures

            if before_count > 0 and after_count < int(before_count * 0.8):
                self.sigdb.rollback_latest()
                raise RuntimeError(f"更新后特征数异常下降 ({before_count} -> {after_count})，已自动安全回滚")

            st = self.load_state()
            st["last_online_ts"] = int(time.time())
            st["last_online_ok"] = True
            st["last_online_msg"] = (
                f"在线同步成功 ({source_used or '本地开源目录'}): "
                f"引擎总特征 {before_count} -> {after_count} 条，"
                f"自学习累计 {learn_res['total_learned']} 条"
            )
            self.save_state(st)
            self.log(st["last_online_msg"])
            return {
                "ok": True,
                "before": before_count,
                "after": after_count,
                "added": after_count - before_count,
                "snapshot": os.path.basename(snap_dir),
                "message": st["last_online_msg"],
            }
        except Exception as exc:
            st = self.load_state()
            st["last_online_ts"] = int(time.time())
            st["last_online_ok"] = False
            st["last_online_msg"] = f"在线更新失败: {exc}"
            self.save_state(st)
            self.log(st["last_online_msg"])
            return {"ok": False, "message": st["last_online_msg"]}

    def sync_user_oaf_assets(
        self,
        cfg_paths: Tuple[str, ...] = ("/etc/local-sec/deduped-20261227.cfg",),
        src_icon_dir: str = "",
        dst_icon_dir: str = "/www/luci-static/resources/flowwall/app_icons",
    ) -> Dict[str, Any]:
        """Import user's curated `.cfg` features & app icons into FlowWall's standalone storage."""
        import shutil as _shutil

        copied_icons = 0
        if os.path.isdir(src_icon_dir):
            os.makedirs(dst_icon_dir, exist_ok=True)
            for fn in os.listdir(src_icon_dir):
                sp = os.path.join(src_icon_dir, fn)
                dp = os.path.join(dst_icon_dir, fn)
                if os.path.isfile(sp) and fn.endswith((".png", ".svg", ".webp", ".json")):
                    _shutil.copy2(sp, dp)
                    if not fn.endswith(".json"):
                        copied_icons += 1

        cats: Dict[str, str] = {}
        cat_num_map: Dict[int, str] = {}
        apps_map: Dict[str, Dict[str, Any]] = {}
        imported_sigs = 0
        byte_sigs = 0

        for path in cfg_paths:
            if not os.path.isfile(path):
                continue
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for raw in f:
                    line = raw.strip()
                    if not line:
                        continue
                    if line.startswith("#class "):
                        ps = line.split()
                        if len(ps) >= 4 and ps[2].isdigit():
                            cid = f"u_cat_{ps[2]}"
                            cats[cid] = ps[3]
                            cat_num_map[int(ps[2])] = cid
                        continue
                    if line.startswith("#"):
                        continue
                    m = re.match(r"^(\d+)~([^:]+):\[(.*)\]$", line)
                    if not m:
                        continue
                    aid_num, aname, rules_blob = m.groups()
                    aname = aname.strip()
                    if not aname or aname.lower() in FORBIDDEN_GENERIC_APPS:
                        continue
                    if (aid_num, aname) in {("12084", "传奇页游"), ("15060", "妩媚直播"), ("15071", "水晶直播")}:
                        continue

                    cnum = int(aid_num) // 1000
                    cid = cat_num_map.get(cnum, "u_cat_other")
                    cats.setdefault(cid, "其他应用")

                    fw_aid = f"ucfg_{aid_num}"
                    entry = apps_map.get(fw_aid)
                    if entry is None:
                        entry = {
                            "id": fw_aid,
                            "oaf_id": int(aid_num),
                            "name": aname,
                            "category": cid,
                            "priority": 145,
                            "signatures": [],
                        }
                        apps_map[fw_aid] = entry

                    seen_local: Set[str] = {json.dumps(x, sort_keys=True) for x in entry["signatures"]}

                    def _push(sig_obj: Dict[str, Any], is_byte: bool = False) -> None:
                        nonlocal imported_sigs, byte_sigs
                        k_s = json.dumps(sig_obj, sort_keys=True)
                        if k_s not in seen_local:
                            entry["signatures"].append(sig_obj)
                            seen_local.add(k_s)
                            imported_sigs += 1
                            if is_byte:
                                byte_sigs += 1

                    # Rule format: proto;sport;dport;host;request;dict;search_str;ignore
                    for r_tok in rules_blob.split(","):
                        r_tok = r_tok.strip()
                        if not r_tok:
                            continue
                        flds = r_tok.split(";")
                        while len(flds) < 8:
                            flds.append("")
                        proto_f, sport_f, dport_f, host_f, req_f, dict_f, search_f, ign_f = [x.strip() for x in flds[:8]]
                        if ign_f == "1":
                            continue
                        proto_l = proto_f.lower() if proto_f.lower() in ("tcp", "udp") else ""

                        # 1) Positional byte-offset signature (e.g. 00:ab|01:00|02:00|03:00)
                        if dict_f and ":" in dict_f:
                            _push({
                                "type": "byte_offset",
                                "proto": proto_l,
                                "dport": dport_f or sport_f,
                                "value": dict_f,
                            }, is_byte=True)

                        # 2) Request URI / Payload search string -> Aho-Corasick
                        if req_f and len(req_f) >= 3:
                            _push({"type": "payload_ascii", "value": req_f}, is_byte=True)
                        if search_f and len(search_f) >= 3:
                            _push({"type": "payload_ascii", "value": search_f}, is_byte=True)

                        # 3) Dedicated non-web port rule (when no host/payload condition is required)
                        if not host_f and not req_f and not dict_f and not search_f and proto_l:
                            pspec = dport_f or sport_f
                            if pspec and pspec not in ("80", "443", "8080", "8443", "53"):
                                _push({"type": "port", "value": f"{proto_l}/{pspec}"}, is_byte=True)

                        # 4) Host / SNI domain or keyword
                        if host_f:
                            hl = host_f.lower().lstrip("*.").rstrip(".")
                            if "." in hl and re.fullmatch(r"[\w.-]+", hl):
                                _push({"type": "domain", "value": hl})
                            elif len(hl) >= 3:
                                _push({"type": "host_keyword", "value": hl})

        kept_apps = [a for a in apps_map.values() if a.get("signatures")]
        doc = {"categories": cats, "apps": kept_apps}
        tmp = self.sigdb.private_imported_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False)
        os.replace(tmp, self.sigdb.private_imported_path)

        # Also enrich icon name_map.json with any newly named apps from `.cfg`
        nm_path = os.path.join(dst_icon_dir, "name_map.json")
        if os.path.isdir(dst_icon_dir):
            nm_data: Dict[str, Any] = {}
            if os.path.isfile(nm_path):
                try:
                    nm_data = json.load(open(nm_path, "r", encoding="utf-8"))
                except Exception:
                    nm_data = {}
            for a in kept_apps:
                oid = a.get("oaf_id")
                if oid and os.path.isfile(os.path.join(dst_icon_dir, f"{oid}.png")):
                    nm_data.setdefault(a["name"], oid)
            with open(nm_path + ".tmp", "w", encoding="utf-8") as f:
                json.dump(nm_data, f, ensure_ascii=False)
            os.replace(nm_path + ".tmp", nm_path)

        self.sigdb.reload(force=True)
        msg = (
            f"已同步本机自制图标与特征库: 图标 {copied_icons} 个 · "
            f"应用 {len(kept_apps)} 个 · 特征 {imported_sigs} 条 (其中报文字节/偏移/端口特征 {byte_sigs} 条) · "
            f"引擎总特征 {self.sigdb.engine.total_signatures} 条"
        )
        self.log(msg)
        return {
            "ok": True,
            "copied_icons": copied_icons,
            "imported_apps": len(kept_apps),
            "imported_signatures": imported_sigs,
            "byte_signatures": byte_sigs,
            "total_engine_signatures": self.sigdb.engine.total_signatures,
            "message": msg,
        }

    def import_ext_catalog(self, ext_path: str) -> int:
        if not os.path.exists(ext_path):
            return 0
        ext = json.load(open(ext_path, "r", encoding="utf-8"))
        cats: Dict[str, str] = {}
        apps_map: Dict[str, Dict[str, Any]] = {}

        def _ensure(aname: str, cname: str) -> Optional[Dict[str, Any]]:
            if not aname or aname.strip().lower() in FORBIDDEN_GENERIC_APPS:
                return None
            aid = "os_" + aname.strip().lower()
            cid = "os_" + (cname or "其他").strip()
            cats[cid] = (cname or "其他").strip()
            if aid not in apps_map:
                apps_map[aid] = {"id": aid, "name": aname.strip(), "category": cid, "priority": 95, "signatures": []}
            return apps_map[aid]

        for pk, pair in (ext.get("ndpi_l7") or {}).items():
            if isinstance(pair, list) and len(pair) >= 2:
                ap = _ensure(str(pair[0]), str(pair[1]))
                if ap is not None:
                    ap["signatures"].append({"type": "l7_proto", "value": str(pk).lower()})

        ext_apps = ext.get("apps") or []
        for dom, idx in (ext.get("domains") or {}).items():
            if isinstance(idx, int) and 0 <= idx < len(ext_apps):
                pair = ext_apps[idx]
                ap = _ensure(str(pair[0]), str(pair[1]))
                if ap is not None:
                    ap["signatures"].append({"type": "domain", "value": str(dom).lower()})

        doc = {"categories": cats, "apps": list(apps_map.values())}
        tmp = self.sigdb.learned_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False)
        os.replace(tmp, self.sigdb.learned_path)
        return len(apps_map)

    @staticmethod
    def _fetch_ntopng_flows() -> List[Dict[str, Any]]:
        try:
            raw_i = subprocess.check_output(
                ["curl", "-sf", "-m", "1.5", "http://127.0.0.1:3001/lua/rest/v2/get/ntopng/interfaces.lua"],
                stderr=subprocess.DEVNULL,
            )
            rsp = json.loads(raw_i).get("rsp") or []
            ifid = next((it.get("ifid") for it in rsp if it.get("ifname") == "br-lan" or it.get("name") == "br-lan"), rsp[0].get("ifid") if rsp else None)
            if ifid is None:
                return []
            raw = subprocess.check_output(
                ["curl", "-sf", "-m", "2", f"http://127.0.0.1:3001/lua/rest/v2/get/flow/active.lua?ifid={ifid}&perPage=500"],
                stderr=subprocess.DEVNULL,
            )
            return (json.loads(raw).get("rsp") or {}).get("data") or []
        except Exception:
            return []

    @staticmethod
    def _fetch_clash_conns() -> List[Dict[str, Any]]:
        secret = ""
        for p in ("/etc/openclash/config.yaml", "/tmp/etc/openclash/config.yaml"):
            if os.path.exists(p):
                try:
                    m = re.search(r"^secret:\s*['\"]?([^\s'\"]+)", open(p, encoding="utf-8", errors="ignore").read(), re.M)
                    if m:
                        secret = m.group(1)
                        break
                except Exception:
                    pass
        cmd = ["curl", "-sf", "-m", "1.5", "http://127.0.0.1:9090/connections"]
        if secret:
            cmd[1:1] = ["-H", f"Authorization: Bearer {secret}"]
        try:
            raw = subprocess.check_output(cmd, stderr=subprocess.DEVNULL)
            return json.loads(raw).get("connections") or []
        except Exception:
            return []

    @staticmethod
    def _harvest_dns_cnames() -> List[Tuple[str, str, str]]:
        """Yield (orig_qname, cname_target, resolved_ip) from dnsmasq & AdGuardHome logs."""
        results: List[Tuple[str, str, str]] = []

        # 1. dnsmasq query log (/tmp/dnsq.log)
        if os.path.isfile("/tmp/dnsq.log"):
            q_re = re.compile(r"dnsmasq\[\d+\]:\s+(\d+)\s+\S+\s+query\[(?:A|AAAA|HTTPS)\]\s+(\S+)\s+from")
            r_re = re.compile(r"dnsmasq\[\d+\]:\s+(\d+)\s+\S+\s+reply\s+(\S+)\s+is\s+(\S+)")
            qmap: Dict[str, str] = {}
            last_cname: Dict[str, str] = {}
            try:
                with open("/tmp/dnsq.log", "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        mq = q_re.search(line)
                        if mq:
                            qmap[mq.group(1)] = mq.group(2).lower().rstrip(".")
                            continue
                        mr = r_re.search(line)
                        if mr and mr.group(1) in qmap:
                            qid = mr.group(1)
                            orig = qmap[qid]
                            lhs = mr.group(2).lower().rstrip(".")
                            rhs = mr.group(3).lower().rstrip(".")
                            if rhs == "<cname>":
                                last_cname[qid] = lhs
                            elif not rhs.startswith("<"):
                                cname_t = last_cname.get(qid, lhs if lhs != orig else "")
                                results.append((orig, cname_t, rhs))
            except Exception:
                pass

        # 2. AdGuardHome querylog.json (tail last 256 KB for fast parsing)
        for agh_p in ("/opt/AdGuardHome/data/querylog.json", "/etc/AdGuardHome/data/querylog.json", "/var/AdGuardHome/data/querylog.json"):
            if os.path.isfile(agh_p):
                try:
                    sz = os.path.getsize(agh_p)
                    with open(agh_p, "rb") as f:
                        if sz > 262144:
                            f.seek(sz - 262144)
                            chunk = f.read().decode("utf-8", errors="ignore").splitlines()[1:]
                        else:
                            chunk = f.read().decode("utf-8", errors="ignore").splitlines()
                    for ln in chunk:
                        if not ln.startswith("{"):
                            continue
                        obj = json.loads(ln)
                        qh = str(((obj.get("QH") or "") or ((obj.get("Question") or {}).get("Name") or ""))).lower().rstrip(".")
                        if not qh:
                            continue
                        ans_list = ((obj.get("Result") or {}).get("Answer")) or obj.get("Answer") or []
                        cname_t = ""
                        ip_t = ""
                        for ans in ans_list:
                            atype = ans.get("Type")
                            aval = str(ans.get("Value") or "").lower().rstrip(".")
                            if atype == 5 or (aval and not aval[0].isdigit() and ":" not in aval and "." in aval):
                                cname_t = aval
                            elif aval:
                                ip_t = aval
                        if cname_t or ip_t:
                            results.append((qh, cname_t, ip_t))
                except Exception:
                    pass
                break

        return results
