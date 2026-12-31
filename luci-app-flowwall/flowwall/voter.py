"""Multi-engine weighted-voting application classifier for FlowWall (v2.1.2).

Improvements over v1 voter:
1. Deduplicates `sni` and `domain_opt` when they resolve to the same hostname/app
   (prevents double-counting a single domain to unfairly outvote dedicated `port` rules).
2. Umbrella-bucket penalty: umbrella/shared-cloud apps (`Cloudflare`, `Google服务`,
   `字节监控`, `华为云`, etc.) receive a 0.35x weight multiplier when a specific
   non-umbrella child app (`Cloudflare Tunnel`, `Gemini`, `汽水音乐`, `红果短剧`)
   also has a verdict — eliminating umbrella-over-child A->B regressions.
3. Returns the real winning underlying `layer` (e.g. `port`, `ip_cidr`, `l7_proto`,
   `tls_ja3`, `domain_opt`) instead of an opaque `"vote"` string, keeping
   `non_domain_pct` and the LuCI layer chart 100% accurate.
4. Single-pass `identify_multi()` avoids running `sigdb.identify()` twice per flow.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .l7_inspector import L7PacketMeta, inspect_l7_payload
from .sigdb import FORBIDDEN_GENERIC_APPS, UMBRELLA_APPS

ENGINE_WEIGHTS: Dict[str, float] = {
    "payload_ac": 1.0,
    "payload_regex": 1.0,
    "port": 0.95,
    "http_ua": 0.92,
    "tls_ja4": 0.90,
    "tls_cert": 0.88,
    "tls_ja3": 0.85,
    "sni": 0.85,
    "l7_proto": 0.82,
    "domain_opt": 0.78,
    "ip_cidr": 0.60,
    "tls_alpn": 0.55,
    "flow_profile": 0.52,
}

ENGINE_CONF: Dict[str, float] = {
    "payload_ac": 0.95,
    "payload_regex": 0.90,
    "port": 0.92,
    "http_ua": 0.90,
    "tls_ja4": 0.88,
    "tls_cert": 0.88,
    "tls_ja3": 0.82,
    "sni": 0.88,
    "l7_proto": 0.80,
    "domain_opt": 0.85,
    "ip_cidr": 0.58,
    "tls_alpn": 0.50,
    "flow_profile": 0.50,
}

WINNER_MARGIN = 1.35
WINNER_ABS = 0.50


def _verdict(engine: str, aid: str, conf: float, detail: str = "") -> Dict[str, Any]:
    return {"engine": engine, "aid": str(aid), "confidence": float(conf), "detail": detail}


def run_engines(
    sdb: Any,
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
) -> List[Dict[str, Any]]:
    """Run every engine once independently and collect all raw verdicts."""
    eng = sdb.engine
    proto_l = (proto or "").lower()
    meta = l7_meta or (inspect_l7_payload(proto_l, payload) if payload else L7PacketMeta())
    out: List[Dict[str, Any]] = []

    # 1) Raw payload byte-offset / AC / regex signatures
    if payload:
        plen = len(payload)
        for b_proto, lo_p, hi_p, pairs, aid, _ in eng.offset_rules:
            if b_proto and b_proto != proto_l:
                continue
            if lo_p > 0 and not (lo_p <= dport <= hi_p or lo_p <= sport <= hi_p):
                continue
            if all(0 <= (off if off >= 0 else plen + off) < plen and payload[off if off >= 0 else plen + off] == bval for off, bval in pairs):
                out.append(_verdict("payload_ac", aid, 1.0, "offset"))
                break
        ac_hit = eng.ac.search_best(payload)
        if ac_hit:
            out.append(_verdict("payload_ac", ac_hit[0], 0.95, "ac"))
        for rx, aid, _ in eng.regex_rules:
            if rx.search(payload):
                out.append(_verdict("payload_regex", aid, 0.90, "regex"))
                break

    # 2) TLS / QUIC / Certificate / HTTP header fingerprints (nDPI 5.0 + Cisco Mercury)
    if meta.ja4_fp:
        j4_low = meta.ja4_fp.lower()
        # 2a) Cisco Mercury destination-context composite fingerprint: (JA4 + dst /24 or /16)
        ctx_hit = None
        if dst_ip and "." in dst_ip and ":" not in dst_ip:
            parts = dst_ip.split(".")
            if len(parts) == 4:
                p24 = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
                p16 = f"{parts[0]}.{parts[1]}.0.0/16"
                ctx_hit = eng.ja4_ctx_map.get((j4_low, p24)) or eng.ja4_ctx_map.get((j4_low, p16))
        if ctx_hit:
            out.append(_verdict("tls_ja4", ctx_hit, 1.0, j4_low[:16] + "@ctx"))
        elif j4_low in eng.ja4_map:
            out.append(_verdict("tls_ja4", eng.ja4_map[j4_low], 1.0, j4_low[:16]))
        else:
            for pref, aid in eng.ja4_prefix_map:
                if j4_low.startswith(pref):
                    out.append(_verdict("tls_ja4", aid, 0.95, j4_low[:16]))
                    break
    if meta.ja3_hash and meta.ja3_hash in eng.ja3_map:
        out.append(_verdict("tls_ja3", eng.ja3_map[meta.ja3_hash], 1.0, meta.ja3_hash[:12]))
    # 2b) nDPI 5.0 Passive TLS Server Certificate (SHA-1 & SANs, zero DNS required!)
    cert_sha1 = getattr(meta, "cert_sha1", "") or ""
    if cert_sha1 and cert_sha1.lower() in eng.cert_sha1_map:
        out.append(_verdict("tls_cert", eng.cert_sha1_map[cert_sha1.lower()], 1.0, cert_sha1[:12]))
    elif not strict_no_domain and getattr(meta, "cert_sans", ()):
        for san in meta.cert_sans:
            aid_c = eng.domains.lookup(san)
            if aid_c:
                c_info = eng.apps.get(aid_c)
                if c_info and c_info.get("name") not in UMBRELLA_APPS:
                    out.append(_verdict("tls_cert", aid_c, 0.92, san))
                    break
    if meta.user_agent:
        ua_hit = eng.ua_ac.search_best(meta.user_agent.lower().encode("utf-8"))
        if ua_hit:
            out.append(_verdict("http_ua", ua_hit[0], 1.0, meta.user_agent[:32]))
    if meta.alpn and meta.alpn.lower() in eng.alpn_map:
        out.append(_verdict("tls_alpn", eng.alpn_map[meta.alpn.lower()], 1.0, meta.alpn))

    # 3) L7 protocol fingerprints (local parser + nDPI)
    seen_l7 = set()
    for cand_proto in (ndpi_l7, meta.l7_proto):
        if not cand_proto:
            continue
        for part in reversed([p.strip().lower() for p in cand_proto.split(".") if p.strip()]):
            if part in FORBIDDEN_GENERIC_APPS:
                continue
            aid = eng.l7_map.get(part)
            if aid:
                if aid not in seen_l7:
                    out.append(_verdict("l7_proto", aid, 1.0, cand_proto))
                    seen_l7.add(aid)
                break

    # 4) Behavioural flow profile + SPLT encrypted-packet-sequence classifier
    splt_cls = getattr(meta, "splt_class", "") or ""
    if splt_cls == "realtime_rtc" and "webrtc_call" in eng.apps:
        out.append(_verdict("flow_profile", "webrtc_call", 0.90, "splt:realtime_rtc"))
    elif splt_cls == "game_udp" and "realtime_game" in eng.apps:
        out.append(_verdict("flow_profile", "realtime_game", 0.88, "splt:game_udp"))
    if flow_stats and eng.flow_profiles:
        for prof in eng.flow_profiles:
            try:
                if sdb._match_flow_profile(prof, proto_l, sport, dport, flow_stats):
                    out.append(_verdict("flow_profile", prof["app_id"], 1.0, str(prof.get("name", ""))))
                    break
            except Exception:
                continue

    # 5) Dedicated non-web destination server ports (never 53/80/443/8080/8443,
    #    and never match random client ephemeral source ports!)
    for pnum in (dport,):
        if pnum <= 0 or pnum in (53, 80, 443, 8080, 8443):
            continue
        aid = eng.port_map.get((proto_l, pnum))
        if aid:
            out.append(_verdict("port", aid, 1.0, f"{proto_l}/{pnum}"))
            break
        hit = None
        for rproto, lo, hi, raid in eng.port_ranges:
            if rproto == proto_l and lo <= pnum <= hi:
                hit = raid
                break
        if hit:
            out.append(_verdict("port", hit, 1.0, f"{proto_l}/{pnum}"))
            break

    # 6) CIDR / ASN ownership
    if dst_ip:
        cidr_hit = eng.cidr.lookup(dst_ip)
        if cidr_hit:
            out.append(_verdict("ip_cidr", cidr_hit[0], 1.0, dst_ip))

    # 7) Packet-extracted TLS/QUIC SNI (L7 handshake) vs DNS-cache domain_opt (deduplicated!)
    if not strict_no_domain:
        sni = (getattr(meta, "sni_hint", "") or "").strip().lower().rstrip(".")
        h_dns = (host_hint or "").strip().lower().rstrip(".")
        def domain_candidate(host):
            if not host or "." not in host or host.replace(".", "").isdigit():
                return None
            candidates = eng.domains.lookup_all(host)
            ids = {aid for aid, _, _ in candidates}
            if len(ids) == 1:
                return next(iter(ids))
            if len(ids) > 1:
                supported = {v["aid"] for v in out if v["aid"] in ids and
                             v["engine"] in ("payload_ac", "payload_regex", "http_ua", "l7_proto")}
                return next(iter(supported)) if len(supported) == 1 else eng.domains.lookup(host)
            return eng.domains.lookup(host)
        aid_s = domain_candidate(sni)
        if aid_s:
            out.append(_verdict("sni", aid_s, 1.0, sni))
        elif h_dns and h_dns != sni:
            aid_d = domain_candidate(h_dns)
            if aid_d:
                out.append(_verdict("domain_opt", aid_d, 1.0, h_dns))

    return out


def identify_voted(sdb: Any, **kwargs: Any) -> Tuple[str, str, str]:
    """Single-pass multi-engine weighted voting returning (app_name, category_name, real_layer)."""
    verdicts = run_engines(sdb, **kwargs)
    if not verdicts:
        return ("未识别", "未识别", "unknown")

    eng = sdb.engine

    def _app_name(aid: str) -> Tuple[str, str]:
        info = eng.apps.get(aid)
        if not info:
            return ("", "")
        nm = info["name"]
        ct = eng.categories.get(info["category"], info["category"])
        if nm in sdb.aliases:
            nm, ct = sdb.aliases[nm]
        return nm, ct

    # Check if any specific (non-umbrella) app is among the verdicts
    resolved_verdicts: List[Tuple[Dict[str, Any], str, str]] = []
    has_specific = False
    for v in verdicts:
        nm, ct = _app_name(v["aid"])
        if not nm:
            continue
        if nm not in UMBRELLA_APPS:
            has_specific = True
        resolved_verdicts.append((v, nm, ct))

    if not resolved_verdicts:
        return ("未识别", "未识别", "unknown")

    scores: Dict[str, float] = {}
    app_cat: Dict[str, str] = {}
    app_best_layer: Dict[str, Tuple[float, str]] = {}

    tls_scores: Dict[str, float] = {}
    for v, nm, ct in resolved_verdicts:
        w = ENGINE_WEIGHTS.get(v["engine"], 0.3)
        conf = v["confidence"] * ENGINE_CONF.get(v["engine"], 0.5)
        contrib = conf * w
        # Umbrella penalty: if a specific child app (e.g. Cloudflare Tunnel / Gemini)
        # also matched, downweight umbrella buckets (e.g. Cloudflare / Google服务) by 0.35x!
        if has_specific and nm in UMBRELLA_APPS:
            contrib *= 0.35
        if v["engine"] in ("tls_ja3", "tls_ja4"):
            previous = tls_scores.get(nm, 0.0)
            tls_scores[nm] = max(previous, contrib)
            scores[nm] = scores.get(nm, 0.0) + max(0.0, contrib - previous)
        else:
            scores[nm] = scores.get(nm, 0.0) + contrib
        app_cat[nm] = ct
        # Normalize L7 TLS/Cert/SNI handshake engines to 'tls_ja3' (TLS 握手/指纹特征),
        # while pure dnsmasq DNS lookups remain 'domain_opt' (域名辅助).
        if v["engine"] in ("tls_ja4", "tls_ja3", "tls_cert", "tls_alpn", "sni"):
            lay = "tls_ja3"
        elif v["engine"] == "domain_opt":
            lay = "domain_opt"
        else:
            lay = v["engine"]
        lay_rank = contrib + (0.45 if lay != "domain_opt" else 0.0)
        prev = app_best_layer.get(nm)
        if prev is None or lay_rank > prev[0]:
            app_best_layer[nm] = (lay_rank, lay)

    tally = sorted(scores.items(), key=lambda kv: -kv[1])
    top_nm, top_score = tally[0]
    runner_score = tally[1][1] if len(tally) > 1 else 0.0
    if len(tally) > 1 and top_score < runner_score * WINNER_MARGIN:
        # Close tie between two concrete apps: NEVER discard into '未识别' when one
        # candidate has an explicit strong signal (payload_ac / payload_regex / port /
        # http_ua / sni / domain_opt) while the other only has ambiguous JA3/CIDR!
        tied_names = {nm for nm, sc in tally if sc * WINNER_MARGIN >= top_score}
        strong_order = ("payload_ac", "payload_regex", "port", "http_ua", "sni", "domain_opt")
        picked_nm = ""
        for eng_name in strong_order:
            hits = [nm for v, nm, _ in resolved_verdicts if nm in tied_names and v["engine"] == eng_name]
            uniq_hits = list(dict.fromkeys(hits))
            if len(uniq_hits) == 1:
                picked_nm = uniq_hits[0]
                break
        if picked_nm:
            top_nm, top_score = picked_nm, scores[picked_nm]
        else:
            return ("未识别", "未识别", "unknown")
    # Tiered absolute confidence floor: a lone generic weak signal (e.g. tls_alpn alone,
    # score ~0.275) cannot claim a concrete app without corroboration, while dedicated
    # ip_cidr (0.348) / flow_profile (0.26+) / strong L7 engines pass cleanly.
    win_layer = app_best_layer[top_nm][1]
    top_engines = {v["engine"] for v, nm, _ in resolved_verdicts if nm == top_nm}
    if top_engines == {"tls_alpn"} and top_score < WINNER_ABS:
        return ("未识别", "未识别", "unknown")
    if top_score < 0.24:
        return ("未识别", "未识别", "unknown")
    return (top_nm, app_cat[top_nm], win_layer)
