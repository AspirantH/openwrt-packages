"""Unlimited-capacity, high-speed multi-pattern matchers for FlowWall.

Design guarantees ("Four No-Limits"):
1. Unlimited categories / groups (dynamic string IDs).
2. Unlimited applications (dynamic hash maps).
3. Unlimited single-pattern length (arbitrary byte/string length; no 31-byte cap).
4. Unlimited rules per app (10,000+ patterns matched in single O(L) pass via Aho-Corasick).
"""

from __future__ import annotations

import collections
import ipaddress
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


class AhoCorasickAutomaton:
    """Pure-Python byte-level Aho-Corasick multi-pattern matcher.

    Scans a packet payload of length L in O(L + matches) time regardless of whether
    there are 10 patterns or 50,000 patterns, with zero limit on pattern length.
    """

    def __init__(self) -> None:
        # Each state is an integer index into _trans, _fail, _out.
        self._trans: List[Dict[int, int]] = [{}]
        self._fail: List[int] = [0]
        self._out: List[List[Tuple[str, int, int]]] = [[]]
        # Pattern metadata: (app_id, priority, pat_len)
        self._pattern_count: int = 0
        self._max_pat_len: int = 0
        self._built: bool = False

    @property
    def pattern_count(self) -> int:
        return self._pattern_count

    @property
    def max_pattern_length(self) -> int:
        return self._max_pat_len

    def add_pattern(self, raw: bytes, app_id: str, priority: int = 100) -> None:
        """Insert an arbitrary-length byte sequence (1 byte to megabytes)."""
        if not raw:
            return
        if self._built:
            raise RuntimeError("Cannot add patterns after build(); create a new automaton for hot-reload.")
        node = 0
        trans = self._trans
        for b in raw:
            nxt = trans[node].get(b)
            if nxt is None:
                nxt = len(trans)
                trans[node][b] = nxt
                trans.append({})
                self._fail.append(0)
                self._out.append([])
            node = nxt
        plen = len(raw)
        self._out[node].append((app_id, priority, plen))
        self._pattern_count += 1
        if plen > self._max_pat_len:
            self._max_pat_len = plen

    def build(self) -> "AhoCorasickAutomaton":
        """Build failure links via BFS."""
        if self._built:
            return self
        q: collections.deque[int] = collections.deque()
        trans = self._trans
        fail = self._fail
        out = self._out

        for b, nxt in trans[0].items():
            fail[nxt] = 0
            q.append(nxt)

        while q:
            r = q.popleft()
            r_fail = fail[r]
            for b, u in trans[r].items():
                q.append(u)
                v = r_fail
                while v != 0 and b not in trans[v]:
                    v = fail[v]
                f = trans[v].get(b, 0)
                fail[u] = f
                if out[f]:
                    out[u] = out[u] + out[f]

        self._built = True
        return self

    def search_best(self, payload: bytes) -> Optional[Tuple[str, int, int]]:
        """Return (app_id, priority, matched_length) with highest (priority, matched_length)."""
        if not payload or not self._pattern_count:
            return None
        if not self._built:
            self.build()
        node = 0
        trans = self._trans
        fail = self._fail
        out = self._out
        best: Optional[Tuple[str, int, int]] = None

        for b in payload:
            nxt = trans[node].get(b)
            while nxt is None and node != 0:
                node = fail[node]
                nxt = trans[node].get(b)
            node = nxt if nxt is not None else 0
            hits = out[node]
            if hits:
                for cand in hits:
                    if best is None or (cand[1], cand[2]) > (best[1], best[2]):
                        best = cand
        return best

    def search_all(self, payload: bytes) -> List[Tuple[int, str, int, int]]:
        """Return all matches as (end_offset, app_id, priority, matched_length)."""
        if not payload or not self._pattern_count:
            return []
        if not self._built:
            self.build()
        node = 0
        trans = self._trans
        fail = self._fail
        out = self._out
        results: List[Tuple[int, str, int, int]] = []

        for idx, b in enumerate(payload):
            nxt = trans[node].get(b)
            while nxt is None and node != 0:
                node = fail[node]
                nxt = trans[node].get(b)
            node = nxt if nxt is not None else 0
            for app_id, prio, plen in out[node]:
                results.append((idx + 1, app_id, prio, plen))
        return results


class RadixCIDRMatcher:
    """Bitwise Radix Trie for fast longest-prefix IPv4 & IPv6 CIDR/ASN matching.

    Enables pure IP/network ownership identification (Telegram, Google, Cloudflare,
    Tencent, Alibaba, ByteDance, Valve/Steam, Meta, Microsoft, Apple) with zero DNS.
    """

    def __init__(self) -> None:
        # Separate roots for IPv4 (32-bit) and IPv6 (128-bit): [child0, child1, value]
        self._root4: List[Any] = [None, None, None]
        self._root6: List[Any] = [None, None, None]
        self._count: int = 0

    @property
    def count(self) -> int:
        return self._count

    def add_cidr(self, cidr: str, app_id: str, confidence: int = 90) -> None:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
        bits = int(net.network_address)
        total_bits = 32 if net.version == 4 else 128
        root = self._root4 if net.version == 4 else self._root6
        node = root
        for pos in range(total_bits - 1, total_bits - 1 - net.prefixlen, -1):
            bit = (bits >> pos) & 1
            nxt = node[bit]
            if nxt is None:
                nxt = [None, None, None]
                node[bit] = nxt
            node = nxt
        node[2] = (app_id, confidence, net.prefixlen)
        self._count += 1

    def lookup(self, ip_str: str) -> Optional[Tuple[str, int, int]]:
        """Longest-prefix match returning (app_id, confidence, prefixlen)."""
        if not self._count or not ip_str:
            return None
        try:
            addr = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            return None
        bits = int(addr)
        total_bits = 32 if addr.version == 4 else 128
        node = self._root4 if addr.version == 4 else self._root6
        best = node[2]
        for pos in range(total_bits - 1, -1, -1):
            bit = (bits >> pos) & 1
            nxt = node[bit]
            if nxt is None:
                break
            node = nxt
            if node[2] is not None:
                best = node[2]
        return best


class ReversedDomainTrie:
    """Optional lowest-priority domain suffix matcher (O(label_count), unlimited rules).

    Can be completely disabled in FlowWall's `strict_no_domain` mode.
    """

    def __init__(self) -> None:
        self._root: Dict[str, Any] = {}
        self._exact: Dict[str, Tuple[str, int]] = {}
        self._globs: List[Tuple[Any, str, int]] = []
        self._keywords: AhoCorasickAutomaton = AhoCorasickAutomaton()
        self._kw_dirty: bool = False
        self._count: int = 0

    @property
    def count(self) -> int:
        return self._count

    # Overly generic tokens that must never act as loose substring host keywords
    _GENERIC_KW = frozenset({
        "api", "app", "cdn", "com", "net", "org", "www", "web", "img", "pic",
        "dns", "ntp", "log", "pay", "ads", "map", "doc", "dev", "ssl", "tls",
        "mail", "chat", "news", "live", "play", "push", "auth", "sync", "test",
        "data", "file", "http", "https", "static", "cloud", "video", "media",
    })

    def add_keyword(self, kw: str, app_id: str, priority: int = 105) -> None:
        k = kw.strip().lower()
        if len(k) < 4 or k in self._GENERIC_KW:
            return
        if self._keywords._built:
            return
        self._keywords.add_pattern(k.encode("utf-8"), app_id, priority)
        self._kw_dirty = True
        self._count += 1

    def add_glob(self, pattern: str, app_id: str, priority: int = 100) -> None:
        """Wildcard host pattern, e.g. `*-luna.douyinvod.com` (matched before suffix trie)."""
        pat = pattern.strip().lower().rstrip(".")
        if "*" not in pat:
            self.add_domain(pat, app_id, priority=priority)
            return
        rx = re.compile("^" + re.escape(pat).replace(r"\*", "[^.]*") + "$")
        self._globs.append((rx, app_id, int(priority)))
        self._count += 1

    def add_domain(self, domain: str, app_id: str, suffix: bool = True, priority: int = 100) -> None:
        d = domain.strip().lower().lstrip("*.").rstrip(".")
        if not d:
            return
        self._count += 1
        prio = int(priority)
        if not suffix:
            old = self._exact.get(d)
            if old is None or prio >= old[1]:
                self._exact[d] = (app_id, prio)
            return
        node = self._root
        for label in reversed(d.split(".")):
            node = node.setdefault(label, {})
        # 记录全部认领者（同一域名可能被多个应用共用，如字节系 CDN）
        cand = node.setdefault("__apps__", [])
        for i, (a, pr) in enumerate(cand):
            if a == app_id:
                if prio > pr:
                    cand[i] = (app_id, prio)
                break
        else:
            cand.append((app_id, prio))
        old = node.get("__app__")
        if old is None or prio >= old[1]:
            node["__app__"] = (app_id, prio)

    def lookup_all(self, host: str) -> List[Tuple[str, int, int]]:
        """All claimants for `host` as (app_id, priority, suffix_depth), best first.

        A domain may legitimately be claimed by several apps (shared infra, e.g.
        fqnovel.com -> 番茄小说 / 红果短剧). Returning all candidates lets the
        daemon arbitrate per device/flow instead of blindly trusting one owner.
        """
        if not host or not self._count:
            return []
        h = host.strip().lower().rstrip(".")
        if not h or "/" in h:
            return []
        out: List[Tuple[str, int, int]] = []
        ex = self._exact.get(h)
        if ex:
            out.append((ex[0], ex[1], 999))
        for gx, gapp, gprio in self._globs:
            if gx.match(h):
                out.append((gapp, gprio, 998))
        node = self._root
        labels = h.split(".")
        total_labels = len(labels)
        depth = 0
        for label in reversed(labels):
            nxt = node.get(label)
            if nxt is None:
                break
            node = nxt
            depth += 1
            # Full exact match via suffix-trie rule (rule domain == full hostname) gets depth=999
            eff_depth = 999 if depth == total_labels else depth
            for a, pr in (node.get("__apps__") or []):
                out.append((a, pr, eff_depth))
        if not out:
            cur = node.get("__app__") if isinstance(node, dict) else None
            if cur:
                eff_depth = 999 if depth == total_labels else depth
                out.append((cur[0], cur[1], eff_depth))
        # Exact full match (999) > glob (998) > longest suffix (deeper depth) > priority
        out.sort(key=lambda x: (-x[2], -x[1]))
        return out

    def lookup(self, host: str) -> Optional[str]:
        if not host or not self._count:
            return None
        h = host.strip().lower().rstrip(".")
        if not h or "/" in h:
            return None
        # 1. Explicit exact full-hostname match ALWAYS wins first
        exact = self._exact.get(h)
        if exact:
            return exact[0]
        # 2. Check suffix trie for exact full-hostname match (depth == total_labels) BEFORE globs/partial suffixes
        labels = h.split(".")
        total_labels = len(labels)
        node = self._root
        matched: Optional[Tuple[str, int]] = None
        depth = 0
        m_depth = -1
        for label in reversed(labels):
            nxt = node.get(label)
            if nxt is None:
                break
            node = nxt
            depth += 1
            cur = node.get("__app__")
            if cur is not None:
                # 全匹配/最长后缀（更深）绝对优先；仅在相同后缀深度下才比较优先级！
                if matched is None or depth > m_depth or (depth == m_depth and cur[1] > matched[1]):
                    matched = cur
                    m_depth = depth
        if matched and m_depth == total_labels:
            return matched[0]
        # 3. Wildcard glob match (e.g. *-luna.douyinvod.com)
        gbest: Optional[Tuple[str, int]] = None
        for gx, gapp, gprio in self._globs:
            if gx.match(h) and (gbest is None or gprio > gbest[1]):
                gbest = (gapp, gprio)
        if gbest:
            return gbest[0]
        # 4. Longest suffix match (already prioritized by deepest label depth, then priority)
        if matched:
            return matched[0]
        if self._keywords.pattern_count > 0:
            if self._kw_dirty and not self._keywords._built:
                self._keywords.build()
                self._kw_dirty = False
            raw_h = h.encode("utf-8")
            hits = self._keywords.search_all(raw_h)
            if hits:
                # Require label-boundary match (start/'.'/'-' before, end/'.'/'-' after)
                # to prevent accidental A->B substring hijacks (e.g. 'mail' inside 'gmail').
                best_kw: Optional[Tuple[str, int, int]] = None
                hlen = len(raw_h)
                for end_off, app_id, prio, plen in hits:
                    start_off = end_off - plen
                    # Whole-label match ('.' or start/end); for long explicit tokens (>=7 chars)
                    # also allow '-' boundary; for ultra-specific tokens (>=9 chars, e.g. 'speedtest'
                    # in 'mtelspeedtest2.cyberpig.tech' / 'hkspeedtest.netvigator.com'), allow anywhere.
                    allow_any = plen >= 9
                    allow_dash = plen >= 7
                    left_ok = allow_any or (start_off == 0) or (raw_h[start_off - 1] == 46) or (allow_dash and raw_h[start_off - 1] == 45)
                    right_ok = allow_any or (end_off == hlen) or (raw_h[end_off] == 46) or (allow_dash and raw_h[end_off] == 45)
                    if left_ok and right_ok:
                        cand = (app_id, prio, plen)
                        if best_kw is None or (cand[1], cand[2]) > (best_kw[1], best_kw[2]):
                            best_kw = cand
                if best_kw:
                    return best_kw[0]
        # CNAME-chain mid-hostname window fallback (e.g. p3-luna.douyinpic.com.queniuuf.com)
        # Uses suffix trie ONLY (never loose keywords) so unrelated brands cannot hijack.
        win = self._lookup_window(h)
        if win:
            return win
        return None

    def _lookup_window(self, h: str) -> Optional[str]:
        """Match a registered domain suffix appearing mid-hostname in a CNAME chain."""
        labels = h.split(".")
        n = len(labels)
        if n < 3:
            return None
        best: Optional[Tuple[str, int, int]] = None
        for i in range(0, n - 1):
            for j in range(i + 1, n - 1):
                node = self._root
                depth = 0
                matched = None
                m_depth = -1
                for label in reversed(labels[i : j + 1]):
                    nxt = node.get(label)
                    if nxt is None:
                        break
                    node = nxt
                    depth += 1
                    cur = node.get("__app__")
                    if cur is not None and depth >= 2:
                        if matched is None or cur[1] > matched[1] or (cur[1] == matched[1] and depth > m_depth):
                            matched = cur
                            m_depth = depth
                if matched is not None:
                    cand = (matched[0], matched[1], m_depth)
                    if best is None or (cand[1], cand[2]) > (best[1], best[2]):
                        best = cand
        return best[0] if best else None


def parse_hex_or_ascii(pattern_type: str, value: str) -> bytes:
    """Convert user-defined arbitrary-length signature into raw bytes.

    Supports:
    - payload_ascii: UTF-8 string with optional \\xHH escapes
    - payload_hex:   Hex bytes with or without spaces/colons, e.g. '13 42 69 74 54 6f 72 72 65 6e 74'
    - payload_mixed: Snort/Suricata style e.g. '|13|BitTorrent protocol|00 00|'
    """
    ptype = (pattern_type or "payload_ascii").lower()
    if ptype == "payload_hex":
        cleaned = re.sub(r"[^0-9a-fA-F]", "", value)
        if len(cleaned) % 2 != 0:
            raise ValueError(f"Odd hex pattern length: {value!r}")
        return bytes.fromhex(cleaned)
    if ptype == "payload_mixed" or ("|" in value and re.search(r"\|[0-9a-fA-F\s]+\|", value)):
        out = bytearray()
        idx = 0
        for m in re.finditer(r"\|([0-9a-fA-F\s]+)\|", value):
            if m.start() > idx:
                out.extend(value[idx:m.start()].encode("utf-8"))
            hx = re.sub(r"\s+", "", m.group(1))
            if len(hx) % 2 != 0:
                raise ValueError(f"Invalid hex block |{m.group(1)}| in mixed pattern")
            out.extend(bytes.fromhex(hx))
            idx = m.end()
        if idx < len(value):
            out.extend(value[idx:].encode("utf-8"))
        return bytes(out)
    # Default: payload_ascii with \xHH escape support
    out_b = bytearray()
    i = 0
    n = len(value)
    while i < n:
        if value[i] == "\\" and i + 3 < n and value[i + 1] == "x":
            hx = value[i + 2:i + 4]
            if all(c in "0123456789abcdefABCDEF" for c in hx):
                out_b.append(int(hx, 16))
                i += 4
                continue
        out_b.extend(value[i].encode("utf-8"))
        i += 1
    return bytes(out_b)
