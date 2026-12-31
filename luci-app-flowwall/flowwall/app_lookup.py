"""Online & Local App Signature Discovery for FlowWall's "Add App" Wizard.

Given an app name (Chinese or English) or domain keyword, automatically fetches
signatures from upstream open-source rule repositories (v2fly/domain-list-community
and blackmatrix7/ios_rule_script) via direct GitHub + domestic mirrors, plus
FlowWall's local signature database & router DNS history, and returns a structured
preview so the user can review/edit before saving to `custom.json`.

100% python3-light compatible (uses curl / uclient-fetch / wget, zero urllib/ssl).
"""

from __future__ import annotations

import os
import re
import subprocess
from typing import Any, Dict, List, Set, Tuple

from .sigdb import SignatureDatabase

MIRROR_PREFIXES = (
    "",
    "https://ghfast.top/",
    "https://gh-proxy.com/",
)

# Common Chinese/English app name -> (v2fly_slug, blackmatrix7_name, category_name)
APP_SLUG_MAP: Dict[str, Tuple[str, str, str]] = {
    "哔哩哔哩": ("bilibili", "BiliBili", "视频与短剧"),
    "b站": ("bilibili", "BiliBili", "视频与短剧"),
    "bilibili": ("bilibili", "BiliBili", "视频与短剧"),
    "抖音": ("douyin", "DouYin", "视频与短剧"),
    "douyin": ("douyin", "DouYin", "视频与短剧"),
    "tiktok": ("tiktok", "TikTok", "视频与短剧"),
    "小红书": ("xiaohongshu", "XiaoHongShu", "社交与资讯"),
    "xiaohongshu": ("xiaohongshu", "XiaoHongShu", "社交与资讯"),
    "微信": ("wechat", "WeChat", "即时通讯"),
    "wechat": ("wechat", "WeChat", "即时通讯"),
    "qq": ("tencent", "Tencent", "即时通讯"),
    "qq音乐": ("tencent", "QQMusic", "音乐与流媒体"),
    "网易云音乐": ("netease", "NetEaseMusic", "音乐与流媒体"),
    "酷狗": ("kugou", "KuGouKuWo", "音乐与流媒体"),
    "酷我": ("kuwo", "KuGouKuWo", "音乐与流媒体"),
    "汽水音乐": ("bytedance", "ByteDance", "音乐与流媒体"),
    "spotify": ("spotify", "Spotify", "音乐与流媒体"),
    "淘宝": ("taobao", "Taobao", "购物与生活"),
    "天猫": ("taobao", "Taobao", "购物与生活"),
    "支付宝": ("alipay", "AliPay", "金融与支付"),
    "京东": ("jd", "JingDong", "购物与生活"),
    "拼多多": ("pinduoduo", "Pinduoduo", "购物与生活"),
    "美团": ("meituan", "Meituan", "购物与生活"),
    "高德": ("amap", "GaoDe", "出行与地图"),
    "高德地图": ("amap", "GaoDe", "出行与地图"),
    "百度": ("baidu", "Baidu", "办公与协作"),
    "百度网盘": ("baidu", "Baidu", "网盘与下载"),
    "阿里云盘": ("alibaba", "AliYun", "网盘与下载"),
    "夸克": ("quark", "Alibaba", "办公与协作"),
    "迅雷": ("xunlei", "Xunlei", "网盘与下载"),
    "爱奇艺": ("iqiyi", "iQIYI", "视频与短剧"),
    "腾讯视频": ("tencent", "TencentVideo", "视频与短剧"),
    "优酷": ("youku", "Youku", "视频与短剧"),
    "芒果tv": ("hunantv", "MGTV", "视频与短剧"),
    "虎牙": ("huya", "HuYa", "视频与短剧"),
    "斗鱼": ("douyu", "Douyu", "视频与短剧"),
    "快手": ("kuaishou", "Kwai", "视频与短剧"),
    "知乎": ("zhihu", "Zhihu", "社交与资讯"),
    "微博": ("weibo", "Weibo", "社交与资讯"),
    "豆瓣": ("douban", "Douban", "社交与资讯"),
    "飞书": ("feishu", "Feishu", "办公与协作"),
    "钉钉": ("dingtalk", "DingTalk", "办公与协作"),
    "企业微信": ("wechat", "WeChat", "办公与协作"),
    "wps": ("wps", "Kingsoft", "办公与协作"),
    "剪映": ("bytedance", "ByteDance", "视频与短剧"),
    "capcut": ("bytedance", "ByteDance", "视频与短剧"),
    "豆包": ("bytedance", "DouBao", "AI与大模型"),
    "deepseek": ("deepseek", "DeepSeek", "AI与大模型"),
    "chatgpt": ("openai", "OpenAI", "AI与大模型"),
    "openai": ("openai", "OpenAI", "AI与大模型"),
    "claude": ("anthropic", "Claude", "AI与大模型"),
    "gemini": ("google-gemini", "Gemini", "AI与大模型"),
    "cursor": ("cursor", "OpenAI", "AI与大模型"),
    "telegram": ("telegram", "Telegram", "即时通讯"),
    "discord": ("discord", "Discord", "即时通讯"),
    "whatsapp": ("whatsapp", "Whatsapp", "即时通讯"),
    "youtube": ("youtube", "YouTube", "视频与短剧"),
    "netflix": ("netflix", "Netflix", "视频与短剧"),
    "twitch": ("twitch", "Twitch", "视频与短剧"),
    "github": ("github", "GitHub", "办公与协作"),
    "notion": ("notion", "Notion", "办公与协作"),
    "steam": ("steam", "Steam", "游戏与平台"),
    "epic": ("epicgames", "Epic", "游戏与平台"),
    "米哈游": ("mihoyo", "MiHoYo", "游戏与平台"),
    "原神": ("mihoyo", "MiHoYo", "游戏与平台"),
    "英雄联盟": ("riot", "Riot", "游戏与平台"),
    "无畏契约": ("riot", "Riot", "游戏与平台"),
    "valorant": ("riot", "Riot", "游戏与平台"),
    "暴雪": ("blizzard", "Blizzard", "游戏与平台"),
    "xbox": ("xbox", "Xbox", "游戏与平台"),
    "playstation": ("playstation", "PlayStation", "游戏与平台"),
    "nintendo": ("nintendo", "Nintendo", "游戏与平台"),
    "roblox": ("roblox", "Roblox", "游戏与平台"),
    "cloudflare": ("cloudflare", "Cloudflare", "云服务与基础设施"),
    "apple": ("apple", "Apple", "云服务与基础设施"),
    "google": ("google", "Google", "云服务与基础设施"),
    "microsoft": ("microsoft", "Microsoft", "办公与协作"),
    "onedrive": ("onedrive", "OneDrive", "网盘与下载"),
    "twitter": ("twitter", "Twitter", "社交与资讯"),
    "x": ("twitter", "Twitter", "社交与资讯"),
    "reddit": ("reddit", "Reddit", "社交与资讯"),
    "instagram": ("instagram", "Instagram", "社交与资讯"),
    "facebook": ("facebook", "Facebook", "社交与资讯"),
}


def _http_get(url: str, timeout: int = 8) -> str:
    for pref in MIRROR_PREFIXES:
        full_url = (pref + url) if pref else url
        for cmd in (
            ["curl", "-fsSL", "--connect-timeout", "5", "--max-time", str(timeout),
             "-H", "User-Agent: FlowWall-Lookup/2.5", full_url],
            ["uclient-fetch", "-q", "-T", str(timeout), "-O", "-", full_url],
            ["wget", "-q", "-T", str(timeout), "-O", "-", full_url],
        ):
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 2)
                if r.returncode == 0 and r.stdout.strip():
                    return r.stdout
            except FileNotFoundError:
                continue
            except Exception:
                continue
    return ""


def _parse_v2fly_list(text: str, depth: int = 0) -> Tuple[List[str], List[str], List[str]]:
    domains: List[str] = []
    exact: List[str] = []
    includes: List[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        # Strip optional @cn / @ads attributes
        tok = line.split()[0].strip()
        if tok.startswith("include:"):
            if depth == 0:
                includes.append(tok.split(":", 1)[1].strip())
        elif tok.startswith("full:"):
            v = tok.split(":", 1)[1].strip().lower().rstrip(".")
            if "." in v:
                exact.append(v)
        elif tok.startswith("domain:"):
            v = tok.split(":", 1)[1].strip().lower().lstrip("*.").rstrip(".")
            if "." in v:
                domains.append(v)
        elif ":" not in tok and "." in tok and not tok.startswith("regexp:"):
            domains.append(tok.lower().lstrip("*.").rstrip("."))
    return domains, exact, includes


def _parse_clash_list(text: str) -> Tuple[List[str], List[str], List[str]]:
    domains: List[str] = []
    exact: List[str] = []
    cidrs: List[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or "," not in line:
            continue
        parts = [p.strip() for p in line.split(",")]
        kind = parts[0].upper()
        val = parts[1] if len(parts) > 1 else ""
        if not val:
            continue
        if kind == "DOMAIN-SUFFIX" and "." in val:
            domains.append(val.lower().lstrip("*.").rstrip("."))
        elif kind == "DOMAIN" and "." in val:
            exact.append(val.lower().rstrip("."))
        elif kind in ("IP-CIDR", "IP-CIDR6") and "/" in val:
            cidrs.append(val)
    return domains, exact, cidrs


def _slugify_id(name: str) -> str:
    low = name.strip().lower()
    ascii_part = re.sub(r"[^a-z0-9]+", "_", low).strip("_")
    if ascii_part:
        return "custom_" + ascii_part[:28]
    return f"custom_{abs(hash(name.strip())) % 1000000}"


def lookup_app_signatures(query: str, sigdb: SignatureDatabase) -> Dict[str, Any]:
    """Search online open-source rule repos + local SigDB for an app's signatures and return a preview."""
    q = (query or "").strip()
    if not q:
        return {"ok": False, "message": "请输入要检索的应用名称或域名（如 小红书、Steam、bilibili）"}

    q_low = q.lower()
    v2_slug = ""
    bm_name = ""
    cat_name = "自定义应用"

    # 1. Resolve known Chinese/English alias
    if q_low in APP_SLUG_MAP:
        v2_slug, bm_name, cat_name = APP_SLUG_MAP[q_low]
    else:
        for k, triple in APP_SLUG_MAP.items():
            if k in q_low or q_low in k:
                v2_slug, bm_name, cat_name = triple
                break
        if not v2_slug:
            # If user entered a domain directly (e.g. example.com)
            if "." in q_low and re.fullmatch(r"[a-z0-9.-]+", q_low):
                v2_slug = q_low.split(".")[0]
            elif re.fullmatch(r"[a-z0-9 _-]+", q_low):
                v2_slug = re.sub(r"[\s_]+", "-", q_low).strip("-")
                bm_name = re.sub(r"[\s_-]+", "", q.title())

    sources: List[str] = []
    domains: List[str] = []
    exact_domains: List[str] = []
    cidrs: List[str] = []
    ports: List[str] = []
    seen_dom: Set[str] = set()
    seen_ex: Set[str] = set()
    seen_cidr: Set[str] = set()

    def _add_dom(d: str) -> None:
        if d and d not in seen_dom:
            seen_dom.add(d)
            domains.append(d)

    def _add_ex(d: str) -> None:
        if d and d not in seen_ex:
            seen_ex.add(d)
            exact_domains.append(d)

    def _add_cidr(c: str) -> None:
        if c and c not in seen_cidr:
            seen_cidr.add(c)
            cidrs.append(c)

    # If user directly typed a domain name, include it
    if "." in q_low and re.fullmatch(r"[a-z0-9.-]+", q_low) and not q_low.replace(".", "").isdigit():
        _add_dom(q_low.lstrip("*.").rstrip("."))
        sources.append("用户输入域名")

    # 2. Fetch from v2fly/domain-list-community
    if v2_slug:
        url_v2 = f"https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/{v2_slug}"
        body = _http_get(url_v2, timeout=7)
        if body:
            d_list, ex_list, incs = _parse_v2fly_list(body, depth=0)
            for d in d_list:
                _add_dom(d)
            for ex in ex_list:
                _add_ex(ex)
            # Follow up to 2 include: files for completeness
            for inc in incs[:2]:
                sub_body = _http_get(f"https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/{inc}", timeout=5)
                if sub_body:
                    sd, sex, _ = _parse_v2fly_list(sub_body, depth=1)
                    for d in sd:
                        _add_dom(d)
                    for ex in sex:
                        _add_ex(ex)
            if d_list or ex_list:
                sources.append(f"v2fly/domain-list-community ({v2_slug})")

    # 3. Fetch from blackmatrix7/ios_rule_script (great coverage for CN apps + IP-CIDR!)
    bm_cands = [x for x in (bm_name, v2_slug.title() if v2_slug else "") if x]
    for bmc in dict.fromkeys(bm_cands):
        url_bm = f"https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/{bmc}/{bmc}.list"
        body_bm = _http_get(url_bm, timeout=7)
        if body_bm:
            bd, bex, bc = _parse_clash_list(body_bm)
            for d in bd:
                _add_dom(d)
            for ex in bex:
                _add_ex(ex)
            for c in bc:
                _add_cidr(c)
            if bd or bex or bc:
                sources.append(f"blackmatrix7/ios_rule_script ({bmc})")
                break

    # 4. Also check local router dnsq.log for matching domain hints
    if os.path.exists("/tmp/dnsq.log") and len(q_low) >= 3 and re.fullmatch(r"[a-z0-9.-]+", q_low):
        try:
            with open("/tmp/dnsq.log", "rb") as f:
                f.seek(max(0, os.path.getsize("/tmp/dnsq.log") - 256 * 1024))
                chunk = f.read().decode("utf-8", errors="ignore")
            dns_hits = 0
            for m in re.finditer(r"reply\s+([a-zA-Z0-9._-]+\.[a-zA-Z]{2,})\s+is\s+", chunk):
                h = m.group(1).lower()
                if q_low in h:
                    parts = h.split(".")
                    base = ".".join(parts[-2:]) if len(parts) >= 2 else h
                    if base not in seen_dom:
                        _add_dom(base)
                        dns_hits += 1
                        if dns_hits >= 8:
                            break
            if dns_hits > 0:
                sources.append(f"本机 DNS 历史 ({dns_hits} 条)")
        except Exception:
            pass

    # 5. Check existing local FlowWall SignatureDatabase count for reference
    existing_count = 0
    existing_cat = ""
    for _aid, info in sigdb.engine.apps.items():
        nm = str(info.get("name") or "")
        if nm.lower() == q_low or (q_low in nm.lower() and len(q_low) >= 2):
            existing_count += int(info.get("sig_count") or 0)
            if not existing_cat:
                existing_cat = str(info.get("category_name") or "")
    if existing_cat and cat_name == "自定义应用":
        cat_name = existing_cat

    # Cap preview lines so UI stays snappy (up to 120 domains + 40 exact + 40 cidrs)
    domains = domains[:120]
    exact_domains = exact_domains[:40]
    cidrs = cidrs[:40]

    sig_lines: List[str] = []
    for d in exact_domains:
        sig_lines.append(f"domain_exact:{d}")
    for d in domains:
        sig_lines.append(f"domain:{d}")
    for c in cidrs:
        sig_lines.append(f"cidr:{c}")
    for p in ports:
        sig_lines.append(f"port:{p}")

    total_fetched = len(sig_lines)
    if total_fetched == 0:
        return {
            "ok": False,
            "query": q,
            "suggested_app_id": _slugify_id(v2_slug or q),
            "suggested_name": q,
            "suggested_category": cat_name,
            "sources": sources,
            "existing_count": existing_count,
            "fetched_count": 0,
            "signatures_text": "",
            "message": f"未在开源规则库中找到「{q}」的现成特征（本机已有 {existing_count} 条），你也可以直接在下方手动填写 domain: / domain_exact: / cidr: / port: 规则后保存。",
        }

    return {
        "ok": True,
        "query": q,
        "suggested_app_id": _slugify_id(v2_slug or q),
        "suggested_name": q,
        "suggested_category": cat_name,
        "sources": sources,
        "domains": domains,
        "exact_domains": exact_domains,
        "cidrs": cidrs,
        "ports": ports,
        "existing_count": existing_count,
        "fetched_count": total_fetched,
        "signatures_text": "\n".join(sig_lines),
        "message": (
            f"已从网络自动获取 {total_fetched} 条特征"
            f"（精确域名 {len(exact_domains)} · 后缀域名 {len(domains)} · IP网段 {len(cidrs)}，"
            f"来源: {' + '.join(sources)}），请核对下方回显后点击「保存应用并热生效」"
        ),
    }
