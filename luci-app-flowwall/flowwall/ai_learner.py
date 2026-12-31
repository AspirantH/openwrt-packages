"""DeepSeek / OpenAI-Compatible AI Auto-Learner for FlowWall.

Periodically (every 24h via cron) or on-demand from the LuCI UI, inspects
persisted unidentified domain targets (`hourly_unknown` in flowwall.db),
queries DeepSeek (`deepseek-chat` or any OpenAI-compatible API) to identify
the owning application, category, and clean signatures, applies strict
anti-hallucination guardrails, writes to `/etc/flowwall/signatures/ai_learned.json`,
and hot-reloads SignatureDatabase.

Security:
- API Key is stored ONLY in `/etc/flowwall/ai_config.json` (chmod 0600) on the
  router itself and is NEVER bundled into `.ipk` packages or GitHub commits.
- 100% python3-light compatible (uses `curl`, zero `urllib`/`ssl` dependency).
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from .learner import AutoLearner, CDN_HOST_KEYWORDS, SHARED_INFRA_KEYWORDS
from .sigdb import FORBIDDEN_GENERIC_APPS, SignatureDatabase

DEFAULT_AI_CONFIG: Dict[str, Any] = {
    "enabled": False,
    "api_url": "https://api.deepseek.com/chat/completions",
    "model": "deepseek-chat",
    "api_key": "",
    "interval_hours": 24,
    "run_hour": 3,
    "max_domains_per_run": 30,
    "min_confidence": 0.85,
}

VALID_CATEGORIES = (
    "即时通讯", "视频与短剧", "音乐与流媒体", "AI与大模型", "办公与协作",
    "游戏与平台", "购物与生活", "社交与资讯", "云服务与基础设施",
    "系统与网络", "安全与代理", "网盘与下载", "金融与支付",
    "出行与地图", "自建与内网服务", "其他应用",
)

BAD_AI_APP_NAMES = FORBIDDEN_GENERIC_APPS | {
    "未识别", "未知", "未知应用", "其他", "其他应用", "网页", "网站", "浏览器",
    "cdn", "云服务", "代理", "服务器", "测试", "unknown", "other", "web", "website",
}


def mask_key(key: str) -> str:
    k = (key or "").strip()
    if not k:
        return ""
    if len(k) <= 10:
        return "*" * len(k)
    return k[:7] + "..." + k[-4:]


class AILearner:
    """Manages `/etc/flowwall/ai_config.json`, `/etc/flowwall/signatures/ai_learned.json`, and 24h cron."""

    def __init__(self, config_dir: str = "/etc/flowwall", data_dir: str = "/var/lib/flowwall") -> None:
        self.config_dir = config_dir
        self.data_dir = data_dir
        self.cfg_path = os.path.join(config_dir, "ai_config.json")
        self.state_path = os.path.join(data_dir, "ai_learn_state.json")
        self.sig_path = os.path.join(config_dir, "signatures", "ai_learned.json")
        self.db_path = os.path.join(data_dir, "flowwall.db")

    def load_config(self) -> Dict[str, Any]:
        cfg = dict(DEFAULT_AI_CONFIG)
        if os.path.exists(self.cfg_path):
            try:
                d = json.load(open(self.cfg_path, "r", encoding="utf-8"))
                if isinstance(d, dict):
                    cfg.update(d)
            except Exception:
                pass
        return cfg

    def load_public_config(self) -> Dict[str, Any]:
        """Return config safe for UI display (API key masked, never exposed raw)."""
        cfg = self.load_config()
        raw_k = str(cfg.get("api_key") or "").strip()
        st = self.load_state()
        return {
            "enabled": bool(cfg.get("enabled", False)),
            "api_url": str(cfg.get("api_url") or DEFAULT_AI_CONFIG["api_url"]),
            "model": str(cfg.get("model") or DEFAULT_AI_CONFIG["model"]),
            "has_key": bool(raw_k),
            "api_key_masked": mask_key(raw_k),
            "interval_hours": int(cfg.get("interval_hours") or 24),
            "run_hour": int(cfg.get("run_hour") if cfg.get("run_hour") is not None else 3),
            "max_domains_per_run": int(cfg.get("max_domains_per_run") or 30),
            "min_confidence": float(cfg.get("min_confidence") or 0.85),
            "state": st,
        }

    def save_config(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        cfg = self.load_config()
        if "enabled" in payload:
            cfg["enabled"] = bool(payload["enabled"])
        if payload.get("api_url"):
            u = str(payload["api_url"]).strip()
            if u.startswith(("https://", "http://")):
                cfg["api_url"] = u
        if payload.get("model"):
            cfg["model"] = str(payload["model"]).strip()[:64]
        # Only overwrite api_key when user supplies a non-empty, non-masked new key
        new_key = str(payload.get("api_key") or "").strip()
        if new_key and "..." not in new_key and not set(new_key) <= {"*"}:
            cfg["api_key"] = new_key
        if "run_hour" in payload:
            try:
                cfg["run_hour"] = max(0, min(23, int(payload["run_hour"])))
            except Exception:
                pass
        if "max_domains_per_run" in payload:
            try:
                cfg["max_domains_per_run"] = max(5, min(50, int(payload["max_domains_per_run"])))
            except Exception:
                pass

        os.makedirs(self.config_dir, exist_ok=True)
        tmp = self.cfg_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.cfg_path)
        self.sync_cron(cfg)
        return self.load_public_config()

    def sync_cron(self, cfg: Optional[Dict[str, Any]] = None) -> None:
        cfg = cfg or self.load_config()
        cron_p = "/etc/crontabs/root"
        if not os.path.exists(os.path.dirname(cron_p)):
            return
        lines: List[str] = []
        if os.path.isfile(cron_p):
            for ln in open(cron_p, "r", encoding="utf-8", errors="ignore"):
                s = ln.strip()
                if s and "# flowwall-ai-learn" not in s:
                    lines.append(s)
        if cfg.get("enabled") and str(cfg.get("api_key") or "").strip():
            hr = max(0, min(23, int(cfg.get("run_hour") if cfg.get("run_hour") is not None else 3)))
            lines.append(f"20 {hr} * * * /usr/bin/flowwall-ctl ai-learn >/dev/null 2>&1 # flowwall-ai-learn")
        try:
            with open(cron_p + ".tmp", "w", encoding="utf-8") as f:
                for ln in lines:
                    f.write(ln + "\n")
            os.replace(cron_p + ".tmp", cron_p)
            subprocess.run(["/etc/init.d/cron", "reload"], capture_output=True, timeout=5)
        except Exception:
            pass

    def load_state(self) -> Dict[str, Any]:
        default = {
            "last_ts": 0,
            "last_ok": True,
            "last_added_apps": 0,
            "last_added_sigs": 0,
            "total_ai_apps": 0,
            "total_ai_sigs": 0,
            "last_msg": "尚未执行 AI 自动学习",
        }
        if os.path.exists(self.state_path):
            try:
                d = json.load(open(self.state_path, "r", encoding="utf-8"))
                if isinstance(d, dict):
                    default.update(d)
            except Exception:
                pass
        # Live count from ai_learned.json
        if os.path.exists(self.sig_path):
            try:
                doc = json.load(open(self.sig_path, "r", encoding="utf-8"))
                apps = doc.get("apps") or []
                default["total_ai_apps"] = len(apps)
                default["total_ai_sigs"] = sum(len(a.get("signatures") or []) for a in apps)
            except Exception:
                pass
        return default

    def save_state(self, st: Dict[str, Any]) -> None:
        os.makedirs(self.data_dir, exist_ok=True)
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.state_path)

    def _collect_unknown_candidates(self, sdb: SignatureDatabase, limit: int = 30) -> List[Dict[str, Any]]:
        """Gather top unrecognized domains from last 24h `hourly_unknown` + live status.json."""
        by_host: Dict[str, Dict[str, Any]] = {}
        cutoff = (int(time.time()) - 86400) // 3600 * 3600

        if os.path.exists(self.db_path):
            try:
                conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True, timeout=3)
                rows = conn.execute(
                    "SELECT host, dport, proto, SUM(bytes) FROM hourly_unknown "
                    "WHERE h >= ? AND host != '' GROUP BY host, dport, proto ORDER BY SUM(bytes) DESC LIMIT 120",
                    (cutoff,),
                ).fetchall()
                conn.close()
                for host, dp, pr, b in rows:
                    h = str(host or "").strip().lower().rstrip(".")
                    if not h or "." not in h or h.replace(".", "").isdigit() or h.endswith((".lan", ".local", ".arpa")):
                        continue
                    if sdb.lookup_domain_app(h) is not None:
                        continue
                    if any(k in h for k in CDN_HOST_KEYWORDS):
                        continue
                    ent = by_host.get(h)
                    if ent is None:
                        by_host[h] = {"host": h, "dport": int(dp or 443), "proto": str(pr or "TCP"), "bytes": int(b or 0)}
                    else:
                        ent["bytes"] += int(b or 0)
            except Exception:
                pass

        # Also check live status.json unknown_top as supplement
        st_p = "/tmp/flowwall/status.json"
        if os.path.exists(st_p):
            try:
                st = json.load(open(st_p, "r", encoding="utf-8"))
                for u in (st.get("unknown_top") or []):
                    h = str(u.get("host") or "").strip().lower().rstrip(".")
                    if not h or "." not in h or h.replace(".", "").isdigit() or h.endswith((".lan", ".local", ".arpa")):
                        continue
                    if sdb.lookup_domain_app(h) is not None:
                        continue
                    if any(k in h for k in CDN_HOST_KEYWORDS):
                        continue
                    if h not in by_host:
                        by_host[h] = {"host": h, "dport": int(u.get("dport") or 443), "proto": str(u.get("proto") or "TCP"), "bytes": int(u.get("bytes") or 0)}
            except Exception:
                pass

        return sorted(by_host.values(), key=lambda x: -x["bytes"])[:limit]

    @staticmethod
    def _call_llm_curl(api_url: str, api_key: str, model: str, prompt: str, timeout: int = 45) -> str:
        body = json.dumps({
            "model": model,
            "temperature": 0.1,
            "max_tokens": 2048,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "你是资深网络流量识别与 DPI 特征库专家。根据用户提供的未识别域名列表，"
                        "为每个你能明确识别出归属应用/品牌/服务的域名输出标准 JSON 数组。"
                        "严格遵守：1) 绝不猜测不确定的域名（不确定就跳过或给低 confidence）；"
                        "2) 绝不输出泛化名称（如 HTTPS、CDN、网页、未知应用、阿里云、腾讯云）；"
                        "3) 每个条目给出最合适的中文或官方应用名、分类、可安全用于识别的精确后缀域名列表（如 root domain 或专属子域，绝不写共享 CDN 域名）。"
                        "只输出纯 JSON 数组，不要输出任何 Markdown 解释文字。"
                    ),
                },
                {"role": "user", "content": prompt},
            ],
        }, ensure_ascii=False)

        req_tmp = f"/tmp/fw_ai_req_{os.getpid()}.json"
        try:
            with open(req_tmp, "w", encoding="utf-8") as f:
                f.write(body)
            r = subprocess.run(
                [
                    "curl", "-fsSL", "--connect-timeout", "10", "--max-time", str(timeout),
                    "-X", "POST", api_url,
                    "-H", "Content-Type: application/json",
                    "-H", f"Authorization: Bearer {api_key}",
                    "--data-binary", f"@{req_tmp}",
                ],
                capture_output=True,
                text=True,
                timeout=timeout + 5,
            )
            if r.returncode != 0:
                raise RuntimeError((r.stderr or f"curl exit {r.returncode}").strip()[:200])
            resp = json.loads(r.stdout)
            choices = resp.get("choices") or []
            if not choices:
                raise RuntimeError("AI 接口返回为空")
            return str((choices[0].get("message") or {}).get("content") or "").strip()
        finally:
            try:
                os.remove(req_tmp)
            except OSError:
                pass

    @staticmethod
    def _extract_json_array(raw: str) -> List[Dict[str, Any]]:
        txt = raw.strip()
        if "```" in txt:
            m = re.search(r"```(?:json)?\s*(\[.*?\])\s*```", txt, re.S)
            if m:
                txt = m.group(1)
        start = txt.find("[")
        end = txt.rfind("]")
        if start == -1 or end == -1 or end <= start:
            return []
        data = json.loads(txt[start : end + 1])
        return [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []

    def run_now(self) -> Dict[str, Any]:
        cfg = self.load_config()
        api_key = str(cfg.get("api_key") or "").strip()
        if not api_key:
            return {"ok": False, "message": "请先配置 DeepSeek API Key 再运行 AI 学习"}

        sdb = SignatureDatabase(self.config_dir)
        learner = AutoLearner(self.config_dir, self.data_dir, sdb)
        limit = int(cfg.get("max_domains_per_run") or 30)
        min_conf = float(cfg.get("min_confidence") or 0.85)
        cands = self._collect_unknown_candidates(sdb, limit=limit)

        if not cands:
            st = self.load_state()
            st["last_ts"] = int(time.time())
            st["last_ok"] = True
            st["last_added_apps"] = 0
            st["last_added_sigs"] = 0
            st["last_msg"] = "当前 24h 无带域名的未识别目标，无需调用 AI（识别率极佳）"
            self.save_state(st)
            return {"ok": True, "added_apps": 0, "added_sigs": 0, "message": st["last_msg"]}

        lines = [f"- {c['host']} ({c['proto']}/{c['dport']}, {c['bytes']} bytes)" for c in cands]
        prompt = (
            "以下是路由器最近 24 小时捕获到的未识别域名列表：\n"
            + "\n".join(lines)
            + "\n\n请只针对你能高置信度确认归属的域名，返回 JSON 数组，每项格式如下：\n"
            '[{"host": "原始域名", "app": "应用名", "category": "分类(从以下选一个: '
            + "/".join(VALID_CATEGORIES)
            + ')", "domains": ["推荐加入特征库的专属域名后缀"], "confidence": 0.95}]'
        )

        try:
            raw = self._call_llm_curl(
                str(cfg.get("api_url") or DEFAULT_AI_CONFIG["api_url"]),
                api_key,
                str(cfg.get("model") or DEFAULT_AI_CONFIG["model"]),
                prompt,
            )
            items = self._extract_json_array(raw)
        except Exception as exc:
            st = self.load_state()
            st["last_ts"] = int(time.time())
            st["last_ok"] = False
            st["last_msg"] = f"AI 接口调用失败: {exc}"
            self.save_state(st)
            learner.log(f"[AI学习] {st['last_msg']}")
            return {"ok": False, "message": st["last_msg"]}

        # Load or init ai_learned.json
        doc: Dict[str, Any] = {"categories": {"ai_learned": "AI智能学习"}, "apps": []}
        if os.path.exists(self.sig_path):
            try:
                d = json.load(open(self.sig_path, "r", encoding="utf-8"))
                if isinstance(d, dict):
                    doc = d
            except Exception:
                pass
        cats = doc.setdefault("categories", {})
        apps_list: List[Dict[str, Any]] = doc.setdefault("apps", [])
        app_by_name = {str(a.get("name")): a for a in apps_list if a.get("name")}
        existing: Set[Tuple[str, str]] = set()
        for a in apps_list:
            for s in (a.get("signatures") or []):
                if isinstance(s, dict):
                    existing.add((str(s.get("type") or ""), str(s.get("value") or "").lower()))

        added_apps = 0
        added_sigs = 0
        learned_summary: List[str] = []

        for it in items:
            conf = float(it.get("confidence") or 0.0)
            if conf < min_conf:
                continue
            app_name = str(it.get("app") or "").strip()
            if not app_name or len(app_name) > 32 or app_name.lower() in BAD_AI_APP_NAMES:
                continue
            if any(k in app_name.lower() for k in SHARED_INFRA_KEYWORDS):
                continue
            cat_name = str(it.get("category") or "其他应用").strip()
            if cat_name not in VALID_CATEGORIES:
                cat_name = "其他应用"
            doms = it.get("domains") or []
            if isinstance(doms, str):
                doms = [doms]
            orig_h = str(it.get("host") or "").strip().lower().rstrip(".")
            if orig_h and "." in orig_h and orig_h not in doms:
                doms.append(orig_h)

            valid_doms: List[str] = []
            for d_raw in doms:
                dm = str(d_raw or "").strip().lower().lstrip("*.").rstrip(".")
                if not dm or "." not in dm or len(dm) > 120 or not re.fullmatch(r"[a-z0-9.-]+", dm):
                    continue
                if dm.replace(".", "").isdigit() or dm.endswith((".lan", ".local", ".arpa")):
                    continue
                if any(k in dm for k in CDN_HOST_KEYWORDS):
                    continue
                if len(dm.split(".")) < 2:
                    continue
                if ("domain", dm) in existing:
                    continue
                valid_doms.append(dm)

            if not valid_doms:
                continue

            cat_id = "ai_" + re.sub(r"[^\w]+", "_", cat_name).strip("_")
            cats[cat_id] = cat_name
            entry = app_by_name.get(app_name)
            if entry is None:
                aid = "ai_" + re.sub(r"[^a-z0-9]+", "_", app_name.lower()).strip("_")
                if not aid or aid == "ai":
                    aid = f"ai_{abs(hash(app_name)) % 1000000}"
                entry = {
                    "id": aid,
                    "name": app_name,
                    "category": cat_id,
                    "priority": 146,
                    "signatures": [],
                }
                apps_list.append(entry)
                app_by_name[app_name] = entry
                added_apps += 1

            for dm in valid_doms:
                entry.setdefault("signatures", []).append({"type": "domain", "value": dm})
                existing.add(("domain", dm))
                added_sigs += 1
            learned_summary.append(f"{app_name}({','.join(valid_doms[:2])})")

        if added_sigs > 0:
            sdb.create_snapshot("pre_ai_learn")
            tmp = self.sig_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(doc, f, ensure_ascii=False, indent=2)
            os.replace(tmp, self.sig_path)
            sdb.reload(force=True)
            learner.refresh_learned_counts(added=added_sigs)

        st = self.load_state()
        st["last_ts"] = int(time.time())
        st["last_ok"] = True
        st["last_added_apps"] = added_apps
        st["last_added_sigs"] = added_sigs
        if added_sigs > 0:
            st["last_msg"] = (
                f"AI 学习成功：扫描 {len(cands)} 个未识别域名，新增 {added_apps} 个应用 / +{added_sigs} 条规则"
                f"（{', '.join(learned_summary[:6])}）"
            )
        else:
            st["last_msg"] = f"AI 已分析 {len(cands)} 个候选域名，暂无达到高置信度门槛（≥{int(min_conf*100)}%）的新规则"
        self.save_state(st)
        learner.log(f"[AI学习] {st['last_msg']}")
        return {
            "ok": True,
            "scanned": len(cands),
            "added_apps": added_apps,
            "added_sigs": added_sigs,
            "learned": learned_summary,
            "state": self.load_state(),
            "message": st["last_msg"],
        }
