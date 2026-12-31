#!/usr/bin/python3
"""LuCI RPCD JSON-RPC backend for FlowWall v2.0 (`/usr/libexec/rpcd/luci.flowwall`)."""

import json
import os
import subprocess
import sys

# Fast-path RPCD `list` BEFORE importing heavy modules so `rpcd` ALWAYS registers
# `luci.flowwall` cleanly even on minimal OpenWrt builds!
if len(sys.argv) > 1 and sys.argv[1] == "list":
    print(json.dumps({
        "status": {},
        "live": {},
        "list_apps": {},
        "get_logs": {},
        "security_logs": {"days": 1},
        "nft_preview": {},
        "save_config": {
            "strict_no_domain": False,
            "bt_correlate": True,
            "online_update_enabled": True,
            "online_schedule": "str",
            "online_update_hour": 4,
            "auto_learn_enabled": True,
            "auto_learn_interval_min": 10,
            "keep_snapshots": 10,
            "upload_rate_kb": 50,
            "download_rate_kb": 400,
            "video_rate_kb": 120,
            "chat_rate_kb": 8,
            "call_min_rate_kb": 2,
            "bt_min_bytes_kb": 100,
        },
        "save_user_rules": {"aliases": {}, "domains": {}},
        "upsert_app": {
            "app_id": "str",
            "name": "str",
            "category_id": "str",
            "category_name": "str",
            "signatures_text": "str",
            "replace": False,
        },
        "delete_app": {"app_id": "str"},
        "rollback_sigs": {"snap": "str"},
        "learn_now": {},
        "update_online": {},
        "sync_user_assets": {},
        "learn_pcap": {"app_id": "str", "name": "str", "category_id": "str"},
        "toggle_block_app": {"app": "str", "src_ip": "str", "block": True},
        "save_policies": {"enabled": True, "app_policies": [], "whitelist_ips": []},
        "ban_ip": {"ip": "str", "reason": "str"},
        "unban_ip": {"ip": "str"},
        "save_security_config": {
            "native_enabled": True,
            "threat_intel_enabled": True,
            "threat_feeds": [],
            "honeypot_enabled": True,
            "honeypot_ports": [],
            "ssh_guard_enabled": True,
            "ssh_max_fails": 5,
            "scan_guard_enabled": True,
            "scan_rate_per_sec": 45,
            "auto_ban_hours": 24,
        },
        "update_threat_feeds": {},
        "reset_stats": {},
        "restart_daemon": {},
    }))
    sys.exit(0)

sys.path.insert(0, "/usr/share/flowwall")

try:
    from flowwall.ai_learner import AILearner  # noqa: E402
    from flowwall.app_lookup import lookup_app_signatures  # noqa: E402
    from flowwall.daemon import DEFAULT_CONFIG  # noqa: E402
    from flowwall.enforcer import PolicyEnforcer, UnifiedFirewallCollector  # noqa: E402
    from flowwall.learner import AutoLearner  # noqa: E402
    from flowwall.security_logs import collect_separated_security_logs  # noqa: E402
    from flowwall.sigdb import SignatureDatabase  # noqa: E402
except Exception as _imp_err:
    print(json.dumps({"ok": False, "error": f"缺少 Python 依赖模块 ({_imp_err})，请执行: opkg install python3-light python3-sqlite3"}))
    sys.exit(0)

CONFIG_DIR = "/etc/flowwall"
DATA_DIR = "/var/lib/flowwall"
RUNTIME_STATUS = "/tmp/flowwall/status.json"
PCAP_UPLOAD = "/tmp/flowwall-upload.pcap"


def read_json(path: str, fallback: dict) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else fallback
    except Exception:
        return fallback


def write_json_atomic(path: str, data: dict) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def daemon_pid() -> str:
    try:
        out = subprocess.check_output(["pgrep", "-f", "/usr/bin/flowwalld"], stderr=subprocess.DEVNULL).decode().strip()
        return out.splitlines()[0] if out else ""
    except Exception:
        return ""


def active_cron_lines() -> list:
    cron_p = "/etc/crontabs/root"
    if not os.path.isfile(cron_p):
        return []
    return [
        ln.strip()
        for ln in open(cron_p, "r", encoding="utf-8", errors="ignore")
        if "# flowwall-" in ln
    ]


def rpc_status() -> dict:
    live = read_json(RUNTIME_STATUS, {})
    sdb = SignatureDatabase(CONFIG_DIR)
    learner = AutoLearner(CONFIG_DIR, DATA_DIR, sdb)
    enf = PolicyEnforcer(CONFIG_DIR, data_dir=DATA_DIR)
    cfg = dict(DEFAULT_CONFIG)
    cfg.update(read_json(os.path.join(CONFIG_DIR, "config.json"), {}))
    pid = daemon_pid()

    # Reflect latest blocked_apps state immediately even before next 6s daemon tick
    pol_st = enf.load_state()
    blocked_set = set(str(x) for x in (pol_st.get("blocked_apps") or []))
    app_windows = live.get("app_windows") or {"1h": [], "24h": [], "7d": []}
    for wlist in app_windows.values():
        for item in wlist:
            ap = item.get("app") or ""
            item["blocked"] = (ap in blocked_set) or (f"*|{ap}" in blocked_set)
    terminals = live.get("terminals") or []
    for term in terminals:
        tip = term.get("ip") or ""
        for ae in (term.get("apps") or []):
            ap = ae.get("app") or ""
            ae["blocked"] = (ap in blocked_set) or (f"{tip}|{ap}" in blocked_set)

    return {
        "daemon_running": bool(pid),
        "daemon_pid": pid,
        "config": cfg,
        "perf": live.get("perf") or {"profile": "high", "ui_live_ms": 350},
        "unknown_top": live.get("unknown_top") or [],
        "signatures": sdb.summary(),
        "snapshots": sdb.list_snapshots(),
        "cron": active_cron_lines(),
        "auto_learn": learner.load_state(),
        "recognition": live.get("recognition") or {
            "total_bytes": 0, "non_domain_pct": 100.0, "total_pct": 100.0, "layers": {}
        },
        "recognition_windows": live.get("recognition_windows") or {},
        "native_security": enf.sec_engine.status_summary(),
        "actions": live.get("actions") or {
            "total_bytes": 0, "distribution": [], "by_app": {}, "profiles": []
        },
        "app_windows": app_windows,
        "terminals": terminals,
        "firewall": UnifiedFirewallCollector.collect(enf),
        "recent_policy_hits": live.get("recent_policy_hits") or [],
        "t": live.get("t") or 0,
        "since": live.get("since") or 0,
    }


def rpc_live() -> dict:
    """Ultra-lightweight millisecond-level poll endpoint reading /tmp/flowwall/live.json."""
    fast = read_json("/tmp/flowwall/live.json", {})
    if fast and ("active_apps" in fast or "live_recog" in fast):
        return fast
    live = read_json(RUNTIME_STATUS, {})
    return {
        "t": live.get("t") or 0,
        "app_windows": live.get("app_windows") or {},
        "live_recog": (live.get("recognition_windows") or {}).get("live") or live.get("recognition") or {},
    }


def rpc_list_apps() -> dict:
    sdb = SignatureDatabase(CONFIG_DIR)
    custom_doc = read_json(sdb.custom_path, {"apps": []})
    custom_ids = {str(a.get("id")) for a in (custom_doc.get("apps") or [])}
    apps = []
    for aid, info in sorted(sdb.engine.apps.items(), key=lambda kv: (-kv[1]["priority"], kv[0])):
        if not aid.startswith("os_") or aid in custom_ids:
            item = dict(info)
            item["is_custom"] = aid in custom_ids
            apps.append(item)
    return {
        "categories": sdb.engine.categories,
        "apps": apps[:300],
        "user_rules": sdb.get_user_rules(),
    }


def rpc_save_config(payload: dict) -> dict:
    cfg_p = os.path.join(CONFIG_DIR, "config.json")
    cfg = dict(DEFAULT_CONFIG)
    cfg.update(read_json(cfg_p, {}))
    for bk in ("strict_no_domain", "bt_correlate", "online_update_enabled", "auto_learn_enabled"):
        if bk in payload:
            cfg[bk] = bool(payload[bk])
    if "online_schedule" in payload and str(payload["online_schedule"]) in ("6h", "12h", "daily", "3d", "weekly"):
        cfg["online_schedule"] = str(payload["online_schedule"])
    if "perf_profile" in payload and str(payload["perf_profile"]) in ("auto", "high", "balanced", "lite"):
        cfg["perf_profile"] = str(payload["perf_profile"])
    for ik, lo, hi in (
        ("online_update_hour", 0, 23),
        ("auto_learn_interval_min", 10, 60),
        ("keep_snapshots", 1, 20),
        ("upload_rate_kb", 5, 20000),
        ("download_rate_kb", 50, 100000),
        ("video_rate_kb", 20, 50000),
        ("chat_rate_kb", 1, 500),
        ("call_min_rate_kb", 1, 1000),
        ("bt_min_bytes_kb", 10, 50000),
    ):
        if ik in payload:
            try:
                cfg[ik] = max(lo, min(hi, int(payload[ik])))
            except Exception:
                pass
    write_json_atomic(cfg_p, cfg)
    sdb = SignatureDatabase(CONFIG_DIR)
    cron_res = AutoLearner(CONFIG_DIR, DATA_DIR, sdb).sync_cron(cfg)
    return {
        "ok": True,
        "config": cfg,
        "cron": cron_res.get("cron", []),
        "message": "策略与定时计划已保存并热生效",
    }


def rpc_upsert_app(payload: dict) -> dict:
    sdb = SignatureDatabase(CONFIG_DIR)
    learner = AutoLearner(CONFIG_DIR, DATA_DIR, sdb)
    app_id = str(payload.get("app_id") or "").strip()
    name = str(payload.get("name") or app_id).strip()
    if not app_id and name:
        _asc = "".join(ch if ch.isalnum() else "_" for ch in name.lower()).strip("_")
        app_id = ("custom_" + _asc[:24]) if _asc else f"custom_{abs(hash(name)) % 1000000}"
    cat_id = str(payload.get("category_id") or "custom").strip()
    cat_name = str(payload.get("category_name") or cat_id).strip()
    raw_lines = str(payload.get("signatures_text") or "").splitlines()
    replace_sigs = bool(payload.get("replace", False))

    sigs = []
    for ln in raw_lines:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("{"):
            try:
                sigs.append(json.loads(s))
                continue
            except Exception:
                pass
        if ":" in s:
            st, sv = s.split(":", 1)
            sigs.append({"type": st.strip(), "value": sv.strip()})
    if not app_id or not sigs:
        return {"ok": False, "message": "请填写应用 ID 并至少输入一条特征规则（格式 type:value）"}
    try:
        info = sdb.upsert_custom_app(
            app_id=app_id,
            name=name,
            category_id=cat_id,
            category_name=cat_name,
            signatures=sigs,
            replace_signatures=replace_sigs,
        )
        msg = f"自定义特征已编译热生效: {name} ({len(sigs)} 条，当前总特征 {sdb.engine.total_signatures} 条)"
        learner.log(msg)
        return {"ok": True, "app": info, "summary": sdb.summary(), "message": msg}
    except Exception as exc:
        return {"ok": False, "message": str(exc)}


def rpc_save_policies(payload: dict) -> dict:
    enf = PolicyEnforcer(CONFIG_DIR, data_dir=DATA_DIR)
    st = enf.load_state()
    if "enabled" in payload:
        st["enabled"] = bool(payload["enabled"])
    if isinstance(payload.get("app_policies"), list):
        cleaned = []
        for pol in payload["app_policies"]:
            if not isinstance(pol, dict):
                continue
            cleaned.append({
                "id": str(pol.get("id") or os.urandom(4).hex()),
                "enabled": bool(pol.get("enabled", True)),
                "name": str(pol.get("name") or "未命名策略").strip(),
                "src_ip": str(pol.get("src_ip") or "*").strip(),
                "app": str(pol.get("app") or "*").strip(),
                "action": str(pol.get("action") or "*").strip(),
                "weekdays": str(pol.get("weekdays") or "*").strip(),
                "time_range": str(pol.get("time_range") or "").strip(),
            })
        st["app_policies"] = cleaned
    if isinstance(payload.get("whitelist_ips"), list):
        st["whitelist_ips"] = [str(x).strip() for x in payload["whitelist_ips"] if str(x).strip()]
    enf.save_state(st)
    ok, msg = enf.apply_base_table()
    return {"ok": ok, "message": msg, "policies": st.get("app_policies", [])}


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit(1)
    mode = sys.argv[1]
    if mode == "list":
        print(json.dumps({
            "status": {},
            "live": {},
            "list_apps": {},
            "get_logs": {},
            "security_logs": {"days": 1},
            "nft_preview": {},
            "save_config": {
                "strict_no_domain": False,
                "bt_correlate": True,
                "online_update_enabled": True,
                "online_schedule": "str",
                "online_update_hour": 4,
                "auto_learn_enabled": True,
                "auto_learn_interval_min": 10,
                "keep_snapshots": 10,
                "upload_rate_kb": 50,
                "download_rate_kb": 400,
                "video_rate_kb": 120,
                "chat_rate_kb": 8,
                "call_min_rate_kb": 2,
                "bt_min_bytes_kb": 100,
            },
            "save_user_rules": {"aliases": {}, "domains": {}},
            "lookup_app_sigs": {"query": "str"},
            "get_ai_config": {},
            "save_ai_config": {"enabled": False, "api_url": "str", "model": "str", "api_key": "str", "run_hour": 3, "max_domains_per_run": 30},
            "run_ai_learn": {},
            "upsert_app": {
                "app_id": "str",
                "name": "str",
                "category_id": "str",
                "category_name": "str",
                "signatures_text": "str",
                "replace": False,
            },
            "delete_app": {"app_id": "str"},
            "rollback_sigs": {"snap": "str"},
            "learn_now": {},
            "update_online": {},
            "sync_user_assets": {},
            "learn_pcap": {"app_id": "str", "name": "str", "category_id": "str"},
            "toggle_block_app": {"app": "str", "src_ip": "str", "block": True},
            "save_policies": {"enabled": True, "app_policies": [], "whitelist_ips": []},
            "ban_ip": {"ip": "str", "reason": "str"},
            "unban_ip": {"ip": "str"},
            "save_security_config": {
                "native_enabled": True,
                "threat_intel_enabled": True,
                "threat_feeds": [],
                "honeypot_enabled": True,
                "honeypot_ports": [],
                "ssh_guard_enabled": True,
                "ssh_max_fails": 5,
                "scan_guard_enabled": True,
                "scan_rate_per_sec": 45,
                "auto_ban_hours": 24,
            },
            "update_threat_feeds": {},
            "reset_stats": {},
            "restart_daemon": {},
        }))
        return

    if mode == "call":
        method = sys.argv[2] if len(sys.argv) > 2 else ""
        raw = sys.stdin.read().strip()
        payload = json.loads(raw) if raw else {}

        if method == "status":
            res = rpc_status()
        elif method == "live":
            res = rpc_live()
        elif method == "app_catalog":
            res = read_json("/tmp/flowwall/app_catalog.json", {"apps": []})
        elif method == "check_update":
            from flowwall.updater import check_latest_release
            res = check_latest_release()
        elif method == "do_self_update":
            from flowwall.updater import download_and_install
            res = download_and_install(
                str(payload.get("download_url") or "").strip(),
                async_install=True,
                force=bool(payload.get("force", False)),
            )
        elif method == "set_auto_update":
            from flowwall.updater import sync_self_update_cron
            en = bool(payload.get("enabled", False))
            hr = int(payload.get("hour", 4) or 4)
            cfg_p = os.path.join(CONFIG_DIR, "config.json")
            cfg = read_json(cfg_p, {})
            cfg["self_update_enabled"] = en
            cfg["self_update_hour"] = hr
            write_json_atomic(cfg_p, cfg)
            sync_self_update_cron(en, hr)
            res = {
                "ok": True,
                "enabled": en,
                "message": f"已开启每日 {hr:02d}:50 自动拉取更新" if en else "已切换为手动检查更新模式",
            }
        elif method == "list_apps":
            res = rpc_list_apps()
        elif method == "get_logs":
            log_p = os.path.join(DATA_DIR, "updater.log")
            lines = []
            try:
                if os.path.exists(log_p):
                    with open(log_p, "r", encoding="utf-8", errors="ignore") as f:
                        lines = [ln.rstrip("\r\n") for ln in f.readlines()[-150:]]
            except Exception:
                pass
            res = {"lines": lines}
        elif method == "security_logs":
            res = collect_separated_security_logs(int(payload.get("days") or 1))
        elif method == "nft_preview":
            res = {"script": PolicyEnforcer(CONFIG_DIR, dry_run=True).render_nft_script()}
        elif method == "save_config":
            res = rpc_save_config(payload)
        elif method == "save_user_rules":
            sdb = SignatureDatabase(CONFIG_DIR)
            res = sdb.save_user_rules(payload.get("aliases") or {}, payload.get("domains") or {})
            AutoLearner(CONFIG_DIR, DATA_DIR, sdb).log(res["message"])
        elif method == "upsert_app":
            res = rpc_upsert_app(payload)
        elif method == "delete_app":
            sdb = SignatureDatabase(CONFIG_DIR)
            aid = str(payload.get("app_id") or "").strip()
            ok = sdb.delete_custom_app(aid)
            res = {"ok": ok, "message": f"已删除自定义应用 {aid}" if ok else f"未找到自定义应用 {aid}"}
        elif method == "rollback_sigs":
            sdb = SignatureDatabase(CONFIG_DIR)
            ok, msg = sdb.rollback_latest(str(payload.get("snap") or "").strip())
            AutoLearner(CONFIG_DIR, DATA_DIR, sdb).log(msg)
            res = {"ok": ok, "message": msg}
        elif method == "learn_now":
            sdb = SignatureDatabase(CONFIG_DIR)
            res = AutoLearner(CONFIG_DIR, DATA_DIR, sdb).learn_now()
        elif method == "update_online":
            sdb = SignatureDatabase(CONFIG_DIR)
            res = AutoLearner(CONFIG_DIR, DATA_DIR, sdb).update_online()
        elif method == "sync_user_assets":
            sdb = SignatureDatabase(CONFIG_DIR)
            res = AutoLearner(CONFIG_DIR, DATA_DIR, sdb).sync_user_oaf_assets()
        elif method == "learn_pcap":
            if not os.path.exists(PCAP_UPLOAD):
                res = {"ok": False, "message": "未检测到上传的抓包文件"}
            else:
                sdb = SignatureDatabase(CONFIG_DIR)
                out = sdb.learn_from_pcap(
                    PCAP_UPLOAD,
                    commit_app_id=str(payload.get("app_id") or "").strip(),
                    commit_name=str(payload.get("name") or "").strip(),
                    commit_cat=str(payload.get("category_id") or "learned").strip(),
                )
                try:
                    os.remove(PCAP_UPLOAD)
                except OSError:
                    pass
                AutoLearner(CONFIG_DIR, DATA_DIR, sdb).log(
                    f"PCAP 离线学习完成: 解析 {out.get('packets', 0)} 包，提取候选特征 {len(out.get('candidate_signatures', []))} 条"
                )
                out["ok"] = True
                res = out
        elif method == "toggle_block_app":
            ok, msg, cur = PolicyEnforcer(CONFIG_DIR).toggle_block_app(
                str(payload.get("app") or ""),
                str(payload.get("src_ip") or "*"),
                bool(payload.get("block", True)),
            )
            res = {"ok": ok, "message": msg, "blocked_apps": cur}
        elif method == "save_policies":
            res = rpc_save_policies(payload)
        elif method == "ban_ip":
            ok, msg = PolicyEnforcer(CONFIG_DIR).ban_ip(str(payload.get("ip") or ""), str(payload.get("reason") or "面板封禁"))
            res = {"ok": ok, "message": msg}
        elif method == "unban_ip":
            ok, msg = PolicyEnforcer(CONFIG_DIR).unban_ip(str(payload.get("ip") or ""))
            res = {"ok": ok, "message": msg}
        elif method == "unban_auto_ip":
            enf = PolicyEnforcer(CONFIG_DIR, data_dir=DATA_DIR)
            ok, msg = enf.sec_engine.remove_auto_ban(str(payload.get("ip") or ""))
            res = {"ok": ok, "message": msg}
        elif method == "save_device_override":
            try:
                ov_p = os.path.join(CONFIG_DIR, "device_overrides.json")
                ov = read_json(ov_p, {})
                k = str(payload.get("key") or payload.get("ip") or "").strip().lower()
                ip_v = str(payload.get("ip") or "").strip()
                if not k:
                    res = {"ok": False, "message": "缺少设备标识"}
                else:
                    ov[k] = {
                        "ip": ip_v,
                        "alias": str(payload.get("alias") or "").strip()[:48],
                        "device_type": str(payload.get("device_type") or "").strip()[:24],
                        "limit_mbps": max(0.0, float(payload.get("limit_mbps") or 0)),
                    }
                    tmp = ov_p + ".tmp"
                    with open(tmp, "w", encoding="utf-8") as f:
                        json.dump(ov, f, ensure_ascii=False, indent=2)
                    os.replace(tmp, ov_p)
                    ok_n, msg_n = PolicyEnforcer(CONFIG_DIR, data_dir=DATA_DIR).apply_base_table()
                    res = {"ok": ok_n, "message": "设备备注/类型/限速已保存并生效" if ok_n else msg_n}
            except Exception as exc:
                res = {"ok": False, "message": f"保存失败: {exc}"}
        elif method == "lookup_app_sigs":
            try:
                sdb = SignatureDatabase(CONFIG_DIR)
                res = lookup_app_signatures(str(payload.get("query") or ""), sdb)
            except Exception as exc:
                res = {"ok": False, "message": f"联网检索失败: {exc}"}
        elif method == "get_ai_config":
            try:
                res = AILearner(CONFIG_DIR, DATA_DIR).load_public_config()
            except Exception as exc:
                res = {"ok": False, "message": str(exc)}
        elif method == "save_ai_config":
            try:
                pub = AILearner(CONFIG_DIR, DATA_DIR).save_config(payload)
                res = {"ok": True, "ai_config": pub, "message": "AI 自动学习配置已保存并同步 24 小时定时计划"}
            except Exception as exc:
                res = {"ok": False, "message": f"保存 AI 配置失败: {exc}"}
        elif method == "run_ai_learn":
            try:
                res = AILearner(CONFIG_DIR, DATA_DIR).run_now()
            except Exception as exc:
                res = {"ok": False, "message": f"AI 学习执行失败: {exc}"}
        elif method == "classify_unknown":
            try:
                dst_ip = str(payload.get("dst_ip") or "").strip()
                host = str(payload.get("host") or "").strip().lower()
                aname = str(payload.get("app_name") or "").strip()
                cname = str(payload.get("category_name") or "自定义").strip()
                if not aname or (not dst_ip and not host):
                    res = {"ok": False, "message": "请填写应用名称"}
                else:
                    sdb = SignatureDatabase(CONFIG_DIR)
                    sigs = []
                    if host and "." in host:
                        sigs.append({"type": "domain", "value": host})
                    elif dst_ip:
                        sigs.append({"type": "cidr", "value": f"{dst_ip}/32" if ":" not in dst_ip else f"{dst_ip}/128"})
                    aid = "u_" + "".join(ch for ch in aname.lower() if ch.isalnum())[:24] or f"u_{abs(hash(aname)) % 100000}"
                    sdb.upsert_custom_app(app_id=aid, name=aname, category_id="custom", category_name=cname, signatures=sigs, replace=False)
                    AutoLearner(CONFIG_DIR, DATA_DIR, sdb).log(f"一键归类未识别流量: {host or dst_ip} -> {aname}")
                    res = {"ok": True, "message": f"已将 {host or dst_ip} 归类为「{aname}」并热生效"}
            except Exception as exc:
                res = {"ok": False, "message": f"归类失败: {exc}"}
        elif method == "save_security_config":
            enf = PolicyEnforcer(CONFIG_DIR, data_dir=DATA_DIR)
            saved = enf.sec_engine.save_config(payload)
            ok, msg = enf.apply_base_table()
            # Sync daily 04:45 threat-intel auto-update cron
            try:
                cron_p = "/etc/crontabs/root"
                lines = open(cron_p, "r", encoding="utf-8", errors="ignore").readlines() if os.path.isfile(cron_p) else []
                lines = [ln for ln in lines if "# flowwall-threat" not in ln]
                if saved.get("native_enabled") and saved.get("threat_intel_enabled"):
                    lines.append("45 4 * * * ubus call luci.flowwall update_threat_feeds >/dev/null 2>&1 # flowwall-threat\n")
                with open(cron_p + ".tmp", "w", encoding="utf-8") as f:
                    f.writelines(lines)
                os.replace(cron_p + ".tmp", cron_p)
                subprocess.run(["/etc/init.d/cron", "reload"], capture_output=True, timeout=4)
            except Exception:
                pass
            res = {"ok": ok, "config": saved, "message": "原生安全防护配置已保存并热生效（威胁情报每日凌晨自动更新）" if ok else msg}
        elif method == "update_threat_feeds":
            enf = PolicyEnforcer(CONFIG_DIR, data_dir=DATA_DIR)
            upd = enf.sec_engine.update_threat_feeds()
            if upd.get("ok"):
                enf.apply_base_table()
            res = upd
        elif method == "reset_stats":
            try:
                # Run stop -> wipe DBs -> clear /tmp caches -> start in a detached background session
                # so rpcd never times out or kills the restart mid-way!
                reset_sh = (
                    "/etc/init.d/flowwall stop >/dev/null 2>&1 || true; "
                    "[ -x /etc/init.d/vt-flow ] && /etc/init.d/vt-flow stop >/dev/null 2>&1 || true; "
                    "sleep 1; "
                    "python3 -c '"
                    "import os,sqlite3\n"
                    "for p,ts in [(\"/var/lib/flowwall/flowwall.db\",[\"hourly_flow\",\"hourly_unknown\"]),(\"/etc/local-sec/flow.db\",[\"flow\",\"wan_flow\",\"app_dur\"])]:\n"
                    " if os.path.exists(p):\n"
                    "  c=sqlite3.connect(p)\n"
                    "  try: c.execute(\"PRAGMA wal_checkpoint(TRUNCATE)\")\n"
                    "  except Exception: pass\n"
                    "  with c:\n"
                    "   for t in ts:\n"
                    "    try: c.execute(\"DELETE FROM \"+t)\n"
                    "    except Exception: pass\n"
                    "  try: c.execute(\"PRAGMA wal_checkpoint(TRUNCATE)\")\n"
                    "  except Exception: pass\n"
                    "  c.close()\n"
                    "' >/dev/null 2>&1 || true; "
                    "rm -f /tmp/vt-flow/*.json /tmp/flowwall/status.json 2>/dev/null || true; "
                    "mkdir -p /tmp/vt-flow; touch /tmp/vt-flow/.wan_reset; "
                    "/etc/init.d/flowwall start >/dev/null 2>&1 || true; "
                    "[ -x /etc/init.d/vt-flow ] && /etc/init.d/vt-flow start >/dev/null 2>&1 || true"
                )
                subprocess.Popen(
                    ["sh", "-c", reset_sh],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                res = {"ok": True, "message": "已触发全量清零重置，约 3 秒后自动刷新"}
            except Exception as exc:
                res = {"ok": False, "message": f"重置失败: {exc}"}
        elif method == "restart_daemon":
            r = subprocess.run(["/etc/init.d/flowwall", "restart"], capture_output=True, text=True, timeout=10)
            res = {"ok": r.returncode == 0, "message": "已重启 FlowWall 守护进程" if r.returncode == 0 else r.stderr}
        else:
            res = {"ok": False, "message": f"Unknown method: {method}"}

        # Invalidate zero-Python status_rpc cache on any mutating call so UI sees fresh state immediately
    if method not in ("status", "live", "list_apps", "get_logs", "security_logs", "nft_preview", "lookup_app_sigs", "get_ai_config"):
        try:
            os.remove("/tmp/flowwall/status_rpc.json")
        except OSError:
            pass
    print(json.dumps(res, ensure_ascii=False))


if __name__ == "__main__":
    main()
