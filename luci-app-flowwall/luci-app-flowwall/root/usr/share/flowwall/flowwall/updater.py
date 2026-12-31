"""FlowWall GitHub Release Checker & Safe Multi-Mirror Self-Updater.

Supports both manual 1-click UI updates and optional scheduled cron auto-updates.
Tries direct GitHub first, then falls back to domestic acceleration mirrors, and
verifies `.ipk` archive integrity (debian-binary + control.tar.gz + data.tar.gz)
before invoking `opkg install --force-reinstall`.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from typing import Any, Dict, List, Tuple

GITHUB_REPO = "mateicq-pixel/luci-app-flowwall"
FALLBACK_VERSION = "2.5.1-1"
DOWNLOAD_PATH = "/tmp/flowwall-update.ipk"

MIRROR_PREFIXES = (
    "",
    "https://ghfast.top/",
    "https://gh-proxy.com/",
)


def _norm_ver(v: str) -> str:
    return (v or "").strip().lstrip("vV")


def _ver_tuple(v: str) -> Tuple[int, ...]:
    nums = re.findall(r"\d+", _norm_ver(v))
    return tuple(int(x) for x in nums) if nums else (0,)


def get_installed_version() -> str:
    """Detect currently installed luci-app-flowwall version from opkg / apk."""
    for cmd in (["opkg", "status", "luci-app-flowwall"], ["apk", "info", "-v", "luci-app-flowwall"]):
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=4)
            m = re.search(r"^Version:\s*(\S+)", out, re.M)
            if m:
                return _norm_ver(m.group(1))
            m2 = re.search(r"luci-app-flowwall-([0-9][0-9a-zA-Z._-]+)", out)
            if m2:
                return _norm_ver(m2.group(1))
        except Exception:
            continue
    return FALLBACK_VERSION


def _http_get_text(url: str, timeout: int = 12) -> str:
    """Fetch URL via curl / uclient-fetch / wget (100% python3-light safe, zero urllib/ssl)."""
    for cmd in (
        ["curl", "-fsSL", "--connect-timeout", "6", "--max-time", str(timeout),
         "-H", "User-Agent: FlowWall-Updater/2.4",
         "-H", "Accept: application/vnd.github+json", url],
        ["uclient-fetch", "-q", "-T", str(timeout), "-O", "-", url],
        ["wget", "-q", "-T", str(timeout), "-O", "-", url],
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


def check_latest_release(repo: str = GITHUB_REPO) -> Dict[str, Any]:
    """Query GitHub latest release metadata and compare against installed version."""
    cur = get_installed_version()
    api_url = f"https://api.github.com/repos/{repo}/releases/latest"
    raw = ""
    err_msg = ""
    try:
        raw = _http_get_text(api_url, timeout=12)
    except Exception as exc:
        err_msg = str(exc)

    # Fallback: parse GitHub releases/latest redirect HTML if API rate-limited
    if not raw:
        for pref in MIRROR_PREFIXES[1:]:
            try:
                raw = _http_get_text(pref + api_url, timeout=12)
                if raw:
                    break
            except Exception as exc:
                err_msg = str(exc)

    if not raw:
        return {
            "ok": False,
            "current_version": cur,
            "latest_version": cur,
            "has_update": False,
            "message": f"无法连接 GitHub 检查更新: {err_msg or '网络超时'}",
        }

    try:
        rel = json.loads(raw)
    except Exception as exc:
        return {
            "ok": False,
            "current_version": cur,
            "latest_version": cur,
            "has_update": False,
            "message": f"解析版本信息失败: {exc}",
        }

    tag = _norm_ver(str(rel.get("tag_name") or ""))
    title = str(rel.get("name") or f"v{tag}")
    notes = str(rel.get("body") or "")[:3000]
    pub_at = str(rel.get("published_at") or "")
    asset_name = ""
    dl_url = ""
    for a in (rel.get("assets") or []):
        nm = str(a.get("name") or "")
        if nm.endswith(".ipk"):
            asset_name = nm
            dl_url = str(a.get("browser_download_url") or "")
            break

    has_upd = bool(tag and _ver_tuple(tag) > _ver_tuple(cur))
    return {
        "ok": True,
        "current_version": cur,
        "latest_version": tag or cur,
        "has_update": has_upd,
        "release_title": title,
        "release_notes": notes,
        "published_at": pub_at,
        "asset_name": asset_name,
        "download_url": dl_url,
        "html_url": str(rel.get("html_url") or f"https://github.com/{repo}/releases"),
        "checked_at": int(time.time()),
        "message": f"发现新版本 v{tag}（当前 v{cur}）" if has_upd else f"当前已是最新版本 v{cur}",
    }


def _verify_ipk(path: str) -> Tuple[bool, str]:
    if not os.path.exists(path):
        return False, "下载文件不存在"
    sz = os.path.getsize(path)
    if sz < 50 * 1024:
        return False, f"安装包体积异常 ({sz} B)，可能下载中断或命中错误页"
    try:
        out = subprocess.check_output(["tar", "-tzf", path], text=True, stderr=subprocess.DEVNULL, timeout=10)
        names = {ln.strip().lstrip("./") for ln in out.splitlines()}
        required = {"debian-binary", "control.tar.gz", "data.tar.gz"}
        if not required.issubset(names):
            return False, f"安装包结构不完整，缺少 {sorted(required - names)}"
        return True, f"校验通过 ({sz // 1024} KB)"
    except Exception as exc:
        return False, f"安装包 tar.gz 校验失败: {exc}"


def download_and_install(
    download_url: str = "",
    *,
    async_install: bool = True,
    force: bool = False,
) -> Dict[str, Any]:
    """Download latest `.ipk` via GitHub/mirrors, verify integrity, and upgrade."""
    info = None
    if not download_url:
        info = check_latest_release()
        if not info.get("ok"):
            return info
        if not force and not info.get("has_update"):
            return {"ok": True, "updated": False, "message": info.get("message", "当前已是最新版本")}
        download_url = str(info.get("download_url") or "")

    if not download_url or not download_url.startswith(("https://", "http://")):
        return {"ok": False, "updated": False, "message": "未找到可下载的 .ipk 安装包链接"}

    try:
        os.remove(DOWNLOAD_PATH)
    except OSError:
        pass

    used_src = ""
    last_err = ""
    for pref in MIRROR_PREFIXES:
        url = (pref + download_url) if pref else download_url
        try:
            r = subprocess.run(
                ["curl", "-fsSL", "--connect-timeout", "8", "--max-time", "60", "-o", DOWNLOAD_PATH, url],
                capture_output=True, text=True, timeout=65,
            )
            if r.returncode == 0:
                ok_v, msg_v = _verify_ipk(DOWNLOAD_PATH)
                if ok_v:
                    used_src = "GitHub 直连" if not pref else pref.rstrip("/")
                    break
                last_err = msg_v
            else:
                last_err = (r.stderr or f"curl exit {r.returncode}").strip()[:160]
        except Exception as exc:
            last_err = str(exc)
        try:
            os.remove(DOWNLOAD_PATH)
        except OSError:
            pass

    if not used_src:
        return {"ok": False, "updated": False, "message": f"多源下载或校验失败: {last_err}"}

    install_sh = (
        f"sleep 1; "
        f"opkg install --force-reinstall {DOWNLOAD_PATH} >/tmp/flowwall-update.log 2>&1 "
        f"|| apk add --allow-untrusted {DOWNLOAD_PATH} >>/tmp/flowwall-update.log 2>&1; "
        f"rm -f {DOWNLOAD_PATH}"
    )

    if async_install:
        subprocess.Popen(
            ["sh", "-c", install_sh],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        ver_tag = f"v{info['latest_version']}" if info and info.get("latest_version") else "最新版本"
        return {
            "ok": True,
            "updated": True,
            "source": used_src,
            "message": f"已通过 {used_src} 下载并校验通过，正在后台安装 {ver_tag}（约 5 秒后自动重启生效，请刷新页面）",
        }

    r = subprocess.run(["sh", "-c", install_sh], capture_output=True, text=True, timeout=90)
    return {
        "ok": r.returncode == 0,
        "updated": r.returncode == 0,
        "source": used_src,
        "message": f"已通过 {used_src} 自动升级完成" if r.returncode == 0 else f"安装失败: {r.stderr[:200]}",
    }


def sync_self_update_cron(enabled: bool, hour: int = 4) -> None:
    """Install or remove daily self-update cron entry (# flowwall-selfupdate)."""
    cron_p = "/etc/crontabs/root"
    lines: List[str] = []
    if os.path.exists(cron_p):
        try:
            lines = [ln for ln in open(cron_p, "r", encoding="utf-8", errors="ignore").read().splitlines()
                     if "# flowwall-selfupdate" not in ln]
        except Exception:
            lines = []
    if enabled:
        h = max(0, min(23, int(hour)))
        lines.append(f"50 {h} * * * /usr/bin/flowwall-ctl self-update >/dev/null 2>&1 # flowwall-selfupdate")
    try:
        os.makedirs(os.path.dirname(cron_p), exist_ok=True)
        with open(cron_p, "w", encoding="utf-8") as f:
            f.write("\n".join(lines).rstrip("\n") + "\n")
        subprocess.run(["/etc/init.d/cron", "reload"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    except Exception:
        pass

