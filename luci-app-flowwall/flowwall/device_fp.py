"""Multi-Dimensional LAN Device Fingerprinting & Behavioral Anomaly Detector.

Absorbs the best capabilities from `traffic-analyzer` and `lanscope` into FlowWall:
1. Device Type & Vendor Recognition (MAC OUI + Hostname + Active App Signatures)
2. Work vs Entertainment ("办公 / 娱乐") duration profiling per terminal
3. New-Device First-Seen & Single-Device Traffic Spike anomaly alerts
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

# Compact curated MAC OUI prefix (first 6 hex chars uppercase) -> (vendor, default_type)
MAC_OUI_MAP: Dict[str, Tuple[str, str]] = {
    "001132": ("Synology", "NAS/服务器"),
    "245EBE": ("QNAP", "NAS/服务器"),
    "000C29": ("VMware", "NAS/服务器"),
    "525400": ("KVM/QEMU", "NAS/服务器"),
    "B827EB": ("Raspberry Pi", "NAS/服务器"),
    "DC:A6:32".replace(":", ""): ("Raspberry Pi", "NAS/服务器"),
    "F09FC2": ("Ubiquiti", "路由器/AP"),
    "788A20": ("Ubiquiti", "路由器/AP"),
    "B0BE76": ("TP-Link", "路由器/AP"),
    "50C7BF": ("TP-Link", "路由器/AP"),
    "9483C4": ("GL.iNet", "路由器/AP"),
    "04D9F5": ("ASUS", "电脑"),
    "001B21": ("Intel", "电脑"),
    "D8BBC1": ("Micro-Star", "电脑"),
    "18C04D": ("Gigabyte", "电脑"),
    "00E04C": ("Realtek", "电脑"),
    "68F728": ("Lenovo", "电脑"),
    "54E1AD": ("Lenovo", "电脑"),
    "3C5282": ("HP", "电脑"),
    "F8BC12": ("Dell", "电脑"),
    "28CFE9": ("Apple", "手机/平板"),
    "A45E60": ("Apple", "手机/平板"),
    "F0DCE2": ("Apple", "手机/平板"),
    "00E0FC": ("Huawei", "手机"),
    "48FD8E": ("Huawei", "手机"),
    "CC96E5": ("Huawei", "智能家居"),
    "640980": ("Xiaomi", "手机"),
    "7C1DD9": ("Xiaomi", "智能家居"),
    "286C07": ("Xiaomi", "智能家居"),
    "5C0214": ("Xiaomi", "智能家居"),
    "246F28": ("Espressif", "智能家居"),
    "A4CF12": ("Espressif", "智能家居"),
    "D8F15B": ("Tuya/IoT", "智能家居"),
    "708976": ("Tuya/IoT", "智能家居"),
}

ENTERTAINMENT_CATEGORIES = {
    "视频与短剧", "视频", "短视频", "短剧", "直播", "影视点播",
    "游戏与平台", "游戏", "音乐", "音频", "音乐电台", "购物", "社交",
}
ENTERTAINMENT_APPS = {
    "抖音", "快手", "红果短剧", "哔哩哔哩", "B站", "爱奇艺", "腾讯视频", "优酷",
    "YouTube", "Netflix", "Twitch", "Spotify", "汽水音乐", "网易云音乐", "QQ音乐",
    "Steam", "番茄小说", "小红书", "微博", "淘宝", "京东", "拼多多",
}

DEVICE_TYPE_ICONS = {
    "电脑": "💻",
    "手机": "📱",
    "平板": "📱",
    "手机/平板": "📱",
    "NAS/服务器": "🖥️",
    "路由器/AP": "📡",
    "智能家居": "🏠",
    "终端设备": "🔌",
}


def classify_device(
    name: str,
    mac: str,
    apps: Iterable[Dict[str, Any]],
) -> Tuple[str, str, str]:
    """Return (device_type, icon, vendor) from hostname, MAC OUI, and observed apps."""
    nm = (name or "").lower()
    m_hex = (mac or "").replace(":", "").replace("-", "").upper()[:6]
    vendor, oui_type = MAC_OUI_MAP.get(m_hex, ("", ""))

    # 1. Explicit hostname cues (highest confidence)
    if any(k in nm for k in ("nas", "fnos", "synology", "qnap", "pve", "esxi", "server", "ubuntu", "debian")):
        return ("NAS/服务器", DEVICE_TYPE_ICONS["NAS/服务器"], vendor)
    if any(k in nm for k in ("speaker", "音响", "音箱", "hf-lpt", "esp", "tuya", "mijia", "camera", "tv", "电视", "扫地", "空调", "灯")):
        return ("智能家居", DEVICE_TYPE_ICONS["智能家居"], vendor or "IoT")
    if any(k in nm for k in ("ap", "中继", "router", "mesh", "openwrt", "ax3000", "ax6000")):
        return ("路由器/AP", DEVICE_TYPE_ICONS["路由器/AP"], vendor)
    if any(k in nm for k in ("ipad", "matepad", "tablet", "平板")):
        return ("平板", DEVICE_TYPE_ICONS["平板"], vendor)
    if any(k in nm for k in ("iphone", "phone", "手机", "sgt-", "redmi", "xiaomi", "mi-", "huawei", "honor", "oppo", "vivo", "pixel", "galaxy")):
        return ("手机", DEVICE_TYPE_ICONS["手机"], vendor)
    if any(k in nm for k in ("pc", "desktop", "laptop", "macbook", "thinkpad", "win-", "workstation", "电脑")):
        return ("电脑", DEVICE_TYPE_ICONS["电脑"], vendor)

    # 2. App-behavior cues
    app_names = {str(a.get("app") or "") for a in apps}
    if "飞牛NAS" in app_names or "Cloudflare Tunnel" in app_names:
        return ("NAS/服务器", DEVICE_TYPE_ICONS["NAS/服务器"], vendor)
    if "华为智慧生活" in app_names and len(app_names) <= 4:
        return ("智能家居", DEVICE_TYPE_ICONS["智能家居"], vendor or "Huawei IoT")
    if "Microsoft 365" in app_names or "Microsoft Edge" in app_names or "Steam" in app_names or "GitHub" in app_names:
        return ("电脑", DEVICE_TYPE_ICONS["电脑"], vendor)

    # 3. MAC OUI fallback
    if oui_type:
        return (oui_type, DEVICE_TYPE_ICONS.get(oui_type, "🔌"), vendor)
    return ("终端设备", DEVICE_TYPE_ICONS["终端设备"], vendor)


def compute_work_fun_ratio(apps: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Split a terminal's active duration into 办公/工具 vs 娱乐/休闲 (inspired by LANScope)."""
    fun_sec = 0
    work_sec = 0
    for a in apps:
        dur = int(a.get("dur_sec") or 0)
        if dur <= 0:
            continue
        aname = str(a.get("app") or "")
        cat = str(a.get("category") or "")
        if aname in ENTERTAINMENT_APPS or cat in ENTERTAINMENT_CATEGORIES:
            fun_sec += dur
        elif aname != "未识别":
            work_sec += dur
    tot = fun_sec + work_sec
    return {
        "work_sec": work_sec,
        "fun_sec": fun_sec,
        "fun_pct": round(fun_sec * 100.0 / tot, 1) if tot > 0 else 0.0,
        "work_pct": round(work_sec * 100.0 / tot, 1) if tot > 0 else 0.0,
    }


class DeviceAnomalyTracker:
    """Tracks known LAN MACs & daily byte thresholds to emit new-device / traffic-spike alerts."""

    def __init__(self, data_dir: str = "/var/lib/flowwall") -> None:
        self.known_path = os.path.join(data_dir, "known_devices.json")
        self._known: Dict[str, Dict[str, Any]] = {}
        self._spike_alerted_day: Dict[str, str] = {}
        self._loaded = False

    def _load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        if os.path.exists(self.known_path):
            try:
                d = json.load(open(self.known_path, "r", encoding="utf-8"))
                if isinstance(d, dict):
                    self._known = d
            except Exception:
                pass

    def _save(self) -> None:
        try:
            tmp = self.known_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self._known, f, ensure_ascii=False, indent=2)
            os.replace(tmp, self.known_path)
        except Exception:
            pass

    def observe_terminals(
        self,
        terminals: List[Dict[str, Any]],
        sec_engine: Any = None,
        spike_gb: float = 20.0,
    ) -> None:
        self._load()
        now = int(time.time())
        today = time.strftime("%Y-%m-%d", time.localtime(now))
        changed = False
        first_seed = len(self._known) == 0

        for t in terminals:
            mac = str(t.get("mac") or "").lower().strip()
            ip_s = str(t.get("ip") or "")
            name = str(t.get("name") or ip_s)
            dtype = str(t.get("device_type") or "终端设备")
            if mac and mac not in self._known:
                self._known[mac] = {"ip": ip_s, "name": name, "type": dtype, "first_seen": now}
                changed = True
                if not first_seed and sec_engine is not None:
                    sec_engine.record_event(
                        "new_device", ip_s, "LAN",
                        f"新设备首次接入: {name} ({dtype} · {mac.upper()})", now
                    )
            tot_b = int(t.get("total") or 0)
            if tot_b >= int(spike_gb * 1073741824) and self._spike_alerted_day.get(ip_s) != today:
                self._spike_alerted_day[ip_s] = today
                if sec_engine is not None:
                    sec_engine.record_event(
                        "traffic_spike", ip_s, "LAN",
                        f"单设备 24H 流量突增 ({tot_b / 1073741824:.1f} GB): {name}", now
                    )
        if changed:
            self._save()
