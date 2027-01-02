"""Kernel-level nftables LAN pure-outbound byte counter (`table inet flowwall_acct`).

Counts EVERY byte forwarded between LAN devices and non-LAN destinations (including
OpenClash Fake-IP 198.18.0.0/15) directly inside Linux nftables prerouting/postrouting,
while strictly EXCLUDING:
  - LAN-to-LAN lateral traffic (e.g. PC <-> NAS SMB/Emby)
  - Router-local management traffic (LAN <-> router IP)
  - Multicast (224.0.0.0/4) & Broadcast (255.255.255.255)

Isolated in its own `table inet flowwall_acct` so policy reloads in `table inet flowwall`
never reset or disturb the accounting counters.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
from typing import Optional, Tuple


class LanKernelAccountant:
    """Zero-drift kernel-level LAN pure-outbound byte accountant via nftables."""

    TABLE = "flowwall_acct"

    def __init__(self, lan_iface: str, lan_cidr: str) -> None:
        self.lan_iface = (lan_iface or "br-lan").strip()
        self.lan_cidr = self._normalize_cidr(lan_cidr)
        self.active: bool = False
        self._prev_up: Optional[int] = None
        self._prev_dn: Optional[int] = None

    @staticmethod
    def _normalize_cidr(cidr: str) -> str:
        c = (cidr or "").strip()
        if not c:
            return ""
        try:
            net = ipaddress.IPv4Network(c, strict=False)
            return str(net)
        except ValueError:
            return ""

    def setup(self) -> bool:
        if not self.lan_iface or not self.lan_cidr:
            return False
        script = f"""
table inet {self.TABLE}
delete table inet {self.TABLE}
table inet {self.TABLE} {{
    counter lan_up_v4 {{ }}
    counter lan_dn_v4 {{ }}
    chain prerouting_acct {{
        type filter hook prerouting priority -150; policy accept;
        iifname "{self.lan_iface}" ip saddr {self.lan_cidr} ip daddr != {self.lan_cidr} ip daddr != 224.0.0.0/4 ip daddr != 255.255.255.255 counter name "lan_up_v4"
    }}
    chain postrouting_acct {{
        type filter hook postrouting priority 150; policy accept;
        oifname "{self.lan_iface}" ip daddr {self.lan_cidr} ip saddr != {self.lan_cidr} ip saddr != 224.0.0.0/4 ip saddr != 255.255.255.255 counter name "lan_dn_v4"
    }}
}}
"""
        try:
            res = subprocess.run(
                ["nft", "-f", "-"],
                input=script,
                text=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3.0,
            )
            if res.returncode == 0:
                self.active = True
                self._prev_up, self._prev_dn = self._read_raw()
                return True
        except Exception:
            pass
        self.active = False
        return False

    def teardown(self) -> None:
        if not self.active:
            return
        try:
            subprocess.run(
                ["nft", "delete", "table", "inet", self.TABLE],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2.0,
            )
        except Exception:
            pass
        self.active = False

    def _read_raw(self) -> Tuple[Optional[int], Optional[int]]:
        try:
            raw = subprocess.check_output(
                ["nft", "-j", "list", "table", "inet", self.TABLE],
                stderr=subprocess.DEVNULL,
                timeout=2.0,
                text=True,
            )
            data = json.loads(raw)
            up_b = dn_b = None
            for obj in data.get("nftables") or []:
                c = obj.get("counter")
                if not isinstance(c, dict):
                    continue
                nm = c.get("name")
                if nm == "lan_up_v4":
                    up_b = int(c.get("bytes") or 0)
                elif nm == "lan_dn_v4":
                    dn_b = int(c.get("bytes") or 0)
            return up_b, dn_b
        except Exception:
            return None, None

    def poll_delta(self) -> Tuple[int, int]:
        if not self.active:
            return 0, 0
        up_b, dn_b = self._read_raw()
        if up_b is None or dn_b is None:
            return 0, 0
        if self._prev_up is None or self._prev_dn is None:
            self._prev_up, self._prev_dn = up_b, dn_b
            return 0, 0
        du = up_b - self._prev_up if up_b >= self._prev_up else up_b
        dd = dn_b - self._prev_dn if dn_b >= self._prev_dn else dn_b
        self._prev_up, self._prev_dn = up_b, dn_b
        return max(0, du), max(0, dd)
