"""Windows Firewall qoidalari orqali IP bloklash / blokdan chiqarish."""

from __future__ import annotations

import ipaddress
import json
import subprocess

RULE_PREFIX = "tmon-block-"
RULE_GROUP = "tmon"

_NO_WINDOW = 0x08000000  # CREATE_NO_WINDOW — qora oyna chaqnamasin


def _valid_ip(ip: str) -> str:
    """IP manzilni tekshiradi va normal shaklga keltiradi.

    Bu qiymat PowerShell buyrug'iga qo'shiladi, shuning uchun tekshiruv
    majburiy — aks holda buyruqqa begona matn kiritish mumkin bo'lar edi.
    """
    return str(ipaddress.ip_address(ip))


def _run_ps(script: str, timeout: float = 20.0) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        return False, "PowerShell javob bermadi"
    except FileNotFoundError:
        return False, "PowerShell topilmadi"

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "noma'lum xato").strip().splitlines()
        return False, err[0] if err else "noma'lum xato"
    return True, proc.stdout.strip()


def block(ip: str) -> tuple[bool, str]:
    """IP'ga kiruvchi va chiquvchi trafikni bloklaydi.

    Ikkala yo'nalish uchun bitta DisplayName ostida ikkita qoida yaratiladi —
    shunda blokdan chiqarish bitta buyruq bilan ikkalasini ham o'chiradi.
    """
    try:
        ip = _valid_ip(ip)
    except ValueError:
        return False, f"noto'g'ri IP: {ip}"

    if is_blocked(ip):
        return False, f"{ip} allaqachon bloklangan"

    name = RULE_PREFIX + ip
    script = (
        f"$ErrorActionPreference='Stop';"
        f"New-NetFirewallRule -DisplayName '{name}' -Group '{RULE_GROUP}' "
        f"-Direction Outbound -Action Block -RemoteAddress '{ip}' | Out-Null;"
        f"New-NetFirewallRule -DisplayName '{name}' -Group '{RULE_GROUP}' "
        f"-Direction Inbound -Action Block -RemoteAddress '{ip}' | Out-Null"
    )
    ok, out = _run_ps(script)
    if not ok:
        if "Access is denied" in out or "Отказано в доступе" in out:
            return False, "administrator huquqi kerak"
        return False, out
    return True, f"{ip} bloklandi"


def unblock(ip: str) -> tuple[bool, str]:
    """IP'ni blokdan chiqaradi (ikkala yo'nalish uchun ham)."""
    try:
        ip = _valid_ip(ip)
    except ValueError:
        return False, f"noto'g'ri IP: {ip}"

    name = RULE_PREFIX + ip
    script = (
        f"$ErrorActionPreference='Stop';"
        f"Remove-NetFirewallRule -DisplayName '{name}'"
    )
    ok, out = _run_ps(script)
    if not ok:
        if "No MSFT_NetFirewallRule" in out or "не найден" in out.lower():
            return False, f"{ip} bloklanmagan edi"
        if "Access is denied" in out or "Отказано в доступе" in out:
            return False, "administrator huquqi kerak"
        return False, out
    return True, f"{ip} blokdan chiqarildi"


def list_blocked() -> list[str]:
    """tmon yaratgan bloklangan IP'lar ro'yxati.

    IP qoida nomida saqlanadi, shuning uchun manzil filtrini alohida
    so'rashning hojati yo'q va tizim tili natijaga ta'sir qilmaydi.
    """
    script = (
        f"Get-NetFirewallRule -Group '{RULE_GROUP}' -ErrorAction SilentlyContinue | "
        f"Select-Object -ExpandProperty DisplayName | ConvertTo-Json -Compress"
    )
    ok, out = _run_ps(script)
    if not ok or not out:
        return []

    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return []
    if isinstance(data, str):
        data = [data]

    ips = set()
    for name in data:
        if isinstance(name, str) and name.startswith(RULE_PREFIX):
            ips.add(name[len(RULE_PREFIX):])
    return sorted(ips, key=_sort_key)


def is_blocked(ip: str) -> bool:
    return ip in set(list_blocked())


class BlocklistCache:
    """Bloklangan IP'lar ro'yxatini fon rejimida yangilab turadi.

    Har bir so'rov ~2 sekund oladi (PowerShell ishga tushishi), shuning uchun
    uni UI siklida to'g'ridan-to'g'ri chaqirib bo'lmaydi.
    """

    def __init__(self, interval: float = 20.0):
        import threading

        self._ips: set[str] = set()
        self._lock = threading.Lock()
        self.interval = interval
        self._stop = threading.Event()
        self._wake = threading.Event()
        threading.Thread(target=self._worker, daemon=True).start()

    @property
    def ips(self) -> set[str]:
        with self._lock:
            return set(self._ips)

    def contains(self, ip: str) -> bool:
        with self._lock:
            return ip in self._ips

    def refresh_soon(self) -> None:
        """Amaldan keyin darhol yangilash uchun."""
        self._wake.set()

    def _worker(self) -> None:
        while not self._stop.is_set():
            try:
                found = set(list_blocked())
                with self._lock:
                    self._ips = found
            except Exception:
                pass
            self._wake.wait(timeout=self.interval)
            self._wake.clear()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()


def _sort_key(ip: str):
    try:
        return (0, ipaddress.ip_address(ip))
    except ValueError:
        return (1, ip)
