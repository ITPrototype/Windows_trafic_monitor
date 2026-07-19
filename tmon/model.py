"""Flow ma'lumot strukturasi va oqimlar jadvali."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


# Egasi aniqlanmagan qisqa umrli soketlarni belgilash uchun
WELL_KNOWN = {
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    123: "NTP",
    137: "NetBIOS",
    138: "NetBIOS",
    139: "NetBIOS",
    1900: "SSDP",
    3702: "WSD",
    5353: "mDNS",
    5355: "LLMNR",
}


@dataclass
class Flow:
    proto: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int

    bytes_in: int = 0
    bytes_out: int = 0
    pkts_in: int = 0
    pkts_out: int = 0

    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    # Bir marta aniqlangach biriktiriladi — soket yopilgach ham yo'qolmaydi
    pid: int | None = None
    pname: str = "?"

    # Oxirgi o'lchov oynasi uchun snapshot
    _prev_in: int = 0
    _prev_out: int = 0
    _prev_ts: float = field(default_factory=time.time)
    rate_in: float = 0.0
    rate_out: float = 0.0

    @property
    def key(self) -> tuple:
        return (self.proto, self.local_ip, self.local_port, self.remote_ip, self.remote_port)

    @property
    def total(self) -> int:
        return self.bytes_in + self.bytes_out

    @property
    def display_name(self) -> str:
        """Jarayon nomi, yoki u aniqlanmasa — xizmat turi.

        Qisqa umr ko'radigan UDP soketlar (DNS so'rovi, SSDP) so'rov paytida
        allaqachon yopilgan bo'ladi. Ularni `?` deb qoldirgandan ko'ra,
        port bo'yicha xizmatni ko'rsatgan aniqroq — bu jarayon nomi emasligi
        `~` belgisi bilan farqlanadi.
        """
        if self.pid is not None:
            return self.pname
        service = WELL_KNOWN.get(self.remote_port) or WELL_KNOWN.get(self.local_port)
        return f"~{service}" if service else "?"

    def resolve_owner(self, procs) -> None:
        """Egasi hali noma'lum bo'lsa aniqlashga urinadi."""
        if self.pid is not None:
            return
        pid, pname = procs.lookup(self.proto, self.local_port, self.remote_ip, self.remote_port)
        if pid is not None:
            self.pid = pid
            self.pname = pname

    @property
    def rate_total(self) -> float:
        return self.rate_in + self.rate_out

    def tick(self, now: float) -> None:
        """Oxirgi tick'dan beri o'tgan vaqt bo'yicha bayt/sekund hisoblash."""
        dt = now - self._prev_ts
        if dt <= 0:
            return
        self.rate_in = (self.bytes_in - self._prev_in) / dt
        self.rate_out = (self.bytes_out - self._prev_out) / dt
        self._prev_in = self.bytes_in
        self._prev_out = self.bytes_out
        self._prev_ts = now


class FlowTable:
    """Sniffer thread yozadi, UI thread o'qiydi — shuning uchun lock bilan."""

    def __init__(self, idle_timeout: float = 90.0):
        self._flows: dict[tuple, Flow] = {}
        self._lock = threading.Lock()
        self.idle_timeout = idle_timeout
        self.total_in = 0
        self.total_out = 0
        self.started = time.time()

    def record(
        self,
        proto: str,
        local_ip: str,
        local_port: int,
        remote_ip: str,
        remote_port: int,
        nbytes: int,
        outbound: bool,
    ) -> None:
        key = (proto, local_ip, local_port, remote_ip, remote_port)
        now = time.time()
        with self._lock:
            flow = self._flows.get(key)
            if flow is None:
                flow = Flow(proto, local_ip, local_port, remote_ip, remote_port)
                self._flows[key] = flow
            if outbound:
                flow.bytes_out += nbytes
                flow.pkts_out += 1
                self.total_out += nbytes
            else:
                flow.bytes_in += nbytes
                flow.pkts_in += 1
                self.total_in += nbytes
            flow.last_seen = now

    def snapshot(self) -> list[Flow]:
        """Tezliklarni yangilab, jonli oqimlar ro'yxatini qaytaradi."""
        now = time.time()
        with self._lock:
            dead = [k for k, f in self._flows.items() if now - f.last_seen > self.idle_timeout]
            for k in dead:
                del self._flows[k]
            for flow in self._flows.values():
                flow.tick(now)
            return list(self._flows.values())

    def totals(self) -> tuple[int, int]:
        with self._lock:
            return self.total_in, self.total_out
