"""Lokal port -> jarayon (process) xaritasi."""

from __future__ import annotations

import threading
import time

import psutil

# Aniq kalit (masofaviy uchi bilan) — takrorlanmaydi, uzoq saqlanadi.
EXACT_TTL = 600.0
# Faqat port bo'yicha kalit — ephemeral portlar qayta ishlatiladi, tez eskiradi.
PORT_TTL = 60.0
# So'rovlar orasidagi eng qisqa masofa (talab bo'yicha yangilash uchun).
MIN_REFRESH_GAP = 0.3


class ProcessMap:
    """Ulanishlar jadvalini fon rejimida so'rab turadi.

    Paket sathida jarayon egasi ko'rinmaydi, shuning uchun uni lokal port
    orqali bog'laymiz. Ikkita muammo hal qilinadi:

    1. *Kechikish* — yangi oqim jadvalga tushmasdan oldin ko'rinadi. Shuning
       uchun kesh o'tkazib yuborilganda darhol (debounce bilan) qayta
       so'raladi, keyingi davriy so'rovni kutmasdan.
    2. *Qisqa umr* — DNS so'rovi kabi soketlar bir necha o'n millisekundda
       yopiladi. Shuning uchun xarita almashtirilmaydi, balki tarix sifatida
       to'planadi va TTL bo'yicha eskiradi.
    """

    def __init__(self, interval: float = 1.0):
        # kalit -> (pid, nom, oxirgi_korilgan)
        self._exact: dict[tuple, tuple[int, str, float]] = {}
        self._by_port: dict[tuple[str, int], tuple[int, str, float]] = {}
        self._lock = threading.Lock()
        self.interval = interval
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._names: dict[int, str] = {}
        self._last_refresh = 0.0
        self.denied = False
        self.hits = 0
        self.misses = 0
        threading.Thread(target=self._worker, daemon=True).start()

    def lookup(
        self, proto: str, port: int, remote_ip: str = "", remote_port: int = 0
    ) -> tuple[int | None, str]:
        now = time.time()
        with self._lock:
            hit = self._exact.get((proto, port, remote_ip, remote_port))
            if hit is None or now - hit[2] > EXACT_TTL:
                hit = self._by_port.get((proto, port))
                if hit is not None and now - hit[2] > PORT_TTL:
                    hit = None

        if hit is not None:
            self.hits += 1
            return hit[0], hit[1]

        self.misses += 1
        # Yangi oqim bo'lishi mumkin — davriy so'rovni kutmasdan uyg'otamiz.
        if now - self._last_refresh > MIN_REFRESH_GAP:
            self._wake.set()
        return None, "?"

    def _worker(self) -> None:
        while not self._stop.is_set():
            try:
                self._refresh()
            except psutil.AccessDenied:
                self.denied = True
            except Exception:
                pass
            # Davriy so'rov yoki talab bo'yicha uyg'otish — qaysi biri oldin kelsa
            self._wake.wait(timeout=self.interval)
            self._wake.clear()

    def _refresh(self) -> None:
        self._last_refresh = time.time()
        now = self._last_refresh
        seen_exact = {}
        seen_port = {}

        for conn in psutil.net_connections(kind="inet"):
            if not conn.laddr or conn.pid is None:
                continue
            proto = "TCP" if conn.type.name == "SOCK_STREAM" else "UDP"
            entry = (conn.pid, self._name(conn.pid), now)
            seen_port[(proto, conn.laddr.port)] = entry
            if conn.raddr:
                seen_exact[(proto, conn.laddr.port, conn.raddr.ip, conn.raddr.port)] = entry

        with self._lock:
            # Almashtirmaymiz — birlashtiramiz, so'ng eskilarini tozalaymiz.
            self._exact.update(seen_exact)
            self._by_port.update(seen_port)
            if len(self._exact) > 8192 or len(self._by_port) > 8192:
                self._evict(now)

    def _evict(self, now: float) -> None:
        self._exact = {k: v for k, v in self._exact.items() if now - v[2] <= EXACT_TTL}
        self._by_port = {k: v for k, v in self._by_port.items() if now - v[2] <= PORT_TTL}

    def _name(self, pid: int) -> str:
        name = self._names.get(pid)
        if name is not None:
            return name
        try:
            name = psutil.Process(pid).name()
        except Exception:
            name = "?"
        self._names[pid] = name
        if len(self._names) > 4096:
            self._names.clear()
        return name

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
