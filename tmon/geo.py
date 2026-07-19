"""GeoIP: oflayn MaxMind mmdb (afzal) yoki onlayn ip-api.com (zaxira)."""

from __future__ import annotations

import ipaddress
import json
import queue
import threading
import time
import urllib.request
from dataclasses import dataclass

from .resolver import _skip

BATCH_URL = "http://ip-api.com/batch?fields=status,country,countryCode,city,isp,as,query"
BATCH_MAX = 100
BATCH_MIN_INTERVAL = 5.0  # bepul limit: 15 so'rov/daqiqa


@dataclass
class GeoInfo:
    country: str = ""
    country_code: str = ""
    city: str = ""
    isp: str = ""
    asn: str = ""

    @property
    def short(self) -> str:
        if not self.country_code:
            return ""
        return f"{self.country_code} {self.city}".strip()


LOCAL = GeoInfo(country="Local", country_code="--", city="", isp="LAN")


class GeoResolver:
    """Fon rejimida IP -> joylashuv. UI hech qachon bloklanmaydi."""

    def __init__(self, mode: str = "auto", mmdb_path: str | None = None):
        self._map: dict[str, GeoInfo] = {}
        self._lock = threading.Lock()
        self._pending: set[str] = set()
        self._queue: queue.Queue[str] = queue.Queue()
        self._stop = threading.Event()
        self._reader = None
        self.mode = mode
        self.source = "o'chirilgan"

        if mode in ("auto", "offline") and mmdb_path:
            self._open_mmdb(mmdb_path)

        if self._reader is not None:
            self.source = "MaxMind (oflayn)"
        elif mode in ("auto", "online"):
            self.source = "ip-api.com (onlayn)"
            threading.Thread(target=self._online_worker, daemon=True).start()

    def _open_mmdb(self, path: str) -> None:
        try:
            import geoip2.database

            self._reader = geoip2.database.Reader(path)
        except Exception:
            self._reader = None

    @property
    def enabled(self) -> bool:
        return self.mode != "off" and (self._reader is not None or "ip-api" in self.source)

    def lookup(self, ip: str) -> GeoInfo | None:
        if not self.enabled:
            return None
        with self._lock:
            info = self._map.get(ip)
        if info is not None:
            return info
        if _skip(ip):
            with self._lock:
                self._map[ip] = LOCAL
            return LOCAL

        if self._reader is not None:
            info = self._mmdb_lookup(ip)
            with self._lock:
                self._map[ip] = info
            return info

        with self._lock:
            if ip not in self._pending:
                self._pending.add(ip)
                self._queue.put(ip)
        return None

    def _mmdb_lookup(self, ip: str) -> GeoInfo:
        try:
            resp = self._reader.city(ip)
            return GeoInfo(
                country=resp.country.name or "",
                country_code=resp.country.iso_code or "",
                city=resp.city.name or "",
            )
        except Exception:
            return GeoInfo()

    def _online_worker(self) -> None:
        while not self._stop.is_set():
            batch = self._drain_batch()
            if not batch:
                continue
            results = self._post(batch)
            with self._lock:
                for ip in batch:
                    self._map[ip] = results.get(ip, GeoInfo())
                    self._pending.discard(ip)
            time.sleep(BATCH_MIN_INTERVAL)

    def _drain_batch(self) -> list[str]:
        try:
            first = self._queue.get(timeout=1.0)
        except queue.Empty:
            return []
        batch = [first]
        while len(batch) < BATCH_MAX:
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return batch

    def _post(self, ips: list[str]) -> dict[str, GeoInfo]:
        payload = json.dumps(ips).encode()
        req = urllib.request.Request(
            BATCH_URL,
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode())
        except Exception:
            return {}

        out = {}
        for entry in data:
            ip = entry.get("query", "")
            if not ip:
                continue
            if entry.get("status") != "success":
                out[ip] = GeoInfo()
                continue
            out[ip] = GeoInfo(
                country=entry.get("country", ""),
                country_code=entry.get("countryCode", ""),
                city=entry.get("city", ""),
                isp=entry.get("isp", ""),
                asn=entry.get("as", ""),
            )
        return out

    def stop(self) -> None:
        self._stop.set()
        if self._reader is not None:
            try:
                self._reader.close()
            except Exception:
                pass
