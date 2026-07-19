"""IP -> domen nomi. Ikki manba: jonli DNS javoblari va teskari DNS (PTR)."""

from __future__ import annotations

import ipaddress
import queue
import threading

from scapy.layers.dns import DNSRR


class DnsCache:
    """Tarmoqdagi haqiqiy DNS javoblaridan IP -> domen xaritasi.

    Bu PTR'dan ancha aniq: brauzer qaysi nom uchun so'raganini ko'rsatadi
    (masalan `youtube.com`, PTR beradigan `rr1.sn-abc.googlevideo.com` emas).
    PTR faqat DNS javobi ushlanmagan IP'lar uchun zaxira sifatida ishlaydi.
    """

    def __init__(self, ptr_fallback: bool = True, workers: int = 4):
        self._map: dict[str, str] = {}
        self._lock = threading.Lock()
        self._pending: set[str] = set()
        self._queue: queue.Queue[str] = queue.Queue()
        self.ptr_fallback = ptr_fallback
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._nameservers: list[str] = []
        self._ns_ready = threading.Event()
        if ptr_fallback:
            # Server tekshiruvi ~2s oladi — UI'ni kutdirmaslik uchun fon rejimida
            threading.Thread(target=self._probe_nameservers, daemon=True).start()
            for _ in range(workers):
                t = threading.Thread(target=self._ptr_worker, daemon=True)
                t.start()
                self._threads.append(t)

    def observe(self, dns_layer) -> None:
        """Ushlangan DNS javobidagi A/AAAA yozuvlarini xaritaga qo'shadi."""
        if not dns_layer.ancount:
            return
        qname = ""
        if dns_layer.qd:
            try:
                qname = dns_layer.qd[0].qname.decode(errors="ignore").rstrip(".")
            except Exception:
                qname = ""
        for i in range(dns_layer.ancount):
            try:
                rr = dns_layer.an[i]
            except (IndexError, TypeError):
                break
            if not isinstance(rr, DNSRR):
                continue
            if rr.type in (1, 28):  # A, AAAA
                addr = rr.rdata
                if isinstance(addr, bytes):
                    addr = addr.decode(errors="ignore")
                name = qname or rr.rrname.decode(errors="ignore").rstrip(".")
                if addr and name:
                    with self._lock:
                        self._map[str(addr)] = name

    def lookup(self, ip: str) -> str | None:
        with self._lock:
            name = self._map.get(ip)
            if name is not None:
                return name
            if not self.ptr_fallback or ip in self._pending:
                return None
            if _skip(ip):
                self._map[ip] = ""
                return ""
            self._pending.add(ip)
        self._queue.put(ip)
        return None

    def _probe_nameservers(self) -> None:
        try:
            self._nameservers = live_nameservers()
        finally:
            self._ns_ready.set()

    def _ptr_worker(self) -> None:
        import dns.resolver
        import dns.reversename

        self._ns_ready.wait()
        resolver = dns.resolver.Resolver()
        resolver.timeout = 1.5
        resolver.lifetime = 5.0
        if self._nameservers:
            resolver.nameservers = self._nameservers

        while not self._stop.is_set():
            try:
                ip = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            name = ""
            try:
                rev = dns.reversename.from_address(ip)
                answer = resolver.resolve(rev, "PTR")
                name = str(answer[0]).rstrip(".")
            except Exception:
                name = ""
            with self._lock:
                # DNS sniffing shu orada aniqroq nom topgan bo'lsa, uni saqlab qolamiz
                if not self._map.get(ip):
                    self._map[ip] = name
                self._pending.discard(ip)

    def stop(self) -> None:
        self._stop.set()


def live_nameservers() -> list[str]:
    """Faqat javob beradigan DNS serverlarni tanlaydi.

    Windows'da o'chirilgan VirtualBox/VPN adapterlaridan qolgan o'lik DNS
    serverlar ro'yxat boshida turishi mumkin — ular har bir PTR so'roviga
    bir necha sekund qo'shadi. Bir marta tekshirib, ularni chetlab o'tamiz.
    """
    import dns.resolver

    try:
        configured = list(dns.resolver.Resolver().nameservers)
    except Exception:
        return []

    alive = []
    for server in configured:
        probe = dns.resolver.Resolver(configure=False)
        probe.nameservers = [server]
        probe.timeout = 1.0
        probe.lifetime = 1.0
        try:
            probe.resolve("dns.google", "A")
            alive.append(server)
        except Exception:
            continue

    return alive or configured


def _skip(ip: str) -> bool:
    """Xususiy / loopback / multicast manzillar uchun so'rov yubormaymiz."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return addr.is_private or addr.is_loopback or addr.is_multicast or addr.is_link_local
