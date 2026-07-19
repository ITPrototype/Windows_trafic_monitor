"""Npcap orqali paket ushlash va oqimlarga ajratish."""

from __future__ import annotations

import ipaddress
import logging

import psutil

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.all import conf  # noqa: E402
from scapy.layers.dns import DNS  # noqa: E402
from scapy.layers.inet import ICMP, IP, TCP, UDP  # noqa: E402
from scapy.layers.inet6 import IPv6  # noqa: E402
from scapy.sendrecv import AsyncSniffer  # noqa: E402

conf.verb = 0


def local_addresses() -> set[str]:
    """Shu kompyuterdagi barcha IP manzillar — yo'nalishni aniqlash uchun."""
    addrs = set()
    for iface_addrs in psutil.net_if_addrs().values():
        for a in iface_addrs:
            if a.family.name in ("AF_INET", "AF_INET6"):
                ip = a.address.split("%")[0]  # IPv6 zone index'ni kesamiz
                if ip:
                    addrs.add(ip)
    addrs.update({"127.0.0.1", "::1"})
    return addrs


def working_interfaces() -> list:
    """IP manzilga ega, ishlayotgan interfeyslar."""
    from scapy.interfaces import get_working_ifaces

    out = []
    for iface in get_working_ifaces():
        if getattr(iface, "ip", None) and iface.ip != "0.0.0.0":
            out.append(iface)
    return out


class Capture:
    """Har bir interfeys uchun alohida AsyncSniffer ishga tushiradi."""

    def __init__(self, flow_table, dns_cache, ifaces=None, bpf: str | None = None):
        self.flows = flow_table
        self.dns = dns_cache
        self.local_ips = local_addresses()
        self.ifaces = ifaces if ifaces else working_interfaces()
        self.bpf = bpf
        self._sniffers: list[AsyncSniffer] = []
        self.packets_seen = 0
        self.errors: list[str] = []

    def start(self) -> None:
        for iface in self.ifaces:
            try:
                sniffer = AsyncSniffer(
                    iface=iface,
                    prn=self._handle,
                    store=False,
                    filter=self.bpf,
                )
                sniffer.start()
                self._sniffers.append(sniffer)
            except Exception as exc:  # bitta interfeys yiqilsa, qolganlari ishlayveradi
                self.errors.append(f"{iface}: {exc}")
        if not self._sniffers:
            raise RuntimeError(
                "Hech bir interfeysda paket ushlab bo'lmadi. "
                "Administrator huquqi bilan ishga tushiring. Xatolar: "
                + "; ".join(self.errors)
            )

    def stop(self) -> None:
        for sniffer in self._sniffers:
            try:
                sniffer.stop()
            except Exception:
                pass

    @property
    def active_ifaces(self) -> int:
        return len(self._sniffers)

    def _handle(self, pkt) -> None:
        try:
            self._process(pkt)
        except Exception:
            pass  # bitta buzuq paket monitorni to'xtatmasin

    def _process(self, pkt) -> None:
        if IP in pkt:
            ip_layer = pkt[IP]
        elif IPv6 in pkt:
            ip_layer = pkt[IPv6]
        else:
            return

        self.packets_seen += 1
        src, dst = ip_layer.src, ip_layer.dst
        nbytes = len(pkt)

        if TCP in pkt:
            proto, sport, dport = "TCP", pkt[TCP].sport, pkt[TCP].dport
        elif UDP in pkt:
            proto, sport, dport = "UDP", pkt[UDP].sport, pkt[UDP].dport
            # DNS javoblarini ushlab, IP -> domen xaritasini quramiz
            if (sport == 53 or dport == 53) and DNS in pkt:
                self.dns.observe(pkt[DNS])
        elif ICMP in pkt:
            proto, sport, dport = "ICMP", 0, 0
        else:
            proto, sport, dport = f"IP/{ip_layer.proto if IP in pkt else ip_layer.nh}", 0, 0

        if src in self.local_ips:
            outbound = True
        elif dst in self.local_ips:
            outbound = False
        else:
            outbound = _is_private(src)  # promisc rejimda taxmin qilamiz

        if outbound:
            self.flows.record(proto, src, sport, dst, dport, nbytes, True)
        else:
            self.flows.record(proto, dst, dport, src, sport, nbytes, False)


def _is_private(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_private
    except ValueError:
        return False
