"""Bitta TCP ulanishni uzish, yoki jarayonni to'xtatish."""

from __future__ import annotations

import ctypes
import socket
from ctypes import wintypes

import psutil

# Windows TCP holati: ulanishni majburan yopish
MIB_TCP_STATE_DELETE_TCB = 12
ERROR_ACCESS_DENIED = 5
ERROR_INVALID_PARAMETER = 87
# SetTcpEntry zamonaviy Windows'da huquq yetishmasa ham, ulanish topilmasa ham
# shu kodni qaytaradi — ikkalasini ajratib bo'lmaydi.
ERROR_MR_MID_NOT_FOUND = 317


class MIB_TCPROW(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
    ]


def _addr_to_dword(ip: str) -> int:
    return int.from_bytes(socket.inet_aton(ip), "little")


def _port_to_dword(port: int) -> int:
    return socket.htons(port)


def kill_connection(local_ip: str, local_port: int, remote_ip: str, remote_port: int) -> tuple[bool, str]:
    """Bitta TCP ulanishni uzadi (jarayonga tegmasdan).

    Windows'ning `SetTcpEntry` funksiyasi orqali ulanish DELETE_TCB holatiga
    o'tkaziladi — bu RST yuborilishiga olib keladi. Faqat IPv4/TCP uchun
    ishlaydi va administrator huquqi talab qiladi.
    """
    try:
        row = MIB_TCPROW(
            dwState=MIB_TCP_STATE_DELETE_TCB,
            dwLocalAddr=_addr_to_dword(local_ip),
            dwLocalPort=_port_to_dword(local_port),
            dwRemoteAddr=_addr_to_dword(remote_ip),
            dwRemotePort=_port_to_dword(remote_port),
        )
    except OSError:
        return False, "IPv4 manzil emas"

    try:
        result = ctypes.windll.iphlpapi.SetTcpEntry(ctypes.byref(row))
    except Exception as exc:
        return False, f"iphlpapi xatosi: {exc}"

    if result == 0:
        # SetTcpEntry 0 qaytarsa ham, haqiqatan uzilganini tekshiramiz
        if _connection_gone(local_ip, local_port, remote_ip, remote_port):
            return True, "ulanish uzildi"
        return False, "uzilmadi (ulanish hali ham ochiq)"
    if result == ERROR_ACCESS_DENIED:
        return False, "administrator huquqi kerak"
    if result == ERROR_INVALID_PARAMETER:
        return False, "ulanish parametrlari mos kelmadi"
    if result == ERROR_MR_MID_NOT_FOUND:
        return False, "uzib bo'lmadi — administrator kerak yoki ulanish yopilgan"
    return False, f"uzilmadi (kod {result})"


def _connection_gone(local_ip: str, local_port: int, remote_ip: str, remote_port: int) -> bool:
    """Ulanish jadvaldan yo'qolganini tasdiqlaydi."""
    try:
        for conn in psutil.net_connections(kind="tcp4"):
            if (
                conn.laddr
                and conn.raddr
                and conn.laddr.port == local_port
                and conn.raddr.ip == remote_ip
                and conn.raddr.port == remote_port
                and conn.status == "ESTABLISHED"
            ):
                return False
    except Exception:
        return True  # tekshira olmadik — API'ning javobiga ishonamiz
    return True


def can_kill_connection(proto: str, remote_ip: str) -> bool:
    """SetTcpEntry faqat IPv4 TCP bilan ishlaydi."""
    if proto != "TCP":
        return False
    return ":" not in remote_ip


def kill_process(pid: int, force: bool = False) -> tuple[bool, str]:
    """Jarayonni to'xtatadi. Uning barcha ulanishlari ham yopiladi."""
    try:
        proc = psutil.Process(pid)
        name = proc.name()
    except psutil.NoSuchProcess:
        return False, "jarayon topilmadi"
    except Exception as exc:
        return False, str(exc)

    try:
        if force:
            proc.kill()
        else:
            proc.terminate()
        proc.wait(timeout=3)
        return True, f"{name} to'xtatildi"
    except psutil.AccessDenied:
        return False, f"{name}: ruxsat yo'q (administrator kerak)"
    except psutil.TimeoutExpired:
        return False, f"{name} javob bermayapti (F bilan majburan)"
    except Exception as exc:
        return False, str(exc)
