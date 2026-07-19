"""Konsoldan bloklanmasdan tugma o'qish (Windows)."""

from __future__ import annotations

try:
    import msvcrt
except ImportError:  # Windows emas
    msvcrt = None

# Maxsus tugmalar ikki bosqichda keladi: prefiks, keyin kod
_SPECIAL = {
    "H": "UP",
    "P": "DOWN",
    "K": "LEFT",
    "M": "RIGHT",
    "G": "HOME",
    "O": "END",
    "I": "PGUP",
    "Q": "PGDN",
}

ESC = "ESC"
ENTER = "ENTER"


def read_key() -> str | None:
    """Bosilgan tugmani qaytaradi, bosilmagan bo'lsa None. Hech qachon kutmaydi."""
    if msvcrt is None or not msvcrt.kbhit():
        return None

    ch = msvcrt.getwch()
    if ch in ("\x00", "\xe0"):
        code = msvcrt.getwch()
        return _SPECIAL.get(code)
    if ch == "\x1b":
        return ESC
    if ch in ("\r", "\n"):
        return ENTER
    if ch == "\x03":
        raise KeyboardInterrupt
    return ch


def drain() -> None:
    """Navbatdagi barcha tugmalarni tashlab yuboradi."""
    if msvcrt is None:
        return
    while msvcrt.kbhit():
        msvcrt.getwch()
