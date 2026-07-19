"""CLI kirish nuqtasi."""

from __future__ import annotations

import argparse
import ctypes
import os
import sys
import threading
import time

from rich.console import Console, Group
from rich.live import Live

from . import firewall, keys
from .capture import Capture, working_interfaces
from .geo import GeoResolver
from .killer import can_kill_connection, kill_connection, kill_process
from .model import FlowTable
from .procs import ProcessMap
from .resolver import DnsCache
from .ui import build_blocklist, build_footer, build_header, build_table, human_bytes

console = Console()

DEFAULT_MMDB = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "GeoLite2-City.mmdb")
SORT_ORDER = ["rate", "total", "recent"]
STATUS_SECONDS = 4.0


class State:
    """UI qatlami o'qiydigan umumiy holat."""

    def __init__(self, flows, capture, dns, geo, procs, blocklist, sort_key):
        self.flows = flows
        self.capture = capture
        self.dns = dns
        self.geo = geo
        self.procs = procs
        self.blocklist = blocklist
        self.sort_key = sort_key
        self.read_only = False

        self.last_snapshot = []
        self.sorted_flows = []
        self.paused = False

        self._sel_key = None
        self._sel_idx = 0
        self.scroll = 0
        self.blocklist_sel = 0

        self.mode = "normal"  # normal | confirm | blocklist
        self.pending_label = ""
        self.pending_action = None

        self.status = ""
        self.status_style = "bold green"
        self.status_until = 0.0

    # --- ma'lumot ---

    def refresh(self) -> None:
        if self.paused:
            return
        self.last_snapshot = self.flows.snapshot()
        for flow in self.last_snapshot:
            flow.resolve_owner(self.procs)

        if self.sort_key == "total":
            key = lambda f: f.total  # noqa: E731
        elif self.sort_key == "recent":
            key = lambda f: f.last_seen  # noqa: E731
        else:
            key = lambda f: f.rate_total  # noqa: E731
        self.sorted_flows = sorted(self.last_snapshot, key=key, reverse=True)

    @property
    def blocked_sorted(self) -> list[str]:
        return sorted(self.blocklist.ips)

    # --- tanlov ---

    @property
    def selected(self) -> int:
        """Tanlangan qator indeksi.

        Oqim kaliti bo'yicha kuzatiladi, indeks bo'yicha emas — aks holda
        jadval har soniyada qayta saralanganda tanlov sakrab ketardi.
        """
        if self._sel_key is not None:
            for i, flow in enumerate(self.sorted_flows):
                if flow.key == self._sel_key:
                    self._sel_idx = i
                    return i
        return min(self._sel_idx, max(len(self.sorted_flows) - 1, 0))

    @property
    def selected_flow(self):
        idx = self.selected
        if 0 <= idx < len(self.sorted_flows):
            return self.sorted_flows[idx]
        return None

    def move(self, delta: int) -> None:
        if self.mode == "blocklist":
            count = len(self.blocked_sorted)
            if count:
                self.blocklist_sel = max(0, min(count - 1, self.blocklist_sel + delta))
            return
        if not self.sorted_flows:
            return
        idx = max(0, min(len(self.sorted_flows) - 1, self.selected + delta))
        self._sel_idx = idx
        self._sel_key = self.sorted_flows[idx].key

    def visible_flows(self, rows: int) -> list:
        """Tanlangan qator doim ko'rinib turadigan oyna."""
        idx = self.selected
        if idx < self.scroll:
            self.scroll = idx
        elif idx >= self.scroll + rows:
            self.scroll = idx - rows + 1
        self.scroll = max(0, min(self.scroll, max(0, len(self.sorted_flows) - rows)))
        return self.sorted_flows[self.scroll : self.scroll + rows]

    # --- xabarlar ---

    def notify(self, message: str, style: str = "bold green") -> None:
        self.status = message
        self.status_style = style
        self.status_until = time.time() + STATUS_SECONDS

    def ask(self, label: str, action) -> None:
        self.mode = "confirm"
        self.pending_label = label
        self.pending_action = action

    def cancel(self) -> None:
        self.mode = "normal"
        self.pending_action = None

    def run_pending(self) -> None:
        action = self.pending_action
        self.mode = "normal"
        self.pending_action = None
        if action is None:
            return
        self.notify("bajarilmoqda…", "bold yellow")
        threading.Thread(target=self._run, args=(action,), daemon=True).start()

    def _run(self, action) -> None:
        try:
            ok, message = action()
        except Exception as exc:
            ok, message = False, str(exc)
        self.notify(message, "bold green" if ok else "bold red")
        self.blocklist.refresh_soon()


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def handle_key(state, key: str) -> bool:
    """Tugmani qayta ishlaydi. False qaytarsa — dastur yopiladi."""
    if state.mode == "confirm":
        if key in ("h", "y", "H", "Y", keys.ENTER):
            state.run_pending()
        elif key in ("n", "N", keys.ESC, "q"):
            state.cancel()
            state.notify("bekor qilindi", "dim")
        return True

    if key in ("q", "Q"):
        return False
    if key in ("UP", "k"):
        state.move(-1)
    elif key in ("DOWN", "j"):
        state.move(1)
    elif key == "PGUP":
        state.move(-10)
    elif key == "PGDN":
        state.move(10)
    elif key in ("l", "L", keys.ESC):
        state.mode = "normal" if state.mode == "blocklist" else "blocklist"
        state.blocklist_sel = 0
    elif key in ("s", "S") and state.mode == "normal":
        state.sort_key = SORT_ORDER[(SORT_ORDER.index(state.sort_key) + 1) % len(SORT_ORDER)]
        state.notify(f"saralash: {state.sort_key}", "bold cyan")
    elif key in ("p", "P") and state.mode == "normal":
        state.paused = not state.paused
        state.notify("pauza" if state.paused else "davom etmoqda", "bold yellow")
    elif key in ("x", "K", "b", "u") and state.read_only:
        state.notify("faqat kuzatuv rejimi (--read-only)", "bold red")
    elif key == "u":
        _unblock_selected(state)
    elif state.mode == "normal":
        if key == "x":
            _kill_connection(state)
        elif key == "K":
            _kill_proc(state)
        elif key == "b":
            _block_selected(state)

    return True


def _kill_connection(state) -> None:
    flow = state.selected_flow
    if flow is None:
        return
    if not can_kill_connection(flow.proto, flow.remote_ip):
        state.notify("faqat IPv4 TCP ulanishini uzish mumkin (b bilan bloklang)", "bold red")
        return
    label = f"{flow.display_name} → {flow.remote_ip}:{flow.remote_port} ulanishini uzasizmi?"
    state.ask(
        label,
        lambda f=flow: kill_connection(f.local_ip, f.local_port, f.remote_ip, f.remote_port),
    )


def _kill_proc(state) -> None:
    flow = state.selected_flow
    if flow is None:
        return
    if flow.pid is None:
        state.notify("bu oqimning jarayoni aniqlanmagan", "bold red")
        return
    label = f"{flow.display_name} (PID {flow.pid}) jarayonini TO'XTATASIZMI? Saqlanmagan ish yo'qoladi."
    state.ask(label, lambda pid=flow.pid: kill_process(pid))


def _block_selected(state) -> None:
    flow = state.selected_flow
    if flow is None:
        return
    host = state.dns.lookup(flow.remote_ip)
    target = f"{flow.remote_ip}" + (f" ({host})" if host else "")
    state.ask(
        f"{target} manzilini firewall'da bloklaysizmi?",
        lambda ip=flow.remote_ip: firewall.block(ip),
    )


def _unblock_selected(state) -> None:
    if state.mode == "blocklist":
        ips = state.blocked_sorted
        if not ips:
            return
        ip = ips[min(state.blocklist_sel, len(ips) - 1)]
    else:
        flow = state.selected_flow
        if flow is None:
            return
        ip = flow.remote_ip
        if not state.blocklist.contains(ip):
            state.notify(f"{ip} bloklanmagan", "dim")
            return
    state.notify("blokdan chiqarilmoqda…", "bold yellow")
    threading.Thread(target=state._run, args=(lambda: firewall.unblock(ip),), daemon=True).start()


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="tmon",
        description="Jonli tarmoq trafigi monitori — jarayon, domen, GeoIP, bloklash.",
        epilog="Qo'shimcha buyruqlar: tmon block <IP> | tmon unblock <IP> | tmon blocklist",
    )
    p.add_argument("-i", "--iface", action="append", help="Faqat shu interfeys (bir necha marta berish mumkin)")
    p.add_argument("--list-ifaces", action="store_true", help="Interfeyslar ro'yxatini chiqarish va chiqish")
    p.add_argument("-n", "--interval", type=float, default=1.0, help="Yangilanish oralig'i, sekund (default: 1.0)")
    p.add_argument("-t", "--top", type=int, default=0, help="Qatorlar soni (0 = terminal balandligiga moslash)")
    p.add_argument("-s", "--sort", choices=SORT_ORDER, default="rate", help="Saralash mezoni")
    p.add_argument("-f", "--filter", dest="bpf", help="BPF filtri, masalan: 'tcp port 443'")
    p.add_argument("-d", "--duration", type=float, default=0, help="Necha sekund kuzatish (0 = cheksiz)")
    p.add_argument("--idle", type=float, default=90.0, help="Jim oqimni o'chirish vaqti, sekund (default: 90)")
    p.add_argument("--geo", choices=["auto", "offline", "online", "off"], default="auto", help="GeoIP manbasi")
    p.add_argument("--mmdb", default=DEFAULT_MMDB, help="MaxMind GeoLite2-City.mmdb yo'li")
    p.add_argument("--no-dns", action="store_true", help="Teskari DNS (PTR) so'rovlarini o'chirish")
    p.add_argument("--read-only", action="store_true", help="Uzish/bloklash tugmalarini o'chirish")
    return p.parse_args(argv)


def list_ifaces() -> int:
    console.print("[bold]Mavjud interfeyslar:[/bold]")
    for iface in working_interfaces():
        console.print(f"  [cyan]{iface.name}[/cyan]  {iface.ip}  [dim]{iface.description}[/dim]")
    return 0


def cmd_block(args: list[str]) -> int:
    if not args:
        console.print("[red]Foydalanish:[/red] tmon block <IP>")
        return 1
    ok, message = firewall.block(args[0])
    console.print(("[green]✓[/green] " if ok else "[red]✗[/red] ") + message)
    return 0 if ok else 1


def cmd_unblock(args: list[str]) -> int:
    if not args:
        console.print("[red]Foydalanish:[/red] tmon unblock <IP>")
        return 1
    ok, message = firewall.unblock(args[0])
    console.print(("[green]✓[/green] " if ok else "[red]✗[/red] ") + message)
    return 0 if ok else 1


def cmd_blocklist(_args: list[str]) -> int:
    ips = firewall.list_blocked()
    if not ips:
        console.print("[dim]Bloklangan IP yo'q.[/dim]")
        return 0
    console.print(f"[bold]Bloklangan IP'lar ({len(ips)}):[/bold]")
    for ip in ips:
        console.print(f"  [red]{ip}[/red]")
    return 0


SUBCOMMANDS = {"block": cmd_block, "unblock": cmd_unblock, "blocklist": cmd_blocklist}


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    if argv and argv[0] in SUBCOMMANDS:
        return SUBCOMMANDS[argv[0]](argv[1:])

    args = parse_args(argv)

    if args.list_ifaces:
        return list_ifaces()

    admin = is_admin()
    if not admin:
        console.print(
            "[yellow]Ogohlantirish:[/yellow] administrator huquqisiz ishlayapsiz. "
            "Bloklash va ulanishni uzish ishlamaydi, ba'zi jarayon nomlari ko'rinmaydi. "
            "[dim](.\\run.ps1 orqali ishga tushiring)[/dim]"
        )

    ifaces = None
    if args.iface:
        available = {i.name: i for i in working_interfaces()}
        ifaces = []
        for name in args.iface:
            if name not in available:
                console.print(f"[red]Xato:[/red] '{name}' interfeysi topilmadi. --list-ifaces ni ishlating.")
                return 1
            ifaces.append(available[name])

    flows = FlowTable(idle_timeout=args.idle)
    dns = DnsCache(ptr_fallback=not args.no_dns)
    mmdb = args.mmdb if os.path.exists(args.mmdb) else None
    geo = GeoResolver(mode=args.geo, mmdb_path=mmdb)
    procs = ProcessMap()
    blocklist = firewall.BlocklistCache()
    capture = Capture(flows, dns, ifaces=ifaces, bpf=args.bpf)

    if geo.source.startswith("ip-api"):
        console.print(
            "[dim]Eslatma: GeoIP uchun masofaviy IP'lar ip-api.com ga yuboriladi. "
            "To'liq oflayn ishlash uchun --geo off yoki data/GeoLite2-City.mmdb dan foydalaning.[/dim]"
        )

    try:
        capture.start()
    except RuntimeError as exc:
        console.print(f"[red]Xato:[/red] {exc}")
        return 1

    state = State(flows, capture, dns, geo, procs, blocklist, args.sort)
    state.read_only = args.read_only
    deadline = time.time() + args.duration if args.duration else None
    interactive = not args.duration

    try:
        run_loop(state, args, deadline, interactive)
    except KeyboardInterrupt:
        pass
    finally:
        capture.stop()
        dns.stop()
        geo.stop()
        procs.stop()
        blocklist.stop()

    print_summary(state)
    return 0


def run_loop(state, args, deadline, interactive: bool) -> None:
    next_refresh = 0.0
    with Live(console=console, screen=True, auto_refresh=False, transient=True) as live:
        while deadline is None or time.time() < deadline:
            now = time.time()

            if interactive:
                key = keys.read_key()
                while key is not None:
                    if not handle_key(state, key):
                        return
                    key = keys.read_key()

            if now >= next_refresh:
                state.refresh()
                next_refresh = now + args.interval

            rows = args.top or max(5, console.size.height - 12)
            if state.mode == "blocklist":
                body = build_blocklist(state, rows)
            else:
                body = build_table(state, rows)
            live.update(Group(build_header(state), body, build_footer(state)), refresh=True)

            time.sleep(0.04 if interactive else min(args.interval, 0.5))


def print_summary(state) -> None:
    total_in, total_out = state.flows.totals()
    console.print()
    console.print(
        f"[bold]Sessiya yakuni[/bold]  ▼ {human_bytes(total_in)}  ▲ {human_bytes(total_out)}  "
        f"[dim]{state.capture.packets_seen} paket[/dim]"
    )

    top = sorted(state.last_snapshot, key=lambda f: f.total, reverse=True)[:10]
    if not top:
        return
    console.print("[bold]Eng ko'p trafik:[/bold]")
    for flow in top:
        host = state.dns.lookup(flow.remote_ip) or flow.remote_ip
        geo = state.geo.lookup(flow.remote_ip)
        place = f" [yellow]{geo.short}[/yellow]" if geo and geo.short else ""
        console.print(
            f"  {human_bytes(flow.total):>9}  [bold]{flow.display_name}[/bold] → [cyan]{host}[/cyan]{place}"
        )

    blocked = state.blocklist.ips
    if blocked:
        console.print(f"[dim]Bloklangan IP'lar saqlanib qoldi ({len(blocked)}): tmon blocklist[/dim]")


if __name__ == "__main__":
    sys.exit(main())
