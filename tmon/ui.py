"""Rich yordamida jonli terminal ko'rinishi."""

from __future__ import annotations

import time

from rich.panel import Panel
from rich.table import Table
from rich.text import Text

UNITS = ["B", "KB", "MB", "GB", "TB"]

SELECTED = "on grey30"
BLOCKED_MARK = "⛔"


def human_bytes(n: float) -> str:
    i = 0
    n = float(n)
    while n >= 1024 and i < len(UNITS) - 1:
        n /= 1024
        i += 1
    return f"{n:.0f}{UNITS[i]}" if i == 0 else f"{n:.1f}{UNITS[i]}"


def human_rate(n: float) -> str:
    if n < 1:
        return "-"
    return human_bytes(n) + "/s"


def rate_style(n: float) -> str:
    if n <= 0:
        return "dim"
    if n > 1_000_000:
        return "bold red"
    if n > 100_000:
        return "bold yellow"
    return "green"


def _elapsed(seconds: float) -> str:
    m, s = divmod(int(seconds), 60)
    h, m = divmod(m, 60)
    return f"{h:d}:{m:02d}:{s:02d}"


def build_header(state) -> Panel:
    total_in, total_out = state.flows.totals()
    rate_in = sum(f.rate_in for f in state.last_snapshot)
    rate_out = sum(f.rate_out for f in state.last_snapshot)

    line1 = Text()
    line1.append("  ▼ ", style="bold cyan")
    line1.append(f"{human_rate(rate_in):>12}", style="bold cyan")
    line1.append(f"  (jami {human_bytes(total_in)})", style="dim")
    line1.append("      ▲ ", style="bold magenta")
    line1.append(f"{human_rate(rate_out):>12}", style="bold magenta")
    line1.append(f"  (jami {human_bytes(total_out)})", style="dim")
    if state.paused:
        line1.append("   [PAUZA]", style="bold yellow")

    line2 = Text()
    line2.append(f"  oqimlar: {len(state.last_snapshot):<5}", style="white")
    line2.append(f"paketlar: {state.capture.packets_seen:<10}", style="white")
    line2.append(f"bloklangan: {len(state.blocklist.ips):<4}", style="red")
    line2.append(f"geoip: {state.geo.source:<22}", style="dim")
    line2.append(f"vaqt: {_elapsed(time.time() - state.flows.started)}", style="dim")

    return Panel(Text("\n").join([line1, line2]), title="[bold]trafik monitor[/bold]", border_style="blue")


def build_table(state, rows: int) -> Table:
    table = Table(expand=True, box=None, header_style="bold white on grey23", pad_edge=False)
    table.add_column("", width=2)  # tanlov / blok belgisi
    table.add_column("JARAYON", max_width=20, no_wrap=True)
    table.add_column("PID", justify="right", width=6, style="dim")
    table.add_column("P", width=4)
    table.add_column("PORT", justify="right", width=6, style="dim")
    table.add_column("▼", justify="right", width=11)
    table.add_column("▲", justify="right", width=11)
    table.add_column("MASOFAVIY IP", max_width=22, no_wrap=True)
    table.add_column("DOMEN", ratio=2, no_wrap=True, overflow="ellipsis")
    table.add_column("JOY", max_width=18, no_wrap=True)
    table.add_column("PROVAYDER", ratio=1, no_wrap=True, overflow="ellipsis")

    visible = state.visible_flows(rows)
    for idx, flow in enumerate(visible, start=state.scroll):
        pname = flow.display_name
        host = state.dns.lookup(flow.remote_ip)
        geo = state.geo.lookup(flow.remote_ip)
        blocked = state.blocklist.contains(flow.remote_ip)
        selected = idx == state.selected
        style = SELECTED if selected else ""

        marker = Text("▶", style="bold cyan") if selected else Text(" ")
        if blocked:
            marker = Text(BLOCKED_MARK, style="bold red")

        table.add_row(
            marker,
            Text(pname, style="bold" if flow.pid is not None else "dim italic"),
            str(flow.pid) if flow.pid else "-",
            flow.proto,
            str(flow.local_port) if flow.local_port else "-",
            Text(human_rate(flow.rate_in), style=rate_style(flow.rate_in)),
            Text(human_rate(flow.rate_out), style=rate_style(flow.rate_out)),
            Text(flow.remote_ip, style="red strike" if blocked else ""),
            Text(host or "…", style="cyan" if host else "dim"),
            Text(geo.short if geo else "…", style="yellow" if geo else "dim"),
            Text(geo.isp if geo else "", style="dim"),
            style=style,
        )

    if not state.sorted_flows:
        table.add_row(*[""] + ["[dim]trafik kutilmoqda…[/dim]"] + [""] * 9)

    return table


def build_blocklist(state, rows: int) -> Panel:
    ips = state.blocked_sorted
    table = Table(expand=True, box=None, header_style="bold white on grey23", pad_edge=False)
    table.add_column("", width=2)
    table.add_column("BLOKLANGAN IP", max_width=24, no_wrap=True)
    table.add_column("DOMEN", ratio=2, no_wrap=True, overflow="ellipsis")
    table.add_column("JOY", max_width=20, no_wrap=True)
    table.add_column("PROVAYDER", ratio=1, no_wrap=True, overflow="ellipsis")

    if not ips:
        table.add_row("", "[dim]ro'yxat bo'sh[/dim]", "", "", "")
    for idx, ip in enumerate(ips[:rows]):
        geo = state.geo.lookup(ip)
        host = state.dns.lookup(ip)
        selected = idx == state.blocklist_sel
        table.add_row(
            Text("▶", style="bold cyan") if selected else Text(" "),
            Text(ip, style="red"),
            Text(host or "", style="cyan"),
            Text(geo.short if geo else "", style="yellow"),
            Text(geo.isp if geo else "", style="dim"),
            style=SELECTED if selected else "",
        )

    return Panel(table, title="[bold red]BLOKLANGANLAR[/bold red]", border_style="red")


def build_footer(state) -> Panel:
    if state.status and time.time() < state.status_until:
        body = Text(f"  {state.status}", style=state.status_style)
        return Panel(body, border_style=state.status_style.split()[-1], height=3)

    if state.mode == "confirm":
        body = Text()
        body.append("  " + state.pending_label, style="bold yellow")
        body.append("     [h/y] ha    [n/Esc] yo'q", style="bold white")
        return Panel(body, border_style="yellow", height=3)

    if state.mode == "blocklist":
        keys = [("↑↓", "tanlash"), ("u", "blokdan chiqarish"), ("Esc/l", "orqaga"), ("q", "chiqish")]
    else:
        keys = [
            ("↑↓", "tanlash"),
            ("x", "ulanishni uzish"),
            ("K", "jarayonni to'xtatish"),
            ("b", "bloklash"),
            ("u", "blokdan chiqarish"),
            ("l", "ro'yxat"),
            ("s", f"saralash:{state.sort_key}"),
            ("p", "pauza"),
            ("q", "chiqish"),
        ]

    body = Text("  ")
    for key, desc in keys:
        body.append(f" {key} ", style="bold black on cyan")
        body.append(f" {desc}  ", style="dim")
    return Panel(body, border_style="grey35", height=3)
