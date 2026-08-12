#!/usr/bin/env python3
"""
tui.py

Interactive terminal UI for the packet sniffer, built with Textual.

Install:  pip install textual

Run as Administrator (Windows) or root (Linux):
  python tui.py

Key bindings:
  s   start capture
  x   stop capture
  c   clear table
  q   quit
"""

import queue
import sys

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    Select,
    Static,
)

from sniffer_core import Sniffer, list_interfaces, is_admin, HAVE_SCAPY

ROWS = [
    ("time", "Time", 10),
    ("proto", "Proto", 8),
    ("src", "Source", 22),
    ("dst", "Dest", 22),
    ("len", "Len", 6),
    ("info", "Info", 24),
]


class SnifferTUI(App):
    TITLE = "Network Packet Sniffer"
    SUB_TITLE = "Textual TUI"

    BINDINGS = [
        Binding("s", "start", "Start"),
        Binding("x", "stop", "Stop"),
        Binding("c", "clear", "Clear"),
    ]

    def __init__(self):
        super().__init__()
        self.sniffer = None
        self.queue = queue.Queue()

    # ------------------------------------------------------------------ UI
    def compose(self) -> ComposeResult:
        yield Header()
        yield Horizontal(
            Static("Interface:", classes="label"),
            Select([], id="iface", classes="ctl"),
            Static("Protocol:", classes="label"),
            Select(
                [(p, p) for p in ["all", "tcp", "udp", "icmp", "arp"]],
                value="all", id="proto", classes="ctl small",
            ),
            Static("Count:", classes="label"),
            Input(placeholder="0", id="count", classes="ctl small"),
            Static("BPF:", classes="label"),
            Input(placeholder="port 80", id="filter", classes="ctl"),
            Button("Start", id="start", variant="success"),
            Button("Stop", id="stop", variant="error", disabled=True),
            Button("Clear", id="clear"),
            id="controls",
        )
        yield DataTable(id="table")
        yield Static("Ready — select an interface and press Start",
                     id="status")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#table", DataTable)
        for key, label, width in ROWS:
            table.add_column(label, key=key, width=width)

        ifaces = list_interfaces()
        self.iface_options = [(i, i) for i in ifaces]
        self.query_one("#iface", Select).set_options(self.iface_options)
        if ifaces:
            self.query_one("#iface", Select).value = ifaces[0]

    # ------------------------------------------------------------- actions
    def _current_iface(self):
        sel = self.query_one("#iface", Select)
        if sel.value is not None and sel.value != Select.BLANK:
            return str(sel.value).split(" (")[0].strip()
        return None

    def action_start(self):
        if not HAVE_SCAPY:
            self.notify("scapy is not installed: pip install scapy",
                        severity="error", timeout=6)
            return
        if not is_admin():
            self.notify(
                "Administrator privileges required — relaunch as Admin.",
                severity="error", timeout=6,
            )
            return
        if self.sniffer is not None and self.sniffer.running:
            return

        iface = self._current_iface()
        if not iface:
            self.notify("Please select an interface", severity="warning",
                        timeout=4)
            return

        try:
            count = int(self.query_one("#count", Input).value or "0")
        except ValueError:
            count = 0

        proto = self.query_one("#proto", Select).value
        bpf = self.query_one("#filter", Input).value.strip() or None

        self.queue = queue.Queue()
        self.query_one("#table", DataTable).clear()

        self.sniffer = Sniffer(
            callback=self._enqueue,
            on_error=lambda msg: self.call_from_thread(
                self._notify_error, msg
            ),
            on_done=lambda: self.call_from_thread(self._on_done),
            iface=iface,
            protocol=str(proto),
            count=count,
            bpf_filter=bpf,
        )
        self.sniffer.start()
        self._set_controls_running(True)
        self.set_interval(0.1, self._drain_queue)
        self._update_status()

    def action_stop(self):
        if self.sniffer:
            self.sniffer.stop()
        self._update_status()

    def action_clear(self):
        self.query_one("#table", DataTable).clear()
        self.notify("Table cleared")

    def _notify_error(self, msg):
        self._set_controls_running(False)
        self.notify(msg, severity="error", timeout=8)
        self._update_status()

    def _on_done(self):
        self._set_controls_running(False)
        self._update_status()

    def _set_controls_running(self, running):
        self.query_one("#start", Button).disabled = running
        self.query_one("#stop", Button).disabled = not running

    # ------------------------------------------------------------ threading
    def _enqueue(self, info):
        self.queue.put(info)

    def _drain_queue(self):
        table = self.query_one("#table", DataTable)
        added = 0
        while not self.queue.empty():
            info = self.queue.get_nowait()
            table.add_row(
                info.timestamp, info.proto, info.src_label, info.dst_label,
                str(info.length), info.info,
            )
            table.scroll_end(animate=False)
            added += 1
        if added:
            self._update_status()

    def _update_status(self):
        status = self.query_one("#status", Static)
        if self.sniffer is None:
            status.update("Ready — press 's' to start")
        elif self.sniffer.running:
            stats = self.sniffer.stats
            by_proto = "  ".join(
                f"{p}: {c}" for p, c in sorted(stats["by_proto"].items())
            )
            status.update(
                f"Capturing…  Total: {stats['total']}   {by_proto}"
            )
        else:
            stats = self.sniffer.stats
            elapsed = self.sniffer.elapsed()
            rate = stats["total"] / elapsed if elapsed > 0 else 0
            by_proto = "  ".join(
                f"{p}: {c}" for p, c in sorted(stats["by_proto"].items())
            )
            status.update(
                f"Finished — {stats['total']} packets, {rate:.1f} pkt/s"
                f"   {by_proto}"
            )

    # ----------------------------------------------------------- buttons
    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "start":
            self.action_start()
        elif event.button.id == "stop":
            self.action_stop()
        elif event.button.id == "clear":
            self.action_clear()

    def on_unmount(self) -> None:
        if self.sniffer is not None and self.sniffer.running:
            self.sniffer.stop()
            self.sniffer.wait(timeout=2)


def main():
    if not HAVE_SCAPY:
        print("scapy is not installed. Run: pip install scapy", file=sys.stderr)
        sys.exit(1)
    SnifferTUI().run()


if __name__ == "__main__":
    main()
