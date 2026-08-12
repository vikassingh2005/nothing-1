#!/usr/bin/env python3
"""
gui_tkinter.py

Desktop GUI for the packet sniffer, built with tkinter (stdlib, no extra deps).

Features:
  - Dark theme, color-coded live packet table
  - Live packets/sec line chart + protocol donut chart (pure Canvas, no matplotlib)
  - Click a donut segment or legend entry to hide/show that protocol in the table
  - Pause/resume display, search box, auto-scroll toggle, new-row flash
  - Optional reverse-DNS hostname resolution (background thread pool)
  - Port -> application lookup (http, https, dns, ssh, ...) in the Info column
  - BPF filter, count limit, PCAP export, live stats

Run as Administrator (Windows) or root (Linux):
  python gui_tkinter.py
"""

import math
import queue
import socket
import sys
import tkinter as tk
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from tkinter import ttk, messagebox, filedialog

from sniffer_core import (
    Sniffer,
    list_interfaces,
    is_admin,
    PROTOCOL_CHOICES,
    HAVE_SCAPY,
)

# ---------------------------------------------------------------------------
# Dark theme palette
# ---------------------------------------------------------------------------
BG = "#16161e"
PANEL = "#1e1e2a"
FG = "#c0caf0"
FG_DIM = "#565f89"
SEL = "#2e2e44"
ACCENT = "#7aa2f7"
NEW_BG = "#33415c"

PROTO_COLORS = {
    "TCP": "#9ece6a",
    "UDP": "#7aa2f7",
    "ICMP": "#e0af68",
    "ARP": "#2ac3de",
    "Other": "#6c6c7a",
}
PROTO_COLORS_LIGHT = {
    "TCP": "#c8e6a0",
    "UDP": "#b7c6f7",
    "ICMP": "#eecb95",
    "ARP": "#7adcee",
    "Other": "#9a9aad",
}

MAX_INFOS = 20000
PRUNE_AT = 5000
RATE_WINDOW = 60

PORT_APPS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    67: "dhcp", 68: "dhcp", 80: "http", 110: "pop3", 123: "ntp",
    143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb",
    465: "smtps", 514: "syslog", 587: "smtp", 993: "imaps", 995: "pop3s",
    1080: "socks", 1900: "ssdp", 3306: "mysql", 3389: "rdp", 5060: "sip",
    5222: "xmpp", 5353: "mdns", 5432: "postgres", 5900: "vnc",
    6379: "redis", 8080: "http-alt", 8443: "https-alt", 27017: "mongodb",
}


def port_app(port):
    return PORT_APPS.get(port)


def _nice_max(v):
    for step in (1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000,
                 10000, 20000, 50000, 100000):
        if v <= step:
            return step
    return v


def apply_dark_theme(root):
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(".", background=BG, foreground=FG,
                    fieldbackground=PANEL, borderwidth=0,
                    focusthickness=0, insertcolor=FG)
    style.configure("TLabel", background=BG, foreground=FG)
    style.configure("TFrame", background=BG)
    style.configure("TLabelframe", background=BG, foreground=FG,
                    bordercolor=SEL)
    style.configure("TLabelframe.Label", background=BG, foreground=FG)
    style.configure("TButton", background=SEL, foreground=FG, padding=4)
    style.map("TButton",
              background=[("active", ACCENT), ("disabled", "#22223a")],
              foreground=[("active", "#111111"), ("disabled", "#565f89")])
    style.configure("Accent.TButton", background=ACCENT, foreground="#111111")
    style.map("Accent.TButton", background=[("active", "#9bb9ff")],
              foreground=[("active", "#111111")])
    style.configure("Danger.TButton", background="#b4637a", foreground="#111111")
    style.map("Danger.TButton", background=[("active", "#c9889b")],
              foreground=[("active", "#111111")])
    style.configure("TEntry", fieldbackground=PANEL, foreground=FG,
                    insertcolor=FG, bordercolor=SEL, lightcolor=SEL,
                    darkcolor=SEL)
    style.configure("TSpinbox", fieldbackground=PANEL, foreground=FG,
                    insertcolor=FG, arrowcolor=FG, bordercolor=SEL,
                    lightcolor=SEL, darkcolor=SEL)
    style.configure("TCombobox", fieldbackground=PANEL, background=PANEL,
                    foreground=FG, arrowcolor=FG, bordercolor=SEL,
                    lightcolor=SEL, darkcolor=SEL)
    style.map("TCombobox",
              fieldbackground=[("readonly", PANEL)],
              foreground=[("readonly", FG)],
              selectbackground=[("readonly", PANEL)],
              selectforeground=[("readonly", FG)])
    style.configure("TCheckbutton", background=BG, foreground=FG)
    style.map("TCheckbutton", background=[("active", BG)],
              indicatorcolor=[("selected", ACCENT), ("!selected", PANEL)])
    style.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                    foreground=FG, rowheight=22, borderwidth=0)
    style.map("Treeview", background=[("selected", SEL)],
              foreground=[("selected", FG)])
    style.configure("Treeview.Heading", background=SEL, foreground=FG,
                    relief="flat", padding=4)
    style.map("Treeview.Heading", background=[("active", "#3a3a55")])
    style.configure("TNotebook", background=BG, borderwidth=0)
    style.configure("TNotebook.Tab", background=SEL, foreground=FG,
                    padding=(10, 4))
    style.map("TNotebook.Tab", background=[("selected", ACCENT)],
              foreground=[("selected", "#111111")])
    style.configure("Vertical.TScrollbar", background=SEL, troughcolor=BG,
                    arrowcolor=FG, bordercolor=BG)
    style.map("Vertical.TScrollbar", background=[("active", ACCENT)])
    root.configure(background=BG)


class SnifferApp:
    def __init__(self, root):
        self.root = root
        root.title("Network Packet Sniffer")
        root.geometry("1280x820")
        root.minsize(1000, 640)
        root.configure(background=BG)

        apply_dark_theme(root)

        self.sniffer = None
        self.packet_queue = queue.Queue()
        self.dns_queue = queue.Queue()
        self._infos = []
        self._row_index = {}
        self.hidden_protos = set()
        self.paused = False
        self.auto_scroll = True
        self.resolve_names = False
        self._name_cache = {}
        self._pending_names = {}
        self._executor = ThreadPoolExecutor(max_workers=8,
                                            thread_name_prefix="dns")
        self._rate_samples = deque(maxlen=RATE_WINDOW)
        self._last_total = 0
        self._search_after = None
        self._hover_item = None

        self._build_ui()
        self._load_interfaces()

        self.root.after(100, self._poll_queue)
        self.root.after(1000, self._tick_loop)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------ UI
    def _build_ui(self):
        toolbar = ttk.Frame(self.root, padding=(8, 6))
        toolbar.pack(fill="x")

        ttk.Label(toolbar, text="Interface:").pack(side="left")
        self.iface_var = tk.StringVar()
        self.iface_combo = ttk.Combobox(toolbar, textvariable=self.iface_var,
                                        width=26, state="readonly")
        self.iface_combo.pack(side="left", padx=(2, 10))

        ttk.Label(toolbar, text="Protocol:").pack(side="left")
        self.proto_var = tk.StringVar(value="all")
        ttk.Combobox(toolbar, textvariable=self.proto_var, width=7,
                     values=PROTOCOL_CHOICES,
                     state="readonly").pack(side="left", padx=(2, 10))

        ttk.Label(toolbar, text="Count:").pack(side="left")
        self.count_var = tk.StringVar(value="0")
        ttk.Spinbox(toolbar, from_=0, to=100000, width=5,
                    textvariable=self.count_var).pack(side="left", padx=(2, 10))

        ttk.Label(toolbar, text="BPF:").pack(side="left")
        self.filter_var = tk.StringVar()
        ttk.Entry(toolbar, textvariable=self.filter_var,
                  width=14).pack(side="left", padx=(2, 10))

        self.pcap_var = tk.StringVar()
        ttk.Entry(toolbar, textvariable=self.pcap_var,
                  width=12).pack(side="left", padx=(2, 2))
        ttk.Button(toolbar, text="PCAP", width=5,
                   command=self._browse_pcap).pack(side="left", padx=(0, 10))

        self.start_btn = ttk.Button(toolbar, text="Start", width=7,
                                    style="Accent.TButton",
                                    command=self._start)
        self.start_btn.pack(side="left")
        self.stop_btn = ttk.Button(toolbar, text="Stop", width=7,
                                   style="Danger.TButton", command=self._stop,
                                   state="disabled")
        self.stop_btn.pack(side="left", padx=(4, 0))
        self.pause_btn = ttk.Button(toolbar, text="Pause", width=7,
                                    command=self._toggle_pause,
                                    state="disabled")
        self.pause_btn.pack(side="left", padx=(4, 0))
        ttk.Button(toolbar, text="Clear", width=7,
                   command=self._clear).pack(side="left", padx=(4, 0))

        row2 = ttk.Frame(self.root, padding=(8, 0, 8, 4))
        row2.pack(fill="x")
        ttk.Label(row2, text="Search:").pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", self._on_search_typed)
        self.search_entry = ttk.Entry(row2, textvariable=self.search_var,
                                      width=26)
        self.search_entry.pack(side="left", padx=(2, 10))

        self.names_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(row2, text="Resolve hostnames",
                        variable=self.names_var,
                        command=self._on_names_toggle).pack(side="left",
                                                            padx=(0, 10))
        self.scroll_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(row2, text="Auto-scroll", variable=self.scroll_var,
                        command=lambda: setattr(
                            self, "auto_scroll", self.scroll_var.get())
                        ).pack(side="left")
        self.hint_var = tk.StringVar(value="Tip: click a donut segment or "
                                           "legend entry to filter the table")
        ttk.Label(row2, textvariable=self.hint_var,
                  foreground=FG_DIM).pack(side="right")

        charts = ttk.Frame(self.root, padding=(8, 0))
        charts.pack(fill="x")
        self.rate_canvas = tk.Canvas(charts, height=150, background=BG,
                                     highlightthickness=0)
        self.rate_canvas.pack(side="left", fill="both", expand=True)
        self.donut_canvas = tk.Canvas(charts, height=150, width=430,
                                      background=BG, highlightthickness=0)
        self.donut_canvas.pack(side="right", fill="y")
        self.donut_canvas.bind("<Button-1>", self._on_donut_click)
        self.donut_canvas.bind("<Motion>", self._on_donut_hover)
        self.donut_canvas.bind("<Leave>", self._on_donut_leave)

        table_frame = ttk.Frame(self.root, padding=(8, 4))
        table_frame.pack(fill="both", expand=True)

        self.tree = ttk.Treeview(table_frame, columns=(
            "idx", "time", "proto", "src", "dst", "host", "len", "info"
        ), show="headings", height=14)
        headings = {
            "idx": ("#", 44),
            "time": ("Time", 92),
            "proto": ("Proto", 62),
            "src": ("Source", 175),
            "dst": ("Destination", 175),
            "host": ("Host", 150),
            "len": ("Len", 56),
            "info": ("Info", 240),
        }
        for col, (text, width) in headings.items():
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor="w",
                             stretch=(col in ("src", "dst", "info")))
        for proto, color in PROTO_COLORS.items():
            self.tree.tag_configure(proto, foreground=color)
        self.tree.tag_configure("new", background=NEW_BG)
        self.tree.tag_configure("dim", foreground=FG_DIM)

        vsb = ttk.Scrollbar(table_frame, orient="vertical",
                            command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        note = ttk.Notebook(self.root, padding=(8, 2))
        note.pack(fill="x")
        note.configure(height=140)

        self.detail_text = tk.Text(note, height=7, font=("Consolas", 9),
                                   background=PANEL, foreground=FG,
                                   insertbackground=FG, relief="flat",
                                   selectbackground=ACCENT,
                                   selectforeground="#111111", padx=6, pady=4)
        note.add(self.detail_text, text=" Details ")

        self.hex_text = tk.Text(note, height=7, font=("Consolas", 9),
                                background=PANEL, foreground=FG,
                                insertbackground=FG, relief="flat",
                                selectbackground=ACCENT,
                                selectforeground="#111111", padx=6, pady=4)
        note.add(self.hex_text, text=" Hex Dump ")

        self.status_var = tk.StringVar(
            value="Ready — select an interface and press Start (or press Space)"
        )
        status_bar = tk.Label(self.root, textvariable=self.status_var,
                              anchor="w", relief="flat", padx=10, pady=4,
                              background=SEL, foreground=FG)
        status_bar.pack(fill="x", side="bottom")

        self.root.bind("<space>", lambda e: self._toggle_pause())
        self.root.bind("<Control-f>", lambda e: self.search_entry.focus_set())

    def _load_interfaces(self):
        if not HAVE_SCAPY:
            messagebox.showerror(
                "Missing dependency",
                "scapy is not installed.\n\nInstall it with:\n  pip install scapy\n\n"
                "On Windows you also need Npcap: https://npcap.com/",
            )
            return
        ifaces = list_interfaces()
        self.iface_combo["values"] = ifaces
        if ifaces:
            self.iface_combo.current(0)

    # ------------------------------------------------------------- actions
    def _browse_pcap(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".pcap", filetypes=[("PCAP files", "*.pcap")]
        )
        if path:
            self.pcap_var.set(path)

    def _parse_count(self):
        try:
            return int(self.count_var.get())
        except ValueError:
            return 0

    def _start(self):
        if not HAVE_SCAPY:
            return
        if not is_admin():
            messagebox.showerror(
                "Administrator required",
                "Packet capture needs Administrator privileges on Windows.\n\n"
                "Re-launch this app as Administrator (right-click -> Run as administrator).",
            )
            return
        if self.sniffer is not None and self.sniffer.running:
            return

        iface = self.iface_var.get()
        if not iface:
            messagebox.showerror("No interface",
                                 "Please select a network interface.")
            return
        iface = iface.split(" (")[0].strip()

        self._infos = []
        self._row_index = {}
        self.hidden_protos = set()
        self.paused = False
        self.pause_btn.config(text="Pause")
        self._last_total = 0
        self._rate_samples.clear()
        self.tree.delete(*self.tree.get_children())
        self._draw_donut()

        self.sniffer = Sniffer(
            callback=self._enqueue_packet,
            on_error=self._on_error,
            on_done=self._on_done,
            iface=iface,
            protocol=self.proto_var.get(),
            count=self._parse_count(),
            bpf_filter=self.filter_var.get().strip() or None,
            pcap_output=self.pcap_var.get().strip() or None,
        )
        self.sniffer.start()
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.pause_btn.config(state="normal")
        self.iface_combo.config(state="disabled")
        self.proto_combo.config(state="disabled")

    def _stop(self):
        if self.sniffer:
            self.sniffer.stop()
        self._set_status("Stopping…")

    def _clear(self):
        self._infos = []
        self._row_index = {}
        self.tree.delete(*self.tree.get_children())
        self.packet_queue = queue.Queue()
        self._rate_samples.clear()
        self._last_total = self.sniffer.stats["total"] if self.sniffer else 0
        self._draw_donut()
        self._set_status("Cleared")

    def _toggle_pause(self):
        if self.sniffer is None or not self.sniffer.running:
            return
        was_paused = self.paused
        self.paused = not self.paused
        self.pause_btn.config(text="Resume" if self.paused else "Pause")
        if was_paused:
            self._rebuild_table()
        self._set_status("Paused — display frozen" if self.paused
                         else "Capturing…")

    def _set_status(self, text):
        self.status_var.set(text)

    # ------------------------------------------------------------ callbacks
    def _enqueue_packet(self, info):
        self.packet_queue.put(info)

    def _on_error(self, msg):
        self.root.after(0, lambda: self._show_error(msg))

    def _show_error(self, msg):
        self._reset_controls()
        messagebox.showerror("Capture error", msg)
        self._set_status("Error: " + msg)

    def _on_done(self):
        self.root.after(0, self._reset_controls)

    def _reset_controls(self):
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.pause_btn.config(state="disabled", text="Pause")
        self.iface_combo.config(state="readonly")
        self.proto_combo.config(state="readonly")

    # ------------------------------------------------------------- polling
    def _poll_queue(self):
        try:
            while True:
                info = self.packet_queue.get_nowait()
                self._store_packet(info)
        except queue.Empty:
            pass

        try:
            while True:
                ip, name = self.dns_queue.get_nowait()
                self._name_cache[ip] = name
                pending = self._pending_names.pop(ip, {})
                for iid, side in pending:
                    if self.tree.exists(iid):
                        self._set_host(iid, side, name)
        except queue.Empty:
            pass

        self.root.after(100, self._poll_queue)

    def _store_packet(self, info):
        idx = len(self._infos)
        self._infos.append(info)
        if len(self._infos) > MAX_INFOS:
            del self._infos[:PRUNE_AT]
            self._rebuild_table()
            return

        if self.paused or self._is_hidden(info) or not self._matches_search(info):
            return

        iid = self.tree.insert("", "end", tags=("new",),
                               values=self._row_values(idx, info))
        self._row_index[iid] = idx
        if self.auto_scroll:
            self.tree.see(iid)
        self.root.after(450, lambda i=iid, d=idx: self._end_flash(i, d))
        self._maybe_resolve(info, iid)

    def _end_flash(self, iid, idx):
        if self.tree.exists(iid) and self._row_index.get(iid) == idx:
            info = self._infos[idx]
            tags = (info.proto,)
            if info.proto in self.hidden_protos:
                tags = ("dim",)
            self.tree.item(iid, tags=tags)

    # ------------------------------------------------------------- search
    def _on_search_typed(self, *_):
        if self._search_after:
            self.root.after_cancel(self._search_after)
        self._search_after = self.root.after(150, self._rebuild_table)

    def _matches_search(self, info):
        q = self.search_var.get().strip().lower()
        if not q:
            return True
        haystack = " ".join((
            info.timestamp, info.proto, info.src_label, info.dst_label,
            info.info,
        )).lower()
        return q in haystack

    def _is_hidden(self, info):
        return info.proto in self.hidden_protos

    def _rebuild_table(self):
        if not self.tree.winfo_exists():
            return
        self.tree.delete(*self.tree.get_children())
        self._row_index = {}
        for idx, info in enumerate(self._infos):
            if self._is_hidden(info) or not self._matches_search(info):
                continue
            iid = self.tree.insert("", "end",
                                   tags=(info.proto,),
                                   values=self._row_values(idx, info))
            self._row_index[iid] = idx
            self._maybe_resolve(info, iid)
        if self.auto_scroll:
            children = self.tree.get_children()
            if children:
                self.tree.see(children[-1])

    def _row_values(self, idx, info):
        extra = []
        if info.flags:
            extra.append(f"flags={info.flags}")
        if info.proto in ("TCP", "UDP"):
            app = port_app(info.dport) or port_app(info.sport)
            if app:
                extra.append(app)
        info_str = " · ".join(extra)
        if info.proto == "ICMP" and info.info:
            info_str = info.info if not info_str else f"{info.info} · {info_str}"
        host = self._host_for(info)
        return (idx + 1, info.timestamp, info.proto, info.src_label,
                info.dst_label, host, info.length, info_str)

    def _host_for(self, info):
        if not self.resolve_names:
            return ""
        names = []
        for ip in (info.src, info.dst):
            if ip in ("?", ""):
                names.append("")
            else:
                names.append(self._name_cache.get(ip, ""))
        return " / ".join(n for n in names)

    # ----------------------------------------------------------- DNS lookup
    def _on_names_toggle(self):
        self.resolve_names = self.names_var.get()
        if self.resolve_names:
            self._rebuild_table()
        self._set_status("Hostname resolution ON" if self.resolve_names
                         else "Hostname resolution OFF")

    def _maybe_resolve(self, info, iid):
        if not self.resolve_names:
            return
        for side, ip in (("src", info.src), ("dst", info.dst)):
            if ip in ("?", ""):
                continue
            cached = self._name_cache.get(ip, "")
            if cached:
                if cached != "?":
                    self._set_host(iid, side, cached)
                continue
            self._pending_names.setdefault(ip, {})[iid] = side
            self._executor.submit(self._resolve_one, ip)

    def _resolve_one(self, ip):
        try:
            name = socket.gethostbyaddr(ip)[0]
        except Exception:
            name = "?"
        self.dns_queue.put((ip, name))

    def _set_host(self, iid, side, name):
        if not self.tree.exists(iid):
            return
        values = list(self.tree.item(iid, "values"))
        host_col = 5
        current = values[host_col]
        parts = current.split(" / ") if current else ["", ""]
        slot = 0 if side == "src" else 1
        while len(parts) < 2:
            parts.append("")
        parts[slot] = name
        values[host_col] = " / ".join(parts)
        self.tree.item(iid, values=values)

    # ---------------------------------------------------------------- tick
    def _tick_loop(self):
        if self.sniffer is not None and self.sniffer.running:
            total = self.sniffer.stats["total"]
            self._rate_samples.append(total - self._last_total)
            self._last_total = total
            self._draw_rate()
            self._draw_donut()
            if not self.paused:
                stats = self.sniffer.stats
                by_proto = "  ".join(
                    f"{p}: {c}" for p, c in sorted(stats["by_proto"].items())
                )
                elapsed = self.sniffer.elapsed()
                rate = total / elapsed if elapsed > 0 else 0
                hidden = f"   [hiding: {', '.join(sorted(self.hidden_protos))}]" if self.hidden_protos else ""
                self._set_status(
                    f"Capturing…  Total: {total}   {by_proto}"
                    f"   Rate: {rate:.1f} pkt/s{hidden}"
                )
        self.root.after(1000, self._tick_loop)

    # --------------------------------------------------------------- charts
    def _draw_rate(self):
        c = self.rate_canvas
        c.delete("all")
        w = c.winfo_width()
        h = c.winfo_height()
        if w < 10 or h < 10:
            return
        pad_l, pad_r, pad_t, pad_b = 36, 10, 22, 20
        plot_w = w - pad_l - pad_r
        plot_h = h - pad_t - pad_b
        data = list(self._rate_samples)
        ymax = _nice_max(max(data) if data else 1)

        c.create_line(pad_l, h - pad_b, w - pad_r, h - pad_b,
                      fill=SEL, width=1)
        c.create_line(pad_l, pad_t, pad_l, h - pad_b, fill=SEL, width=1)
        for frac, lbl in ((0.0, "0"), (0.5, f"{ymax//2}"), (1.0, f"{ymax}")):
            y = h - pad_b - frac * plot_h
            c.create_line(pad_l, y, w - pad_r, y, fill="#232336", width=1)
            c.create_text(pad_l - 6, y, text=lbl, anchor="e",
                          fill=FG_DIM, font=("Segoe UI", 8))

        n = len(data)
        if n >= 2:
            pts = []
            for i, v in enumerate(data):
                x = pad_l + plot_w * i / (n - 1)
                y = h - pad_b - (v / ymax) * plot_h
                pts.append((x, y))
            poly = [(pts[0][0], h - pad_b)] + pts + [(pts[-1][0], h - pad_b)]
            c.create_polygon(poly, fill="#7aa2f733", outline="")
            flat = [coord for p in pts for coord in p]
            c.create_line(flat, fill=ACCENT, width=2, smooth=True)
            c.create_oval(pts[-1][0] - 3, pts[-1][1] - 3,
                          pts[-1][0] + 3, pts[-1][1] + 3,
                          fill=ACCENT, outline=BG)

        c.create_text(pad_l, 8, text="Packets / sec  (last 60 s)", anchor="w",
                      fill=FG_DIM, font=("Segoe UI", 8))

    def _draw_donut(self):
        c = self.donut_canvas
        c.delete("all")
        counts = self.sniffer.stats["by_proto"] if self.sniffer else {}
        total = sum(counts.values())

        cx, cy, r, thick = 100, 75, 48, 22
        if total == 0:
            c.create_text(cx, cy, text="Waiting\nfor\npackets…",
                          justify="center", fill=FG_DIM,
                          font=("Segoe UI", 9))
        else:
            start = -90
            for proto, count in sorted(counts.items(),
                                       key=lambda kv: -kv[1]):
                span = count / total * 360
                color = PROTO_COLORS.get(proto, PROTO_COLORS["Other"])
                c.create_arc(cx - r, cy - r, cx + r, cy + r,
                             start=start, extent=span, style="pieslice",
                             fill=color, outline=BG, width=2,
                             tags=("donut", f"seg_{proto}"))
                start += span
            c.create_oval(cx - r + thick, cy - r + thick,
                          cx + r - thick, cy + r - thick,
                          fill=BG, outline=BG)
            c.create_text(cx, cy - 6, text=str(total), fill=FG,
                          font=("Segoe UI", 13, "bold"))
            c.create_text(cx, cy + 12, text="packets", fill=FG_DIM,
                          font=("Segoe UI", 8))

        lx = cx + r + 26
        ly = 18
        for proto, count in sorted(counts.items(),
                                   key=lambda kv: -kv[1]):
            color = PROTO_COLORS.get(proto, PROTO_COLORS["Other"])
            dimmed = proto in self.hidden_protos
            rect_fill = color if not dimmed else FG_DIM
            c.create_rectangle(lx, ly, lx + 10, ly + 10, fill=rect_fill,
                               outline="", tags=(f"leg_{proto}",))
            pct = count / total * 100 if total else 0
            text_color = FG_DIM if dimmed else FG
            c.create_text(lx + 16, ly + 5, anchor="w",
                          text=f"{proto}  {count}  ({pct:.0f}%)",
                          fill=text_color, font=("Segoe UI", 9),
                          tags=(f"leg_{proto}",))
            ly += 16

    def _donut_proto_at(self, event):
        items = self.donut_canvas.find_closest(event.x, event.y)
        if not items:
            return None
        for tag in self.donut_canvas.gettags(items[0]):
            if tag.startswith("seg_") or tag.startswith("leg_"):
                return tag[4:]
        return None

    def _on_donut_click(self, event):
        proto = self._donut_proto_at(event)
        if proto is None:
            return
        if proto in self.hidden_protos:
            self.hidden_protos.discard(proto)
        else:
            self.hidden_protos.add(proto)
        self._rebuild_table()
        self._draw_donut()
        hidden = ", ".join(sorted(self.hidden_protos))
        self._set_status(f"Table filter: hiding {hidden}" if hidden
                         else "Table filter: showing all protocols")

    def _on_donut_hover(self, event):
        proto = self._donut_proto_at(event)
        if proto == self._hover_item:
            return
        if self._hover_item:
            self._restore_hover()
        if proto is not None:
            self.donut_canvas.itemconfig(
                f"seg_{proto}", fill=PROTO_COLORS_LIGHT.get(
                    proto, PROTO_COLORS["Other"])
            )
            self._hover_item = proto

    def _restore_hover(self):
        if self._hover_item:
            proto = self._hover_item
            color = PROTO_COLORS.get(proto, PROTO_COLORS["Other"])
            self.donut_canvas.itemconfig(f"seg_{proto}", fill=color)
            self._hover_item = None

    def _on_donut_leave(self, _event):
        self._restore_hover()

    # --------------------------------------------------------------- select
    def _on_select(self, _event=None):
        selection = self.tree.selection()
        if not selection:
            return
        idx = self._row_index.get(selection[0])
        if idx is None or idx >= len(self._infos):
            return
        info = self._infos[idx]

        detail = (
            f"Timestamp : {info.timestamp}\n"
            f"Protocol  : {info.proto}\n"
            f"Source    : {info.src_label}\n"
            f"Dest      : {info.dst_label}\n"
            f"Length    : {info.length} bytes\n"
            f"Flags     : {info.flags or '-'}\n"
        )
        for k, v in info.extra.items():
            detail += f"  {k}: {v}\n"

        self.detail_text.config(state="normal")
        self.detail_text.delete("1.0", "end")
        self.detail_text.insert("1.0", detail)
        self.detail_text.config(state="disabled")

        self.hex_text.config(state="normal")
        self.hex_text.delete("1.0", "end")
        self.hex_text.insert("1.0", Sniffer.hex_dump(info.payload))
        self.hex_text.config(state="disabled")

    # ----------------------------------------------------------------- close
    def _on_close(self):
        if self.sniffer is not None and self.sniffer.running:
            self.sniffer.stop()
            self.sniffer.wait(timeout=2)
        self._executor.shutdown(wait=False)
        self.root.destroy()


def main():
    if not HAVE_SCAPY:
        print("scapy is not installed. Run: pip install scapy", file=sys.stderr)
        sys.exit(1)
    root = tk.Tk()
    SnifferApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
