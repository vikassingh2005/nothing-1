#!/usr/bin/env python3
"""
gui_pyqt.py

Desktop GUI for the packet sniffer built with PyQt6.

Install:  pip install PyQt6

Run as Administrator (Windows) or root (Linux):
  python gui_pyqt.py
"""

import sys

from PyQt6.QtCore import Qt, QObject, pyqtSignal
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QApplication,
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QTabWidget,
    QPlainTextEdit,
    QComboBox,
    QSpinBox,
    QLineEdit,
    QPushButton,
    QLabel,
    QFileDialog,
    QMessageBox,
)

from sniffer_core import (
    Sniffer,
    list_interfaces,
    is_admin,
    PROTOCOL_CHOICES,
    HAVE_SCAPY,
)

PROTO_COLORS = {
    "TCP": QColor("#2e7d32"),
    "UDP": QColor("#1565c0"),
    "ICMP": QColor("#b8860b"),
    "ARP": QColor("#00838f"),
    "Other": QColor("#555555"),
}

MAX_ROWS = 10000


class PacketBridge(QObject):
    """Qt signal bridge: capture thread -> GUI thread."""

    packet_received = pyqtSignal(object)
    capture_error = pyqtSignal(str)
    capture_done = pyqtSignal()


class SnifferWindow(QMainWindow):
    COLUMNS = ["#", "Time", "Protocol", "Source", "Destination", "Len", "Info"]

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Network Packet Sniffer (PyQt6)")
        self.resize(1150, 720)

        self.sniffer = None
        self.bridge = PacketBridge()
        self.bridge.packet_received.connect(self._add_row)
        self.bridge.capture_error.connect(self._show_error)
        self.bridge.capture_done.connect(self._on_done)

        self._build_ui()
        self._load_interfaces()

    # ------------------------------------------------------------------ UI
    def _build_ui(self):
        central = QWidget()
        layout = QVBoxLayout(central)

        controls = QHBoxLayout()
        controls.addWidget(QLabel("Interface:"))
        self.iface_combo = QComboBox()
        self.iface_combo.setMinimumWidth(260)
        controls.addWidget(self.iface_combo)

        controls.addWidget(QLabel("Protocol:"))
        self.proto_combo = QComboBox()
        self.proto_combo.addItems(PROTOCOL_CHOICES)
        controls.addWidget(self.proto_combo)

        controls.addWidget(QLabel("Count:"))
        self.count_spin = QSpinBox()
        self.count_spin.setRange(0, 100000)
        controls.addWidget(self.count_spin)

        controls.addWidget(QLabel("BPF:"))
        self.filter_edit = QLineEdit()
        self.filter_edit.setFixedWidth(150)
        controls.addWidget(self.filter_edit)

        self.pcap_edit = QLineEdit()
        self.pcap_edit.setPlaceholderText("save .pcap (optional)")
        self.pcap_edit.setFixedWidth(140)
        controls.addWidget(self.pcap_edit)

        browse_btn = QPushButton("Browse")
        browse_btn.clicked.connect(self._browse_pcap)
        controls.addWidget(browse_btn)

        self.start_btn = QPushButton("Start")
        self.start_btn.clicked.connect(self._start)
        controls.addWidget(self.start_btn)

        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._stop)
        controls.addWidget(self.stop_btn)

        clear_btn = QPushButton("Clear")
        clear_btn.clicked.connect(self._clear)
        controls.addWidget(clear_btn)

        controls.addStretch()
        layout.addLayout(controls)

        # Packet table
        self.table = QTableWidget(0, len(self.COLUMNS))
        self.table.setHorizontalHeaderLabels(self.COLUMNS)
        self.table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.table.itemSelectionChanged.connect(self._on_select)
        layout.addWidget(self.table, stretch=1)

        # Details + hex tabs
        tabs = QTabWidget()
        mono = QFont("Consolas")
        mono.setStyleHint(QFont.StyleHint.Monospace)

        self.detail_view = QPlainTextEdit()
        self.detail_view.setReadOnly(True)
        self.detail_view.setFont(mono)
        tabs.addTab(self.detail_view, "Details")

        self.hex_view = QPlainTextEdit()
        self.hex_view.setReadOnly(True)
        self.hex_view.setFont(mono)
        tabs.addTab(self.hex_view, "Hex Dump")

        tabs.setFixedHeight(190)
        layout.addWidget(tabs)

        self.setCentralWidget(central)
        self.statusBar().showMessage("Ready — select an interface and press Start")

    def _load_interfaces(self):
        if not HAVE_SCAPY:
            QMessageBox.critical(
                self, "Missing dependency",
                "scapy is not installed.\n\nInstall it with:\n  pip install scapy\n\n"
                "On Windows you also need Npcap: https://npcap.com/",
            )
            return
        ifaces = list_interfaces()
        self.iface_combo.addItems(ifaces if ifaces else ["(none found)"])

    # ------------------------------------------------------------- actions
    def _browse_pcap(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Save capture", "", "PCAP files (*.pcap)"
        )
        if path:
            self.pcap_edit.setText(path)

    def _start(self):
        if not HAVE_SCAPY:
            return
        if not is_admin():
            QMessageBox.critical(
                self, "Administrator required",
                "Packet capture needs Administrator privileges on Windows.\n\n"
                "Re-launch this app as Administrator (right-click -> Run as administrator).",
            )
            return
        if self.sniffer is not None and self.sniffer.running:
            return

        iface = self.iface_combo.currentText()
        if not iface:
            QMessageBox.warning(self, "No interface",
                                "Please select a network interface.")
            return
        iface = iface.split(" (")[0].strip()

        self.table.setRowCount(0)
        self.statusBar().showMessage("Capturing…")

        self.sniffer = Sniffer(
            callback=self.bridge.packet_received.emit,
            on_error=self.bridge.capture_error.emit,
            on_done=self.bridge.capture_done.emit,
            iface=iface,
            protocol=self.proto_combo.currentText(),
            count=self.count_spin.value(),
            bpf_filter=self.filter_edit.text().strip() or None,
            pcap_output=self.pcap_edit.text().strip() or None,
        )
        self.sniffer.start()
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.iface_combo.setEnabled(False)
        self.proto_combo.setEnabled(False)

    def _stop(self):
        if self.sniffer:
            self.sniffer.stop()
        self.statusBar().showMessage("Stopping…")

    def _clear(self):
        self.table.setRowCount(0)
        if hasattr(self, "_infos"):
            self._infos = []
        self.statusBar().showMessage("Cleared")

    # ------------------------------------------------------------ callbacks
    def _show_error(self, msg):
        self._on_done()
        QMessageBox.critical(self, "Capture error", msg)
        self.statusBar().showMessage("Error: " + msg)

    def _on_done(self):
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.iface_combo.setEnabled(True)
        self.proto_combo.setEnabled(True)
        if self.sniffer:
            elapsed = self.sniffer.elapsed()
            rate = self.packet_count() / elapsed if elapsed > 0 else 0
            self.statusBar().showMessage(
                f"Capture finished — {self.packet_count()} packets, "
                f"{rate:.1f} pkt/s"
            )

    def _add_row(self, info):
        row = self.table.rowCount()
        if row >= MAX_ROWS:
            self.table.removeRow(0)
            row = self.table.rowCount()
            if hasattr(self, "_infos") and self._infos:
                self._infos.pop(0)

        if not hasattr(self, "_infos"):
            self._infos = []
        self._infos.append(info)

        self.table.insertRow(row)
        values = (
            str(row + 1), info.timestamp, info.proto,
            info.src_label, info.dst_label, str(info.length), info.info,
        )
        color = PROTO_COLORS.get(info.proto, PROTO_COLORS["Other"])
        for col, value in enumerate(values):
            item = QTableWidgetItem(value)
            item.setForeground(color)
            self.table.setItem(row, col, item)

        self.table.scrollToBottom()

        proto_stats = self.sniffer.stats["by_proto"] if self.sniffer else {}
        by_proto_str = "  ".join(
            f"{p}: {c}" for p, c in sorted(proto_stats.items())
        )
        rate = self.packet_count() / self.sniffer.elapsed() if self.sniffer else 0
        self.statusBar().showMessage(
            f"Capturing…  Total: {self.packet_count()}   {by_proto_str}"
            f"   Rate: {rate:.1f} pkt/s"
        )

    def packet_count(self):
        if self.sniffer:
            return self.sniffer.stats["total"]
        return self.table.rowCount()

    def _on_select(self):
        rows = self.table.selectionModel().selectedRows()
        if not rows or not self.sniffer:
            return
        idx = rows[0].row()
        if not hasattr(self, "_infos") or idx >= len(self._infos):
            return
        info = self._infos[idx]

        detail = (
            f"Timestamp : {info.timestamp}\n"
            f"Protocol  : {info.proto}\n"
            f"Source    : {info.src_label}\n"
            f"Destination: {info.dst_label}\n"
            f"Length    : {info.length} bytes\n"
            f"Flags     : {info.flags or '-'}\n"
        )
        for k, v in info.extra.items():
            detail += f"  {k}: {v}\n"
        self.detail_view.setPlainText(detail)
        self.hex_view.setPlainText(Sniffer.hex_dump(info.payload))

    def closeEvent(self, event):
        if self.sniffer is not None and self.sniffer.running:
            self.sniffer.stop()
            self.sniffer.wait(timeout=2)
        event.accept()


def main():
    if not HAVE_SCAPY:
        print("scapy is not installed. Run: pip install scapy", file=sys.stderr)
        sys.exit(1)
    app = QApplication(sys.argv)
    window = SnifferWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
