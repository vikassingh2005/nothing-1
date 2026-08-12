#!/usr/bin/env python3
"""
sniffer_core.py

Reusable packet-capture engine shared by the GUI / TUI frontends.

Exposes:
  - PacketInfo: structured, thread-safe packet description
  - list_interfaces(): available capture interfaces
  - Sniffer: run a capture in a background thread, pushing PacketInfo
    objects to a user-supplied callback.

Requires scapy (and Npcap on Windows). Capture must run as Administrator/root.
"""

import sys
import time
import threading
from dataclasses import dataclass, field
from datetime import datetime

try:
    from scapy.all import (
        sniff,
        PcapWriter,
        IP,
        IPv6,
        TCP,
        UDP,
        ICMP,
        ARP,
        Raw,
        conf,
        get_if_list,
    )
    HAVE_SCAPY = True
except ImportError:
    HAVE_SCAPY = False

PROTOCOL_CHOICES = ["all", "tcp", "udp", "icmp", "arp"]

PROTO_BPF = {
    "tcp": "ip proto \\tcp",
    "udp": "ip proto \\udp",
    "icmp": "icmp or icmp6",
    "arp": "arp",
}


@dataclass
class PacketInfo:
    """Structured description of a single captured packet."""

    timestamp: str
    proto: str
    src: str
    dst: str
    sport: int = None
    dport: int = None
    length: int = 0
    flags: str = ""
    payload: bytes = b""
    raw: bytes = b""
    extra: dict = field(default_factory=dict)

    @property
    def src_label(self):
        if self.sport is not None:
            return f"{self.src}:{self.sport}"
        return self.src

    @property
    def dst_label(self):
        if self.dport is not None:
            return f"{self.dst}:{self.dport}"
        return self.dst

    @property
    def info(self):
        """Short human-readable detail for the row."""
        if self.proto == "TCP":
            return f"flags={self.flags}" if self.flags else ""
        if self.proto == "ICMP":
            t = self.extra.get("type")
            c = self.extra.get("code")
            if t is not None:
                return f"type={t} code={c}"
        if self.proto == "ARP":
            op = self.extra.get("op")
            if op:
                return f"op={op}"
        return ""


def list_interfaces():
    """Return the list of available capture interfaces."""
    if not HAVE_SCAPY:
        return []
    try:
        from scapy.arch import get_working_ifaces

        ifaces = []
        for iface in get_working_ifaces():
            name = iface.name
            desc = iface.description or ""
            iface_str = f"{name} ({desc})" if desc else name
            ifaces.append(iface_str)
        if ifaces:
            return ifaces
    except Exception:
        pass
    try:
        return list(get_if_list())
    except Exception:
        return []


def _classify_protocol(packet):
    """Return the protocol name for a scapy packet."""
    if packet.haslayer(TCP):
        return "TCP"
    if packet.haslayer(UDP):
        return "UDP"
    if packet.haslayer(ICMP):
        return "ICMP"
    if packet.haslayer(ARP):
        return "ARP"
    if packet.haslayer(IPv6):
        proto = packet[IPv6].nh
        if proto == 6:
            return "TCP"
        if proto == 17:
            return "UDP"
        if proto == 58:
            return "ICMP"
    return "Other"


def _proto_passes(packet, proto_filter):
    if proto_filter == "all":
        return True
    upper = proto_filter.upper()
    if upper == "TCP":
        return packet.haslayer(TCP)
    if upper == "UDP":
        return packet.haslayer(UDP)
    if upper == "ICMP":
        return packet.haslayer(ICMP)
    if upper == "ARP":
        return packet.haslayer(ARP)
    return True


def _extract_packet_info(packet, raw_bytes):
    """Convert a scapy packet into a PacketInfo."""
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    proto = _classify_protocol(packet)
    length = len(raw_bytes)
    payload = bytes(packet[Raw].load) if packet.haslayer(Raw) else b""

    info = PacketInfo(
        timestamp=ts,
        proto=proto,
        src="?",
        dst="?",
        length=length,
        payload=payload,
        raw=raw_bytes,
    )

    if packet.haslayer(IP):
        info.src = packet[IP].src
        info.dst = packet[IP].dst
    elif packet.haslayer(IPv6):
        info.src = packet[IPv6].src
        info.dst = packet[IPv6].dst

    if proto == "TCP":
        tcp = packet[TCP]
        info.sport = tcp.sport
        info.dport = tcp.dport
        info.flags = str(tcp.flags)
        info.length = len(tcp.payload)
    elif proto == "UDP":
        udp = packet[UDP]
        info.sport = udp.sport
        info.dport = udp.dport
        info.length = len(udp.payload)
    elif proto == "ICMP":
        icmp = packet[ICMP]
        info.extra["type"] = int(icmp.type)
        info.extra["code"] = int(icmp.code)
        info.length = len(icmp.payload)
    elif proto == "ARP":
        arp = packet[ARP]
        info.src = arp.psrc
        info.dst = arp.pdst
        info.extra["hwsrc"] = arp.hwsrc
        info.extra["hwdst"] = arp.hwdst
        info.extra["op"] = "who-has" if int(arp.op) == 1 else "is-at"
    else:
        if packet.haslayer(IP):
            info.length = len(packet[IP].payload)
        info.extra["summary"] = packet.summary()

    return info


def build_bpf(proto, user_filter):
    """Combine protocol filter and user BPF filter into one string."""
    parts = []
    if proto != "all":
        bpf = PROTO_BPF.get(proto)
        if bpf:
            parts.append(bpf)
    if user_filter:
        parts.append(user_filter)
    if not parts:
        return None
    return " and ".join(parts)


class Sniffer:
    """Run a packet capture in a background thread.

    Parameters:
      callback (callable): invoked from the capture thread with each PacketInfo.
      on_error (callable): invoked with an exception string if capture fails.
      on_done (callable): invoked when capture finishes (Ctrl+C or count reached).
    """

    def __init__(
        self,
        callback,
        on_error=None,
        on_done=None,
        iface=None,
        protocol="all",
        count=0,
        bpf_filter=None,
        pcap_output=None,
    ):
        self.callback = callback
        self.on_error = on_error
        self.on_done = on_done
        self.iface = iface
        self.protocol = protocol
        self.count = count
        self.bpf_filter = bpf_filter
        self.pcap_output = pcap_output

        self._stop_event = threading.Event()
        self._thread = None
        self.running = False
        self.start_time = None
        self.stats = {"total": 0, "by_proto": {}}

    def start(self):
        if self.running:
            return
        self.running = True
        self._stop_event.clear()
        self.stats = {"total": 0, "by_proto": {}}
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_event.set()

    def wait(self, timeout=None):
        if self._thread:
            self._thread.join(timeout)

    def _run(self):
        self.start_time = time.time()
        try:
            if HAVE_SCAPY:
                self._run_scapy()
            else:
                raise RuntimeError(
                    "scapy is not installed. Run: pip install scapy"
                )
        except Exception as exc:
            if self.on_error:
                self.on_error(str(exc))
        finally:
            self.running = False
            if self.on_done:
                self.on_done()

    def _run_scapy(self):
        iface = self.iface
        if not iface:
            iface = conf.iface
        if not iface or str(iface).lower() in ("nflog", "none"):
            raise RuntimeError("Could not auto-detect a network interface.")

        bpf = build_bpf(self.protocol, self.bpf_filter)

        writer = None
        if self.pcap_output:
            writer = PcapWriter(self.pcap_output, sync=True)

        def handle(pkt):
            if self._stop_event.is_set():
                return
            if not _proto_passes(pkt, self.protocol):
                return
            info = _extract_packet_info(pkt, bytes(pkt))
            self.stats["total"] += 1
            self.stats["by_proto"][info.proto] = (
                self.stats["by_proto"].get(info.proto, 0) + 1
            )
            if writer is not None:
                writer.write(pkt)
            self.callback(info)

        def should_stop(pkt):
            if self._stop_event.is_set():
                return True
            if self.count > 0 and self.stats["total"] >= self.count:
                return True
            return False

        try:
            sniff(
                iface=iface,
                filter=bpf,
                prn=handle,
                stop_filter=should_stop,
                store=False,
            )
        finally:
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass

    def elapsed(self):
        if self.start_time is None:
            return 0.0
        return time.time() - self.start_time

    @staticmethod
    def hex_dump(data, max_bytes=None):
        """Return a hex+ASCII dump of *data* (16 bytes per line)."""
        if max_bytes is not None:
            data = data[:max_bytes]
        if not data:
            return "(no payload)"
        lines = []
        for offset in range(0, len(data), 16):
            chunk = data[offset:offset + 16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            hex_part = hex_part.ljust(48)
            ascii_part = "".join(
                chr(b) if 32 <= b < 127 else "." for b in chunk
            )
            lines.append(f"{offset:04x}  {hex_part}  {ascii_part}")
        return "\n".join(lines)


def is_admin():
    """Return True when running with Administrator privileges on Windows."""
    if sys.platform != "win32":
        return True
    try:
        import ctypes

        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False
