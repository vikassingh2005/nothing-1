#!/usr/bin/env python3
"""
Network Packet Sniffer

A Linux CLI packet sniffer using scapy (with raw-socket fallback).
Capture live packets, filter by protocol/BPF, display colored summaries,
optionally dump hex payloads, and save to PCAP.

Requires root/sudo for raw socket access.
"""

import os
import sys
import time
import socket
import struct
import argparse
from datetime import datetime

# ---------------------------------------------------------------------------
# Optional scapy import
# ---------------------------------------------------------------------------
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

# ---------------------------------------------------------------------------
# ANSI color codes
# ---------------------------------------------------------------------------
GREEN = "\033[92m"
BLUE = "\033[94m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RED = "\033[91m"
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"

COLOR_MAP = {
    "TCP": GREEN,
    "UDP": BLUE,
    "ICMP": YELLOW,
    "ARP": CYAN,
}


def colorize(text, proto):
    """Wrap text in the ANSI color for the given protocol."""
    color = COLOR_MAP.get(proto, "")
    if color:
        return f"{color}{text}{RESET}"
    return text


# ---------------------------------------------------------------------------
# Permission and Platform check
# ---------------------------------------------------------------------------
def check_permissions():
    """Ensure running with root privileges on Linux or Administrator on Windows."""
    if sys.platform == "win32":
        # Enable ANSI color escape codes in Windows console
        os.system("")

        if not HAVE_SCAPY:
            print(
                f"{RED}Error:{RESET} On Windows, packet sniffing requires Scapy and Npcap.\n"
                f"  1. Install Npcap from https://npcap.com/\n"
                f"  2. Install Scapy: {BOLD}pip install scapy{RESET}",
                file=sys.stderr,
            )
            sys.exit(1)

        try:
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            is_admin = False

        if not is_admin:
            print(
                f"{RED}Error:{RESET} Administrator privileges are required on Windows.\n"
                f"  Please open PowerShell or Command Prompt {BOLD}as Administrator{RESET} and try again.",
                file=sys.stderr,
            )
            sys.exit(1)
    else:
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            print(
                f"{RED}Error:{RESET} This tool requires root privileges on Linux.\n"
                f"  Run with: {BOLD}sudo python3 {sys.argv[0]} ...{RESET}",
                file=sys.stderr,
            )
            sys.exit(1)


# ---------------------------------------------------------------------------
# Interface auto-detection
# ---------------------------------------------------------------------------
def get_default_interface():
    """Auto-detect the default network interface."""
    if HAVE_SCAPY:
        iface = conf.iface
        if iface and iface != "nflog" and iface != "NONE":
            return iface

    # Fallback: parse /proc/net/route to find the default-route interface
    try:
        with open("/proc/net/route", "r") as f:
            for line in f:
                fields = line.strip().split()
                if len(fields) >= 2 and fields[1] == "00000000":
                    return fields[0]
    except (IOError, OSError):
        pass

    # Last resort: first non-loopback interface from /proc/net/dev
    try:
        with open("/proc/net/dev", "r") as f:
            next(f)  # header line
            next(f)  # header line
            for line in f:
                name = line.strip().split(":")[0].strip()
                if name and name != "lo":
                    return name
    except (IOError, OSError):
        pass

    return None


def list_interfaces():
    """Return list of available interfaces."""
    if HAVE_SCAPY:
        try:
            return get_if_list()
        except Exception:
            pass
    try:
        if os.path.isdir("/sys/class/net"):
            return sorted(os.listdir("/sys/class/net"))
    except OSError:
        pass
    return ["eth0", "wlan0", "lo"]


# ---------------------------------------------------------------------------
# BPF filter construction
# ---------------------------------------------------------------------------
PROTO_BPF = {
    "tcp": "ip proto \\tcp",
    "udp": "ip proto \\udp",
    "icmp": "icmp or icmp6",
    "arp": "arp",
}


def build_bpf(proto, user_filter):
    """Combine the protocol filter and user-supplied BPF filter into one string."""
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


# ---------------------------------------------------------------------------
# Hex dump
# ---------------------------------------------------------------------------
def hex_dump(data, prefix="    ", max_bytes=None):
    """Return a hex+ASCII dump of *data* (16 bytes per line)."""
    if max_bytes is not None:
        data = data[:max_bytes]
    if not data:
        return f"{prefix}(no payload)"

    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        hex_part = hex_part.ljust(48)
        ascii_part = "".join(
            chr(b) if 32 <= b < 127 else "." for b in chunk
        )
        lines.append(
            f"{DIM}{prefix}{offset:04x}  {hex_part}  {ascii_part}{RESET}"
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Protocol classification helpers
# ---------------------------------------------------------------------------
def classify_protocol(packet):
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
        inside = packet[IPv6].payload
        if inside.proto == 6:
            return "TCP"
        if inside.proto == 17:
            return "UDP"
        if inside.proto == 58:
            return "ICMP"
    return "Other"


# ---------------------------------------------------------------------------
# Scapy-mode packet processing
# ---------------------------------------------------------------------------
def proto_passes_filter(packet, proto_filter):
    """Check whether a scapy packet matches the protocol filter."""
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


def extract_ip(packet):
    """Return (src_ip, dst_ip) from an IP or IPv6 layer, or ('?','?')."""
    if packet.haslayer(IP):
        ip = packet[IP]
        return ip.src, ip.dst
    if packet.haslayer(IPv6):
        ip = packet[IPv6]
        return ip.src, ip.dst
    return "?", "?"


def format_scapy_summary(packet, stats):
    """Build a one-line colored summary for a scapy packet."""
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    proto = classify_protocol(packet)
    stats["by_proto"][proto] = stats["by_proto"].get(proto, 0) + 1
    stats["total"] += 1

    src_ip, dst_ip = extract_ip(packet)

    if proto == "TCP":
        tcp = packet[TCP]
        sport = tcp.sport
        dport = tcp.dport
        flags = tcp.flags
        payload_size = len(tcp.payload)
        line = (
            f"[{ts}] {colorize('TCP ', 'TCP')}"
            f"{src_ip}:{sport} → {dst_ip}:{dport}  "
            f"len={payload_size} flags={flags}"
        )
    elif proto == "UDP":
        udp = packet[UDP]
        sport = udp.sport
        dport = udp.dport
        payload_size = len(udp.payload)
        line = (
            f"[{ts}] {colorize('UDP ', 'UDP')}"
            f"{src_ip}:{sport} → {dst_ip}:{dport}  "
            f"len={payload_size}"
        )
    elif proto == "ICMP":
        icmp = packet[ICMP]
        payload_size = len(icmp.payload)
        ptype = icmp.type
        code = icmp.code
        line = (
            f"[{ts}] {colorize('ICMP', 'ICMP')}"
            f"{src_ip} → {dst_ip}  "
            f"type={ptype} code={code} len={payload_size}"
        )
    elif proto == "ARP":
        arp = packet[ARP]
        payload_size = 0
        hwsrc = arp.hwsrc
        hwdst = arp.hwdst
        psrc = arp.psrc
        pdst = arp.pdst
        op = "who-has" if arp.op == 1 else "is-at"
        line = (
            f"[{ts}] {colorize('ARP ', 'ARP')}"
            f"{hwsrc} ({psrc}) → {hwdst} ({pdst})  "
            f"op={op} len={payload_size}"
        )
    else:
        payload_size = len(packet[IP].payload) if packet.haslayer(IP) else len(packet)
        line = (
            f"[{ts}] {colorize('OTHER', 'Other')}"
            f"{src_ip} → {dst_ip}  len={payload_size}"
        )

    return line


def print_verbose_scapy(packet):
    """Print full layer-by-layer packet details (verbose mode)."""
    print(f"\n{BOLD}{'─' * 16}{RESET}")
    packet.show2()
    print(f"{BOLD}{'─' * 16}{RESET}")


def dump_payload_hex(packet):
    """Extract and hex-dump the raw payload of a scapy packet."""
    payload = bytes()
    if packet.haslayer(Raw):
        payload = bytes(packet[Raw].load)
    if payload:
        print(hex_dump(payload))


def process_packet_scapy(packet, stats, pcap_writer, args):
    """Main callback for each captured scapy packet."""
    if not proto_passes_filter(packet, args.protocol):
        return

    line = format_scapy_summary(packet, stats)
    print(line)

    if args.verbose:
        print_verbose_scapy(packet)
        dump_payload_hex(packet)
    elif args.hexdump:
        dump_payload_hex(packet)

    if pcap_writer is not None:
        pcap_writer.write(packet)


# ---------------------------------------------------------------------------
# Raw-socket-mode packet processing (fallback when scapy unavailable)
# ---------------------------------------------------------------------------
ETH_P_ALL = 0x0003


def parse_eth_header(data):
    """Parse 14-byte Ethernet header. Returns (dst_mac, src_mac, eth_type, rest)."""
    if len(data) < 14:
        return None, None, None, b""
    dst_mac = data[0:6]
    src_mac = data[6:12]
    eth_type = struct.unpack("!H", data[12:14])[0]
    return dst_mac, src_mac, eth_type, data[14:]


def mac_str(mac_bytes):
    return ":".join(f"{b:02x}" for b in mac_bytes)


def parse_ip_header(data):
    """Parse IPv4 header. Returns dict of fields + payload data."""
    if len(data) < 20:
        return None
    version_ihl = data[0]
    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4
    ttl = data[5]
    proto = data[9]
    src_ip = socket.inet_ntoa(data[12:16])
    dst_ip = socket.inet_ntoa(data[16:20])
    total_len = struct.unpack("!H", data[2:4])[0]
    return {
        "version": version,
        "ihl": ihl,
        "ttl": ttl,
        "proto": proto,
        "src": src_ip,
        "dst": dst_ip,
        "total_len": total_len,
        "payload": data[ihl:],
    }


def parse_arp(data):
    """Parse ARP packet. Returns dict."""
    if len(data) < 28:
        return None
    hwtype, pro_type, hw_len, proto_len, op = struct.unpack("!HHBBH", data[0:8])
    hwsrc = mac_str(data[8:14])
    psrc = socket.inet_ntoa(data[14:18])
    hwdst = mac_str(data[18:24])
    pdst = socket.inet_ntoa(data[24:28])
    return {
        "op": op,
        "hwsrc": hwsrc,
        "psrc": psrc,
        "hwdst": hwdst,
        "pdst": pdst,
        "payload_len": 0,
    }


def parse_tcp(data):
    """Parse TCP header from IP payload."""
    if len(data) < 20:
        return None
    src_port, dst_port = struct.unpack("!HH", data[0:4])
    seq, ack = struct.unpack("!II", data[4:12])
    data_off = (data[12] >> 4) * 4
    flags = data[13]
    window = struct.unpack("!H", data[14:16])[0]
    payload = data[data_off:]
    return {
        "sport": src_port,
        "dport": dst_port,
        "seq": seq,
        "ack": ack,
        "flags": flags,
        "window": window,
        "payload": payload,
    }


def parse_udp(data):
    """Parse UDP header from IP payload."""
    if len(data) < 8:
        return None
    src_port, dst_port, length, checksum = struct.unpack("!HHHH", data[0:8])
    payload = data[8:length] if length >= 8 else data[8:]
    return {
        "sport": src_port,
        "dport": dst_port,
        "length": length,
        "payload": payload,
    }


def parse_icmp(data):
    """Parse ICMP header."""
    if len(data) < 4:
        return None
    icmp_type, code = struct.unpack("!BB", data[0:2])
    checksum = struct.unpack("!H", data[2:4])[0]
    payload = data[4:]
    return {
        "type": icmp_type,
        "code": code,
        "checksum": checksum,
        "payload": payload,
    }


def tcp_flags_str(flags_byte):
    """Convert TCP flags byte to readable string."""
    names = []
    if flags_byte & 0x80:
        names.append("C")
    if flags_byte & 0x40:
        names.append("E")
    if flags_byte & 0x20:
        names.append("U")
    if flags_byte & 0x10:
        names.append("A")
    if flags_byte & 0x08:
        names.append("P")
    if flags_byte & 0x04:
        names.append("R")
    if flags_byte & 0x02:
        names.append("S")
    if flags_byte & 0x01:
        names.append("F")
    return "".join(names) if names else "-"


def process_packet_raw(data, stats, args):
    """Process a raw Ethernet frame (no scapy)."""
    dst_mac, src_mac, eth_type, rest = parse_eth_header(data)
    if eth_type is None:
        return

    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]

    if eth_type == 0x0806:
        arp = parse_arp(rest)
        if arp is None:
            return
        proto = "ARP"
        stats["by_proto"][proto] = stats["by_proto"].get(proto, 0) + 1
        stats["total"] += 1
        if args.protocol != "all" and args.protocol.upper() != "ARP":
            return
        op_str = "who-has" if arp["op"] == 1 else "is-at"
        line = (
            f"[{ts}] {colorize('ARP ', 'ARP')}"
            f"{arp['hwsrc']} ({arp['psrc']}) → {arp['hwdst']} ({arp['pdst']})  "
            f"op={op_str} len=0"
        )
        print(line)
        if args.verbose:
            print(f"\n{BOLD}{'─' * 16}{RESET}")
            print(f"  hwtype=0x0001  proto=0x0800  hlen={arp.get('hlen',6)}"
                  f"  plen=4")
            print(f"  opcode={arp['op']} ({op_str})")
            print(f"  hwsrc={arp['hwsrc']}  psrc={arp['psrc']}")
            print(f"  hwdst={arp['hwdst']}  pdst={arp['pdst']}")
            print(f"{BOLD}{'─' * 16}{RESET}")
        return

    if eth_type != 0x0800:
        # Non-IP, non-ARP — classify as Other
        proto = "Other"
        stats["by_proto"][proto] = stats["by_proto"].get(proto, 0) + 1
        stats["total"] += 1
        if args.protocol != "all":
            return
        line = (
            f"[{ts}] {colorize('OTHER', 'Other')}"
            f"{mac_str(src_mac)} → {mac_str(dst_mac)}  "
            f"etype=0x{eth_type:04x} len={len(rest)}"
        )
        print(line)
        return

    ip = parse_ip_header(rest)
    if ip is None:
        return

    payload_data = ip["payload"]
    proto_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
    proto_name = proto_map.get(ip["proto"], "Other")

    stats["by_proto"][proto_name] = stats["by_proto"].get(proto_name, 0) + 1
    stats["total"] += 1

    # Protocol filter (raw mode can't use BPF)
    if args.protocol != "all" and proto_name != args.protocol.upper():
        return

    src_ip = ip["src"]
    dst_ip = ip["dst"]
    total_len = ip["total_len"]

    if proto_name == "TCP":
        tcp = parse_tcp(payload_data)
        if tcp is None:
            line = (
                f"[{ts}] {colorize('TCP ', 'TCP')}"
                f"{src_ip}:? → {dst_ip}:?  len=? (truncated)"
            )
            print(line)
            return
        flags_str = tcp_flags_str(tcp["flags"])
        payload_size = len(tcp["payload"])
        line = (
            f"[{ts}] {colorize('TCP ', 'TCP')}"
            f"{src_ip}:{tcp['sport']} → {dst_ip}:{tcp['dport']}  "
            f"len={payload_size} flags={flags_str} win={tcp['window']}"
        )
        print(line)
        if args.verbose:
            print(f"\n{BOLD}{'─' * 16}{RESET}")
            print(f"  {src_ip}:{tcp['sport']} → {dst_ip}:{tcp['dport']}")
            print(f"  seq={tcp['seq']}  ack={tcp['ack']}")
            print(f"  flags={flags_str}  window={tcp['window']}")
            print(f"  ip_total_len={total_len}  ttl={ip['ttl']}  tos={ip.get('tos', 0)}")
            print(f"{BOLD}{'─' * 16}{RESET}")
        if args.hexdump and tcp["payload"]:
            print(hex_dump(tcp["payload"]))

    elif proto_name == "UDP":
        udp = parse_udp(payload_data)
        if udp is None:
            return
        payload_size = len(udp["payload"])
        line = (
            f"[{ts}] {colorize('UDP ', 'UDP')}"
            f"{src_ip}:{udp['sport']} → {dst_ip}:{udp['dport']}  "
            f"len={payload_size}"
        )
        print(line)
        if args.verbose:
            print(f"\n{BOLD}{'─' * 16}{RESET}")
            print(f"  {src_ip}:{udp['sport']} → {dst_ip}:{udp['dport']}")
            print(f"  udp_length={udp['length']}  ip_total_len={total_len}"
                  f"  ttl={ip['ttl']}")
            print(f"{BOLD}{'─' * 16}{RESET}")
        if args.hexdump and udp["payload"]:
            print(hex_dump(udp["payload"]))

    elif proto_name == "ICMP":
        icmp = parse_icmp(payload_data)
        if icmp is None:
            return
        payload_size = len(icmp["payload"])
        line = (
            f"[{ts}] {colorize('ICMP', 'ICMP')}"
            f"{src_ip} → {dst_ip}  "
            f"type={icmp['type']} code={icmp['code']} len={payload_size}"
        )
        print(line)
        if args.verbose:
            print(f"\n{BOLD}{'─' * 16}{RESET}")
            print(f"  {src_ip} → {dst_ip}")
            print(f"  type={icmp['type']}  code={icmp['code']}"
                  f"  checksum=0x{icmp['checksum']:04x}")
            print(f"  ip_total_len={total_len}  ttl={ip['ttl']}")
            print(f"{BOLD}{'─' * 16}{RESET}")
        if args.hexdump and icmp["payload"]:
            print(hex_dump(icmp["payload"]))

    else:
        payload_size = len(payload_data)
        line = (
            f"[{ts}] {colorize('OTHER', 'Other')}"
            f"{src_ip} → {dst_ip}  "
            f"proto={ip['proto']} len={payload_size}"
        )
        print(line)


# ---------------------------------------------------------------------------
# Capture engines
# ---------------------------------------------------------------------------
def run_scapy_capture(args, stats, start_time):
    """Capture packets using scapy's sniff()."""
    iface = args.interface or get_default_interface()
    if not iface:
        print(f"{RED}Error:{RESET} Could not auto-detect a network interface. "
              f"Specify one with -i. Available: "
              f"{', '.join(list_interfaces())}", file=sys.stderr)
        sys.exit(1)

    bpf_filter = build_bpf(args.protocol, args.filter)

    pcap_writer = None
    if args.output:
        if not args.output.endswith(".pcap"):
            print(f"{YELLOW}Warning:{RESET} output file does not end in .pcap")
        try:
            pcap_writer = PcapWriter(args.output, sync=True)
        except Exception as exc:
            print(f"{RED}Error:{RESET} Could not open PCAP file: {exc}",
                  file=sys.stderr)
            sys.exit(1)

    # Warn if BPF filter given but could fail
    try:
        sniff(
            iface=iface,
            filter=bpf_filter,
            prn=lambda pkt: process_packet_scapy(
                pkt, stats, pcap_writer, args
            ),
            count=args.count if args.count > 0 else 0,
            store=False,
        )
    except PermissionError as exc:
        print(f"{RED}Error:{RESET} Permission denied — you need root/sudo: "
              f"{exc}", file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        msg = str(exc).lower()
        if "permission" in msg or "denied" in msg:
            print(f"{RED}Error:{RESET} Permission denied — run with root/sudo.",
                  file=sys.stderr)
            sys.exit(1)
        if "not found" in msg or "no such device" in msg:
            print(f"{RED}Error:{RESET} Interface '{iface}' not found or "
                  f"invalid: {exc}", file=sys.stderr)
            sys.exit(1)
        if "filter" in msg or "bpf" in msg:
            print(f"{RED}Error:{RESET} Invalid BPF filter: {exc}", file=sys.stderr)
            sys.exit(1)
        print(f"{RED}Error:{RESET} {exc}", file=sys.stderr)
        sys.exit(1)
    finally:
        if pcap_writer is not None:
            try:
                pcap_writer.close()
            except Exception:
                pass

    return start_time


def run_raw_capture(args, stats, start_time):
    """Capture packets using raw AF_PACKET socket (fallback when no scapy)."""
    global COLOR_MAP

    # Disable colors if stdout is not a TTY
    if not sys.stdout.isatty():
        COLOR_MAP = {}

    iface = args.interface or get_default_interface()
    if not iface:
        print(f"{RED}Error:{RESET} Could not auto-detect interface. "
              f"Specify one with -i.", file=sys.stderr)
        sys.exit(1)

    # Warn about unsupported features in raw mode
    if args.filter:
        print(f"{YELLOW}Warning:{RESET} BPF filters (-f) are not available "
              f"without scapy. Ignoring filter.", file=sys.stderr)
    if args.output:
        print(f"{RED}Error:{RESET} PCAP output (-o) requires scapy. "
              f"Install scapy to use this feature:", file=sys.stderr)
        print(f"  {BOLD}pip install scapy{RESET}", file=sys.stderr)
        sys.exit(1)

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                             socket.htons(ETH_P_ALL))
    except PermissionError as exc:
        print(f"{RED}Error:{RESET} Permission denied — you need root/sudo: "
              f"{exc}", file=sys.stderr)
        sys.exit(1)
    except OSError as exc:
        if "not found" in str(exc).lower() or "no such" in str(exc).lower():
            print(f"{RED}Error:{RESET} Interface '{iface}' not found.",
                  file=sys.stderr)
        else:
            print(f"{RED}Error:{RESET} {exc}", file=sys.stderr)
        sys.exit(1)

    try:
        try:
            sock.bind((iface, 0))
        except OSError as exc:
            print(f"{RED}Error:{RESET} Could not bind to interface '{iface}': "
                  f"{exc}", file=sys.stderr)
            sys.exit(1)

        count = 0
        while True:
            if args.count > 0 and count >= args.count:
                break
            try:
                packet_data, _ = sock.recvfrom(65535)
            except KeyboardInterrupt:
                break
            except Exception:
                continue
            process_packet_raw(packet_data, stats, args)
            count += 1
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()

    return start_time


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------
def print_statistics(stats, start_time, end_time):
    """Print capture statistics summary."""
    elapsed = end_time - start_time
    duration_str = f"{elapsed:.2f}s"
    if elapsed >= 60:
        minutes = int(elapsed // 60)
        seconds = elapsed % 60
        duration_str = f"{minutes}m {seconds:.2f}s"

    rate = stats["total"] / elapsed if elapsed > 0 else 0

    print()
    print(f"{BOLD}{'=' * 50}{RESET}")
    print(f"{BOLD}Capture Statistics{RESET}")
    print(f"{BOLD}{'=' * 50}{RESET}")
    print(f"  Total packets:  {stats['total']}")
    print(f"  Duration:       {duration_str}")
    print(f"  Rate:           {rate:.1f} packets/sec")
    print()
    print(f"  {BOLD}By protocol:{RESET}")
    if stats["by_proto"]:
        for proto in sorted(stats["by_proto"].keys(),
                            key=lambda p: stats["by_proto"][p], reverse=True):
            count = stats["by_proto"][proto]
            pct = (count / stats["total"] * 100) if stats["total"] > 0 else 0
            label = colorize(proto.ljust(8), proto)
            print(f"    {label}  {count:>6}  ({pct:.1f}%)")
    else:
        print("    (no packets captured)")
    print(f"{BOLD}{'=' * 50}{RESET}")


# ---------------------------------------------------------------------------
# Main / CLI
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        prog="sniffer.py",
        description="Linux network packet sniffer using scapy.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  sudo python3 sniffer.py -i eth0 -p tcp -c 10\n"
            "  sudo python3 sniffer.py -p udp -v -x\n"
            "  sudo python3 sniffer.py -f 'port 80' -o capture.pcap\n"
            "  sudo python3 sniffer.py -p arp\n"
        ),
    )
    parser.add_argument(
        "-i", "--interface",
        default=None,
        help="Network interface to listen on (default: auto-detect)",
    )
    parser.add_argument(
        "-p", "--protocol",
        choices=["tcp", "udp", "icmp", "arp", "all"],
        default="all",
        help="Filter by protocol (default: all)",
    )
    parser.add_argument(
        "-c", "--count",
        type=int,
        default=0,
        help="Stop after N packets (0 = unlimited, default: 0)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show full packet details including headers",
    )
    parser.add_argument(
        "-x", "--hexdump",
        action="store_true",
        help="Show raw payload as hex + ASCII dump",
    )
    parser.add_argument(
        "-o", "--output",
        default=None,
        help="Save captured packets to a .pcap file",
    )
    parser.add_argument(
        "-f", "--filter",
        default=None,
        help='BPF filter string (e.g. "port 80", "host 192.168.1.1")',
    )
    parser.add_argument(
        "-L", "--list-interfaces",
        action="store_true",
        help="List available network interfaces and exit",
    )

    args = parser.parse_args()

    if args.list_interfaces:
        print(f"{BOLD}Available Network Interfaces:{RESET}")
        if HAVE_SCAPY:
            try:
                from scapy.arch import get_working_ifaces
                ifaces = get_working_ifaces()
                for iface in ifaces:
                    print(f"  • {BOLD}{iface.name}{RESET} ({iface.description or 'No description'})")
            except Exception:
                for iface in list_interfaces():
                    print(f"  • {iface}")
        else:
            for iface in list_interfaces():
                print(f"  • {iface}")
        sys.exit(0)

    # Root check
    check_permissions()

    # Disable colors if not a TTY
    if not sys.stdout.isatty():
        global COLOR_MAP
        COLOR_MAP = {}

    # Report mode
    engine = "scapy" if HAVE_SCAPY else "raw-sockets"
    print(f"{DIM}Packet Sniffer — {engine} engine{RESET}")
    if args.interface:
        print(f"{DIM}Interface: {args.interface}{RESET}")
    else:
        auto_iface = get_default_interface()
        print(f"{DIM}Interface: {auto_iface or '(unknown)'}{RESET}")
    if args.protocol != "all":
        print(f"{DIM}Protocol filter: {args.protocol}{RESET}")
    if args.filter:
        print(f"{DIM}BPF filter: {args.filter}{RESET}")
    if args.count > 0:
        print(f"{DIM}Packet limit: {args.count}{RESET}")
    if args.verbose:
        print(f"{DIM}Verbose mode: ON{RESET}")
    if args.hexdump:
        print(f"{DIM}Hex dump: ON{RESET}")
    if args.output:
        print(f"{DIM}PCAP output: {args.output}{RESET}")
    print()

    # If scapy is missing and BPF filter is requested, warn
    if not HAVE_SCAPY and args.filter:
        print(f"{YELLOW}Warning:{RESET} scapy not installed; BPF filter (-f) "
              f"cannot be applied. Install scapy for full filtering support.",
              file=sys.stderr)

    # Stats tracking
    stats = {"total": 0, "by_proto": {}}
    start_time = time.time()

    try:
        if HAVE_SCAPY:
            run_scapy_capture(args, stats, start_time)
        else:
            run_raw_capture(args, stats, start_time)
    except KeyboardInterrupt:
        pass

    end_time = time.time()
    print_statistics(stats, start_time, end_time)

    if args.output and HAVE_SCAPY:
        print(f"\n{DIM}PCAP saved to: {args.output}{RESET}")


if __name__ == "__main__":
    main()
