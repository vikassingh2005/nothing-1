# Network Packet Sniffer

A Linux command-line network packet sniffer written in Python 3. Uses [scapy](https://scapy.net/)
as the primary capture engine with a built-in raw-socket fallback when scapy is not installed.

## Features

- **Live packet capture** on any network interface (auto-detect or specify with `-i`)
- **Protocol filtering**: TCP, UDP, ICMP, ARP, or all
- **BPF filter support** via `-f` (e.g., `"port 80"`, `"host 192.168.1.1"`)
- **Color-coded output**: TCP=green, UDP=blue, ICMP=yellow, ARP=cyan
- **Packet summaries** in real time: timestamp, source/dest IP, protocol, ports, payload size
- **Verbose mode** (`-v`): full packet layer breakdown
- **Hex dump** (`-x`): raw payload displayed as hex + ASCII side-by-side
- **PCAP export** (`-o`): save captured packets to a `.pcap` file
- **Capture statistics**: total packets, per-protocol breakdown, duration, rate
- **Count limit** (`-c`): stop after N packets (0 = unlimited)
- **Root check**: graceful error message if not running as root

## Running on Windows

To capture raw network packets on Windows, follow these 3 steps:

### Step 1: Install Npcap (Packet Capture Library for Windows)

Download and run the installer from **[https://npcap.com/](https://npcap.com/)**.
> During installation, ensure **"Install Npcap in WinPcap API-compatible Mode"** is checked.


## Web Dashboard (NetScope)

A modern web frontend built around the same capture engine:

```
Browser (Next.js / React / TS / Tailwind / shadcn/ui / Recharts)
   │  WebSocket (batched events) + REST
   ▼
FastAPI (backend/api) ── packet event bus ── sniffer_core.py (Scapy)
```

**Pages**

| Page       | Route       | What it does                                            |
|------------|-------------|---------------------------------------------------------|
| Overview   | `/dashboard`| Metric cards, packet-rate chart, protocol donut, live traffic feed |
| Capture    | `/capture`  | Interface / protocol / BPF / count / PCAP config        |
| Explorer   | `/packets`  | Virtualized packet table, global filter, per-packet inspector (Summary / Layers / Payload / Hex / JSON) |

**Features**

- Live packets stream over WebSocket in ~60 ms batches — no polling.
- Backend keeps a 10,000-packet ring buffer; the table renders only visible rows (TanStack Virtual).
- Start / stop / pause / resume / clear from the header on every page; PCAP export.
- **Live mode is the default**: the Capture page probes every adapter (packet counts in
  ~2 s) and starts a real capture on the selected interface — no credentials needed to
  see live traffic on the loopback adapter.
- **Demo mode** (optional): synthetic traffic (TCP/UDP/ICMP/ARP, real frames built with
  Scapy) so the whole UI can be exercised without admin/root privileges.
- Dark SOC theme preserving the CLI color language: TCP green, UDP blue, ICMP yellow, ARP cyan.
- Per-packet detail tabs: Summary, Layers, Payload, Hex dump, JSON (with Copy buttons).

### Running

```bash
# terminal 1 — API (backend/)
pip install -r requirements.txt
uvicorn api.main:app --port 8000

# terminal 2 — frontend (frontend/)
npm install
npm run dev
```

Or double-click / run `start-dashboard.ps1`, then open **http://localhost:3000**.

> Live capture on a physical adapter requires Administrator (Windows) / root (Linux);
> the loopback adapter (`\Device\NPF_Loopback`) works without elevation. Demo mode
> needs nothing — enable **Demo traffic** on the Capture page (Live is the default).
> The web UI itself never touches the capture socket; the FastAPI process does.

## Graphical / Terminal UIs

Besides the CLI, the project ships three frontends built on a shared capture
engine (`sniffer_core.py`). All require scapy + Npcap and must run as
Administrator (Windows) or root (Linux).

| Frontend          | File              | Install               | Run                   |
|-------------------|-------------------|-----------------------|-----------------------|
| Desktop (Tkinter) | `gui_tkinter.py`  | none (stdlib)         | `python gui_tkinter.py` |
| Desktop (PyQt6)   | `gui_pyqt.py`     | `pip install PyQt6`   | `python gui_pyqt.py`  |
| Terminal (Textual)| `tui.py`          | `pip install textual` | `python tui.py`       |

```cmd
# optional UI dependencies
pip install -r requirements-gui.txt
```

All UIs offer: interface selection, protocol filter, packet count limit,
BPF filter, live color-coded packet table, per-packet details + hex dump,
and live capture statistics. The Tkinter/PyQt6 GUIs also support PCAP export.

The **Tkinter GUI** (`gui_tkinter.py`) is the flagship frontend and adds:

- **Dark theme** with color-coded protocols
- **Live charts** (pure Canvas, no matplotlib): packets/sec line chart and a
  protocol donut chart
- **Click-to-filter**: click a donut segment or its legend entry to hide/show
  that protocol in the table
- **Pause/resume** (Space), **search box** (Ctrl+F), **auto-scroll toggle**
- **New-row flash** highlight when packets arrive
- **Hostname resolution**: optional reverse-DNS lookup in a background thread
  pool (cached), shown in a Host column
- **Port → app lookup** in the Info column (http, https, dns, ssh, ...)

Textual TUI key bindings: `s` start, `x` stop, `c` clear, `q` quit.

### Step 2: Install Scapy
In your Command Prompt or PowerShell, run:
```cmd
pip install scapy
```

### Step 3: Run as Administrator
Open PowerShell or Command Prompt **as Administrator** (Right-click → *Run as Administrator*), then run:

```cmd
# List available network interfaces on Windows
python sniffer.py -L

# Capture packets on a specific interface or auto-detect
python sniffer.py -p tcp -c 10
python sniffer.py -i "Wi-Fi" -p udp -v -x
python sniffer.py -f "port 80" -o capture.pcap
```

---

## Requirements

- **Linux** (native raw sockets) OR **Windows** (requires Npcap + Scapy)
- **Python 3.6+**
- **Administrator / Root** privileges

## Installation

```bash
pip install -r requirements.txt
```

Or install scapy directly:

```bash
pip install scapy
```

> **Note**: If scapy is not installed, the tool falls back to raw sockets. In this mode,
> BPF filtering (`-f`) and PCAP export (`-o`) are not available.

## Usage

```
usage: sniffer.py [-h] [-i IFACE] [-p {tcp,udp,icmp,arp,all}]
                  [-c COUNT] [-v] [-x] [-o OUTPUT] [-f FILTER]

Linux network packet sniffer using scapy.

required: root/sudo

optional arguments:
  -h, --help            show this help message and exit
  -i IFACE, --interface IFACE
                        Network interface to listen on (default: auto-detect)
  -p {tcp,udp,icmp,arp,all}, --protocol {tcp,udp,icmp,arp,all}
                        Filter by protocol (default: all)
  -c COUNT, --count COUNT
                        Stop after N packets (0 = unlimited, default: 0)
  -v, --verbose         Show full packet details including headers
  -x, --hexdump         Show raw payload as hex + ASCII dump
  -o OUTPUT, --output OUTPUT
                        Save captured packets to a .pcap file
  -f FILTER, --filter FILTER
                        BPF filter string (e.g. "port 80", "host 192.168.1.1")
```

## Examples

Capture TCP packets on `eth0`, stop after 10 packets:

```bash
sudo python3 sniffer.py -i eth0 -p tcp -c 10
```

Capture all UDP traffic with verbose output and hex dumps:

```bash
sudo python3 sniffer.py -p udp -v -x
```

Capture HTTP traffic and save to PCAP:

```bash
sudo python3 sniffer.py -f "port 80" -o capture.pcap
```

Monitor ARP traffic (e.g., detect ARP spoofing):

```bash
sudo python3 sniffer.py -p arp
```

Capture ICMP traffic on a specific interface:

```bash
sudo python3 sniffer.py -i wlan0 -p icmp
```

## Output

### Summary line (default)

Each captured packet prints a single color-coded line:

```
[14:23:05.123] TCP  192.168.1.5:54321 → 93.184.216.34:80  len=128 flags=PA
[14:23:05.125] UDP  192.168.1.5:5353 → 224.0.0.251:5353  len=64
[14:23:05.130] ICMP 192.168.1.5 → 8.8.8.8  type=8 code=0 len=56
[14:23:05.135] ARP  aa:bb:cc:dd:ee:ff (192.168.1.5) → ff:ff:ff:ff:ff:ff (192.168.1.254)  op=who-has len=0
```

### Verbose mode (`-v`)

Shows the full decoded protocol layer tree (scapy path):

```
[#] Protocol decomposition
  ###[ Ethernet ] ###
    dst       = ...
  ###[ IP ] ###
    src       = 192.168.1.5
    dst       = 93.184.216.34
  ###[ TCP ] ###
    sport     = 54321
    dport     = 80
    ...
```

### Hex dump (`-x`)

Shows the payload as hex + ASCII:

```
    0000  4745 5420 2f20 4854 5450 2f31 2e31 0d0a  GET / HTTP/1.1..
    0010  486f 7374 3a20 6578 616d 706c 652e 636f  Host: example.co
```

### Statistics on exit (Ctrl+C)

Press `Ctrl+C` or reach the count limit to see a summary:

```
==================================================
Capture Statistics
==================================================
  Total packets:  42
  Duration:       10.05s
  Rate:           4.2 packets/sec

  By protocol:
    TCP        28  (66.7%)
    UDP         8  (19.0%)
    ARP         4  (9.5%)
    ICMP        2  (4.8%)
==================================================
```

## Color Legend

| Protocol | Color |
|----------|-------|
| TCP | Green |
| UDP | Blue |
| ICMP | Yellow |
| ARP | Cyan |

Colors are automatically disabled when output is piped to a file (non-TTY).

## Limitations

- **Linux only**: uses `AF_PACKET` raw sockets.
- **Raw socket fallback** (no scapy): BPF filtering and PCAP export are unavailable.
  The fallback parses Ethernet/IP/TCP/UDP/ICMP/ARP headers manually.
- **scapy version**: requires scapy >= 2.4.1 for `PcapWriter` and modern API.

## License

This tool is provided as-is for educational and network diagnostic use.
