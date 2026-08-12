import os
import sys
import subprocess
import html

def generate_html_report():
    project_dir = r"C:\Users\doesn\Desktop\cyber_tools"
    sniffer_path = os.path.join(project_dir, "sniffer.py")
    readme_path = os.path.join(project_dir, "README.md")
    reqs_path = os.path.join(project_dir, "requirements.txt")

    with open(sniffer_path, "r", encoding="utf-8") as f:
        sniffer_code = f.read()

    with open(readme_path, "r", encoding="utf-8") as f:
        readme_text = f.read()

    with open(reqs_path, "r", encoding="utf-8") as f:
        reqs_text = f.read()

    escaped_code = html.escape(sniffer_code)
    escaped_readme = html.escape(readme_text)

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Linux Network Packet Sniffer - Technical Documentation & Report</title>
    <style>
        @page {{
            size: A4;
            margin: 18mm 15mm 18mm 15mm;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            color: #1e293b;
            line-height: 1.5;
            font-size: 10.5pt;
            background-color: #ffffff;
            margin: 0;
            padding: 0;
        }}
        .header-card {{
            background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
            color: #ffffff;
            padding: 24px 28px;
            border-radius: 8px;
            margin-bottom: 24px;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1);
        }}
        .header-card h1 {{
            margin: 0 0 8px 0;
            font-size: 22pt;
            font-weight: 700;
            letter-spacing: -0.5px;
            color: #38bdf8;
        }}
        .header-card .subtitle {{
            font-size: 12pt;
            color: #94a3b8;
            margin-bottom: 16px;
        }}
        .meta-grid {{
            display: table;
            width: 100%;
            border-top: 1px solid #334155;
            padding-top: 12px;
            margin-top: 12px;
            font-size: 9pt;
            color: #cbd5e1;
        }}
        .meta-col {{
            display: table-cell;
            width: 33%;
        }}
        .meta-label {{
            color: #94a3b8;
            font-weight: 600;
            text-transform: uppercase;
            font-size: 7.5pt;
            letter-spacing: 0.5px;
        }}
        h2 {{
            font-size: 14pt;
            color: #0f172a;
            border-bottom: 2px solid #0284c7;
            padding-bottom: 4px;
            margin-top: 24px;
            margin-bottom: 12px;
            page-break-after: avoid;
        }}
        h3 {{
            font-size: 11.5pt;
            color: #1e293b;
            margin-top: 16px;
            margin-bottom: 8px;
            page-break-after: avoid;
        }}
        p {{
            margin-top: 0;
            margin-bottom: 10px;
        }}
        .feature-grid {{
            display: table;
            width: 100%;
            margin-bottom: 16px;
        }}
        .feature-row {{
            display: table-row;
        }}
        .feature-box {{
            display: table-cell;
            width: 48%;
            padding: 10px 14px;
            background-color: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 6px;
            margin-bottom: 10px;
            vertical-align: top;
        }}
        .feature-box h4 {{
            margin: 0 0 4px 0;
            font-size: 10pt;
            color: #0284c7;
        }}
        .feature-box p {{
            margin: 0;
            font-size: 9pt;
            color: #475569;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-bottom: 16px;
            font-size: 9.5pt;
            page-break-inside: avoid;
        }}
        th, td {{
            padding: 8px 10px;
            text-align: left;
            border: 1px solid #cbd5e1;
        }}
        th {{
            background-color: #0f172a;
            color: #ffffff;
            font-weight: 600;
            font-size: 9pt;
        }}
        tr:nth-child(even) {{
            background-color: #f8fafc;
        }}
        .badge {{
            display: inline-block;
            padding: 2px 6px;
            font-size: 8pt;
            font-weight: 600;
            border-radius: 4px;
            color: white;
        }}
        .badge-tcp {{ background-color: #16a34a; }}
        .badge-udp {{ background-color: #2563eb; }}
        .badge-icmp {{ background-color: #ca8a04; }}
        .badge-arp {{ background-color: #0891b2; }}

        code {{
            font-family: "Consolas", "Courier New", monospace;
            font-size: 8.5pt;
            background-color: #f1f5f9;
            color: #0f172a;
            padding: 1px 4px;
            border-radius: 3px;
            border: 1px solid #e2e8f0;
        }}
        pre {{
            font-family: "Consolas", "Courier New", monospace;
            font-size: 8pt;
            line-height: 1.4;
            background-color: #0f172a;
            color: #f8fafc;
            padding: 12px 14px;
            border-radius: 6px;
            overflow-x: auto;
            white-space: pre-wrap;
            word-wrap: break-word;
            margin-top: 6px;
            margin-bottom: 14px;
            page-break-inside: avoid;
        }}
        pre.code-block {{
            background-color: #090d16;
            color: #e2e8f0;
            border: 1px solid #1e293b;
            page-break-inside: auto;
        }}
        .page-break {{
            page-break-before: always;
        }}
        .callout {{
            background-color: #eff6ff;
            border-left: 4px solid #2563eb;
            padding: 10px 14px;
            margin-bottom: 14px;
            border-radius: 0 6px 6px 0;
            font-size: 9.5pt;
        }}
        .callout-title {{
            font-weight: 700;
            color: #1e40af;
            margin-bottom: 2px;
        }}
        .footer {{
            margin-top: 30px;
            padding-top: 10px;
            border-top: 1px solid #e2e8f0;
            font-size: 8pt;
            color: #94a3b8;
            text-align: center;
        }}
    </style>
</head>
<body>

    <div class="header-card">
        <h1>Linux Network Packet Sniffer</h1>
        <div class="subtitle">Technical Report, Architecture Specification &amp; Complete Source Documentation</div>
        <div class="meta-grid">
            <div class="meta-col">
                <div class="meta-label">Target Environment</div>
                <div>Linux (Kernel 2.6+ / Root Access)</div>
            </div>
            <div class="meta-col">
                <div class="meta-label">Primary Engine / Fallback</div>
                <div>Scapy 2.4+ / Raw Sockets (AF_PACKET)</div>
            </div>
            <div class="meta-col">
                <div class="meta-label">Date Generated</div>
                <div>August 4, 2026</div>
            </div>
        </div>
    </div>

    <h2>1. Executive Summary</h2>
    <p>
        The <strong>Linux Network Packet Sniffer</strong> is a high-performance, command-line network diagnostic and packet capture tool developed in Python 3. It provides security engineers, system administrators, and developers with real-time network visibility across live interfaces (e.g., <code>eth0</code>, <code>wlan0</code>).
    </p>
    <p>
        Engineered with a <strong>dual-engine capture architecture</strong>, the sniffer leverages <code>scapy</code> for deep-packet inspection, BPF (Berkeley Packet Filter) kernel filtering, and PCAP file generation. If <code>scapy</code> is unavailable, it gracefully degrades to a native <strong>Linux Raw Socket (AF_PACKET) fallback engine</strong> capable of manual Ethernet, IP, TCP, UDP, ICMP, and ARP frame parsing without external dependencies.
    </p>

    <div class="callout">
        <div class="callout-title">Key Architectural Highlight</div>
        Dual capture engine guarantees zero-dependency runtime capability on minimal Linux installations while offering advanced features (BPF filters &amp; PCAP streaming) when Scapy is present.
    </div>

    <h2>2. Key Features &amp; Specifications</h2>
    
    <table>
        <thead>
            <tr>
                <th>Feature</th>
                <th>Scapy Engine</th>
                <th>Raw Socket Fallback Engine</th>
                <th>Description</th>
            </tr>
        </thead>
        <tbody>
            <tr>
                <td><strong>Live Packet Capture</strong></td>
                <td>Supported</td>
                <td>Supported</td>
                <td>Captures live frames on specified or auto-detected network interface.</td>
            </tr>
            <tr>
                <td><strong>Protocol Filtering</strong></td>
                <td>Kernel BPF</td>
                <td>In-Python Parser</td>
                <td>Filters TCP, UDP, ICMP, ARP, or ALL traffic in real time.</td>
            </tr>
            <tr>
                <td><strong>BPF Filter Strings</strong></td>
                <td>Supported (-f)</td>
                <td>Not Available</td>
                <td>Executes custom BPF filters (e.g., <code>port 80</code>, <code>host 192.168.1.1</code>).</td>
            </tr>
            <tr>
                <td><strong>Color Output</strong></td>
                <td>ANSI Color</td>
                <td>ANSI Color</td>
                <td><span class="badge badge-tcp">TCP (Green)</span> <span class="badge badge-udp">UDP (Blue)</span> <span class="badge badge-icmp">ICMP (Yellow)</span> <span class="badge badge-arp">ARP (Cyan)</span>.</td>
            </tr>
            <tr>
                <td><strong>Verbose Mode (-v)</strong></td>
                <td>Layer Tree</td>
                <td>Parsed Headers</td>
                <td>Displays full header breakdown for all protocol layers.</td>
            </tr>
            <tr>
                <td><strong>Hex Dump (-x)</strong></td>
                <td>Side-by-side</td>
                <td>Side-by-side</td>
                <td>Formated 16-byte hex + ASCII payload inspection.</td>
            </tr>
            <tr>
                <td><strong>PCAP Export (-o)</strong></td>
                <td>Supported</td>
                <td>Not Available</td>
                <td>Streams captured frames directly to standard <code>.pcap</code> file.</td>
            </tr>
            <tr>
                <td><strong>Capture Statistics</strong></td>
                <td>Supported</td>
                <td>Supported</td>
                <td>Prints summary on exit (total, duration, rate, protocol breakdown).</td>
            </tr>
        </tbody>
    </table>

    <h2>3. CLI Options Reference</h2>
    <table>
        <thead>
            <tr>
                <th>Option / Flag</th>
                <th>Argument</th>
                <th>Default</th>
                <th>Description</th>
            </tr>
        </thead>
        <tbody>
            <tr>
                <td><code>-i, --interface</code></td>
                <td>STRING</td>
                <td>Auto-detected</td>
                <td>Network interface to capture on (e.g., <code>eth0</code>, <code>wlan0</code>).</td>
            </tr>
            <tr>
                <td><code>-p, --protocol</code></td>
                <td>tcp|udp|icmp|arp|all</td>
                <td><code>all</code></td>
                <td>Filter capture by specified protocol layer.</td>
            </tr>
            <tr>
                <td><code>-c, --count</code></td>
                <td>INTEGER</td>
                <td><code>0</code> (unlimited)</td>
                <td>Stop automatically after capturing <code>N</code> packets.</td>
            </tr>
            <tr>
                <td><code>-v, --verbose</code></td>
                <td>FLAG</td>
                <td>Disabled</td>
                <td>Enable verbose full-header layer decomposition.</td>
            </tr>
            <tr>
                <td><code>-x, --hexdump</code></td>
                <td>FLAG</td>
                <td>Disabled</td>
                <td>Print raw packet payload formatted as Hex + ASCII side-by-side.</td>
            </tr>
            <tr>
                <td><code>-o, --output</code></td>
                <td>FILE PATH</td>
                <td>None</td>
                <td>Path to save captured packets in <code>.pcap</code> format.</td>
            </tr>
            <tr>
                <td><code>-f, --filter</code></td>
                <td>STRING</td>
                <td>None</td>
                <td>BPF filter string (e.g., <code>"port 80 and host 192.168.1.1"</code>).</td>
            </tr>
        </tbody>
    </table>

    <div class="page-break"></div>

    <h2>4. Execution &amp; Output Demonstrations</h2>

    <h3>4.1 Terminal Summary Line (Default Mode)</h3>
    <p>Each captured packet prints a single color-coded summary line with timestamp, source/destination IP/MAC, ports, and size:</p>
    <pre>[14:23:05.123] TCP  192.168.1.5:54321 → 93.184.216.34:80  len=128 flags=PA
[14:23:05.125] UDP  192.168.1.5:5353 → 224.0.0.251:5353  len=64
[14:23:05.130] ICMP 192.168.1.5 → 8.8.8.8  type=8 code=0 len=56
[14:23:05.135] ARP  aa:bb:cc:dd:ee:ff (192.168.1.5) → ff:ff:ff:ff:ff:ff (192.168.1.254)  op=who-has len=0</pre>

    <h3>4.2 Verbose &amp; Hex Dump Mode (-v -x)</h3>
    <pre>────────────────
  192.168.1.5:54321 → 93.184.216.34:80
  seq=100  ack=200
  flags=AP  window=65535
  ip_total_len=28  ttl=49  tos=0
────────────────
    0000  47 45 54 20 2f 20 48 54 54 50 2f 31 2e 31 0d 0a   GET / HTTP/1.1..
    0010  48 6f 73 74 3a 20 65 78 61 6d 70 6c 65 2e 63 6f   Host: example.co
    0020  6d 0d 0a                                          m..</pre>

    <h3>4.3 Shutdown Statistics Report (Ctrl+C / Count Reached)</h3>
    <pre>==================================================
Capture Statistics
==================================================
  Total packets:  42
  Duration:       10.05s
  Rate:           4.2 packets/sec

  By protocol:
    TCP           28  (66.7%)
    UDP            8  (19.0%)
    ARP            4  (9.5%)
    ICMP           2  (4.8%)
==================================================</pre>

    <h2>5. Software Dependencies &amp; Installation</h2>
    <p><strong>requirements.txt</strong> content:</p>
    <pre>scapy&gt;=2.4.1</pre>

    <p>Installation on target Linux system:</p>
    <pre>sudo pip install -r requirements.txt</pre>

    <div class="page-break"></div>

    <h2>6. Complete Source Code Listing (<code>sniffer.py</code>)</h2>
    <p>Below is the complete, self-contained Python implementation for the Linux Network Packet Sniffer tool:</p>

    <pre class="code-block"><code>{escaped_code}</code></pre>

    <div class="footer">
        Linux Network Packet Sniffer Technical Report &bull; Generated August 2026
    </div>

</body>
</html>
"""

    html_path = os.path.join(project_dir, "report.html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    print(f"Generated HTML report at {html_path}")

    pdf_path = os.path.join(project_dir, "Network_Packet_Sniffer_Report.pdf")
    edge_exe = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

    cmd = [
        edge_exe,
        "--headless",
        "--no-pdf-header-footer",
        f"--print-to-pdf={pdf_path}",
        html_path
    ]

    print("Running Edge Headless PDF Generation...")
    res = subprocess.run(cmd, capture_output=True, text=True)
    if os.path.exists(pdf_path):
        print(f"SUCCESS: PDF created at {pdf_path} (Size: {os.path.getsize(pdf_path)} bytes)")
    else:
        print(f"ERROR: Failed to create PDF. Output:\n{res.stderr}")

if __name__ == "__main__":
    generate_html_report()
