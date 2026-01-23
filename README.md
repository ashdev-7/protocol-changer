# Advanced Network Traffic Analyzer

### High-Performance Python Packet Sniffer & Forensics Tool

A multi-threaded, memory-efficient network analyzer built on **Scapy**. Designed for network forensics, traffic debugging, and security auditing, this tool bypasses standard buffering limitations to allow long-running captures without memory leaks.

It leverages **Kernel-level BPF (Berkeley Packet Filters)** to filter traffic efficiently before it reaches the application layer.

---

##  Key Features

### Performance & Architecture

* **Memory Efficient Streaming:** Uses `store=False` to process packets in a stream rather than buffering them in RAM. capable of running 24/7.
* **Kernel-Level Filtering:** Offloads filtering to the OS kernel using BPF syntax, significantly reducing CPU overhead.
* **Multi-Threaded Statistics:** A dedicated background thread calculates and reports live traffic stats (PPS, BPS) without blocking packet processing.

### Protocol Intelligence

* **Layer 4 Analysis:** Decodes TCP Flags (SYN, ACK, FIN, RST) and tracks Sequence/Window numbers.
* **Layer 7 Inspection:** Automatic detection and decoding of **HTTP** (Methods, URIs) and **DNS** (Queries, Resource Records).
* **Pattern Matching:** fast payload inspection for common text protocols.

### Reporting & Export

* **Live Dashboard:** Real-time console output with configurable verbosity.
* **Forensic Artifacts:** Simultaneous export to:
* **CSV:** For spreadsheet analysis.
* **PCAP:** For opening in Wireshark.
* **JSON:** For ingestion into SIEMs or dashboards.



---

##  Installation

**1. System Dependencies**
Ensure `libpcap` is installed for optimal performance.

```bash
# Debian/Ubuntu
sudo apt update && sudo apt install -y python3-pip libpcap-dev

# MacOS
brew install libpcap

```

**2. Python Requirements**

```bash
pip3 install scapy argparse

```

---

##  Usage Guide

This tool requires **root/sudo** privileges to access the network interface.

### Quick Start

Capture all traffic on `eth0` and show compact output.

```bash
sudo python3 sniffer.py -i eth0

```

### 1. Web Traffic Audit (HTTP/HTTPS)

Capture only web traffic, decode HTTP headers, and save to a CSV for audit.

```bash
sudo python3 sniffer.py -i eth0 \
  -f tcp -p 80,443 \
  --http-decode --payload \
  --csv web_audit.csv

```

### 2. DNS Debugging

Isolate DNS queries to troubleshoot resolution issues or spot suspicious domains.

```bash
sudo python3 sniffer.py -i eth0 \
  --filter dns \
  --dns-decode \
  --verbose

```

### 3. "Top Talker" Statistics

Run in quiet mode and print a statistical summary every 5 seconds (great for throughput testing).

```bash
sudo python3 sniffer.py -i eth0 \
  --quiet --stats-interval 5 \
  --json final_stats.json

```

### 4. Advanced BPF Filtering

Use raw BPF syntax for complex filtering logic (e.g., "Exclude SSH and my own IP").

```bash
sudo python3 sniffer.py -i eth0 \
  --bpf "not port 22 and not src 192.168.1.50"

```

##  Command Line Arguments

| Argument | Description |
| --- | --- |
| `-i`, `--iface` | **(Required)** Network interface to capture on (e.g., `eth0`, `wlan0`). |
| `-f`, `--filter` | Protocol preset (`tcp`, `udp`, `dns`, `http`, `arp`). |
| `-p`, `--port` | Port filter (single `80` or list `80,443`). |
| `--bpf` | Custom BPF string. Overrides other filters. |
| `--csv` | Path to save captured data as CSV. |
| `--pcap` | Path to save packets as `.pcap` file. |
| `--verbose` | Enable full packet details (Headers, Flags, Seq/Ack). |
| `--hex` | Display a hexdump of the packet payload. |
| `--payload` | Attempt to decode payload as ASCII text. |
| `--stats-interval` | Interval (seconds) to print live statistics. |


---

###  Disclaimer

This tool is intended for **authorized network administration and security research**. Unauthorized packet sniffing may violate privacy laws (e.g., GDPR, CCPA) and computer misuse acts. Ensure you have permission to monitor the network interface.
