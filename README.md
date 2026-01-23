# packet sniffer
```markdown
# Network Traffic Manipulator & Fault Injector
### User-Space Packet Rewriting & Chaos Testing Tool

This tool acts as a programmable **Man-in-the-Middle (MitM)**. It intercepts traffic at Layer 2, modifies headers (NAT, Port, TTL, Flags), or injects faults (Latency, Drop) in user-space before forwarding.

It is designed for **Validation Testing**: verifying how firewalls and applications handle specific edge cases—such as specific TCP flag combinations, NAT scenarios, or high latency—that are difficult to reproduce with standard routers.

---

## Critical Setup (Read First)
**You must disable Kernel IP Forwarding.**
Because this script handles forwarding in Python (User Space), leaving Linux Kernel forwarding enabled will result in **duplicate packets** (one from the OS, one from the script), causing TCP Resets and network storms.

**1. Prepare the System** (Run these commands before starting):
```bash
# 1. Disable Kernel Routing (Stops the OS from forwarding original packets)
sudo sysctl -w net.ipv4.ip_forward=0

# 2. Prevent OS from sending RST (Reset) packets
# (The OS doesn't know about connections the script is tracking, so we silence it)
sudo iptables -A OUTPUT -p tcp --tcp-flags RST RST -j DROP

```

**2. Install Dependencies**

```bash
sudo apt update && sudo apt install -y python3-pip
pip3 install scapy==2.5.0 netifaces

```

---

## Usage

### 1. The "NAT & Header Rewrite" Scenario

Simulates a NAT gateway. Rewrites the Source IP to `10.0.0.10`, maps the source port to `4000`, sets a fixed TTL of `60`, and forces TCP flags to `PA` (Push/Ack).

```bash
sudo python3 protocol_changer.py \
  --in-iface eth1 --out-iface eth2 \
  --nat-src 10.0.0.10 --rewrite-sport 4000 \
  --rewrite-dport 8080 --set-ttl 60 \
  --tcp-flags PA \
  --log-file changes.csv --pcap-dir ./pcaps --verbose

```

### 2. Chaos Engineering (Latency & Loss)

Inject artificial faults to test application resilience.

* **Latency:** Adds 100ms delay to every packet.
* **Drop Rate:** Randomly drops 5% of traffic.

```bash
sudo python3 protocol_changer.py \
  --in-iface eth1 --out-iface eth2 \
  --delay-ms 100 --drop-rate 0.05

```

### 3. Protocol Bridging (TCP ↔ UDP)

*Experimental:* Strips L4 headers to convert TCP payloads into stateless UDP datagrams.

```bash
# Convert incoming TCP -> Outgoing UDP
sudo python3 protocol_changer.py --in-iface eth1 --out-iface eth2 --tcp-to-udp

```

---

## Output Files

* **`changes.csv`**: A row-by-row log of every modified packet (Timestamp, Original Source, New Source, Notes).
* **`./pcaps/`**: If enabled, contains `_before.pcap` and `_after.pcap` for forensic analysis in Wireshark.

## Limitations

* **Throughput:** This tool operates in Python User Space. It is limited to functional testing (approx. 100 packets/sec) and is **not** intended for high-performance load testing.
* **L2 Injection:** It uses `sendp()` to inject Ethernet frames. It assumes the next-hop MAC address is reachable via standard ARP.

```

```
