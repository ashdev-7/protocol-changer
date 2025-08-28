#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Protocol Changer – TCP/UDP header modifier, forwarder, and logger.

Features:
- Bidirectional sniff (ingress <-> egress) with Scapy.
- Header rewrite (IP/port/TTL/TCP flags) + NAT mapping tables.
- Optional TCP<->UDP bridging (disabled by default).
- CSV logging of modifications; optional PCAPs of before/after.
- Lightweight QoS simulation (delay, drop rate).
- Graceful shutdown (Ctrl+C) with stats summary.

Usage (examples):
  sudo python3 protocol_changer.py --in-iface eth1 --out-iface eth2 \
       --nat-src 10.0.0.10 --rewrite-sport 4000 --rewrite-dport 8080 \
       --set-ttl 60 --tcp-flags PA --log-file changes.csv --pcap-dir ./pcaps

  # Enable TCP->UDP on the OUT path only:
  sudo python3 protocol_changer.py --in-iface eth1 --out-iface eth2 --tcp-to-udp

  # Enable UDP->TCP on the IN path only:
  sudo python3 protocol_changer.py --in-iface eth1 --out-iface eth2 --udp-to-tcp

Prereqs:
  sudo apt update && sudo apt install -y python3-pip
  pip3 install scapy==2.5.0 netifaces

Notes:
  - Run on a VM with two NICs (in/out). Enable IP forwarding if you also route:
      sudo sysctl -w net.ipv4.ip_forward=1
  - Prefer internal/host-only networks for a safe lab.
"""

import argparse
import csv
import os
import queue
import random
import signal
import sys
import threading
import time
from datetime import datetime
from typing import Optional, Tuple

from scapy.all import (
    sniff, sendp, wrpcap, Ether, IP, IPv6,
    TCP, UDP, Raw, conf, get_if_hwaddr
)

STATS = {
    "seen": 0,
    "modified": 0,
    "bridged": 0,
    "dropped": 0,
    "sent": 0
}

STOP = threading.Event()


def parse_args():
    p = argparse.ArgumentParser(description="Protocol Changer – header modifier and forwarder")
    p.add_argument("--in-iface", required=True, help="Ingress interface (from client side)")
    p.add_argument("--out-iface", required=True, help="Egress interface (towards server side)")
    p.add_argument("--bpf", default="ip and (tcp or udp)", help="BPF filter (default: ip and (tcp or udp))")

    # Rewrites & NAT
    p.add_argument("--nat-src", default=None, help="Rewrite source IP to this (NAT-style) before forwarding")
    p.add_argument("--rewrite-sport", type=int, default=None, help="Rewrite L4 source port")
    p.add_argument("--rewrite-dport", type=int, default=None, help="Rewrite L4 destination port")
    p.add_argument("--set-ttl", type=int, default=None, help="Set IP TTL")
    p.add_argument("--tcp-flags", default=None, help="Set TCP flags (e.g., S, SA, PA, FA, R)")

    # Bridging (protocol conversion)
    p.add_argument("--tcp-to-udp", action="store_true", help="Send outgoing payload as UDP when incoming is TCP")
    p.add_argument("--udp-to-tcp", action="store_true", help="Send outgoing payload as TCP when incoming is UDP")

    # QoS simulation
    p.add_argument("--delay-ms", type=int, default=0, help="Add delay (ms) before forwarding")
    p.add_argument("--drop-rate", type=float, default=0.0, help="Probability [0..1] to drop a packet")

    # Logging & capture
    p.add_argument("--log-file", default="packet_changes.csv", help="CSV log path")
    p.add_argument("--pcap-dir", default=None, help="Directory to store before/after PCAPs")
    p.add_argument("--verbose", action="store_true", help="Verbose console logs")

    return p.parse_args()


class CSVLogger:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._init()

    def _init(self):
        new = not os.path.exists(self.path)
        self.f = open(self.path, "a", newline="")
        self.w = csv.writer(self.f)
        if new:
            self.w.writerow([
                "timestamp", "direction", "proto",
                "orig_src", "orig_sport", "orig_dst", "orig_dport",
                "new_src", "new_sport", "new_dst", "new_dport",
                "ttl_set", "tcp_flags_set", "bridged", "dropped", "notes"
            ])
            self.f.flush()

    def write(self, row):
        with self._lock:
            self.w.writerow(row)
            self.f.flush()

    def close(self):
        try:
            self.f.close()
        except Exception:
            pass


class PcapWriter:
    def __init__(self, base_dir: Optional[str]):
        self.base = base_dir
        self._lock = threading.Lock()
        if self.base:
            os.makedirs(self.base, exist_ok=True)

    def write_pair(self, tag: str, before_pkt, after_pkt):
        if not self.base:
            return
        ts = datetime.utcnow().strftime("%Y%m%d-%H%M%S-%f")
        before_path = os.path.join(self.base, f"{ts}_{tag}_before.pcap")
        after_path  = os.path.join(self.base, f"{ts}_{tag}_after.pcap")
        with self._lock:
            wrpcap(before_path, [before_pkt])
            wrpcap(after_path,  [after_pkt])


def summarize(pkt) -> Tuple[str, Optional[int], str, Optional[int], str]:
    proto = "OTHER"
    src = dst = "-"
    sport = dport = None
    if IP in pkt:
        src = pkt[IP].src
        dst = pkt[IP].dst
    elif IPv6 in pkt:
        src = pkt[IPv6].src
        dst = pkt[IPv6].dst

    if TCP in pkt:
        proto = "TCP"
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
    elif UDP in pkt:
        proto = "UDP"
        sport = pkt[UDP].sport
        dport = pkt[UDP].dport
    return proto, sport, src, dport, dst


def set_tcp_flags(tcp_layer, flags_str: str):
    # Example strings: "S", "SA", "PA", "FA", "R"
    tcp_layer.flags = flags_str


def build_bridged(ip_src, ip_dst, payload_bytes: bytes, to_udp=False, to_tcp=False,
                  sport=None, dport=None, ttl=None, tcp_flags=None):
    if to_udp:
        l4 = UDP(sport=sport or 4000, dport=dport or 5000)
        pkt = IP(src=ip_src, dst=ip_dst, ttl=ttl) / l4 / payload_bytes
    elif to_tcp:
        l4 = TCP(sport=sport or 4000, dport=dport or 5000, flags=tcp_flags or "PA", seq=0, ack=0)
        pkt = IP(src=ip_src, dst=ip_dst, ttl=ttl) / l4 / payload_bytes
    else:
        return None
    # scapy will compute checksums automatically when sending
    return pkt


def rewrite_headers(pkt, args, direction_tag, nat_table_in, nat_table_out):
    """
    Returns (modified_pkt, was_modified: bool, was_bridged: bool, notes: str)
    """
    notes = []
    bridged = False
    modified = False

    # Only handle IPv4 TCP/UDP
    if not (IP in pkt and (TCP in pkt or UDP in pkt)):
        return pkt, False, False, "non-ipv4-or-non-tcpudp"

    ip = pkt[IP]
    l4 = pkt[TCP] if TCP in pkt else pkt[UDP]

    # QoS: drop?
    if args.drop_rate > 0 and random.random() < args.drop_rate:
        STATS["dropped"] += 1
        return pkt, False, False, "dropped-qos"

    # QoS: delay?
    if args.delay_ms > 0:
        time.sleep(args.delay_ms / 1000.0)

    # NAT-like src rewrite
    orig_src = ip.src
    orig_dst = ip.dst
    orig_sport = getattr(l4, "sport", None)
    orig_dport = getattr(l4, "dport", None)

    # Direction-aware NAT table (optional illustration)
    if args.nat_src:
        if direction_tag == "IN->OUT":
            # map original src to NAT
            nat_table_in[orig_src] = args.nat_src
            ip.src = args.nat_src
            modified = True
            notes.append(f"nat-src:{orig_src}->{ip.src}")
        else:
            # reverse mapping if exists
            reverse = {v: k for k, v in nat_table_in.items()}
            if ip.dst in reverse:
                ip.dst = reverse[ip.dst]
                modified = True
                notes.append("nat-reverse:dst-restored")

    # Port rewrites
    if args.rewrite_sport is not None:
        l4.sport = args.rewrite_sport
        modified = True
        notes.append(f"sport->{l4.sport}")

    if args.rewrite_dport is not None:
        l4.dport = args.rewrite_dport
        modified = True
        notes.append(f"dport->{l4.dport}")

    # TTL
    if args.set_ttl is not None:
        ip.ttl = args.set_ttl
        modified = True
        notes.append(f"ttl->{ip.ttl}")

    # TCP flags
    if TCP in pkt and args.tcp_flags:
        set_tcp_flags(pkt[TCP], args.tcp_flags)
        modified = True
        notes.append(f"tcpflags->{args.tcp_flags}")

    # Bridging (protocol conversion)
    if TCP in pkt and args.tcp_to_udp and Raw in pkt:
        payload = bytes(pkt[Raw].load)
        bridged_pkt = build_bridged(
            ip_src=ip.src, ip_dst=ip.dst, payload_bytes=payload,
            to_udp=True, sport=getattr(l4, "sport", None), dport=getattr(l4, "dport", None),
            ttl=ip.ttl
        )
        bridged = True
        modified = True
        notes.append("tcp->udp")
        return bridged_pkt, modified, bridged, ";".join(notes)

    if UDP in pkt and args.udp_to_tcp and Raw in pkt:
        payload = bytes(pkt[Raw].load)
        bridged_pkt = build_bridged(
            ip_src=ip.src, ip_dst=ip.dst, payload_bytes=payload,
            to_tcp=True, sport=getattr(l4, "sport", None), dport=getattr(l4, "dport", None),
            ttl=ip.ttl, tcp_flags=args.tcp_flags or "PA"
        )
        bridged = True
        modified = True
        notes.append("udp->tcp")
        return bridged_pkt, modified, bridged, ";".join(notes)

    return pkt, modified, bridged, ";".join(notes) if notes else ""


def forward_packet(pkt, out_iface):
    # If the sniffed packet had an Ethernet header, rebuild one for sendp; else scapy will handle L2
    if Ether in pkt:
        ether = pkt[Ether]
        # We can't reliably know dst MAC here without ARP/NDP resolution; sendp will ARP if needed for IP layer.
        pkt_to_send = pkt[Ether].payload
    else:
        pkt_to_send = pkt

    sendp(Ether(src=get_if_hwaddr(out_iface)) / pkt_to_send, iface=out_iface, verbose=False)
    STATS["sent"] += 1


def worker(direction_tag, in_iface, out_iface, args, csvlog: CSVLogger, pcapw: PcapWriter):
    nat_table_in = {}
    nat_table_out = {}

    def _handle(pkt):
        if STOP.is_set():
            return

        STATS["seen"] += 1

        before = pkt.copy()
        proto, sport, src, dport, dst = summarize(before)

        new_pkt, modified, bridged, notes = rewrite_headers(
            pkt, args, direction_tag, nat_table_in, nat_table_out
        )

        if modified:
            STATS["modified"] += 1
        if bridged:
            STATS["bridged"] += 1

        # Log row (after rewrite)
        nproto, nsport, nsrc, ndport, ndst = summarize(new_pkt)

        # Possibly dropped via QoS earlier
        dropped_flag = 1 if "dropped-qos" in notes else 0
        if dropped_flag == 0:
            try:
                forward_packet(new_pkt, out_iface)
            except Exception as e:
                notes = (notes + f";send-error:{e}") if notes else f"send-error:{e}"

        ts = datetime.utcnow().isoformat()
        csvlog.write([
            ts, direction_tag, proto,
            src, sport, dst, dport,
            nsrc, nsport, ndst, ndport,
            args.set_ttl if args.set_ttl is not None else "",
            args.tcp_flags if args.tcp_flags else "",
            1 if bridged else 0,
            dropped_flag,
            notes
        ])

        if args.verbose:
            print(f"[{ts}] {direction_tag} {proto} "
                  f"{src}:{sport} -> {dst}:{dport}  ||  "
                  f"{nsrc}:{nsport} -> {ndst}:{ndport}  "
                  f"{'(bridged)' if bridged else ''} {('(dropped)' if dropped_flag else '')} {notes}")

        if args.pcap_dir and dropped_flag == 0:
            tag = f"{direction_tag}-{proto}"
            pcapw.write_pair(tag, before, new_pkt)

    # Start sniffing on the given interface/direction
    sniff(iface=in_iface, filter=args.bpf, prn=_handle, stop_filter=lambda _: STOP.is_set())


def banner(args):
    print("\n=== Protocol Changer ===")
    print(f"Ingress iface : {args.in_iface}")
    print(f"Egress  iface : {args.out_iface}")
    print(f"BPF filter    : {args.bpf}")
    print(f"NAT src       : {args.nat_src}")
    print(f"Rewrite sport : {args.rewrite_sport}")
    print(f"Rewrite dport : {args.rewrite_dport}")
    print(f"Set TTL       : {args.set_ttl}")
    print(f"TCP flags     : {args.tcp_flags}")
    print(f"TCP->UDP      : {args.tcp_to_udp}")
    print(f"UDP->TCP      : {args.udp_to_tcp}")
    print(f"Delay (ms)    : {args.delay_ms}")
    print(f"Drop rate     : {args.drop_rate}")
    print(f"CSV log       : {args.log_file}")
    print(f"PCAP dir      : {args.pcap_dir}\n")


def main():
    args = parse_args()
    banner(args)

    csvlog = CSVLogger(args.log_file)
    pcapw = PcapWriter(args.pcap_dir)

    def sigint_handler(signum, frame):
        STOP.set()
        print("\n[!] Stopping sniffers…")
    signal.signal(signal.SIGINT, sigint_handler)
    signal.signal(signal.SIGTERM, sigint_handler)

    # Two directions: IN->OUT and OUT->IN
    t1 = threading.Thread(
        target=worker,
        args=("IN->OUT", args.in_iface, args.out_iface, args, csvlog, pcapw),
        daemon=True
    )
    t2 = threading.Thread(
        target=worker,
        args=("OUT->IN", args.out_iface, args.in_iface, args, csvlog, pcapw),
        daemon=True
    )
    t1.start()
    t2.start()

    # Wait until Ctrl+C
    try:
        while t1.is_alive() and t2.is_alive():
            time.sleep(0.5)
    finally:
        STOP.set()
        t1.join(timeout=2)
        t2.join(timeout=2)
        csvlog.close()
        print("\n=== Summary ===")
        for k, v in STATS.items():
            print(f"{k:>9}: {v}")


if __name__ == "__main__":
    # Improve Scapy performance a bit
    conf.sniff_promisc = True
    conf.verb = 0
    main()
