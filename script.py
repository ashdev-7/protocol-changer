#!/usr/bin/env python3
"""
Packet Sniffer
- Streams capture to disk (Low RAM usage)
- Real-time L7 Analysis (HTTP/DNS)
- Thread-safe logging
"""

import argparse
import csv
import signal
import sys
import threading
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR, Raw, conf
from scapy.utils import PcapWriter

# Control flag for graceful shutdown
STOP_EVENT = threading.Event()

def parse_args():
    parser = argparse.ArgumentParser(description="Production Grade Packet Sniffer")
    parser.add_argument("--iface", required=True, help="Interface (e.g., eth0, wlan0)")
    parser.add_argument("--filter", default="", help="BPF Filter (e.g., 'tcp port 80')")
    parser.add_argument("--pcap", help="Output PCAP file (e.g., capture.pcap)")
    parser.add_argument("--csv", help="Output CSV file (e.g., log.csv)")
    parser.add_argument("--verbose", action="store_true", help="Print live packets")
    return parser.parse_args()

class CaptureEngine:
    def __init__(self, pcap_path, csv_path, verbose):
        self.verbose = verbose
        self.lock = threading.Lock()
        
        # Performance Optimization: Use PcapWriter to keep file handle open
        self.pcap_writer = None
        if pcap_path:
            # append=True, sync=True ensures data is flushed to disk immediately
            self.pcap_writer = PcapWriter(pcap_path, append=True, sync=True)

        # Init CSV
        self.csv_file = None
        self.csv_writer = None
        if csv_path:
            self.csv_file = open(csv_path, 'w', newline='', buffering=1) # Line buffered
            self.csv_writer = csv.writer(self.csv_file)
            self.csv_writer.writerow(["Timestamp", "Proto", "Src", "Dst", "Info"])

    def close(self):
        """Clean up file handles safely."""
        if self.pcap_writer:
            self.pcap_writer.close()
        if self.csv_file:
            self.csv_file.close()

    def extract_metadata(self, pkt):
        """Parse packet for high-value info (HTTP/DNS)."""
        res = {
            "ts": datetime.now().isoformat(),
            "proto": "OTHER",
            "src": "-", "dst": "-",
            "info": f"Len={len(pkt)}"
        }

        if IP in pkt:
            res["src"], res["dst"] = pkt[IP].src, pkt[IP].dst
            res["proto"] = "IP"

        if TCP in pkt:
            res["proto"] = "TCP"
            if Raw in pkt:
                payload = bytes(pkt[Raw].load)
                # Quick HTTP check
                if payload.startswith((b'GET ', b'POST ', b'HTTP/')):
                    try:
                        line = payload.split(b'\r\n')[0].decode('utf-8', 'ignore')
                        res["info"] = f"HTTP: {line[:60]}"
                    except: pass
        
        elif UDP in pkt:
            res["proto"] = "UDP"
            if DNS in pkt and DNSQR in pkt:
                try:
                    qname = pkt[DNSQR].qname.decode('utf-8', 'ignore').rstrip('.')
                    res["info"] = f"DNS Query: {qname}"
                except: pass

        return res

    def process_packet(self, pkt):
        if STOP_EVENT.is_set():
            return

        meta = self.extract_metadata(pkt)

        with self.lock:
            # 1. Write to PCAP (Binary)
            if self.pcap_writer:
                self.pcap_writer.write(pkt)

            # 2. Write to CSV (Text)
            if self.csv_writer:
                self.csv_writer.writerow([
                    meta['ts'], meta['proto'], meta['src'], meta['dst'], meta['info']
                ])

        if self.verbose:
            print(f"[{meta['proto']}] {meta['src']} -> {meta['dst']} | {meta['info']}")

def main():
    args = parse_args()
    
    # Initialize Engine
    engine = CaptureEngine(args.pcap, args.csv, args.verbose)
    
    print(f"[*] Sniffing on {args.iface}...")
    if args.pcap: print(f"[*] Streaming PCAP to: {args.pcap}")
    if args.csv:  print(f"[*] Live Logging to: {args.csv}")
    print("[!] Press Ctrl+C to stop.")

    def signal_handler(sig, frame):
        print("\n[!] Stopping capture safely...")
        STOP_EVENT.set()
        # Allow Scapy a moment to finish current packet
        engine.close()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)

    try:
        # store=False is CRITICAL. It prevents RAM saturation.
        sniff(
            iface=args.iface, 
            filter=args.filter, 
            prn=engine.process_packet, 
            store=False
        )
    except PermissionError:
        print("[X] Error: Run with sudo/root!")
    except Exception as e:
        print(f"[X] Error: {e}")
    finally:
        engine.close()

if __name__ == "__main__":
    conf.verb = 0 # Quiet Scapy warnings
    main()
