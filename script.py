#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import csv
import json
import os
import signal
import sys
import threading
import time
from collections import defaultdict, Counter
from datetime import datetime
from typing import Optional, Dict, Any

from scapy.all import (
    sniff, wrpcap, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, DNSQR, DNSRR,
    Raw, Ether, conf, get_if_list
)


class CaptureStats:
    """Thread-safe statistics tracker"""
    def __init__(self):
        self.lock = threading.Lock()
        self.total = 0
        self.protocols = Counter()
        self.src_ips = Counter()
        self.dst_ips = Counter()
        self.src_ports = Counter()
        self.dst_ports = Counter()
        self.bytes_total = 0
        self.start_time = None
        self.end_time = None
    
    def update(self, proto: str, src_ip: str, dst_ip: str, 
               src_port: Optional[int], dst_port: Optional[int], size: int):
        with self.lock:
            self.total += 1
            self.protocols[proto] += 1
            self.bytes_total += size
            if src_ip != "-":
                self.src_ips[src_ip] += 1
            if dst_ip != "-":
                self.dst_ips[dst_ip] += 1
            if src_port:
                self.src_ports[src_port] += 1
            if dst_port:
                self.dst_ports[dst_port] += 1
    
    def get_summary(self) -> Dict[str, Any]:
        with self.lock:
            duration = 0
            if self.start_time and self.end_time:
                duration = (self.end_time - self.start_time).total_seconds()
            elif self.start_time:
                duration = (datetime.now() - self.start_time).total_seconds()
            
            pps = self.total / duration if duration > 0 else 0
            bps = (self.bytes_total * 8) / duration if duration > 0 else 0
            
            return {
                "total_packets": self.total,
                "total_bytes": self.bytes_total,
                "duration_seconds": duration,
                "packets_per_second": pps,
                "bits_per_second": bps,
                "protocols": dict(self.protocols),
                "top_src_ips": self.src_ips.most_common(10),
                "top_dst_ips": self.dst_ips.most_common(10),
                "top_src_ports": self.src_ports.most_common(10),
                "top_dst_ports": self.dst_ports.most_common(10),
            }


STATS = CaptureStats()
PACKETS_BUFFER = []
STOP_EVENT = threading.Event()


# Arg parsing
def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Advanced Packet Sniffer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -i eth0
  %(prog)s -i eth0 -f tcp -p 80,443 --csv http.csv
  %(prog)s -i eth0 --bpf "udp port 53" --dns-decode
  %(prog)s -i eth0 -c 10000 --quiet --json stats.json
  %(prog)s -i eth0 --src 192.168.1.0/24 --verbose --hex
        """
    )
    
    # Required
    parser.add_argument("-i", "--iface", required=True,
                        help="Network interface to capture on")
    
    # Capture control
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="Number of packets to capture (0=unlimited)")
    parser.add_argument("-t", "--timeout", type=int, default=0,
                        help="Capture timeout in seconds (0=unlimited)")
    parser.add_argument("--promisc", action="store_true",
                        help="Enable promiscuous mode")
    
    # Filtering
    parser.add_argument("-f", "--filter", 
                        choices=["tcp", "udp", "icmp", "arp", "dns", "http", "https"],
                        help="Protocol filter")
    parser.add_argument("-p", "--port", 
                        help="Port filter (single or comma-separated)")
    parser.add_argument("--src", help="Source IP/subnet filter")
    parser.add_argument("--dst", help="Destination IP/subnet filter")
    parser.add_argument("--bpf", help="Custom BPF filter (overrides others)")
    
    # Output formats
    parser.add_argument("--csv", metavar="FILE", help="Save to CSV file")
    parser.add_argument("--pcap", metavar="FILE", help="Save to PCAP file")
    parser.add_argument("--json", metavar="FILE", help="Save statistics to JSON")
    
    # Display options
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Verbose output with full packet details")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="Minimal output (stats only)")
    parser.add_argument("--hex", action="store_true",
                        help="Show hex dump of packet payload")
    parser.add_argument("--payload", action="store_true",
                        help="Show ASCII payload preview")
    parser.add_argument("--dns-decode", action="store_true",
                        help="Decode DNS queries/responses")
    parser.add_argument("--http-decode", action="store_true",
                        help="Extract HTTP request/response info")
    
    # Statistics
    parser.add_argument("--stats-interval", type=int, default=0,
                        help="Print stats every N seconds (0=disabled)")
    parser.add_argument("--top", type=int, default=10,
                        help="Number of top talkers to show in stats")
    
    return parser.parse_args()


# BPF Filter
def build_bpf_filter(args) -> str:
    """Construct BPF filter from arguments"""
    if args.bpf:
        return args.bpf
    
    filters = []
    
    # Protocol filter
    if args.filter:
        if args.filter == "dns":
            filters.append("udp port 53")
        elif args.filter == "http":
            filters.append("tcp port 80")
        elif args.filter == "https":
            filters.append("tcp port 443")
        else:
            filters.append(args.filter)
    
    # Port filter
    if args.port:
        ports = args.port.split(',')
        if len(ports) == 1:
            filters.append(f"port {ports[0]}")
        else:
            port_filter = " or ".join(f"port {p}" for p in ports)
            filters.append(f"({port_filter})")
    
    # IP filters
    if args.src:
        filters.append(f"src net {args.src}")
    if args.dst:
        filters.append(f"dst net {args.dst}")
    
    return " and ".join(filters) if filters else ""


# Packet Analysis
def decode_tcp_flags(flags) -> str:
    """Decode TCP flags to human-readable format"""
    flag_map = {
        0x01: "FIN",
        0x02: "SYN",
        0x04: "RST",
        0x08: "PSH",
        0x10: "ACK",
        0x20: "URG",
        0x40: "ECE",
        0x80: "CWR",
    }
    
    active = []
    for bit, name in flag_map.items():
        if flags & bit:
            active.append(name)
    
    return ",".join(active) if active else "NONE"


def get_protocol_info(pkt) -> Dict[str, Any]:
    """Extract comprehensive protocol information"""
    info = {
        "timestamp": datetime.now(),
        "protocol": "UNKNOWN",
        "src_ip": "-",
        "dst_ip": "-",
        "src_port": None,
        "dst_port": None,
        "length": len(pkt),
        "flags": "-",
        "details": "",
        "payload_preview": "",
    }
    
    # Layer 3: IP
    if IP in pkt:
        info["src_ip"] = pkt[IP].src
        info["dst_ip"] = pkt[IP].dst
        info["ttl"] = pkt[IP].ttl
        info["ip_id"] = pkt[IP].id
    elif IPv6 in pkt:
        info["src_ip"] = pkt[IPv6].src
        info["dst_ip"] = pkt[IPv6].dst
        info["protocol"] = "IPv6"
    
    # Layer 4: Transport
    if TCP in pkt:
        info["protocol"] = "TCP"
        info["src_port"] = pkt[TCP].sport
        info["dst_port"] = pkt[TCP].dport
        info["flags"] = decode_tcp_flags(pkt[TCP].flags)
        info["seq"] = pkt[TCP].seq
        info["ack"] = pkt[TCP].ack
        info["window"] = pkt[TCP].window
        
        # Identify common protocols by port
        if info["dst_port"] == 80 or info["src_port"] == 80:
            info["protocol"] = "HTTP"
        elif info["dst_port"] == 443 or info["src_port"] == 443:
            info["protocol"] = "HTTPS"
        elif info["dst_port"] == 22 or info["src_port"] == 22:
            info["protocol"] = "SSH"
        elif info["dst_port"] == 21 or info["src_port"] == 21:
            info["protocol"] = "FTP"
        elif info["dst_port"] == 25 or info["src_port"] == 25:
            info["protocol"] = "SMTP"
    
    elif UDP in pkt:
        info["protocol"] = "UDP"
        info["src_port"] = pkt[UDP].sport
        info["dst_port"] = pkt[UDP].dport
        info["length"] = pkt[UDP].len
        
        if info["dst_port"] == 53 or info["src_port"] == 53:
            info["protocol"] = "DNS"
    
    elif ICMP in pkt:
        info["protocol"] = "ICMP"
        info["type"] = pkt[ICMP].type
        info["code"] = pkt[ICMP].code
        info["details"] = f"Type={pkt[ICMP].type} Code={pkt[ICMP].code}"
    
    # Layer 2: ARP
    if ARP in pkt:
        info["protocol"] = "ARP"
        op = "Request" if pkt[ARP].op == 1 else "Reply"
        info["details"] = f"{op}: {pkt[ARP].psrc} -> {pkt[ARP].pdst}"
    
    # Application layer: DNS
    if DNS in pkt:
        info["protocol"] = "DNS"
        if DNSQR in pkt:
            try:
                qname = pkt[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
                qtype = pkt[DNSQR].qtype
                type_map = {1: "A", 28: "AAAA", 15: "MX", 5: "CNAME", 2: "NS", 16: "TXT"}
                qtype_str = type_map.get(qtype, str(qtype))
                info["details"] = f"Query: {qname} ({qtype_str})"
            except:
                info["details"] = "DNS Query (parse error)"
        
        elif DNSRR in pkt:
            try:
                rrname = pkt[DNSRR].rrname.decode('utf-8', errors='ignore').rstrip('.')
                rdata = pkt[DNSRR].rdata
                info["details"] = f"Response: {rrname} -> {rdata}"
            except:
                info["details"] = "DNS Response (parse error)"
    
    # Payload extraction
    if Raw in pkt:
        payload = bytes(pkt[Raw].load)
        
        # HTTP detection
        try:
            text = payload[:200].decode('utf-8', errors='ignore')
            if text.startswith(('GET ', 'POST ', 'PUT ', 'DELETE ', 'HEAD ', 'OPTIONS ')):
                lines = text.split('\r\n')
                info["details"] = f"HTTP Request: {lines[0]}"
                info["protocol"] = "HTTP"
            elif text.startswith('HTTP/'):
                lines = text.split('\r\n')
                info["details"] = f"HTTP Response: {lines[0]}"
                info["protocol"] = "HTTP"
        except:
            pass
        
        # ASCII preview
        preview = ''.join(chr(b) if 32 <= b < 127 else '.' for b in payload[:50])
        info["payload_preview"] = preview if preview.strip() else f"[{len(payload)} bytes]"
    
    return info


def format_hex_dump(pkt, max_bytes=256) -> str:
    """Generate hex dump of packet"""
    raw = bytes(pkt)[:max_bytes]
    lines = []
    for i in range(0, len(raw), 16):
        chunk = raw[i:i+16]
        hex_part = ' '.join(f'{b:02x}' for b in chunk)
        hex_part = hex_part.ljust(48)
        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f"  {i:04x}  {hex_part}  {ascii_part}")
    
    if len(raw) < len(bytes(pkt)):
        lines.append(f"  ... ({len(bytes(pkt)) - len(raw)} more bytes)")
    
    return '\n'.join(lines)


# loggers
class CSVLogger:
    """Thread-safe CSV output"""
    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()
        self.file = open(path, 'w', newline='', encoding='utf-8')
        self.writer = csv.writer(self.file)
        self.writer.writerow([
            "timestamp", "protocol", "src_ip", "src_port", "dst_ip", "dst_port",
            "length", "flags", "ttl", "details", "payload_preview"
        ])
        self.file.flush()
    
    def write(self, info: Dict[str, Any]):
        with self.lock:
            self.writer.writerow([
                info["timestamp"].isoformat(),
                info["protocol"],
                info["src_ip"],
                info.get("src_port", ""),
                info["dst_ip"],
                info.get("dst_port", ""),
                info["length"],
                info["flags"],
                info.get("ttl", ""),
                info["details"],
                info["payload_preview"]
            ])
            self.file.flush()
    
    def close(self):
        try:
            self.file.close()
        except:
            pass


def print_packet_compact(info: Dict[str, Any]):
    """Compact one-line output"""
    ts = info["timestamp"].strftime("%H:%M:%S.%f")[:-3]
    proto = info["protocol"].ljust(6)
    src = f"{info['src_ip']}:{info['src_port'] or '-'}".ljust(22)
    dst = f"{info['dst_ip']}:{info['dst_port'] or '-'}".ljust(22)
    size = f"{info['length']:>5}B"
    details = info['details'][:30] if info['details'] else ""
    
    print(f"[{ts}] {proto} {src} -> {dst} [{size}] {details}")


def print_packet_verbose(info: Dict[str, Any], show_hex: bool = False, 
                        show_payload: bool = False, pkt=None):
    """Detailed multi-line output"""
    print("\n" + "="*70)
    print(f"Timestamp: {info['timestamp'].isoformat()}")
    print(f"Protocol:  {info['protocol']}")
    print(f"Source:    {info['src_ip']}:{info['src_port'] or '-'}")
    print(f"Dest:      {info['dst_ip']}:{info['dst_port'] or '-'}")
    print(f"Length:    {info['length']} bytes")
    
    if info['flags'] != "-":
        print(f"Flags:     {info['flags']}")
    
    if 'ttl' in info:
        print(f"TTL:       {info['ttl']}")
    
    if 'seq' in info:
        print(f"TCP Seq:   {info['seq']}, Ack: {info['ack']}, Win: {info['window']}")
    
    if info['details']:
        print(f"Details:   {info['details']}")
    
    if show_payload and info['payload_preview']:
        print(f"Payload:   {info['payload_preview']}")
    
    if show_hex and pkt:
        print("\nHex Dump:")
        print(format_hex_dump(pkt))
    
    print("="*70)


# reports
def print_stats_summary(stats: CaptureStats, top_n: int = 10):
    """Print comprehensive statistics summary"""
    summary = stats.get_summary()
    
    print("\n" + "="*70)
    print("CAPTURE STATISTICS SUMMARY")
    print("="*70)
    
    # Overall stats
    print(f"\nTotal Packets:     {summary['total_packets']:,}")
    print(f"Total Bytes:       {summary['total_bytes']:,} ({summary['total_bytes']/1024/1024:.2f} MB)")
    print(f"Duration:          {summary['duration_seconds']:.2f} seconds")
    print(f"Packets/sec:       {summary['packets_per_second']:.2f}")
    print(f"Throughput:        {summary['bits_per_second']/1024/1024:.2f} Mbps")
    
    # Protocol breakdown
    print("\n--- Protocol Distribution ---")
    for proto, count in sorted(summary['protocols'].items(), key=lambda x: x[1], reverse=True):
        pct = (count / summary['total_packets'] * 100) if summary['total_packets'] > 0 else 0
        print(f"  {proto:<10} {count:>8,} ({pct:>5.1f}%)")
    
    # Top talkers
    if summary['top_src_ips']:
        print(f"\n--- Top {top_n} Source IPs ---")
        for ip, count in summary['top_src_ips'][:top_n]:
            print(f"  {ip:<20} {count:>8,} packets")
    
    if summary['top_dst_ips']:
        print(f"\n--- Top {top_n} Destination IPs ---")
        for ip, count in summary['top_dst_ips'][:top_n]:
            print(f"  {ip:<20} {count:>8,} packets")
    
    if summary['top_dst_ports']:
        print(f"\n--- Top {top_n} Destination Ports ---")
        for port, count in summary['top_dst_ports'][:top_n]:
            print(f"  {port:<20} {count:>8,} packets")
    
    print("="*70 + "\n")


def stats_reporter_thread(interval: int):
    """Background thread for periodic stats updates"""
    while not STOP_EVENT.is_set():
        time.sleep(interval)
        if not STOP_EVENT.is_set():
            print(f"\n[Stats Update] Packets: {STATS.total:,}, Protocols: {dict(STATS.protocols)}")


# handler function
def packet_handler(pkt, args, csv_logger: Optional[CSVLogger] = None):
    """Main packet processing callback"""
    if STOP_EVENT.is_set():
        return
    
    # Extract packet info
    info = get_protocol_info(pkt)
    
    # Update statistics
    STATS.update(
        proto=info["protocol"],
        src_ip=info["src_ip"],
        dst_ip=info["dst_ip"],
        src_port=info.get("src_port"),
        dst_port=info.get("dst_port"),
        size=info["length"]
    )
    
    # Store packet for PCAP export (if enabled)
    if args.pcap:
        PACKETS_BUFFER.append(pkt)
    
    # Console output
    if not args.quiet:
        if args.verbose:
            print_packet_verbose(
                info, 
                show_hex=args.hex,
                show_payload=args.payload,
                pkt=pkt
            )
        else:
            print_packet_compact(info)
    
    # CSV output
    if csv_logger:
        csv_logger.write(info)


# main logic
def validate_interface(iface: str):
    """Check if interface exists"""
    available = get_if_list()
    if iface not in available:
        print(f"[!] Error: Interface '{iface}' not found")
        print(f"[!] Available interfaces: {', '.join(available)}")
        sys.exit(1)


def print_banner(args, bpf_filter: str):
    """Display startup banner"""
    print("\n" + "="*70)
    print("ADVANCED PACKET SNIFFER")
    print("="*70)
    print(f"Interface:       {args.iface}")
    print(f"BPF Filter:      {bpf_filter if bpf_filter else 'None (capture all)'}")
    print(f"Promiscuous:     {'Yes' if args.promisc else 'No'}")
    print(f"Count Limit:     {args.count if args.count > 0 else 'Unlimited'}")
    print(f"Timeout:         {args.timeout}s" if args.timeout > 0 else "Timeout:         None")
    print(f"CSV Output:      {args.csv if args.csv else 'Disabled'}")
    print(f"PCAP Output:     {args.pcap if args.pcap else 'Disabled'}")
    print(f"JSON Stats:      {args.json if args.json else 'Disabled'}")
    print(f"Verbosity:       {'Verbose' if args.verbose else 'Quiet' if args.quiet else 'Normal'}")
    print("="*70)
    print("Press Ctrl+C to stop capture\n")


def main():
    args = parse_arguments()
    
    # Validate interface
    validate_interface(args.iface)
    
    # Build BPF filter
    bpf_filter = build_bpf_filter(args)
    
    # Print banner
    if not args.quiet:
        print_banner(args, bpf_filter)
    
    # Setup CSV logger
    csv_logger = CSVLogger(args.csv) if args.csv else None
    
    # Setup signal handlers
    def signal_handler(signum, frame):
        STOP_EVENT.set()
        if not args.quiet:
            print("\n[!] Stopping capture...")
    
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    # Start statistics reporter thread
    stats_thread = None
    if args.stats_interval > 0:
        stats_thread = threading.Thread(
            target=stats_reporter_thread,
            args=(args.stats_interval,),
            daemon=True
        )
        stats_thread.start()
    
    # Start capture
    STATS.start_time = datetime.now()
    
    try:
        if not args.quiet:
            print("[*] Starting packet capture...\n")
        
        sniff(
            iface=args.iface,
            filter=bpf_filter if bpf_filter else None,
            prn=lambda pkt: packet_handler(pkt, args, csv_logger),
            count=args.count if args.count > 0 else 0,
            timeout=args.timeout if args.timeout > 0 else None,
            store=False,  # Memory efficient
            promisc=args.promisc
        )
    
    except PermissionError:
        print("\n[!] Error: Insufficient permissions. Run with sudo.")
        sys.exit(1)
    
    except KeyboardInterrupt:
        pass
    
    except Exception as e:
        print(f"\n[!] Error during capture: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
    
    finally:
        STOP_EVENT.set()
        STATS.end_time = datetime.now()
        
        # Close CSV
        if csv_logger:
            csv_logger.close()
            print(f"\n[+] CSV saved: {args.csv}")
        
        # Save PCAP
        if args.pcap and PACKETS_BUFFER:
            wrpcap(args.pcap, PACKETS_BUFFER)
            print(f"[+] PCAP saved: {args.pcap} ({len(PACKETS_BUFFER):,} packets)")
        
        # Save JSON stats
        if args.json:
            with open(args.json, 'w') as f:
                json.dump(STATS.get_summary(), f, indent=2, default=str)
            print(f"[+] JSON stats saved: {args.json}")
        
        # Print final statistics
        if not args.quiet:
            print_stats_summary(STATS, top_n=args.top)


if __name__ == "__main__":
    # Configure Scapy
    conf.verb = 0  # Suppress warnings
    conf.use_pcap = True  # Use libpcap for better performance
    
    main()
