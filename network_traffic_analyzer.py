#!/usr/bin/env python3
"""
Network Traffic Analyzer
Capture and summarize traffic on networks you own or are explicitly authorized to monitor.
"""
import argparse
import csv
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

try:
    from scapy.all import sniff, rdpcap, IP, IPv6, TCP, UDP, ICMP, DNS, ARP
except ImportError:
    print("Scapy is missing. Install it with: sudo apt update && sudo apt install -y python3-scapy")
    sys.exit(1)

COMMON_PORTS = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP-server", 68: "DHCP-client", 80: "HTTP",
    110: "POP3", 123: "NTP", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3389: "RDP", 8080: "HTTP-alt"
}

def packet_row(pkt):
    ts = datetime.fromtimestamp(float(pkt.time), timezone.utc).isoformat(timespec="seconds")
    src = dst = "non-IP"
    sport = dport = ""
    proto = "OTHER"
    flags = ""
    info = ""

    if ARP in pkt:
        proto = "ARP"
        src = pkt[ARP].psrc or pkt[ARP].hwsrc
        dst = pkt[ARP].pdst or pkt[ARP].hwdst
        info = f"op={pkt[ARP].op}"
    elif IP in pkt:
        src, dst = pkt[IP].src, pkt[IP].dst
        if TCP in pkt:
            proto = "TCP"
            sport, dport = int(pkt[TCP].sport), int(pkt[TCP].dport)
            flags = str(pkt[TCP].flags)
        elif UDP in pkt:
            proto = "UDP"
            sport, dport = int(pkt[UDP].sport), int(pkt[UDP].dport)
        elif ICMP in pkt:
            proto = "ICMP"
            info = f"type={pkt[ICMP].type} code={pkt[ICMP].code}"
    elif IPv6 in pkt:
        src, dst = pkt[IPv6].src, pkt[IPv6].dst
        if TCP in pkt:
            proto = "TCP"; sport, dport = int(pkt[TCP].sport), int(pkt[TCP].dport); flags = str(pkt[TCP].flags)
        elif UDP in pkt:
            proto = "UDP"; sport, dport = int(pkt[UDP].sport), int(pkt[UDP].dport)
    if DNS in pkt:
        info = (info + " DNS").strip()
    return {"timestamp_utc": ts, "protocol": proto, "source": src, "destination": dst,
            "source_port": sport, "destination_port": dport, "tcp_flags": flags,
            "packet_bytes": len(pkt), "info": info}

def analyze(rows):
    protocols = Counter(r["protocol"] for r in rows)
    destinations = Counter(r["destination"] for r in rows)
    ports = Counter(str(r["destination_port"]) for r in rows if r["destination_port"] != "")
    syn_sources = Counter()
    for r in rows:
        if r["protocol"] == "TCP" and "S" in r["tcp_flags"] and "A" not in r["tcp_flags"]:
            syn_sources[r["source"]] += 1

    print("\n=== NETWORK TRAFFIC SUMMARY ===")
    print(f"Packets analyzed: {len(rows)}")
    print("Protocols:")
    for proto, count in protocols.most_common():
        print(f"  {proto:8} {count}")
    print("\nTop destination IPs:")
    for host, count in destinations.most_common(10):
        print(f"  {host:40} {count}")
    print("\nTop destination ports:")
    for port, count in ports.most_common(10):
        label = COMMON_PORTS.get(int(port), "unclassified") if port.isdigit() else ""
        print(f"  {port:6} {label:16} {count}")

    print("\n=== REVIEW FLAGS (NOT PROOF OF AN ATTACK) ===")
    flagged = False
    for source, count in syn_sources.items():
        if count >= 20:
            print(f"[REVIEW] {source} sent {count} TCP SYN packets without ACK in this capture.")
            flagged = True
    for port, count in ports.items():
        if port.isdigit() and int(port) not in COMMON_PORTS and count >= 5:
            print(f"[REVIEW] Destination port {port} appeared {count} times; verify whether it is expected.")
            flagged = True
    if not flagged:
        print("No configured review threshold was reached. This does not prove the network is safe.")

def main():
    parser = argparse.ArgumentParser(description="Capture or analyze authorized network traffic.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--interface", help="Interface for a short live capture, e.g. eth0 or wlan0")
    group.add_argument("--pcap", help="Read an existing .pcap/.pcapng file")
    parser.add_argument("--count", type=int, default=100, help="Maximum packets for live capture (default: 100)")
    parser.add_argument("--timeout", type=int, default=30, help="Live capture timeout in seconds (default: 30)")
    parser.add_argument("--output", default="traffic_report.csv", help="CSV output path")
    args = parser.parse_args()

    if args.count < 1 or args.timeout < 1:
        parser.error("--count and --timeout must be positive")
    print("NOTICE: Use only on networks and devices you own or are explicitly authorized to monitor.")
    if args.pcap:
        print(f"Reading offline capture: {args.pcap}")
        packets = rdpcap(args.pcap)
    else:
        print(f"Capturing up to {args.count} packets on {args.interface} (timeout {args.timeout}s)...")
        packets = sniff(iface=args.interface, count=args.count, timeout=args.timeout, store=True)

    rows = [packet_row(pkt) for pkt in packets]
    if not rows:
        print("No packets captured/read. Check the interface, permissions, and network activity.")
        sys.exit(2)
    analyze(rows)
    with open(args.output, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print(f"\nSaved {len(rows)} packet records to: {args.output}")

if __name__ == "__main__":
    main()
