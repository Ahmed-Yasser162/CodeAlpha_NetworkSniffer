#!/usr/bin/env python3
"""
Basic Network Sniffer
----------------------
A Python-based packet sniffer built with Scapy for the CodeAlpha
Cybersecurity Internship (Task 1).

What it does:
  - Captures live network traffic packet-by-packet
  - Parses and displays: source/destination IP, protocol, ports, and a
    short payload preview
  - Optionally filters by protocol (TCP / UDP / ICMP) or by interface
  - Optionally saves captured traffic to a .pcap file for later analysis
    (e.g. in Wireshark)

IMPORTANT:
  - Capturing raw packets requires elevated privileges.
    Run with: sudo python3 network_sniffer.py   (Linux/macOS)
    Run an elevated (Administrator) terminal on Windows.
  - Only run this on networks/devices you own or have explicit
    permission to monitor. Sniffing traffic you don't own may be illegal.
"""

import argparse
from datetime import datetime

from scapy.all import sniff, wrpcap, IP, TCP, UDP, ICMP, Raw


# ---------------------------------------------------------------------------
# Globals used to keep simple running statistics while the sniffer is active
# ---------------------------------------------------------------------------
captured_packets = []
stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0, "TOTAL": 0}


def get_protocol_name(packet) -> str:
    """Return a human-readable protocol name for an IP packet."""
    if packet.haslayer(TCP):
        return "TCP"
    if packet.haslayer(UDP):
        return "UDP"
    if packet.haslayer(ICMP):
        return "ICMP"
    return "OTHER"


def get_payload_preview(packet, max_len: int = 60) -> str:
    """Return a short, printable preview of the raw payload, if any."""
    if not packet.haslayer(Raw):
        return "-"
    try:
        raw_bytes = bytes(packet[Raw].load)
        # Keep only printable characters so the terminal output stays clean
        printable = "".join(
            chr(b) if 32 <= b <= 126 else "." for b in raw_bytes
        )
        preview = printable[:max_len]
        suffix = "..." if len(printable) > max_len else ""
        return preview + suffix
    except Exception:
        return "<unreadable payload>"


def process_packet(packet):
    """Callback fired by scapy for every packet captured."""
    if not packet.haslayer(IP):
        return  # skip non-IP traffic (e.g. ARP) to keep output focused

    ip_layer = packet[IP]
    proto = get_protocol_name(packet)
    stats[proto] += 1
    stats["TOTAL"] += 1

    src = ip_layer.src
    dst = ip_layer.dst
    length = len(packet)
    timestamp = datetime.now().strftime("%H:%M:%S")

    # Source/destination ports for TCP/UDP
    sport = dport = None
    if packet.haslayer(TCP):
        sport, dport = packet[TCP].sport, packet[TCP].dport
    elif packet.haslayer(UDP):
        sport, dport = packet[UDP].sport, packet[UDP].dport

    port_info = f"{sport} -> {dport}" if sport and dport else "-"
    payload_preview = get_payload_preview(packet)

    print(
        f"[{timestamp}] {proto:<5} | {src:>15} : {port_info:<12} -> "
        f"{dst:<15} | len={length:<5} | payload: {payload_preview}"
    )

    captured_packets.append(packet)


def print_summary():
    """Print a short summary once sniffing stops (Ctrl+C or packet limit)."""
    print("\n" + "=" * 60)
    print("CAPTURE SUMMARY")
    print("=" * 60)
    print(f"Total packets captured : {stats['TOTAL']}")
    print(f"  TCP    : {stats['TCP']}")
    print(f"  UDP    : {stats['UDP']}")
    print(f"  ICMP   : {stats['ICMP']}")
    print(f"  OTHER  : {stats['OTHER']}")
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(description="Basic Python Network Sniffer")
    parser.add_argument(
        "-i", "--interface", default=None,
        help="Network interface to sniff on (e.g. eth0, wlan0). "
             "Defaults to scapy's auto-detected interface."
    )
    parser.add_argument(
        "-c", "--count", type=int, default=0,
        help="Number of packets to capture before stopping. "
             "0 (default) means capture until Ctrl+C is pressed."
    )
    parser.add_argument(
        "-f", "--filter", default=None,
        help="BPF filter string, e.g. 'tcp', 'udp', 'icmp', 'port 80'."
    )
    parser.add_argument(
        "-o", "--output", default=None,
        help="If set, save captured packets to this .pcap file "
             "(viewable later in Wireshark)."
    )
    args = parser.parse_args()

    print("Starting Basic Network Sniffer")
    print(f"Interface : {args.interface or 'auto'}")
    print(f"Filter    : {args.filter or 'none (all IP traffic)'}")
    print(f"Count     : {'unlimited (Ctrl+C to stop)' if args.count == 0 else args.count}")
    print("-" * 60)

    try:
        sniff(
            iface=args.interface,
            filter=args.filter,
            prn=process_packet,
            count=args.count,
            store=False,
        )
    except KeyboardInterrupt:
        pass
    except PermissionError:
        print("\n[ERROR] Permission denied. Try running with sudo/admin rights.")
        return
    finally:
        print_summary()
        if args.output and captured_packets:
            wrpcap(args.output, captured_packets)
            print(f"Saved {len(captured_packets)} packets to {args.output}")


if __name__ == "__main__":
    main()
