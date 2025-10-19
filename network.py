#!/usr/bin/env python3
"""
simple_sniffer.py

A simple packet sniffer and analyzer using Scapy.

Features:
 - Capture live packets from an interface (or all interfaces)
 - Display timestamp, src/dst IP, protocol, ports (if available), and payload preview
 - Optional BPF filter (tcp, udp, icmp, host 1.2.3.4, port 80, etc.)
 - Save captured packets to a pcap file on exit
 - Ethical/permission warning printed on start

Dependencies:
 - scapy (pip install scapy)
 - On Windows: install Npcap (with winpcap compatibility) and run as Admin
"""

import argparse
import sys
import time
import signal
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, Raw, wrpcap, Ether

# Global store for sniffed packets so we can save them at the end
captured_packets = []

def printable_payload_bytes(payload_bytes, length=64):
    """Return a printable preview for payload bytes (hex + ASCII where printable)."""
    if not payload_bytes:
        return ""
    preview = payload_bytes[:length]
    # Hex preview
    hex_preview = preview.hex()
    # ASCII view, replacing non-printable with '.'
    ascii_preview = ''.join((chr(b) if 32 <= b <= 126 else '.') for b in preview)
    # If payload longer than length, indicate truncation
    trunc = "..." if len(payload_bytes) > length else ""
    return f"hex={hex_preview}{trunc} ascii={ascii_preview}{trunc}"

def summarize_packet(pkt, payload_preview_len=64):
    """Return a human-readable summary string for a scapy packet."""
    ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(pkt.time))
    # Default fields
    src = dst = proto = ports = payload_preview = "-"
    length = len(pkt)
    # Try Ethernet -> IP layers
    if IP in pkt:
        ip = pkt[IP]
        src = ip.src
        dst = ip.dst
        proto = ip.proto  # numeric; we'll map to name below
    elif IPv6 in pkt:
        ip = pkt[IPv6]
        src = ip.src
        dst = ip.dst
        proto = ip.nh
    else:
        # Non-IP packet e.g., ARP or others
        if pkt.haslayer(Ether):
            src = pkt[Ether].src
            dst = pkt[Ether].dst
            proto = pkt.type
        else:
            src = pkt.summary()
            dst = ""
            proto = "N/A"

    proto_name = {
        6: "TCP",
        17: "UDP",
        1: "ICMP",
    }.get(proto, str(proto))

    # Transport layer details
    if TCP in pkt:
        t = pkt[TCP]
        ports = f"{t.sport} -> {t.dport}"
        payload = bytes(t.payload)
        payload_preview = printable_payload_bytes(payload, payload_preview_len)
    elif UDP in pkt:
        t = pkt[UDP]
        ports = f"{t.sport} -> {t.dport}"
        payload = bytes(t.payload)
        payload_preview = printable_payload_bytes(payload, payload_preview_len)
    elif ICMP in pkt:
        ports = "ICMP"
        payload = bytes(pkt[ICMP].payload)
        payload_preview = printable_payload_bytes(payload, payload_preview_len)
    else:
        # Try Raw payload (non-TCP/UDP)
        if Raw in pkt:
            payload = bytes(pkt[Raw].load)
            payload_preview = printable_payload_bytes(payload, payload_preview_len)

    return f"{ts} | {src} -> {dst} | {proto_name} | {ports} | len={length} | payload: {payload_preview}"

def packet_callback(pkt, args):
    """Callback called for each captured packet."""
    # Print summary to stdout (can be customized)
    preview_len = args.payload
    line = summarize_packet(pkt, payload_preview_len=preview_len)
    print(line)
    # Store packet for saving later
    captured_packets.append(pkt)

def graceful_exit(signum, frame, args):
    """Signal handler to gracefully stop sniffing and save pcap if requested."""
    print("\n[!] Stopping capture...")
    if args.pcap:
        try:
            print(f"[!] Saving {len(captured_packets)} packets to {args.pcap} ...")
            wrpcap(args.pcap, captured_packets)
            print("[+] PCAP saved.")
        except Exception as e:
            print(f"[!] Failed to save pcap: {e}")
    print("[+] Exiting.")
    sys.exit(0)

def main():
    parser = argparse.ArgumentParser(description="Simple Packet Sniffer & Analyzer (educational use only)")
    parser.add_argument("-i", "--iface", help="Network interface to capture on (default: scapy chooses)", default=None)
    parser.add_argument("-f", "--filter", help="BPF filter expression (e.g., 'tcp and port 80')", default=None)
    parser.add_argument("-p", "--pcap", help="If set, save captured packets to this pcap file on exit", default=None)
    parser.add_argument("-c", "--count", help="Number of packets to capture (default: unlimited). Press Ctrl+C to stop.", type=int, default=0)
    parser.add_argument("-P", "--payload", help="Payload preview length in bytes (default 64)", type=int, default=64)
    parser.add_argument("--promisc", help="Enable promiscuous mode (default True)", action="store_true", default=True)
    parser.add_argument("--no-promisc", help="Disable promiscuous mode", dest="promisc", action="store_false")
    args = parser.parse_args()

    # Ethical reminder
    print("=== Simple Packet Sniffer & Analyzer ===")
    print("USAGE POLICY: Capture only on networks/systems you own or have permission to test.")
    print("Unauthorized capture is illegal. This tool is for education and authorized troubleshooting.")
    print("Press Ctrl+C to stop and (optionally) write captured packets to a pcap file.")
    print("")

    # Hook signals for graceful exit
    signal.signal(signal.SIGINT, lambda s, f: graceful_exit(s, f, args))
    signal.signal(signal.SIGTERM, lambda s, f: graceful_exit(s, f, args))

    # Start sniffing
    sniff_kwargs = {
        "prn": lambda pkt: packet_callback(pkt, args),
        "store": False if args.pcap else False,  # we store ourselves in captured_packets always
        "iface": args.iface,
        "filter": args.filter,
        "promisc": args.promisc,
        # timeout: none -> run until Ctrl+C or count reached
    }

    print(f"[+] Starting capture on iface={args.iface or 'default'} filter={args.filter or 'None'} count={'unlimited' if args.count==0 else args.count'}")
    try:
        # If count is 0, sniff until KeyboardInterrupt
        if args.count > 0:
            sniff(count=args.count, **sniff_kwargs)
            # After finishing normally, save if requested
            graceful_exit(None, None, args)
        else:
            # sniff will run until interrupted
            sniff(**sniff_kwargs)
    except PermissionError:
        print("[!] Permission denied: try running with sudo/Administrator privileges.")
    except Exception as e:
        print(f"[!] Sniffing failed: {e}")

if __name__ == "__main__":
    main()
