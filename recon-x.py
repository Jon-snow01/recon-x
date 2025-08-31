#!/usr/bin/env python3
"""
PortProbe - A Professional Port Scanning Tool

A multi-threaded, feature-rich port scanner supporting TCP Connect, SYN, and UDP scans.
Features include banner grabbing, colored output, and result export (TXT/JSON).

Author: PortProbe Team
License: MIT
"""

import socket
import threading
import argparse
import sys
import json
import time
from datetime import datetime
from typing import List, Dict, Tuple, Optional
import os

# Optional: Use colorama for cross-platform colored output
try:
    from colorama import init, Fore, Style
    init(autoreset=True)  # Auto-reset color after each print
    COLORS = {
        'open': Fore.GREEN,
        'closed': Fore.RED,
        'filtered': Fore.YELLOW,
        'info': Fore.CYAN,
        'error': Fore.RED + Style.BRIGHT
    }
except ImportError:
    # Fallback if colorama is not installed
    class MockColor:
        def __getattr__(self, item):
            return ''

    Fore = MockColor()
    Style = MockColor()
    COLORS = {'open': '', 'closed': '', 'filtered': '', 'info': '', 'error': ''}

# Global variables
open_ports: List[Dict] = []
scan_results: Dict = {}
target_ip: str = ""
lock = threading.Lock()

# ----------------------------
# Utility Functions
# ----------------------------

def validate_port_range(port_range: str) -> Tuple[int, int]:
    """
    Validate and parse port range string (e.g., "1-1000" or "80").
    Returns a tuple of (start_port, end_port).
    """
    try:
        if '-' in port_range:
            start, end = map(int, port_range.split('-'))
        else:
            port = int(port_range)
            start, end = port, port

        if not (1 <= start <= 65535) or not (1 <= end <= 65535):
            raise ValueError("Ports must be between 1 and 65535.")
        if start > end:
            raise ValueError("Start port cannot be greater than end port.")

        return start, end
    except Exception as e:
        raise argparse.ArgumentTypeError(f"Invalid port range: {e}")

def resolve_target(target: str) -> str:
    """
    Resolve hostname to IP address.
    """
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror as e:
        print(f"{COLORS['error']}[ERROR] Could not resolve target '{target}': {e}")
        sys.exit(1)

def print_status(message: str, status: str = "info"):
    """
    Print colored status message.
    """
    color = COLORS.get(status, '')
    timestamp = datetime.now().strftime("%H:%M:%S")
    print(f"{color}[{timestamp}] {message}{Style.RESET_ALL}")

# ----------------------------
# Banner Grabbing
# ----------------------------

def grab_banner(ip: str, port: int, timeout: float = 3.0) -> str:
    """
    Attempt to grab service banner from the open port.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            # Send minimal data to prompt response (e.g., HTTP GET, SMTP greeting)
            if port in [80, 443, 8080]:
                sock.send(b"GET / HTTP/1.0\r\n\r\n")
            elif port == 21:
                sock.send(b"HELP\r\n")
            elif port in [22, 23]:
                sock.send(b"\r\n")
            else:
                sock.send(b"\r\n")

            banner = sock.recv(1024).decode().strip()
            return banner if banner else "No banner received"
    except Exception as e:
        return f"Banner grab failed: {str(e)}"

# ----------------------------
# Scan Methods
# ----------------------------

def tcp_connect_scan(target: str, port: int, timeout: float = 3.0) -> str:
    """
    Perform TCP Connect scan (full three-way handshake).
    Returns 'open', 'closed', or 'filtered'.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((target, port))
            if result == 0:
                return 'open'
            else:
                return 'closed'
    except Exception as e:
        return 'filtered'

def syn_scan_available() -> bool:
    """
    Check if SYN scan is available (requires scapy and root privileges).
    """
    try:
        from scapy.all import sr, sr1, IP, TCP, conf
        return True
    except ImportError:
        return False
    except Exception:
        return False

def perform_syn_scan(target: str, port: int, timeout: float = 3.0) -> str:
    """
    Perform SYN scan using Scapy (requires root).
    """
    try:
        from scapy.all import sr1, IP, TCP, conf
        conf.verb = 0  # Suppress scapy output

        pkt = IP(dst=target)/TCP(dport=port, flags='S')
        response = sr1(pkt, timeout=timeout, verbose=0)

        if response is None:
            return 'filtered'
        elif response.haslayer(TCP):
            if response[TCP].flags == 0x12:  # SYN-ACK
                # Send RST to close
                sr(IP(dst=target)/TCP(dport=port, flags='R'), timeout=1, verbose=0)
                return 'open'
            elif response[TCP].flags == 0x14:  # RST-ACK
                return 'closed'
        return 'filtered'
    except Exception as e:
        return 'filtered'

def udp_scan(target: str, port: int, timeout: float = 3.0) -> str:
    """
    Perform UDP scan.
    Returns 'open', 'closed', or 'filtered'.
    Note: Many UDP services don't respond, so 'filtered' is common.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            # Send empty UDP packet
            sock.sendto(b'', (target, port))
            try:
                data, _ = sock.recvfrom(1024)
                return 'open'  # Received response
            except socket.timeout:
                # No response - could be open or filtered
                # Try to trigger ICMP port unreachable
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                    probe.settimeout(1)
                    probe.connect_ex((target, port))  # Might trigger ICMP
                return 'open/filtered'  # Can't determine
    except Exception as e:
        return 'filtered'

# ----------------------------
# Worker & Threading
# ----------------------------

def scan_port(target: str, port: int, scan_type: str, timeout: float):
    """
    Worker function to scan a single port.
    """
    global open_ports, scan_results

    if scan_type == "syn":
        if not syn_scan_available():
            print_status("SYN scan requires 'scapy' and root privileges. Falling back to TCP Connect.", "error")
            scan_type = "tcp"
        status = perform_syn_scan(target, port)
    elif scan_type == "udp":
        status = udp_scan(target, port, timeout)
    else:  # tcp
        status = tcp_connect_scan(target, port, timeout)

    with lock:
        scan_results[port] = status
        if status == 'open':
            banner = grab_banner(target, port)
            port_info = {
                'port': port,
                'status': status,
                'service': socket.getservbyport(port, 'tcp') if scan_type != 'udp' else socket.getservbyport(port, 'udp'),
                'banner': banner
            }
            open_ports.append(port_info)
            print_status(f"Port {port}/TCP: Open | Banner: {banner}", "open")
        elif status == 'closed':
            print_status(f"Port {port}/TCP: Closed", "closed")
        else:
            print_status(f"Port {port}/{scan_type.upper()}: {status.title()}", "filtered")

# ----------------------------
# Result Export
# ----------------------------

def save_results(filename: str, format_type: str):
    """
    Save scan results to file (txt or json).
    """
    global open_ports, scan_results, target_ip

    output = {
        "target": target_ip,
        "scan_time": datetime.now().isoformat(),
        "open_ports": open_ports,
        "all_ports": scan_results
    }

    try:
        if format_type == "json":
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(output, f, indent=4)
        else:  # txt
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(f"PortProbe Scan Report\n")
                f.write(f"Target: {target_ip}\n")
                f.write(f"Scan Time: {output['scan_time']}\n")
                f.write(f"Total Ports Scanned: {len(scan_results)}\n")
                f.write(f"Open Ports: {len(open_ports)}\n\n")
                f.write("Open Ports:\n")
                for port_info in open_ports:
                    f.write(f"  Port {port_info['port']} ({port_info['service']}): {port_info['banner']}\n")
                f.write("\nAll Ports:\n")
                for port, status in sorted(scan_results.items()):
                    f.write(f"  {port}: {status}\n")
        print_status(f"Results saved to {filename}", "info")
    except Exception as e:
        print_status(f"Failed to save results: {e}", "error")

# ----------------------------
# Main Execution
# ----------------------------

def main():
    parser = argparse.ArgumentParser(
        description="PortProbe - Advanced Port Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -t 192.168.1.1 -p 1-1000 -s tcp
  %(prog)s -t example.com -p 80,443,8080 -s syn -o scan.json --format json
  %(prog)s -t 10.0.0.1 -p 53 -s udp --timeout 5
        """
    )
    parser.add_argument('-t', '--target', required=True, help='Target IP address or hostname')
    parser.add_argument('-p', '--ports', required=True, type=validate_port_range,
                        help='Port range (e.g., 1-1000 or 80)')
    parser.add_argument('-s', '--scan', choices=['tcp', 'syn', 'udp'], default='tcp',
                        help='Scan type: tcp (default), syn (requires root), udp')
    parser.add_argument('-o', '--output', help='Output file name (saves as TXT or JSON based on extension)')
    parser.add_argument('--format', choices=['txt', 'json'], default='txt',
                        help='Output format (default: txt)')
    parser.add_argument('--timeout', type=float, default=3.0, help='Connection timeout in seconds (default: 3.0)')
    parser.add_argument('--threads', type=int, default=100, help='Number of threads (default: 100)')

    args = parser.parse_args()

    global target_ip
    target_ip = resolve_target(args.target)
    start_port, end_port = args.ports

    print_status(f"PortProbe started - Scanning {args.target} ({target_ip})", "info")
    print_status(f"Scan type: {args.scan.upper()}, Ports: {start_port}-{end_port}, Threads: {args.threads}", "info")

    # Create thread pool
    threads = []
    port_range = range(start_port, end_port + 1)

    start_time = time.time()

    try:
        for port in port_range:
            while threading.active_count() > args.threads:
                time.sleep(0.01)  # Prevent thread overload

            thread = threading.Thread(
                target=scan_port,
                args=(target_ip, port, args.scan, args.timeout),
                daemon=True
            )
            threads.append(thread)
            thread.start()

        # Wait for all threads to complete
        for t in threads:
            t.join()

    except KeyboardInterrupt:
        print_status("\nScan interrupted by user.", "error")
        sys.exit(1)

    end_time = time.time()
    duration = end_time - start_time

    # Summary
    print("\n" + "-" * 60)
    print_status("SCAN COMPLETED", "info")
    print_status(f"Target: {target_ip}", "info")
    print_status(f"Ports Scanned: {len(port_range)} ({start_port}-{end_port})", "info")
    print_status(f"Open Ports: {len(open_ports)}", "info")
    print_status(f"Duration: {duration:.2f} seconds", "info")

    if open_ports:
        print_status("\nOPEN PORTS DETECTED:", "open")
        for port_info in open_ports:
            print(f"  {port_info['port']}/{port_info['service']} - {port_info['banner']}")

    # Save results
    if args.output:
        ext = args.output.split('.')[-1].lower()
        format_type = 'json' if ext == 'json' else 'txt'
        save_results(args.output, format_type)

    print_status("PortProbe finished.", "info")

if __name__ == "__main__":
    main()

