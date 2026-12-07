#!/usr/bin/env python3
"""
Network Port & WiFi Scanner
===========================
A lab tool for Cybersecurity students.

What it does:
  1. PORT SCANNER  - scans open TCP ports on a host in your LOCAL LAB
                      network, grabs banners and guesses the service.
  2. WIFI SCANNER   - lists nearby WiFi networks with SSID, signal,
                      channel, BSSID and encryption / authentication type.

Use ONLY on your own lab network / your own WiFi. Do NOT scan networks
you do not own or do not have written permission to test.

Author : Muhammad Anas Daniyal (CSEC251102045)
Course : Cybersecurity - Lab Project
Python : 3.8+ , standard library only (no pip install needed)

Usage:
  python Network_Port_WiFi_Scanner.py ports --host 192.168.10.1
  python Network_Port_WiFi_Scanner.py ports --host 127.0.0.1 --ports 20-100
  python Network_Port_WiFi_Scanner.py ports --host 192.168.1.1 --common --output scan.txt
  python Network_Port_WiFi_Scanner.py wifi
  python Network_Port_WiFi_Scanner.py wifi --output wifi.txt
  python Network_Port_WiFi_Scanner.py all --host 192.168.10.1
"""

import argparse
import concurrent.futures
import platform
import re
import socket
import subprocess
import sys
from datetime import datetime

VERSION = "1.0"

# ---------------------------------------------------------------------------
# Common ports: port -> service name
# ---------------------------------------------------------------------------
COMMON_PORTS = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP-Server", 68: "DHCP-Client", 69: "TFTP",
    80: "HTTP", 110: "POP3", 111: "RPCbind", 123: "NTP", 135: "MS-RPC",
    139: "NetBIOS", 143: "IMAP", 161: "SNMP", 443: "HTTPS",
    445: "SMB", 465: "SMTPS", 514: "Syslog", 587: "SMTP-Submission",
    993: "IMAPS", 995: "POP3S", 1080: "SOCKS-Proxy", 1433: "MSSQL",
    1521: "Oracle-DB", 1723: "PPTP", 2049: "NFS", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}

# ---------------------------------------------------------------------------
# PORT SCANNER
# ---------------------------------------------------------------------------

def grab_banner(sock, port):
    """Try to read a banner from an open port (2 second limit)."""
    try:
        sock.settimeout(2)
        # A polite probe: many services answer on connect, others need a nudge.
        if port in (80, 8080, 8443):
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = sock.recv(1024)
        text = banner.decode("utf-8", errors="ignore").strip()
        # Keep it to one clean line.
        return " ".join(text.splitlines())[:120] if text else ""
    except Exception:
        return ""


def scan_one_port(host, port, timeout=1.0, banner=True):
    """Return (port, is_open, service, banner) for one TCP port."""
    service = COMMON_PORTS.get(port, "unknown")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((host, port))
            if result != 0:
                return (port, False, service, "")
            b = grab_banner(s, port) if banner else ""
            return (port, True, service, b)
    except Exception:
        return (port, False, service, "")


def parse_ports(spec):
    """'80,443,20-25' -> sorted list of ports. Raises ValueError on bad input."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = part.split("-", 1)
            start, end = int(start), int(end)
            if not (1 <= start <= end <= 65535):
                raise ValueError(f"Bad range: {part}")
            ports.update(range(start, end + 1))
        else:
            p = int(part)
            if not (1 <= p <= 65535):
                raise ValueError(f"Bad port: {part}")
            ports.add(p)
    return sorted(ports)


def scan_ports(host, ports, timeout=1.0, workers=100, banner=True):
    """Scan a list of ports in parallel. Returns list of open-port dicts."""
    print(f"[*] Target : {host}")
    print(f"[*] Ports  : {len(ports)} port(s)  |  Timeout: {timeout}s  |  Threads: {workers}")
    print(f"[*] Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-" * 70)
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(scan_one_port, host, p, timeout, banner): p for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            port, is_open, service, b = fut.result()
            if is_open:
                open_ports.append({"port": port, "service": service, "banner": b})
                line = f"[+] OPEN  {port:<6} {service}"
                if b:
                    line += f"  |  {b}"
                print(line)
    open_ports.sort(key=lambda x: x["port"])
    print("-" * 70)
    print(f"[*] Done. {len(open_ports)} open port(s) found out of {len(ports)} scanned.")
    return open_ports


def resolve_host(host):
    """Resolve a hostname to an IP (returns the IP, or the input if already one)."""
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        print(f"[!] Error: cannot resolve host '{host}'. Check the name / IP.")
        sys.exit(1)


# ---------------------------------------------------------------------------
# WIFI SCANNER
# ---------------------------------------------------------------------------

def run_cmd(cmd):
    """Run a command, return its stdout text ('' on failure)."""
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return out.stdout or ""
    except Exception:
        return ""


def scan_wifi_windows():
    """Windows: netsh wlan show networks mode=bssid"""
    raw = run_cmd(["netsh", "wlan", "show", "networks", "mode=bssid"])
    networks = []
    current = None
    for line in raw.splitlines():
        line = line.strip()
        m = re.match(r"SSID \d+ : (.+)", line)
        if m:
            if current:
                networks.append(current)
            current = {"ssid": m.group(1).strip(), "bssid": "", "signal": "",
                       "channel": "", "encryption": "", "auth": ""}
            continue
        if current is None:
            continue
        if line.startswith("Authentication"):
            current["auth"] = line.split(":", 1)[1].strip()
        elif line.startswith("Encryption"):
            current["encryption"] = line.split(":", 1)[1].strip()
        elif line.startswith("BSSID 1"):
            current["bssid"] = line.split(":", 1)[1].strip()
        elif line.startswith("Signal"):
            current["signal"] = line.split(":", 1)[1].strip()
        elif line.startswith("Channel"):
            current["channel"] = line.split(":", 1)[1].strip()
    if current:
        networks.append(current)
    return networks


def scan_wifi_linux():
    """Linux: nmcli first, then iwlist as fallback."""
    raw = run_cmd(["nmcli", "-t", "-f", "SSID,SIGNAL,CHAN,SECURITY,BSSID", "device", "wifi", "list"])
    networks = []
    if raw.strip():
        for line in raw.splitlines():
            parts = line.split(":")
            if len(parts) >= 5:
                networks.append({
                    "ssid": parts[0], "signal": parts[1] + "%",
                    "channel": parts[2], "encryption": parts[3],
                    "auth": parts[3], "bssid": parts[4],
                })
        if networks:
            return networks
    # Fallback: iwlist scan
    raw = run_cmd(["iwlist", "scan"])
    current = None
    for line in raw.splitlines():
        line = line.strip()
        if "Address:" in line:
            if current:
                networks.append(current)
            current = {"ssid": "", "bssid": line.split("Address:")[1].strip(),
                       "signal": "", "channel": "", "encryption": "", "auth": ""}
        elif current is not None:
            if line.startswith("ESSID:"):
                current["ssid"] = line.split(":", 1)[1].strip().strip('"')
            elif line.startswith("Channel:"):
                current["channel"] = line.split(":")[1].strip()
            elif "Signal level" in line:
                current["signal"] = line.split("Signal level=")[1].strip()
            elif line.startswith("Encryption key:"):
                current["encryption"] = "on" if "on" in line else "off"
            elif "IE: WPA" in line or "IE: IEEE 802.11i/WPA2" in line:
                current["auth"] = line.split("IE:")[1].strip()
    if current:
        networks.append(current)
    return networks


def scan_wifi_macos():
    """macOS: /System/Library/PrivateFrameworks/Apple80211.framework airport -s"""
    airport = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
    raw = run_cmd([airport, "-s"])
    networks = []
    for line in raw.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 7:
            networks.append({
                "ssid": parts[0], "bssid": parts[1], "signal": parts[2],
                "channel": parts[3], "encryption": parts[6], "auth": parts[6],
            })
    return networks


def scan_wifi():
    """Pick the right method for this OS. Returns a list of network dicts."""
    system = platform.system()
    print(f"[*] OS: {system} {platform.release()}")
    if system == "Windows":
        return scan_wifi_windows()
    if system == "Linux":
        return scan_wifi_linux()
    if system == "Darwin":
        return scan_wifi_macos()
    print(f"[!] WiFi scan is not supported on {system} yet.")
    return []


def print_wifi(networks):
    if not networks:
        print("[!] No WiFi networks found.")
        print("    (On a VM / desktop without a WiFi adapter this is normal.")
        print("     Run it on a laptop with WiFi turned on.)")
        return
    print(f"[*] Found {len(networks)} WiFi network(s):")
    print("-" * 90)
    print(f"{'SSID':<28} {'SIGNAL':<10} {'CHANNEL':<8} {'ENCRYPTION / AUTH':<22} BSSID")
    print("-" * 90)
    for n in networks:
        enc = n.get("encryption") or n.get("auth") or "-"
        print(f"{n.get('ssid','-'):<28} {n.get('signal','-'):<10} "
              f"{n.get('channel','-'):<8} {enc:<22} {n.get('bssid','-')}")
    print("-" * 90)
    open_nets = [n for n in networks if "open" in (n.get("encryption") or "").lower()
                 or "none" in (n.get("encryption") or "").lower()]
    if open_nets:
        print(f"[!] Warning: {len(open_nets)} network(s) look OPEN (no encryption) - "
              "do not join them for sensitive work.")


# ---------------------------------------------------------------------------
# REPORT
# ---------------------------------------------------------------------------

def save_report(path, host, open_ports, wifi_networks):
    with open(path, "w", encoding="utf-8") as f:
        f.write("Network Port & WiFi Scanner - Report\n")
        f.write(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        if host:
            f.write(f"Port-scan target: {host}\n")
        f.write("=" * 60 + "\n\n")
        f.write("OPEN PORTS\n")
        if open_ports is None:
            f.write("(port scan not run)\n")
        elif not open_ports:
            f.write("(none found)\n")
        else:
            for p in open_ports:
                f.write(f"  {p['port']:<6} {p['service']}")
                if p["banner"]:
                    f.write(f"  |  {p['banner']}")
                f.write("\n")
        f.write("\nWIFI NETWORKS\n")
        if wifi_networks is None:
            f.write("(WiFi scan not run)\n")
        elif not wifi_networks:
            f.write("(none found)\n")
        else:
            for n in wifi_networks:
                f.write(f"  {n.get('ssid','-')}  |  Signal: {n.get('signal','-')}  |  "
                        f"Ch: {n.get('channel','-')}  |  "
                        f"Encryption: {n.get('encryption') or n.get('auth') or '-'}  |  "
                        f"BSSID: {n.get('bssid','-')}\n")
    print(f"[*] Report saved to: {path}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Network Port & WiFi Scanner - lab tool (own network only).")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_ports = sub.add_parser("ports", help="Scan open TCP ports on a host")
    p_ports.add_argument("--host", required=True, help="Target IP or hostname, e.g. 192.168.10.1")
    p_ports.add_argument("--ports", default=None,
                         help="Ports to scan, e.g. '20-100' or '22,80,443' (default: common ports)")
    p_ports.add_argument("--common", action="store_true",
                         help="Scan the built-in common-ports list")
    p_ports.add_argument("--timeout", type=float, default=1.0, help="Seconds per port (default 1.0)")
    p_ports.add_argument("--workers", type=int, default=100, help="Parallel threads (default 100)")
    p_ports.add_argument("--no-banner", action="store_true", help="Skip banner grabbing")
    p_ports.add_argument("--output", default=None, help="Save report to this file")

    p_wifi = sub.add_parser("wifi", help="List nearby WiFi networks + encryption")
    p_wifi.add_argument("--output", default=None, help="Save report to this file")

    p_all = sub.add_parser("all", help="Port scan + WiFi scan together")
    p_all.add_argument("--host", required=True, help="Target IP or hostname")
    p_all.add_argument("--ports", default=None, help="Ports, e.g. '20-100' (default: common ports)")
    p_all.add_argument("--timeout", type=float, default=1.0)
    p_all.add_argument("--output", default=None, help="Save report to this file")

    args = parser.parse_args()

    print("=" * 70)
    print(f"  Network Port & WiFi Scanner  v{VERSION}   |   Lab use only")
    print("=" * 70)

    open_ports, wifi_networks, host = None, None, None

    if args.command in ("ports", "all"):
        host = resolve_host(args.host)
        if args.ports:
            ports = parse_ports(args.ports)
        else:
            ports = sorted(COMMON_PORTS)
        open_ports = scan_ports(host, ports, timeout=args.timeout,
                                banner=not getattr(args, "no_banner", False))

    if args.command in ("wifi", "all"):
        print()
        wifi_networks = scan_wifi()
        print_wifi(wifi_networks)

    output = getattr(args, "output", None)
    if output:
        save_report(output, host, open_ports, wifi_networks)


if __name__ == "__main__":
    main()
