#!/usr/bin/env python3
"""
NetScout - Network Scanner
A simple network scanner with ping sweep, port scanning,
banner grabbing, OS detection, and export capabilities.

Usage:
    python netscout.py -t 192.168.1.0/24
    python netscout.py -t 192.168.1.1 -p 1-1024
    python netscout.py -t 192.168.1.0/24 --export json
"""

import argparse
import concurrent.futures
import csv
import ipaddress
import json
import os
import platform
import socket
import struct
import subprocess
import sys
import time
from datetime import datetime


# ── Color codes ────────────────────────────────────────────────────────────────

class Colors:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RESET   = "\033[0m"

    @classmethod
    def disable(cls):
        """Disable colors (e.g. when writing to file)."""
        for attr in ["RED","GREEN","YELLOW","BLUE","MAGENTA","CYAN","WHITE","BOLD","DIM","RESET"]:
            setattr(cls, attr, "")


def banner():
    print(f"""
{Colors.CYAN}{Colors.BOLD}
  ███╗   ██╗███████╗████████╗███████╗ ██████╗ ██████╗ ██╗   ██╗████████╗
  ████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔═══██╗██║   ██║╚══██╔══╝
  ██╔██╗ ██║█████╗     ██║   ███████╗██║     ██║   ██║██║   ██║   ██║
  ██║╚██╗██║██╔══╝     ██║   ╚════██║██║     ██║   ██║██║   ██║   ██║
  ██║ ╚████║███████╗   ██║   ███████║╚██████╗╚██████╔╝╚██████╔╝   ██║
  ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝ ╚═════╝ ╚═════╝  ╚═════╝    ╚═╝
{Colors.RESET}{Colors.DIM}  Network Scanner — Pure Python, no external dependencies{Colors.RESET}
""")


# ── Common ports + service names ───────────────────────────────────────────────

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 119, 135, 139, 143,
    161, 194, 443, 445, 465, 587, 631, 993, 995, 1080, 1433,
    1521, 1723, 2049, 2082, 2083, 2222, 3306, 3389, 4444,
    5432, 5900, 5901, 6379, 6667, 7001, 7443, 8080, 8443,
    8888, 9090, 9200, 9300, 11211, 27017, 27018,
]

SERVICE_MAP = {
    21:    "FTP",       22:    "SSH",        23:    "Telnet",
    25:    "SMTP",      53:    "DNS",         80:    "HTTP",
    110:   "POP3",      111:   "RPC",         119:   "NNTP",
    135:   "MSRPC",     139:   "NetBIOS",     143:   "IMAP",
    161:   "SNMP",      443:   "HTTPS",       445:   "SMB",
    465:   "SMTPS",     587:   "Submission",  631:   "IPP",
    993:   "IMAPS",     995:   "POP3S",       1080:  "SOCKS",
    1433:  "MSSQL",     1521:  "Oracle",      1723:  "PPTP",
    2049:  "NFS",       2082:  "cPanel",      2083:  "cPanel SSL",
    2222:  "SSH-alt",   3306:  "MySQL",       3389:  "RDP",
    4444:  "Metasploit",5432:  "PostgreSQL",  5900:  "VNC",
    5901:  "VNC-1",     6379:  "Redis",       6667:  "IRC",
    7001:  "WebLogic",  7443:  "WebLogic SSL",8080:  "HTTP-alt",
    8443:  "HTTPS-alt", 8888:  "Jupyter",     9090:  "Cockpit",
    9200:  "Elasticsearch", 9300: "ES Cluster",
    11211: "Memcached", 27017: "MongoDB",     27018: "MongoDB shard",
}

# OS fingerprint hints from TTL
TTL_OS = {
    range(0,   65):  "Linux/Unix (TTL<64)",
    range(65,  129): "Linux/Unix (TTL=64-128) or Windows",
    range(129, 193): "Windows (TTL=128)",
    range(193, 257): "Cisco/Solaris (TTL=255)",
}


# ── Ping sweep ─────────────────────────────────────────────────────────────────

def ping_host(ip: str, timeout: float = 1.0) -> dict | None:
    """
    Ping a single host. Returns dict with ip, hostname, ttl, latency or None.
    Works on Windows, macOS and Linux.
    """
    os_name = platform.system().lower()

    if os_name == "windows":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), str(ip)]
    else:
        cmd = ["ping", "-c", "1", "-W", str(int(timeout)), str(ip)]

    try:
        start = time.time()
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout + 1,
        )
        latency = round((time.time() - start) * 1000, 2)

        if result.returncode != 0:
            return None

        # Extract TTL from output
        output = result.stdout.decode(errors="ignore")
        ttl = None
        for part in output.split():
            if "ttl=" in part.lower():
                try:
                    ttl = int(part.split("=")[1])
                except (IndexError, ValueError):
                    pass

        # Guess OS from TTL
        os_guess = "Unknown"
        if ttl:
            for ttl_range, guess in TTL_OS.items():
                if ttl in ttl_range:
                    os_guess = guess
                    break

        # Reverse DNS
        try:
            hostname = socket.gethostbyaddr(str(ip))[0]
        except socket.herror:
            hostname = str(ip)

        return {
            "ip":       str(ip),
            "hostname": hostname,
            "ttl":      ttl,
            "latency":  latency,
            "os_guess": os_guess,
        }
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None


def ping_sweep(network: str, max_workers: int = 100, timeout: float = 1.0) -> list[dict]:
    """Sweep all hosts in a network range."""
    try:
        net = ipaddress.ip_network(network, strict=False)
    except ValueError as e:
        print(f"{Colors.RED}[!] Invalid network: {e}{Colors.RESET}")
        sys.exit(1)

    hosts = list(net.hosts()) if net.num_addresses > 1 else [net.network_address]
    total  = len(hosts)
    alive  = []
    done   = 0

    print(f"\n{Colors.BOLD}[*] Ping sweep — {total} host(s) in {network}{Colors.RESET}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(ping_host, str(h), timeout): h for h in hosts}
        for fut in concurrent.futures.as_completed(futures):
            done += 1
            result = fut.result()
            pct = int(done / total * 30)
            bar = f"[{'#' * pct}{'.' * (30 - pct)}]"
            print(f"\r  {Colors.DIM}{bar} {done}/{total}{Colors.RESET}", end="", flush=True)
            if result:
                alive.append(result)

    print()  # newline after progress bar
    return alive


# ── Port scanner ───────────────────────────────────────────────────────────────

def scan_port(ip: str, port: int, timeout: float = 1.0) -> dict | None:
    """Attempt TCP connection to ip:port. Returns dict or None."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            start = time.time()
            result = s.connect_ex((ip, port))
            latency = round((time.time() - start) * 1000, 2)
            if result == 0:
                service = SERVICE_MAP.get(port, "unknown")
                return {"port": port, "state": "open", "service": service, "latency": latency, "banner": None}
    except (socket.timeout, OSError):
        pass
    return None


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str | None:
    """Try to read a banner from an open port."""
    PROBES = {
        80:   b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n",
        443:  b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n",
        8080: b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n",
        8443: b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n",
        21:   b"",   # FTP sends banner on connect
        22:   b"",   # SSH sends banner on connect
        25:   b"",   # SMTP sends banner on connect
    }
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            probe = PROBES.get(port, b"\r\n")
            if probe:
                s.sendall(probe)
            raw = s.recv(1024)
            banner = raw.decode(errors="ignore").strip()
            # Keep only the first meaningful line
            first_line = banner.splitlines()[0] if banner else ""
            return first_line[:120] if first_line else None
    except Exception:
        return None


def port_scan(ip: str, ports: list[int], max_workers: int = 200,
              timeout: float = 1.0, grab_banners: bool = True) -> list[dict]:
    """Scan a list of ports on a single IP."""
    open_ports = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(scan_port, ip, p, timeout): p for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            result = fut.result()
            if result:
                open_ports.append(result)

    open_ports.sort(key=lambda x: x["port"])

    if grab_banners:
        for entry in open_ports:
            entry["banner"] = grab_banner(ip, entry["port"])

    return open_ports


# ── Port range parser ──────────────────────────────────────────────────────────

def parse_ports(port_str: str) -> list[int]:
    """
    Parse port specification:
      'common'    → well-known ports
      '80'        → single port
      '80,443'    → list
      '1-1024'    → range
      '22,80-100' → mixed
    """
    if port_str.lower() == "common":
        return COMMON_PORTS

    ports = []
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


# ── Export ─────────────────────────────────────────────────────────────────────

def export_json(results: dict, filename: str):
    with open(filename, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\n{Colors.GREEN}[+] Results saved to {filename}{Colors.RESET}")


def export_csv(results: dict, filename: str):
    rows = []
    for host in results.get("hosts", []):
        ip       = host["ip"]
        hostname = host["hostname"]
        os_guess = host["os_guess"]
        ports    = host.get("ports", [])
        if ports:
            for p in ports:
                rows.append({
                    "ip":       ip,
                    "hostname": hostname,
                    "os_guess": os_guess,
                    "port":     p["port"],
                    "state":    p["state"],
                    "service":  p["service"],
                    "banner":   p.get("banner") or "",
                    "latency_ms": p["latency"],
                })
        else:
            rows.append({
                "ip":       ip,
                "hostname": hostname,
                "os_guess": os_guess,
                "port":     "",
                "state":    "",
                "service":  "",
                "banner":   "",
                "latency_ms": host.get("latency", ""),
            })

    fieldnames = ["ip","hostname","os_guess","port","state","service","banner","latency_ms"]
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f"\n{Colors.GREEN}[+] Results saved to {filename}{Colors.RESET}")


# ── Pretty print results ───────────────────────────────────────────────────────

def print_results(alive: list[dict], scan_results: dict[str, list]):
    print(f"\n{Colors.BOLD}{'═' * 60}{Colors.RESET}")
    print(f"{Colors.BOLD}  SCAN RESULTS — {len(alive)} host(s) found{Colors.RESET}")
    print(f"{Colors.BOLD}{'═' * 60}{Colors.RESET}\n")

    for host in alive:
        ip       = host["ip"]
        hostname = host["hostname"]
        ttl      = host.get("ttl", "?")
        latency  = host.get("latency", "?")
        os_guess = host.get("os_guess", "Unknown")

        print(f"  {Colors.GREEN}{Colors.BOLD}● {ip}{Colors.RESET}  "
              f"{Colors.DIM}({hostname}){Colors.RESET}")
        print(f"    {Colors.DIM}TTL:{Colors.RESET} {ttl}  "
              f"{Colors.DIM}Latency:{Colors.RESET} {latency}ms  "
              f"{Colors.DIM}OS:{Colors.RESET} {Colors.YELLOW}{os_guess}{Colors.RESET}")

        ports = scan_results.get(ip, [])
        if ports:
            print(f"    {Colors.CYAN}{'PORT':<8} {'STATE':<8} {'SERVICE':<16} {'BANNER'}{Colors.RESET}")
            print(f"    {Colors.DIM}{'─'*56}{Colors.RESET}")
            for p in ports:
                banner = p.get("banner") or ""
                banner_str = f"{Colors.DIM}{banner[:45]}…{Colors.RESET}" if len(banner) > 45 else f"{Colors.DIM}{banner}{Colors.RESET}"
                state_color = Colors.GREEN if p["state"] == "open" else Colors.RED
                print(f"    {p['port']:<8} {state_color}{p['state']:<8}{Colors.RESET} "
                      f"{Colors.MAGENTA}{p['service']:<16}{Colors.RESET} {banner_str}")
        else:
            print(f"    {Colors.DIM}No open ports found (or scan skipped){Colors.RESET}")
        print()


# ── CLI ────────────────────────────────────────────────────────────────────────

def parse_args():
    p = argparse.ArgumentParser(
        description="NetScout — Simple network scanner (pure Python)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python netscout.py -t 192.168.1.0/24
  python netscout.py -t 192.168.1.1 -p 1-1024
  python netscout.py -t 192.168.1.0/24 -p common --export json
  python netscout.py -t 10.0.0.1 -p 22,80,443,3306 --no-banner
        """,
    )
    p.add_argument("-t", "--target",   required=True, help="Target IP, range, or CIDR (e.g. 192.168.1.0/24)")
    p.add_argument("-p", "--ports",    default="common", help="Ports to scan: 'common', '80', '1-1024', '22,80,443' (default: common)")
    p.add_argument("--timeout",        type=float, default=1.0, help="Timeout per probe in seconds (default: 1.0)")
    p.add_argument("--threads",        type=int,   default=100,  help="Max concurrent threads (default: 100)")
    p.add_argument("--no-banner",      action="store_true",      help="Skip banner grabbing")
    p.add_argument("--no-portscan",    action="store_true",      help="Ping sweep only")
    p.add_argument("--export",         choices=["json","csv"],   help="Export results to file")
    p.add_argument("--output",         default=None,             help="Output filename (auto-generated if not set)")
    p.add_argument("--no-color",       action="store_true",      help="Disable colored output")
    return p.parse_args()


def main():
    args = parse_args()

    if args.no_color:
        Colors.disable()

    banner()

    start_time = datetime.now()
    print(f"  {Colors.DIM}Started at {start_time.strftime('%Y-%m-%d %H:%M:%S')}{Colors.RESET}")
    print(f"  {Colors.DIM}Target:  {args.target}{Colors.RESET}")
    print(f"  {Colors.DIM}Ports:   {args.ports}{Colors.RESET}")
    print(f"  {Colors.DIM}Timeout: {args.timeout}s  Threads: {args.threads}{Colors.RESET}")

    # ── Ping sweep
    alive = ping_sweep(args.target, max_workers=args.threads, timeout=args.timeout)

    if not alive:
        print(f"\n{Colors.YELLOW}[!] No live hosts found. Exiting.{Colors.RESET}\n")
        sys.exit(0)

    print(f"\n  {Colors.GREEN}[+] {len(alive)} live host(s) found{Colors.RESET}")

    # ── Port scan
    scan_results: dict[str, list] = {}

    if not args.no_portscan:
        ports = parse_ports(args.ports)
        print(f"\n{Colors.BOLD}[*] Port scan — {len(ports)} port(s) per host{Colors.RESET}")

        for i, host in enumerate(alive, 1):
            ip = host["ip"]
            print(f"  {Colors.DIM}[{i}/{len(alive)}]{Colors.RESET} Scanning {Colors.CYAN}{ip}{Colors.RESET}...", end=" ", flush=True)
            open_ports = port_scan(
                ip, ports,
                max_workers=args.threads,
                timeout=args.timeout,
                grab_banners=not args.no_banner,
            )
            scan_results[ip] = open_ports
            count = len(open_ports)
            color = Colors.GREEN if count else Colors.DIM
            print(f"{color}{count} open port(s){Colors.RESET}")

    # ── Display
    print_results(alive, scan_results)

    elapsed = round((datetime.now() - start_time).total_seconds(), 2)
    print(f"  {Colors.DIM}Scan completed in {elapsed}s{Colors.RESET}\n")

    # ── Export
    if args.export:
        results_data = {
            "scan_info": {
                "target":    args.target,
                "ports":     args.ports,
                "started":   start_time.isoformat(),
                "elapsed_s": elapsed,
            },
            "hosts": [
                {**host, "ports": scan_results.get(host["ip"], [])}
                for host in alive
            ],
        }

        if args.output:
            filename = args.output
        else:
            safe = args.target.replace("/", "_").replace(".", "-")
            filename = f"netscout_{safe}_{start_time.strftime('%Y%m%d_%H%M%S')}.{args.export}"

        if args.export == "json":
            export_json(results_data, filename)
        else:
            export_csv(results_data, filename)


if __name__ == "__main__":
    main()
