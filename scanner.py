"""
VENOM SCANNER — Async TCP Port Scanner
Lightweight, socket-based scanning engine. No admin privileges required.
"""

import asyncio
import socket
from datetime import datetime


# Top 100 most commonly scanned ports
TOP_PORTS = [
    20, 21, 22, 23, 25, 53, 80, 110, 111, 119,
    135, 139, 143, 161, 162, 179, 389, 443, 445, 465,
    514, 515, 587, 636, 993, 995, 1080, 1433, 1434, 1521,
    1723, 2049, 2082, 2083, 2086, 2087, 3306, 3389, 5432, 5500,
    5601, 5900, 5901, 6379, 6667, 8000, 8008, 8080, 8443, 8888,
    9090, 9200, 9300, 10000, 27017, 27018, 28017, 50000, 50070, 50075,
]

# Top 20 quick-scan ports
TOP_20_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
                443, 445, 993, 995, 1433, 3306, 3389, 5432, 8080, 8443]

# Port to service name mapping
SERVICE_MAP = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    111: "RPCBind", 119: "NNTP", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 161: "SNMP", 162: "SNMP-Trap", 179: "BGP",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    514: "Syslog", 515: "LPD", 587: "SMTP-Submission", 636: "LDAPS",
    993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1433: "MSSQL",
    1434: "MSSQL-Browser", 1521: "Oracle", 1723: "PPTP",
    2049: "NFS", 2082: "cPanel", 2083: "cPanel-SSL",
    2086: "WHM", 2087: "WHM-SSL", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5500: "VNC-HTTP", 5601: "Kibana",
    5900: "VNC", 5901: "VNC-1", 6379: "Redis", 6667: "IRC",
    8000: "HTTP-Alt", 8008: "HTTP-Alt", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 8888: "HTTP-Alt",
    9090: "Prometheus", 9200: "Elasticsearch", 9300: "ES-Transport",
    10000: "Webmin", 27017: "MongoDB", 27018: "MongoDB-Shard",
    28017: "MongoDB-Web", 50000: "SAP", 50070: "HDFS", 50075: "HDFS-Data",
}

# Risk categories
HIGH_RISK = {23, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 27017}
MEDIUM_RISK = {21, 25, 110, 143, 161, 389, 993, 995, 8080, 8443, 9200, 10000}


def get_risk_level(port: int) -> str:
    """Classify port risk level."""
    if port in HIGH_RISK:
        return "high"
    elif port in MEDIUM_RISK:
        return "medium"
    return "low"


async def grab_banner(reader, timeout: float = 2.0) -> str:
    """Try to read a service banner from an open port."""
    try:
        data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
        banner = data.decode("utf-8", errors="replace").strip()
        # Remove non-printable chars
        banner = "".join(c for c in banner if c.isprintable() or c in "\n\r\t")
        return banner[:200]
    except (asyncio.TimeoutError, ConnectionResetError, OSError):
        return ""


async def scan_single_port(
    target: str, port: int, timeout: float = 1.0
) -> dict | None:
    """
    Scan one port. Returns result dict if open, None if closed.
    """
    try:
        future = asyncio.open_connection(target, port)
        reader, writer = await asyncio.wait_for(future, timeout=timeout)

        # Port is open — try banner grab
        banner = await grab_banner(reader, timeout=1.5)

        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

        service = SERVICE_MAP.get(port, "unknown")
        # If banner has version info, enhance the service name
        if banner:
            first_line = banner.split("\n")[0].strip()[:80]
            if first_line and any(
                kw in first_line.lower()
                for kw in ["version", "server", "ssh-", "apache", "nginx", "microsoft"]
            ):
                service = f"{service} ({first_line})"

        return {
            "port": port,
            "state": "open",
            "service": service,
            "banner": banner,
            "risk_level": get_risk_level(port),
        }

    except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
        return None


async def run_scan(
    target: str,
    ports: list[int] | None = None,
    timeout: float = 1.0,
    concurrency: int = 80,
    progress_callback=None,
) -> dict:
    """
    Run a full port scan against the target.

    Args:
        target: IP or hostname to scan
        ports: list of port numbers (defaults to TOP_PORTS)
        timeout: per-port connection timeout in seconds
        concurrency: max simultaneous connections
        progress_callback: optional fn(scanned, total) for progress updates

    Returns:
        dict with target, results list, stats, and timing
    """
    if ports is None:
        ports = TOP_PORTS

    semaphore = asyncio.Semaphore(concurrency)
    scanned_count = 0
    total = len(ports)
    results = []
    scan_start = datetime.now()

    async def scan_with_limit(port):
        nonlocal scanned_count
        async with semaphore:
            result = await scan_single_port(target, port, timeout)
            scanned_count += 1
            if progress_callback:
                progress_callback(scanned_count / total)
            return result

    tasks = [scan_with_limit(p) for p in ports]
    raw_results = await asyncio.gather(*tasks)

    results = [r for r in raw_results if r is not None]
    results.sort(key=lambda x: x["port"])

    scan_duration = (datetime.now() - scan_start).total_seconds()

    return {
        "target": target,
        "scan_time": scan_start.isoformat(),
        "duration_seconds": round(scan_duration, 2),
        "total_ports_scanned": total,
        "open_ports_count": len(results),
        "results": results,
    }


def get_port_list(preset: str, custom_range: str = "") -> list[int]:
    """
    Convert a preset name or custom range string into a port list.

    Args:
        preset: "top_20", "top_100", or "custom"
        custom_range: e.g. "80,443,8080" or "1-1024"
    """
    if preset == "top_20":
        return TOP_20_PORTS
    elif preset == "top_100":
        return TOP_PORTS
    elif preset == "custom" and custom_range.strip():
        ports = set()
        for part in custom_range.split(","):
            part = part.strip()
            if "-" in part:
                try:
                    start, end = part.split("-", 1)
                    start = max(1, min(65535, int(start)))
                    end = max(1, min(65535, int(end)))
                    if start > end:
                        start, end = end, start
                    # Cap range to 1000 ports for safety
                    if end - start > 1000:
                        end = start + 1000
                    ports.update(range(start, end + 1))
                except ValueError:
                    continue
            else:
                try:
                    p = max(1, min(65535, int(part)))
                    ports.add(p)
                except ValueError:
                    continue
        return sorted(ports) if ports else TOP_20_PORTS
    else:
        return TOP_PORTS
