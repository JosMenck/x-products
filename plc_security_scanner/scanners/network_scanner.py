"""Network discovery and port scanning for ICS/OT environments.

Scans target networks for common industrial protocol ports and identifies
hosts running ICS services.
"""

from __future__ import annotations

import concurrent.futures
import logging
import socket

from plc_security_scanner.utils.models import HostInfo, OpenPort
from plc_security_scanner.utils.network import grab_banner, resolve_target_range, tcp_connect

logger = logging.getLogger(__name__)

# Common ICS/OT ports and their associated services
ICS_PORTS: dict[int, tuple[str, str]] = {
    # Siemens S7
    102: ("tcp", "S7comm/ISO-TSAP"),
    # Modbus TCP
    502: ("tcp", "Modbus TCP"),
    # EtherNet/IP
    44818: ("tcp", "EtherNet/IP"),
    2222: ("tcp", "EtherNet/IP (explicit)"),
    # OPC UA
    4840: ("tcp", "OPC UA"),
    # OPC DA/Classic (DCOM)
    135: ("tcp", "DCOM/OPC Classic"),
    # PROFINET
    34962: ("udp", "PROFINET RT"),
    34963: ("udp", "PROFINET RT"),
    34964: ("udp", "PROFINET IO"),
    # BACnet
    47808: ("udp", "BACnet"),
    # DNP3
    20000: ("tcp", "DNP3"),
    # IEC 60870-5-104
    2404: ("tcp", "IEC 60870-5-104"),
    # Siemens specific
    4840: ("tcp", "OPC UA"),
    161: ("udp", "SNMP"),
    # Web interfaces (common on S7-1500)
    80: ("tcp", "HTTP"),
    443: ("tcp", "HTTPS"),
    8080: ("tcp", "HTTP Alt"),
    # Siemens TIA Portal
    4845: ("tcp", "Siemens TIA Portal"),
    # MQTT (increasingly common in IIoT)
    1883: ("tcp", "MQTT"),
    8883: ("tcp", "MQTT/TLS"),
    # SSH/Telnet (if present, often a concern)
    22: ("tcp", "SSH"),
    23: ("tcp", "Telnet"),
    # FTP (common on older PLCs for program transfer)
    20: ("tcp", "FTP Data"),
    21: ("tcp", "FTP Control"),
}

# Subset of ports to scan in "quick" mode
QUICK_SCAN_PORTS = {102, 502, 44818, 4840, 80, 443, 22, 23, 21}


def scan_host_ports(
    ip: str,
    ports: dict[int, tuple[str, str]] | None = None,
    timeout: float = 3.0,
    grab_banners: bool = True,
) -> HostInfo:
    """Scan a single host for open ICS ports.

    Args:
        ip: Target IP address
        ports: Dict of port -> (protocol, service_name). Defaults to ICS_PORTS.
        timeout: Socket timeout per connection attempt
        grab_banners: Whether to attempt banner grabbing on open ports

    Returns:
        HostInfo with discovered open ports
    """
    if ports is None:
        ports = ICS_PORTS

    host = HostInfo(ip=ip)

    # Try to resolve hostname
    try:
        hostname = socket.getfqdn(ip)
        if hostname != ip:
            host.hostname = hostname
    except socket.herror:
        pass

    # Scan TCP ports
    tcp_ports = {p: info for p, info in ports.items() if info[0] == "tcp"}

    for port, (proto, service) in tcp_ports.items():
        if tcp_connect(ip, port, timeout):
            banner = ""
            if grab_banners:
                banner = grab_banner(ip, port, timeout)

            host.open_ports.append(
                OpenPort(port=port, protocol=proto, service=service, banner=banner)
            )
            logger.info("Open port found: %s:%d (%s)", ip, port, service)

    return host


def discover_network(
    target: str,
    quick: bool = False,
    timeout: float = 3.0,
    max_workers: int = 20,
    grab_banners: bool = True,
) -> list[HostInfo]:
    """Discover hosts and open ports on a network range.

    Args:
        target: Target specification (IP, CIDR, range, or hostname)
        quick: If True, only scan the most common ICS ports
        timeout: Socket timeout per connection
        max_workers: Maximum concurrent scanning threads
        grab_banners: Whether to attempt banner grabbing

    Returns:
        List of HostInfo for hosts with at least one open port
    """
    ips = resolve_target_range(target)
    if not ips:
        logger.error("No valid IPs resolved from target: %s", target)
        return []

    logger.info("Scanning %d hosts...", len(ips))

    ports = {p: ICS_PORTS[p] for p in QUICK_SCAN_PORTS if p in ICS_PORTS} if quick else ICS_PORTS
    hosts: list[HostInfo] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_ip = {
            executor.submit(scan_host_ports, ip, ports, timeout, grab_banners): ip for ip in ips
        }

        for future in concurrent.futures.as_completed(future_to_ip):
            ip = future_to_ip[future]
            try:
                host = future.result()
                if host.open_ports:
                    hosts.append(host)
                    logger.info(
                        "Host %s: %d open ports found", ip, len(host.open_ports)
                    )
            except Exception as e:
                logger.error("Error scanning %s: %s", ip, e)

    hosts.sort(key=lambda h: h.ip)
    return hosts
