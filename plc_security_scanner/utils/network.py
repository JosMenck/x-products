"""Network utility functions."""

from __future__ import annotations

import ipaddress
import socket
import struct
import logging

logger = logging.getLogger(__name__)


def resolve_target_range(target: str) -> list[str]:
    """Parse a target specification into a list of IP addresses.

    Supports:
        - Single IP: 192.168.1.1
        - CIDR: 192.168.1.0/24
        - Range: 192.168.1.1-192.168.1.10
        - Hostname: plc-01.local
    """
    ips: list[str] = []

    if "/" in target:
        try:
            network = ipaddress.ip_network(target, strict=False)
            ips = [str(ip) for ip in network.hosts()]
        except ValueError:
            logger.error("Invalid CIDR notation: %s", target)
    elif "-" in target and not target.startswith("-"):
        parts = target.split("-")
        if len(parts) == 2:
            try:
                start_ip = ipaddress.ip_address(parts[0].strip())
                end_part = parts[1].strip()
                if "." in end_part:
                    end_ip = ipaddress.ip_address(end_part)
                else:
                    # Short form: 192.168.1.1-10
                    base = ".".join(str(start_ip).split(".")[:-1])
                    end_ip = ipaddress.ip_address(f"{base}.{end_part}")
                start_int = int(start_ip)
                end_int = int(end_ip)
                ips = [str(ipaddress.ip_address(i)) for i in range(start_int, end_int + 1)]
            except ValueError:
                logger.error("Invalid IP range: %s", target)
    else:
        try:
            ipaddress.ip_address(target)
            ips = [target]
        except ValueError:
            # Treat as hostname
            try:
                resolved = socket.gethostbyname(target)
                ips = [resolved]
                logger.info("Resolved %s to %s", target, resolved)
            except socket.gaierror:
                logger.error("Cannot resolve hostname: %s", target)

    return ips


def tcp_connect(ip: str, port: int, timeout: float = 3.0) -> bool:
    """Attempt a TCP connection to check if a port is open."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0
    except (OSError, socket.error):
        return False


def grab_banner(ip: str, port: int, timeout: float = 3.0, probe: bytes = b"") -> str:
    """Attempt to grab a banner from an open port."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        if probe:
            sock.send(probe)
        banner = sock.recv(1024)
        sock.close()
        return banner.hex()
    except (OSError, socket.error, socket.timeout):
        return ""


def build_s7_cotp_cr() -> bytes:
    """Build a COTP Connection Request (CR) packet for S7comm.

    This is the first step in establishing an S7 communication session.
    ISO-on-TCP (RFC 1006) wraps COTP which wraps S7comm.
    """
    # TPKT Header (version=3, reserved=0, length=22)
    tpkt = struct.pack("!BBH", 3, 0, 22)

    # COTP CR (Connection Request) PDU
    # Length indicator=17, PDU type=0xE0 (CR), DST-REF=0x0000, SRC-REF=0x0001
    # Class/Options=0x00
    cotp_cr = struct.pack("!BBHHB", 17, 0xE0, 0x0000, 0x0001, 0x00)

    # Parameters: src-tsap=0x0100, dst-tsap=0x0102
    # Parameter code C1=src-tsap, length=2, value=0x0100
    param_src = struct.pack("!BBH", 0xC1, 2, 0x0100)
    # Parameter code C2=dst-tsap, length=2, value=0x0102 (rack 0, slot 2 for S7-300)
    param_dst = struct.pack("!BBH", 0xC2, 2, 0x0102)
    # TPDU size parameter: code=C0, length=1, value=0x0A (1024 bytes)
    param_tpdu = struct.pack("!BBB", 0xC0, 1, 0x0A)

    return tpkt + cotp_cr + param_src + param_dst + param_tpdu


def build_s7_setup_communication() -> bytes:
    """Build S7comm Setup Communication request.

    This is sent after COTP connection is established to negotiate
    S7 communication parameters.
    """
    # TPKT header (length will be filled in)
    # COTP DT (Data Transfer) header
    cotp_dt = struct.pack("!BBB", 2, 0xF0, 0x80)

    # S7comm header
    # Protocol ID=0x32, Message type=0x01 (Job), Reserved=0x0000
    # PDU reference=0x0100, Parameter length=8, Data length=0
    s7_header = struct.pack("!BBHHHH", 0x32, 0x01, 0x0000, 0x0100, 0x0008, 0x0000)

    # Setup communication function (0xF0)
    # Reserved=0x00, Max AmQ calling=1, Max AmQ called=1, PDU length=480
    s7_param = struct.pack("!BBHHH", 0xF0, 0x00, 0x0001, 0x0001, 0x01E0)

    payload = cotp_dt + s7_header + s7_param
    tpkt = struct.pack("!BBH", 3, 0, len(payload) + 4)

    return tpkt + payload


def build_s7_read_szl(szl_id: int, szl_index: int = 0x0000) -> bytes:
    """Build an S7comm SZL (System Status List) read request.

    SZL requests are used to read PLC system information:
        - 0x001C: Component identification
        - 0x0011: Module identification
        - 0x0019: Module status / CPU operating state
        - 0x0132,0x0004: CPU protection level
        - 0x0424: Module diagnostic info
    """
    cotp_dt = struct.pack("!BBB", 2, 0xF0, 0x80)

    # S7comm header - Userdata message type (0x07)
    s7_header = struct.pack("!BBHHHH", 0x32, 0x07, 0x0000, 0x0100, 0x0008, 0x0008)

    # Userdata parameter header
    # 3 bytes head, 1 byte param length (8), 1 byte method (0x11=request)
    # 1 byte type/funcgroup (0x44 = CPU functions, read SZL)
    # 1 byte subfunction (0x01 = read SZL)
    # 1 byte sequence number
    s7_param = struct.pack("!IHBBBB", 0x00000112, 0x04, 0x11, 0x44, 0x01, 0x00)

    # SZL data: return code=0xFF, transport size=0x09, data length=4
    s7_data_header = struct.pack("!BBH", 0xFF, 0x09, 0x0004)
    s7_data_payload = struct.pack("!HH", szl_id, szl_index)

    payload = cotp_dt + s7_header + s7_param + s7_data_header + s7_data_payload
    tpkt = struct.pack("!BBH", 3, 0, len(payload) + 4)

    return tpkt + payload
