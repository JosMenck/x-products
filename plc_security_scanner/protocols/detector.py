"""Industrial protocol detection and fingerprinting.

Identifies specific industrial protocols running on open ports
through protocol-specific probes and response analysis.
"""

from __future__ import annotations

import logging
import socket
import struct

from plc_security_scanner.utils.models import HostInfo

logger = logging.getLogger(__name__)


def probe_s7comm(ip: str, port: int = 102, timeout: float = 3.0) -> bool:
    """Probe for S7comm protocol by sending a COTP CR and checking response.

    Returns True if the host responds with a valid COTP CC (Connection Confirm).
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))

        # Send COTP Connection Request
        tpkt = struct.pack("!BBH", 3, 0, 22)
        cotp_cr = struct.pack("!BBHHB", 17, 0xE0, 0x0000, 0x0001, 0x00)
        param_src = struct.pack("!BBH", 0xC1, 2, 0x0100)
        param_dst = struct.pack("!BBH", 0xC2, 2, 0x0102)
        param_tpdu = struct.pack("!BBB", 0xC0, 1, 0x0A)

        sock.send(tpkt + cotp_cr + param_src + param_dst + param_tpdu)

        response = sock.recv(256)
        sock.close()

        # Check for TPKT header (version 3) and COTP CC (0xD0)
        if len(response) >= 7 and response[0] == 3 and response[5] == 0xD0:
            return True

    except (OSError, socket.error, socket.timeout):
        pass

    return False


def probe_modbus_tcp(ip: str, port: int = 502, timeout: float = 3.0) -> bool:
    """Probe for Modbus TCP by sending a Read Device Identification request.

    Sends Modbus function code 0x2B (Read Device Identification) with MEI type 0x0E.
    Returns True if the host responds with a valid Modbus TCP response.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))

        # Modbus TCP: MBAP Header + Read Device Identification
        # Transaction ID=0x0001, Protocol ID=0x0000 (Modbus), Length=5
        # Unit ID=0x01, Function=0x2B (MEI), MEI Type=0x0E, Read Device ID=0x01, Object ID=0x00
        mbap = struct.pack("!HHHB", 0x0001, 0x0000, 0x0005, 0x01)
        pdu = struct.pack("!BBB", 0x2B, 0x0E, 0x01)

        sock.send(mbap + pdu + b"\x00")

        response = sock.recv(256)
        sock.close()

        # Check for Modbus TCP response (Protocol ID = 0x0000)
        if len(response) >= 7:
            proto_id = struct.unpack("!H", response[2:4])[0]
            if proto_id == 0x0000:
                return True

    except (OSError, socket.error, socket.timeout):
        pass

    return False


def probe_ethernet_ip(ip: str, port: int = 44818, timeout: float = 3.0) -> bool:
    """Probe for EtherNet/IP by sending a List Identity request.

    EtherNet/IP encapsulation header with command 0x0063 (List Identity).
    Returns True if the host responds with a valid EtherNet/IP response.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))

        # EtherNet/IP encapsulation header
        # Command=0x0063 (List Identity), Length=0, Session Handle=0
        # Status=0, Sender Context=0, Options=0
        header = struct.pack("<HHIHQ I", 0x0063, 0x0000, 0x00000000, 0x00000000, 0, 0)

        sock.send(header)

        response = sock.recv(256)
        sock.close()

        # Check for valid EtherNet/IP response (command 0x0063)
        if len(response) >= 4:
            cmd = struct.unpack("<H", response[0:2])[0]
            if cmd == 0x0063:
                return True

    except (OSError, socket.error, socket.timeout):
        pass

    return False


def probe_opc_ua(ip: str, port: int = 4840, timeout: float = 3.0) -> bool:
    """Probe for OPC UA by sending a Hello message.

    OPC UA TCP Hello message is the first step in establishing a connection.
    Returns True if the host responds with an Acknowledge message.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))

        # OPC UA Hello message
        endpoint_url = f"opc.tcp://{ip}:{port}".encode("utf-8")
        url_length = len(endpoint_url)

        # Message type "HEL" + "F" (final)
        msg_type = b"HELF"
        # Message size (will calculate)
        # Version=0, ReceiveBufferSize=65535, SendBufferSize=65535
        # MaxMessageSize=0 (no limit), MaxChunkCount=0 (no limit)
        body = struct.pack("<IIIII", 0, 65535, 65535, 0, 0)
        body += struct.pack("<I", url_length) + endpoint_url

        msg_size = 8 + len(body)  # 4 (type) + 4 (size) + body
        message = msg_type + struct.pack("<I", msg_size) + body

        sock.send(message)

        response = sock.recv(256)
        sock.close()

        # Check for OPC UA Acknowledge ("ACK") or Error ("ERR")
        if len(response) >= 4:
            resp_type = response[0:3]
            if resp_type in (b"ACK", b"ERR"):
                return True

    except (OSError, socket.error, socket.timeout):
        pass

    return False


def probe_iec104(ip: str, port: int = 2404, timeout: float = 3.0) -> bool:
    """Probe for IEC 60870-5-104 by sending a STARTDT act frame.

    Returns True if the host responds with a valid IEC 104 response.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))

        # IEC 104 STARTDT act (U-format): Start byte=0x68, Length=4
        # Control field: 0x07 0x00 0x00 0x00 (STARTDT act)
        startdt = struct.pack("!BBBBBB", 0x68, 0x04, 0x07, 0x00, 0x00, 0x00)

        sock.send(startdt)

        response = sock.recv(256)
        sock.close()

        # Check for IEC 104 start byte (0x68)
        if len(response) >= 2 and response[0] == 0x68:
            return True

    except (OSError, socket.error, socket.timeout):
        pass

    return False


# Map ports to their protocol probes
PROTOCOL_PROBES: dict[int, tuple[str, callable]] = {
    102: ("S7comm", probe_s7comm),
    502: ("Modbus TCP", probe_modbus_tcp),
    44818: ("EtherNet/IP", probe_ethernet_ip),
    4840: ("OPC UA", probe_opc_ua),
    2404: ("IEC 60870-5-104", probe_iec104),
}


def detect_protocols(host: HostInfo, timeout: float = 3.0) -> list[str]:
    """Detect industrial protocols on a host by probing open ports.

    Args:
        host: HostInfo with open ports already discovered
        timeout: Socket timeout for probes

    Returns:
        List of confirmed protocol names
    """
    detected: list[str] = []
    open_port_numbers = {p.port for p in host.open_ports}

    for port, (proto_name, probe_func) in PROTOCOL_PROBES.items():
        if port in open_port_numbers:
            try:
                if probe_func(host.ip, port, timeout):
                    detected.append(proto_name)
                    logger.info("Confirmed %s on %s:%d", proto_name, host.ip, port)
            except Exception as e:
                logger.debug("Error probing %s on %s:%d: %s", proto_name, host.ip, port, e)

    host.detected_protocols = detected
    return detected
