"""Siemens S7 PLC Scanner.

Communicates with Siemens PLCs using the S7comm protocol over ISO-on-TCP (port 102).
Extracts device information including firmware version, module type, protection level,
and CPU operating state.

Supports S7-300 and S7-1500 series (also works with S7-400 and S7-1200).
"""

from __future__ import annotations

import logging
import socket
import struct

from plc_security_scanner.utils.models import PLCFamily, PLCInfo
from plc_security_scanner.utils.network import (
    build_s7_cotp_cr,
    build_s7_read_szl,
    build_s7_setup_communication,
)

logger = logging.getLogger(__name__)

# TSAP configurations for different rack/slot combinations
# S7-300: typically rack 0, slot 2
# S7-1500: typically rack 0, slot 0 or slot 1
TSAP_CONFIGS = [
    (0x0100, 0x0102),  # rack 0, slot 2 (S7-300 default)
    (0x0100, 0x0100),  # rack 0, slot 0 (S7-1500 default)
    (0x0100, 0x0101),  # rack 0, slot 1 (S7-1500 alternate)
    (0x0100, 0x0103),  # rack 0, slot 3
]


def _recv_tpkt(sock: socket.socket) -> bytes:
    """Receive a complete TPKT packet from the socket."""
    header = b""
    while len(header) < 4:
        chunk = sock.recv(4 - len(header))
        if not chunk:
            return b""
        header += chunk

    if len(header) < 4:
        return b""

    _, _, length = struct.unpack("!BBH", header)
    remaining = length - 4
    data = b""
    while len(data) < remaining:
        chunk = sock.recv(remaining - len(data))
        if not chunk:
            break
        data += chunk

    return header + data


def _build_cotp_cr_with_tsap(src_tsap: int, dst_tsap: int) -> bytes:
    """Build COTP CR with specific TSAP values."""
    tpkt = struct.pack("!BBH", 3, 0, 22)
    cotp_cr = struct.pack("!BBHHB", 17, 0xE0, 0x0000, 0x0001, 0x00)
    param_src = struct.pack("!BBH", 0xC1, 2, src_tsap)
    param_dst = struct.pack("!BBH", 0xC2, 2, dst_tsap)
    param_tpdu = struct.pack("!BBB", 0xC0, 1, 0x0A)
    return tpkt + cotp_cr + param_src + param_dst + param_tpdu


def _extract_szl_string(data: bytes, offset: int, length: int) -> str:
    """Extract a null-terminated string from SZL response data."""
    try:
        raw = data[offset : offset + length]
        return raw.split(b"\x00")[0].decode("ascii", errors="replace").strip()
    except (IndexError, UnicodeDecodeError):
        return ""


def _parse_szl_001c(data: bytes) -> dict:
    """Parse SZL 0x001C (Component Identification) response.

    Returns module name, plant identification, copyright, serial number,
    module type name, and hardware/firmware version.
    """
    info = {}
    try:
        # Skip S7 header and userdata header to get to SZL data
        # Find the SZL data section (after return code 0xFF, transport size, length)
        idx = data.find(b"\xff\x09")
        if idx < 0:
            return info

        idx += 2  # skip return code and transport size
        data_len = struct.unpack("!H", data[idx : idx + 2])[0]
        idx += 2

        # SZL header: id (2 bytes), index (2 bytes), element size (2 bytes), element count (2 bytes)
        if idx + 8 > len(data):
            return info
        szl_id, szl_index, element_size, element_count = struct.unpack(
            "!HHHH", data[idx : idx + 8]
        )
        idx += 8

        for _ in range(element_count):
            if idx + 2 > len(data):
                break
            entry_index = struct.unpack("!H", data[idx : idx + 2])[0]
            idx += 2

            # Each entry has: index (2 bytes already read) + 24 bytes of string data
            entry_data = data[idx : idx + element_size - 2]
            value = entry_data.split(b"\x00")[0].decode("ascii", errors="replace").strip()

            if entry_index == 1:
                info["plc_name"] = value
            elif entry_index == 2:
                info["module_name"] = value
            elif entry_index == 3:
                info["plant_id"] = value
            elif entry_index == 4:
                info["copyright"] = value
            elif entry_index == 5:
                info["serial_number"] = value
            elif entry_index == 7:
                info["module_type"] = value
            elif entry_index == 9:
                info["manufacturer_id"] = value
            elif entry_index == 10:
                info["profile_id"] = value
            elif entry_index == 11:
                info["profile_specific_type"] = value

            idx += element_size - 2

    except (struct.error, IndexError) as e:
        logger.debug("Error parsing SZL 0x001C: %s", e)

    return info


def _parse_szl_0011(data: bytes) -> dict:
    """Parse SZL 0x0011 (Module Identification) response.

    Returns order number, hardware version, and firmware version.
    """
    info = {}
    try:
        idx = data.find(b"\xff\x09")
        if idx < 0:
            return info

        idx += 2
        data_len = struct.unpack("!H", data[idx : idx + 2])[0]
        idx += 2

        if idx + 8 > len(data):
            return info
        szl_id, szl_index, element_size, element_count = struct.unpack(
            "!HHHH", data[idx : idx + 8]
        )
        idx += 8

        for _ in range(element_count):
            if idx + element_size > len(data):
                break

            entry_index = struct.unpack("!H", data[idx : idx + 2])[0]
            # Order number is at offset 2, length 20
            order_number = (
                data[idx + 2 : idx + 22].split(b"\x00")[0].decode("ascii", errors="replace").strip()
            )
            # Hardware version at offset 22 (2 bytes)
            # Firmware version at offset 24 (2 bytes)
            if idx + 26 <= len(data):
                hw_version_raw = struct.unpack("!H", data[idx + 22 : idx + 24])[0]
                fw_version_raw = struct.unpack("!H", data[idx + 24 : idx + 26])[0]
                hw_version = f"V{hw_version_raw >> 8}.{hw_version_raw & 0xFF}"
                fw_version = f"V{fw_version_raw >> 8}.{fw_version_raw & 0xFF}"
            else:
                hw_version = ""
                fw_version = ""

            if entry_index == 1:  # Module
                info["order_number"] = order_number
                info["hardware_version"] = hw_version
                info["firmware_version"] = fw_version
            elif entry_index == 6:  # Basic hardware
                info["hw_order_number"] = order_number
                info["hw_hw_version"] = hw_version
            elif entry_index == 7:  # Basic firmware
                info["fw_order_number"] = order_number
                info["fw_fw_version"] = fw_version

            idx += element_size

    except (struct.error, IndexError) as e:
        logger.debug("Error parsing SZL 0x0011: %s", e)

    return info


def _parse_protection_level(data: bytes) -> int:
    """Parse CPU protection level from SZL 0x0132 index 0x0004.

    Protection levels:
        1 = No protection (full access)
        2 = Read protection (cannot read blocks)
        3 = Read/Write protection
    """
    try:
        idx = data.find(b"\xff\x09")
        if idx < 0:
            return -1

        idx += 2
        data_len = struct.unpack("!H", data[idx : idx + 2])[0]
        idx += 2

        if idx + 8 > len(data):
            return -1
        szl_id, szl_index, element_size, element_count = struct.unpack(
            "!HHHH", data[idx : idx + 8]
        )
        idx += 8

        if element_count > 0 and idx + element_size <= len(data):
            # Protection level is typically in the first 2 bytes of the element data
            # after the index field
            if idx + 4 <= len(data):
                protection = struct.unpack("!H", data[idx + 2 : idx + 4])[0]
                return protection & 0x0F

    except (struct.error, IndexError) as e:
        logger.debug("Error parsing protection level: %s", e)

    return -1


def _determine_plc_family(module_type: str, order_number: str) -> PLCFamily:
    """Determine PLC family from module type and order number."""
    combined = (module_type + order_number).upper()

    if "6ES7 31" in combined or "6ES7 3" in combined or "CPU 3" in combined:
        return PLCFamily.S7_300
    elif "6ES7 41" in combined or "6ES7 4" in combined or "CPU 4" in combined:
        return PLCFamily.S7_400
    elif "6ES7 51" in combined or "6ES7 5" in combined or "CPU 15" in combined:
        return PLCFamily.S7_1500
    elif "6ES7 21" in combined or "6ES7 2" in combined or "CPU 12" in combined:
        return PLCFamily.S7_1200
    elif "1500" in combined:
        return PLCFamily.S7_1500
    elif "1200" in combined:
        return PLCFamily.S7_1200
    elif "300" in combined:
        return PLCFamily.S7_300
    elif "400" in combined:
        return PLCFamily.S7_400

    return PLCFamily.UNKNOWN


def scan_s7_plc(ip: str, port: int = 102, timeout: float = 5.0) -> PLCInfo:
    """Scan a Siemens S7 PLC and extract device information.

    Performs the following steps:
        1. Establish COTP connection (tries multiple TSAP configs)
        2. Setup S7 communication session
        3. Read SZL 0x001C (component identification)
        4. Read SZL 0x0011 (module identification)
        5. Read SZL 0x0132/0x0004 (CPU protection level)

    Args:
        ip: Target IP address
        port: S7 port (default 102)
        timeout: Socket timeout in seconds

    Returns:
        PLCInfo with all gathered information
    """
    plc = PLCInfo(ip=ip, port=port)
    sock = None

    for src_tsap, dst_tsap in TSAP_CONFIGS:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((ip, port))

            # Step 1: COTP Connection Request
            cotp_cr = _build_cotp_cr_with_tsap(src_tsap, dst_tsap)
            sock.send(cotp_cr)
            response = _recv_tpkt(sock)

            if not response or len(response) < 7:
                sock.close()
                continue

            # Check for COTP CC (Connection Confirm) - PDU type 0xD0
            if response[5] != 0xD0:
                sock.close()
                continue

            logger.info("COTP connection established with %s (TSAP: 0x%04X)", ip, dst_tsap)
            plc.reachable = True
            break

        except (OSError, socket.error, socket.timeout) as e:
            logger.debug("COTP connection failed for %s with TSAP 0x%04X: %s", ip, dst_tsap, e)
            if sock:
                sock.close()
                sock = None
            continue

    if not plc.reachable or not sock:
        return plc

    try:
        # Step 2: S7 Setup Communication
        setup_msg = build_s7_setup_communication()
        sock.send(setup_msg)
        response = _recv_tpkt(sock)

        if not response or len(response) < 12:
            logger.warning("S7 setup communication failed for %s", ip)
            sock.close()
            return plc

        # Verify S7 protocol ID (0x32) and ack (message type 0x03)
        # COTP DT header is 3 bytes after TPKT
        s7_offset = 7  # 4 (TPKT) + 3 (COTP DT)
        if len(response) > s7_offset and response[s7_offset] == 0x32:
            logger.info("S7 communication established with %s", ip)
        else:
            logger.warning("Unexpected S7 response from %s", ip)

        # Step 3: Read SZL 0x001C - Component Identification
        szl_req = build_s7_read_szl(0x001C, 0x0000)
        sock.send(szl_req)
        response = _recv_tpkt(sock)

        if response:
            szl_data = _parse_szl_001c(response)
            plc.plc_name = szl_data.get("plc_name", "")
            plc.module_name = szl_data.get("module_name", "")
            plc.serial_number = szl_data.get("serial_number", "")
            plc.copyright = szl_data.get("copyright", "")
            plc.module_type = szl_data.get("module_type", "")
            plc.raw_info["szl_001c"] = szl_data

        # Step 4: Read SZL 0x0011 - Module Identification
        szl_req = build_s7_read_szl(0x0011, 0x0000)
        sock.send(szl_req)
        response = _recv_tpkt(sock)

        if response:
            module_data = _parse_szl_0011(response)
            plc.order_number = module_data.get("order_number", "")
            plc.hardware_version = module_data.get("hardware_version", "")
            plc.firmware_version = module_data.get("firmware_version", "")
            plc.raw_info["szl_0011"] = module_data

        # Step 5: Read SZL 0x0132/0x0004 - CPU Protection Level
        szl_req = build_s7_read_szl(0x0132, 0x0004)
        sock.send(szl_req)
        response = _recv_tpkt(sock)

        if response:
            plc.protection_level = _parse_protection_level(response)

        # Determine PLC family
        plc.family = _determine_plc_family(plc.module_type, plc.order_number)

    except (OSError, socket.error, socket.timeout) as e:
        logger.error("Error during S7 enumeration of %s: %s", ip, e)
    finally:
        if sock:
            sock.close()

    return plc
