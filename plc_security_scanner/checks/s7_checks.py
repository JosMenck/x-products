"""Security checks specific to Siemens S7 PLCs.

Evaluates PLC configuration and firmware against known vulnerabilities,
best practices, and common misconfigurations.
"""

from __future__ import annotations

import logging

from plc_security_scanner.utils.models import Finding, HostInfo, PLCFamily, PLCInfo, Severity

logger = logging.getLogger(__name__)

# Known vulnerable firmware versions for S7 families
# Source: Siemens Product CERT advisories (SSA advisories)
KNOWN_VULNERABLE_FIRMWARE: dict[PLCFamily, list[dict]] = {
    PLCFamily.S7_300: [
        {
            "max_version": "3.2.12",
            "cve": "CVE-2019-13945",
            "title": "S7-300 CPU - Improper Access Control",
            "description": (
                "S7-300 CPU firmware versions prior to V3.X.17 are vulnerable to "
                "improper access control allowing an attacker to bypass the protection "
                "level configured for the CPU. An unauthenticated attacker with network "
                "access to port 102/tcp could read and write data from the PLC."
            ),
            "severity": Severity.CRITICAL,
        },
        {
            "max_version": "3.3.17",
            "cve": "CVE-2019-10929",
            "title": "S7-300 - Cryptographic Key Vulnerability",
            "description": (
                "The S7 communication between S7-300 PLCs and engineering stations "
                "uses an insecure cryptographic mechanism. An attacker in a man-in-the-"
                "middle position could extract session keys and manipulate PLC communications."
            ),
            "severity": Severity.HIGH,
        },
        {
            "max_version": "99.99.99",  # Affects all S7-300 (design limitation)
            "cve": "CVE-2019-13945",
            "title": "S7-300 - No Authentication for S7comm Protocol",
            "description": (
                "S7-300 CPUs do not support secure S7 communication (TLS). "
                "All S7comm traffic is unencrypted and unauthenticated, allowing "
                "any network-accessible host to read/write PLC memory, start/stop the CPU, "
                "and upload/download program blocks."
            ),
            "severity": Severity.HIGH,
        },
    ],
    PLCFamily.S7_1500: [
        {
            "max_version": "2.8.1",
            "cve": "CVE-2019-10929",
            "title": "S7-1500 - Cryptographic Key Vulnerability",
            "description": (
                "S7-1500 firmware versions before V2.8.1 use predictable cryptographic "
                "keys for S7 communication. An attacker could intercept and manipulate "
                "PLC communication sessions."
            ),
            "severity": Severity.HIGH,
        },
        {
            "max_version": "2.9.2",
            "cve": "CVE-2021-37185",
            "title": "S7-1500 - Memory Protection Bypass",
            "description": (
                "Multiple S7-1500 CPU firmware versions before V2.9.2 contain a "
                "vulnerability that could allow an attacker to bypass memory protection "
                "and execute arbitrary code on the PLC CPU."
            ),
            "severity": Severity.CRITICAL,
        },
        {
            "max_version": "2.9.4",
            "cve": "CVE-2022-38465",
            "title": "S7-1500 - Hardcoded Cryptographic Key Extraction",
            "description": (
                "Siemens S7-1500 CPUs use a global hardcoded cryptographic key to "
                "protect confidential configuration data. An attacker who extracts "
                "this key could decrypt firmware, extract and forge program blocks, "
                "and compromise the integrity of all S7-1500 CPUs."
            ),
            "severity": Severity.CRITICAL,
        },
        {
            "max_version": "3.0.0",
            "cve": "CVE-2023-25910",
            "title": "S7-1500 - TIA Portal Connection Vulnerability",
            "description": (
                "Certain S7-1500 firmware versions contain a vulnerability in "
                "the connection handling of the web server. An attacker could "
                "cause a denial of service condition on the web server."
            ),
            "severity": Severity.MEDIUM,
        },
    ],
    PLCFamily.S7_1200: [
        {
            "max_version": "4.5.0",
            "cve": "CVE-2021-37185",
            "title": "S7-1200 - Memory Protection Bypass",
            "description": (
                "S7-1200 firmware versions before V4.5.0 contain a vulnerability that "
                "could allow memory protection bypass."
            ),
            "severity": Severity.HIGH,
        },
    ],
}


def _parse_firmware_version(version_str: str) -> tuple[int, ...]:
    """Parse a firmware version string like 'V2.8.1' into comparable tuple."""
    cleaned = version_str.strip().upper().lstrip("V")
    parts = []
    for part in cleaned.split("."):
        try:
            parts.append(int(part))
        except ValueError:
            parts.append(0)
    return tuple(parts)


def _version_lte(version: str, max_version: str) -> bool:
    """Check if version is less than or equal to max_version."""
    try:
        v = _parse_firmware_version(version)
        m = _parse_firmware_version(max_version)
        return v <= m
    except (ValueError, IndexError):
        return False


def check_firmware_vulnerabilities(plc: PLCInfo) -> list[Finding]:
    """Check PLC firmware against known CVEs."""
    findings: list[Finding] = []

    if plc.family not in KNOWN_VULNERABLE_FIRMWARE:
        return findings

    if not plc.firmware_version:
        findings.append(
            Finding(
                title="Unable to Determine Firmware Version",
                severity=Severity.MEDIUM,
                description=(
                    f"Could not determine the firmware version of the PLC at {plc.ip}. "
                    "This may indicate access restrictions or an unusual configuration. "
                    "Without a known firmware version, vulnerability assessment is limited."
                ),
                recommendation=(
                    "Manually verify the firmware version using TIA Portal or "
                    "STEP 7 and compare against Siemens Product CERT advisories."
                ),
                category="Firmware",
                affected_component=f"{plc.family.value} at {plc.ip}",
            )
        )
        return findings

    for vuln in KNOWN_VULNERABLE_FIRMWARE[plc.family]:
        if _version_lte(plc.firmware_version, vuln["max_version"]):
            findings.append(
                Finding(
                    title=vuln["title"],
                    severity=vuln["severity"],
                    description=vuln["description"],
                    recommendation=(
                        f"Update firmware to the latest version available from Siemens. "
                        f"Current version: {plc.firmware_version}. "
                        f"Consult Siemens advisory for {vuln['cve']} for specific patching guidance."
                    ),
                    category="Firmware Vulnerability",
                    cve=vuln["cve"],
                    affected_component=f"{plc.family.value} at {plc.ip} ({plc.firmware_version})",
                    details={
                        "firmware_version": plc.firmware_version,
                        "plc_family": plc.family.value,
                    },
                )
            )

    return findings


def check_protection_level(plc: PLCInfo) -> list[Finding]:
    """Check the CPU protection level configuration."""
    findings: list[Finding] = []

    if plc.protection_level == -1:
        findings.append(
            Finding(
                title="CPU Protection Level Unknown",
                severity=Severity.MEDIUM,
                description=(
                    f"Could not determine the protection level of the PLC at {plc.ip}. "
                    "Verify the access level configuration manually."
                ),
                recommendation=(
                    "Check the protection level configuration in TIA Portal or STEP 7. "
                    "Ensure access protection is enabled with a strong password."
                ),
                category="Access Control",
                affected_component=f"{plc.family.value} at {plc.ip}",
            )
        )
    elif plc.protection_level <= 1:
        findings.append(
            Finding(
                title="PLC Has No Access Protection",
                severity=Severity.CRITICAL,
                description=(
                    f"The PLC at {plc.ip} ({plc.family.value}) has no access protection "
                    f"configured (protection level: {plc.protection_level}). "
                    "Any host with network access to port 102 can read/write PLC memory, "
                    "download/upload program blocks, and start/stop the CPU. "
                    "This is the most common and dangerous misconfiguration in S7 PLCs."
                ),
                recommendation=(
                    "Configure CPU access protection in TIA Portal / STEP 7:\n"
                    "1. Set a strong access password for the CPU\n"
                    "2. Enable 'Full access (no protection)' only for authorized engineering stations\n"
                    "3. For S7-1500: Enable 'Access level' with individual HMI/OPC passwords\n"
                    "4. Consider enabling 'Secure communication' for S7-1500 V2.0+\n"
                    "5. Implement network segmentation to limit access to port 102"
                ),
                category="Access Control",
                affected_component=f"{plc.family.value} at {plc.ip}",
                details={"protection_level": plc.protection_level},
            )
        )
    elif plc.protection_level == 2:
        findings.append(
            Finding(
                title="PLC Has Read-Only Protection",
                severity=Severity.MEDIUM,
                description=(
                    f"The PLC at {plc.ip} has read protection (level 2). "
                    "While reading program blocks is restricted, write operations "
                    "may still be possible depending on the S7 family."
                ),
                recommendation=(
                    "Consider upgrading to full read/write protection (level 3) "
                    "and verify that the protection password is strong. "
                    "For S7-1500, use the complete access level configuration "
                    "with individual passwords per access type."
                ),
                category="Access Control",
                affected_component=f"{plc.family.value} at {plc.ip}",
                details={"protection_level": plc.protection_level},
            )
        )
    elif plc.protection_level >= 3:
        findings.append(
            Finding(
                title="PLC Has Read/Write Protection Enabled",
                severity=Severity.INFO,
                description=(
                    f"The PLC at {plc.ip} has access protection level {plc.protection_level}. "
                    "This is a good security configuration. Ensure the protection password "
                    "is strong and not shared widely."
                ),
                recommendation=(
                    "Maintain this configuration. Periodically rotate the access password. "
                    "Ensure password is not stored in plaintext in project files."
                ),
                category="Access Control",
                affected_component=f"{plc.family.value} at {plc.ip}",
                details={"protection_level": plc.protection_level},
            )
        )

    return findings


def check_network_exposure(host: HostInfo) -> list[Finding]:
    """Check for risky network services exposed on the PLC host."""
    findings: list[Finding] = []
    open_port_numbers = {p.port for p in host.open_ports}

    # Check for Telnet
    if 23 in open_port_numbers:
        findings.append(
            Finding(
                title="Telnet Service Exposed",
                severity=Severity.HIGH,
                description=(
                    f"Telnet (port 23) is open on {host.ip}. Telnet transmits all data "
                    "including credentials in plaintext. This is especially dangerous in "
                    "an OT environment as it could allow an attacker to gain shell access "
                    "to the PLC or network device."
                ),
                recommendation=(
                    "Disable Telnet and use SSH instead if remote CLI access is required. "
                    "If Telnet cannot be disabled, restrict access via firewall rules "
                    "and network segmentation."
                ),
                category="Network Services",
                affected_component=f"{host.ip}:23",
            )
        )

    # Check for FTP
    if 21 in open_port_numbers:
        findings.append(
            Finding(
                title="FTP Service Exposed",
                severity=Severity.HIGH,
                description=(
                    f"FTP (port 21) is open on {host.ip}. FTP transmits credentials and "
                    "data in plaintext. On PLCs, FTP is sometimes used for firmware updates "
                    "or program transfers, making it a critical attack vector."
                ),
                recommendation=(
                    "Disable FTP if not required. If file transfer is needed, use SFTP/SCP. "
                    "For Siemens PLCs, prefer using TIA Portal for program transfers "
                    "over the S7 protocol instead of FTP."
                ),
                category="Network Services",
                affected_component=f"{host.ip}:21",
            )
        )

    # Check for unencrypted HTTP
    if 80 in open_port_numbers or 8080 in open_port_numbers:
        http_ports = [p for p in [80, 8080] if p in open_port_numbers]
        findings.append(
            Finding(
                title="Unencrypted Web Interface Exposed",
                severity=Severity.MEDIUM,
                description=(
                    f"HTTP web interface is accessible on {host.ip} (ports: {http_ports}). "
                    "The S7-1500 web server provides diagnostic information and may allow "
                    "configuration changes. Unencrypted HTTP exposes credentials and data "
                    "to network eavesdropping."
                ),
                recommendation=(
                    "Enable HTTPS on the PLC web server and disable HTTP. "
                    "For S7-1500: Configure the web server to use HTTPS only in TIA Portal. "
                    "Restrict access to the web interface using firewall rules."
                ),
                category="Network Services",
                affected_component=f"{host.ip}:{http_ports}",
            )
        )

    # Check for SNMP
    if 161 in open_port_numbers:
        findings.append(
            Finding(
                title="SNMP Service Exposed",
                severity=Severity.MEDIUM,
                description=(
                    f"SNMP (port 161) is accessible on {host.ip}. If using SNMPv1/v2c, "
                    "community strings are sent in cleartext. SNMP can reveal detailed "
                    "device information and potentially allow configuration changes."
                ),
                recommendation=(
                    "Disable SNMP if not required. If SNMP is needed, use SNMPv3 with "
                    "authentication and encryption. Change default community strings "
                    "('public'/'private') to strong, unique values."
                ),
                category="Network Services",
                affected_component=f"{host.ip}:161",
            )
        )

    # Check for MQTT (IIoT)
    if 1883 in open_port_numbers:
        findings.append(
            Finding(
                title="Unencrypted MQTT Broker Exposed",
                severity=Severity.HIGH,
                description=(
                    f"MQTT broker (port 1883) is accessible on {host.ip} without TLS. "
                    "MQTT is increasingly used in IIoT/Industry 4.0 setups. An unencrypted "
                    "MQTT broker could expose process data and allow unauthorized control "
                    "message injection."
                ),
                recommendation=(
                    "Enable TLS on the MQTT broker (port 8883). "
                    "Configure MQTT authentication with strong credentials. "
                    "Use MQTT ACLs to restrict topic access per client."
                ),
                category="Network Services",
                affected_component=f"{host.ip}:1883",
            )
        )

    # Check for S7 port open (always a finding worth noting)
    if 102 in open_port_numbers:
        findings.append(
            Finding(
                title="S7comm Port Accessible",
                severity=Severity.INFO,
                description=(
                    f"S7comm port (102/tcp) is accessible on {host.ip}. This is expected "
                    "for Siemens PLCs but ensure access is limited to authorized "
                    "engineering stations and HMIs only."
                ),
                recommendation=(
                    "Implement network segmentation to restrict access to port 102. "
                    "Only authorized engineering stations and HMI panels should have "
                    "network access to this port. Consider using industrial firewalls "
                    "(e.g., Siemens SCALANCE S) for deep packet inspection of S7 traffic."
                ),
                category="Network Services",
                affected_component=f"{host.ip}:102",
            )
        )

    return findings


def check_s7_300_specific(plc: PLCInfo) -> list[Finding]:
    """Security checks specific to S7-300 series."""
    findings: list[Finding] = []

    if plc.family != PLCFamily.S7_300:
        return findings

    findings.append(
        Finding(
            title="S7-300 Has No Secure Communication Support",
            severity=Severity.HIGH,
            description=(
                f"The S7-300 at {plc.ip} does not support encrypted or authenticated "
                "S7 communication. The S7-300 series is end-of-life and lacks modern "
                "security features available in S7-1500. All S7comm traffic to this PLC "
                "can be intercepted and manipulated by any device on the same network."
            ),
            recommendation=(
                "1. Plan migration to S7-1500 with secure communication enabled\n"
                "2. Until migration: Implement strict network segmentation\n"
                "3. Deploy industrial IDS/IPS to monitor S7 traffic anomalies\n"
                "4. Use SCALANCE S or similar industrial firewall for access control\n"
                "5. Ensure the PLC is on a dedicated VLAN with restricted access"
            ),
            category="Architecture",
            affected_component=f"S7-300 at {plc.ip}",
        )
    )

    return findings


def check_s7_1500_specific(plc: PLCInfo) -> list[Finding]:
    """Security checks specific to S7-1500 series."""
    findings: list[Finding] = []

    if plc.family != PLCFamily.S7_1500:
        return findings

    # S7-1500 supports secure communication - check if it might be disabled
    if plc.protection_level <= 1:
        findings.append(
            Finding(
                title="S7-1500 Secure Communication Likely Not Configured",
                severity=Severity.HIGH,
                description=(
                    f"The S7-1500 at {plc.ip} appears to have no access protection. "
                    "S7-1500 supports access levels and secure PG/PC communication "
                    "but these features need to be explicitly configured in TIA Portal. "
                    "Without these, the PLC is as vulnerable as legacy S7-300 models."
                ),
                recommendation=(
                    "Configure the following in TIA Portal:\n"
                    "1. Protection > Access level: Set appropriate access levels with passwords\n"
                    "2. Protection > Connection mechanisms: Enable 'Permit access only with PUT/GET'\n"
                    "3. For FW V2.0+: Enable 'Only allow secure PG/PC and HMI connections'\n"
                    "4. Web server: Enable HTTPS only, set web server access password\n"
                    "5. Enable CPU display access protection"
                ),
                category="Configuration",
                affected_component=f"S7-1500 at {plc.ip}",
            )
        )

    return findings


def run_all_s7_checks(host: HostInfo) -> list[Finding]:
    """Run all S7-related security checks on a host."""
    findings: list[Finding] = []

    plc = host.plc_info
    if not plc or not plc.reachable:
        return findings

    findings.extend(check_firmware_vulnerabilities(plc))
    findings.extend(check_protection_level(plc))
    findings.extend(check_network_exposure(host))
    findings.extend(check_s7_300_specific(plc))
    findings.extend(check_s7_1500_specific(plc))

    return findings
