"""Network-level security checks for ICS/OT environments.

Evaluates network architecture, protocol exposure, and common
misconfigurations in industrial networks.
"""

from __future__ import annotations

import logging

from plc_security_scanner.utils.models import Finding, HostInfo, Severity

logger = logging.getLogger(__name__)


def check_multiple_protocols(host: HostInfo) -> list[Finding]:
    """Check if a host exposes multiple industrial protocols.

    A single device exposing many different protocols increases the
    attack surface significantly.
    """
    findings: list[Finding] = []
    ics_services = []

    ics_protocol_ports = {102, 502, 44818, 4840, 2404, 20000, 34962, 47808}
    for port_info in host.open_ports:
        if port_info.port in ics_protocol_ports:
            ics_services.append(f"{port_info.service} ({port_info.port})")

    if len(ics_services) >= 3:
        findings.append(
            Finding(
                title="Multiple Industrial Protocols Exposed",
                severity=Severity.MEDIUM,
                description=(
                    f"Host {host.ip} exposes {len(ics_services)} industrial protocols: "
                    f"{', '.join(ics_services)}. Each protocol represents an independent "
                    "attack surface. A compromised protocol could be used to pivot to "
                    "others on the same device."
                ),
                recommendation=(
                    "Review whether all exposed protocols are required. Disable unused "
                    "protocols and services. Apply protocol-specific access controls "
                    "and consider dedicated network segments for each protocol."
                ),
                category="Network Architecture",
                affected_component=host.ip,
                details={"protocols": ics_services},
            )
        )

    return findings


def check_it_ot_convergence(hosts: list[HostInfo]) -> list[Finding]:
    """Check for signs of IT/OT network convergence risks.

    Identifies hosts that expose both IT services (SSH, HTTP, SMTP)
    and OT services (S7, Modbus, etc.) which may indicate poor segmentation.
    """
    findings: list[Finding] = []

    it_ports = {22, 23, 25, 53, 80, 443, 3306, 3389, 5432, 8080, 8443}
    ot_ports = {102, 502, 44818, 4840, 2404, 20000, 34962, 47808}

    for host in hosts:
        host_ports = {p.port for p in host.open_ports}
        has_it = bool(host_ports & it_ports)
        has_ot = bool(host_ports & ot_ports)

        if has_it and has_ot:
            it_services = [
                f"{p.service} ({p.port})" for p in host.open_ports if p.port in it_ports
            ]
            ot_services = [
                f"{p.service} ({p.port})" for p in host.open_ports if p.port in ot_ports
            ]
            findings.append(
                Finding(
                    title="IT/OT Convergence Detected",
                    severity=Severity.HIGH,
                    description=(
                        f"Host {host.ip} exposes both IT services ({', '.join(it_services)}) "
                        f"and OT services ({', '.join(ot_services)}). This suggests the "
                        "device is accessible from both IT and OT networks, violating the "
                        "Purdue Model principle of network segmentation. Compromising an "
                        "IT service could allow pivoting to OT protocols."
                    ),
                    recommendation=(
                        "1. Implement the Purdue Model / IEC 62443 zone and conduit architecture\n"
                        "2. Place OT devices in dedicated network segments/VLANs\n"
                        "3. Use a DMZ between IT and OT networks\n"
                        "4. Deploy industrial firewalls at zone boundaries\n"
                        "5. Disable unnecessary IT services on OT devices"
                    ),
                    category="Network Architecture",
                    affected_component=host.ip,
                    details={"it_services": it_services, "ot_services": ot_services},
                )
            )

    return findings


def check_default_ports(hosts: list[HostInfo]) -> list[Finding]:
    """Check if standard/default ports are in use (vs. non-standard ports).

    Not a direct vulnerability, but informational for hardening.
    """
    findings: list[Finding] = []

    modbus_hosts = [h for h in hosts if any(p.port == 502 for p in h.open_ports)]
    if len(modbus_hosts) > 3:
        findings.append(
            Finding(
                title="Multiple Modbus TCP Devices Detected",
                severity=Severity.INFO,
                description=(
                    f"Found {len(modbus_hosts)} hosts with Modbus TCP (port 502) open. "
                    "Modbus TCP has no built-in authentication or encryption. All devices "
                    f"are: {', '.join(h.ip for h in modbus_hosts)}"
                ),
                recommendation=(
                    "Modbus TCP does not support authentication. Protect Modbus devices "
                    "with network segmentation and industrial firewalls. Consider deploying "
                    "a Modbus-aware IDS to detect unauthorized function codes."
                ),
                category="Protocol Security",
                affected_component="Modbus TCP network",
            )
        )

    return findings


def run_network_checks(hosts: list[HostInfo]) -> list[Finding]:
    """Run all network-level security checks."""
    findings: list[Finding] = []

    for host in hosts:
        findings.extend(check_multiple_protocols(host))

    findings.extend(check_it_ot_convergence(hosts))
    findings.extend(check_default_ports(hosts))

    return findings
