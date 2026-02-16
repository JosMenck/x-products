"""Data models used across the scanner."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime


class Severity(enum.Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class PLCFamily(enum.Enum):
    S7_300 = "S7-300"
    S7_400 = "S7-400"
    S7_1200 = "S7-1200"
    S7_1500 = "S7-1500"
    UNKNOWN = "Unknown"


@dataclass
class Finding:
    """A single security finding."""

    title: str
    severity: Severity
    description: str
    recommendation: str
    category: str
    cve: str | None = None
    affected_component: str = ""
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "severity": self.severity.value,
            "description": self.description,
            "recommendation": self.recommendation,
            "category": self.category,
            "cve": self.cve,
            "affected_component": self.affected_component,
            "details": self.details,
        }


@dataclass
class PLCInfo:
    """Information gathered about a PLC."""

    ip: str
    port: int = 102
    family: PLCFamily = PLCFamily.UNKNOWN
    module_type: str = ""
    firmware_version: str = ""
    serial_number: str = ""
    hardware_version: str = ""
    order_number: str = ""
    plc_name: str = ""
    module_name: str = ""
    copyright: str = ""
    protection_level: int = -1
    cpu_state: str = ""
    reachable: bool = False
    raw_info: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "port": self.port,
            "family": self.family.value,
            "module_type": self.module_type,
            "firmware_version": self.firmware_version,
            "serial_number": self.serial_number,
            "hardware_version": self.hardware_version,
            "order_number": self.order_number,
            "plc_name": self.plc_name,
            "module_name": self.module_name,
            "protection_level": self.protection_level,
            "cpu_state": self.cpu_state,
            "reachable": self.reachable,
        }


@dataclass
class OpenPort:
    """A detected open port."""

    port: int
    protocol: str
    service: str
    banner: str = ""


@dataclass
class HostInfo:
    """Information about a discovered host."""

    ip: str
    hostname: str = ""
    mac_address: str = ""
    open_ports: list[OpenPort] = field(default_factory=list)
    plc_info: PLCInfo | None = None
    detected_protocols: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        result = {
            "ip": self.ip,
            "hostname": self.hostname,
            "mac_address": self.mac_address,
            "open_ports": [
                {"port": p.port, "protocol": p.protocol, "service": p.service, "banner": p.banner}
                for p in self.open_ports
            ],
            "detected_protocols": self.detected_protocols,
        }
        if self.plc_info:
            result["plc_info"] = self.plc_info.to_dict()
        return result


@dataclass
class ScanResult:
    """Complete result of a security scan."""

    scan_id: str
    start_time: datetime
    end_time: datetime | None = None
    target_range: str = ""
    hosts: list[HostInfo] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    scan_config: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "scan_id": self.scan_id,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "target_range": self.target_range,
            "hosts": [h.to_dict() for h in self.hosts],
            "findings": [f.to_dict() for f in self.findings],
            "summary": self.summary(),
            "scan_config": self.scan_config,
        }

    def summary(self) -> dict:
        severity_counts = {}
        for f in self.findings:
            severity_counts[f.severity.value] = severity_counts.get(f.severity.value, 0) + 1
        return {
            "total_hosts": len(self.hosts),
            "total_findings": len(self.findings),
            "findings_by_severity": severity_counts,
            "hosts_with_plc": sum(1 for h in self.hosts if h.plc_info and h.plc_info.reachable),
        }
