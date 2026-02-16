# PLC Security Scanner

ICS/OT security assessment tool for identifying vulnerabilities and misconfigurations in Siemens S7 PLCs and industrial networks.

> **WARNING**: Only use this tool on networks and devices you **own** or have **explicit written authorization** to test. Unauthorized scanning of industrial control systems can cause equipment damage, safety hazards, process disruptions, and legal consequences.

## Features

- **S7 PLC Enumeration**: Identifies Siemens S7-300 and S7-1500 PLCs via S7comm protocol, extracts firmware version, module info, serial number, and CPU protection level
- **Network Discovery**: Scans for 20+ common ICS/OT ports (S7comm, Modbus TCP, OPC UA, EtherNet/IP, PROFINET, IEC 104, BACnet, DNP3)
- **Vulnerability Assessment**: Checks firmware against known CVEs (Siemens Product CERT advisories), identifies misconfigurations and weak protection levels
- **Protocol Detection**: Confirms industrial protocols with protocol-specific probes (not just port-based identification)
- **Security Checks**: IT/OT convergence detection, exposed dangerous services (Telnet, FTP, unencrypted MQTT), network architecture analysis
- **Reporting**: Generates HTML and JSON reports with findings, severity ratings, CVE references, and remediation guidance

## Supported Devices

| PLC Family | Enumeration | CVE Checks | Protection Level |
|------------|:-----------:|:----------:|:----------------:|
| S7-300     | Yes         | Yes        | Yes              |
| S7-400     | Yes         | Basic      | Yes              |
| S7-1200    | Yes         | Yes        | Yes              |
| S7-1500    | Yes         | Yes        | Yes              |

## Installation

```bash
# Clone and install
git clone <repo-url>
cd x-products
pip install -e .

# Or install with dev dependencies
pip install -e ".[dev]"
```

### Dependencies

- **python-snap7**: Siemens S7 communication library (optional, for advanced features)
- **scapy**: Network packet manipulation (optional, for advanced protocol analysis)

The core scanner works with Python standard library only (sockets, struct) and does not require these optional dependencies for basic scanning.

## Usage

### Basic Commands

```bash
# Scan a single PLC
plc-scan --target 192.168.1.10

# Scan a subnet
plc-scan --target 192.168.1.0/24

# Quick scan (common ICS ports only)
plc-scan --target 192.168.1.0/24 --quick

# S7-only assessment (skip full port scan)
plc-scan --target 192.168.1.10 --s7-only

# Scan a range with custom output
plc-scan --target 192.168.1.1-50 --output my_report

# Verbose output
plc-scan --target 192.168.1.10 -vv

# Non-interactive (skip disclaimer prompt)
plc-scan --target 192.168.1.10 --accept-disclaimer
```

### Run as Python Module

```bash
python -m plc_security_scanner --target 192.168.1.10
```

### Options

| Flag                   | Description                                    |
|------------------------|------------------------------------------------|
| `--target, -t`         | Target IP, CIDR, range, or hostname (required) |
| `--output, -o`         | Output report base filename                    |
| `--quick, -q`          | Scan only the most common ICS ports            |
| `--s7-only`            | S7 PLC assessment only (no network scan)       |
| `--timeout`            | Socket timeout in seconds (default: 3.0)       |
| `--workers`            | Max concurrent threads (default: 20)           |
| `--no-banner-grab`     | Skip banner grabbing                           |
| `--no-protocol-probe`  | Skip protocol-specific probing                 |
| `--json-only`          | Generate JSON report only                      |
| `-v, -vv`              | Increase verbosity                             |
| `--accept-disclaimer`  | Skip interactive disclaimer                    |

## Output

The scanner generates two report files:

- **JSON report** (`.json`): Machine-readable results for integration with other tools
- **HTML report** (`.html`): Visual report with severity-coded findings, host inventory, and remediation guidance

## Architecture

```
plc_security_scanner/
├── cli.py                  # CLI entry point
├── scanners/
│   ├── s7_scanner.py       # S7comm protocol scanner (SZL reads)
│   └── network_scanner.py  # Port scanner with ICS port database
├── checks/
│   ├── s7_checks.py        # S7 vulnerability & config checks
│   └── network_checks.py   # Network architecture checks
├── protocols/
│   └── detector.py         # Protocol fingerprinting probes
├── reporting/
│   └── report.py           # JSON and HTML report generators
└── utils/
    ├── models.py           # Data models (Finding, PLCInfo, etc.)
    └── network.py          # Network utilities & S7 packet builders
```

## Security Checks Performed

### S7 PLC Checks
- Firmware version vs. known CVEs (CVE-2019-13945, CVE-2019-10929, CVE-2021-37185, CVE-2022-38465, CVE-2023-25910)
- CPU protection level (no protection, read-only, read/write)
- S7-300 lack of secure communication (architectural limitation)
- S7-1500 secure communication configuration

### Network Checks
- Dangerous services: Telnet, FTP, unencrypted HTTP, SNMP, unencrypted MQTT
- IT/OT convergence (hosts exposing both IT and OT services)
- Multiple protocol exposure on single hosts
- Modbus TCP (inherently unauthenticated) deployment scale

## ICS Security Standards Reference

This tool's checks align with:
- **IEC 62443**: Industrial communication networks security
- **NIST SP 800-82**: Guide to ICS Security
- **Purdue Model**: Network segmentation for industrial environments
- **Siemens Product CERT**: Vendor-specific advisories (SSA)

## Disclaimer

This tool is intended for **defensive security assessments** by authorized personnel. The authors are not responsible for misuse. Always:

1. Obtain written authorization before scanning
2. Coordinate with plant operations and safety personnel
3. Test in non-production environments first when possible
4. Follow your organization's change management procedures
5. Be aware that active scanning may affect PLC operation

## License

MIT
