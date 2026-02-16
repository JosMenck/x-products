"""Command-line interface for the PLC Security Scanner.

Usage:
    plc-scan --target 192.168.1.0/24
    plc-scan --target 192.168.1.10 --s7-only
    plc-scan --target 192.168.1.0/24 --quick --output report.html
"""

from __future__ import annotations

import argparse
import logging
import sys
import uuid
from datetime import datetime

from plc_security_scanner.checks.network_checks import run_network_checks
from plc_security_scanner.checks.s7_checks import run_all_s7_checks
from plc_security_scanner.protocols.detector import detect_protocols
from plc_security_scanner.reporting.report import generate_html_report, generate_json_report
from plc_security_scanner.scanners.network_scanner import discover_network
from plc_security_scanner.scanners.s7_scanner import scan_s7_plc
from plc_security_scanner.utils.models import ScanResult

BANNER = r"""
  ____  _     ____   ____                  ____
 |  _ \| |   / ___| / ___|  ___ __ _ _ __ |  _ \ _ __ ___
 | |_) | |  | |     \___ \ / __/ _` | '_ \| |_) | '__/ _ \
 |  __/| |__| |___   ___) | (_| (_| | | | |  __/| | | (_) |
 |_|   |_____\____| |____/ \___\__,_|_| |_|_|   |_|  \___/

 PLC Security Scanner v0.1.0 - ICS/OT Security Assessment Tool
 For authorized security assessments only.
"""

DISCLAIMER = """
[!] WARNING: Only use this tool on networks and devices you OWN or have
    EXPLICIT WRITTEN AUTHORIZATION to test. Unauthorized scanning of
    industrial control systems can cause:
    - Equipment damage and safety hazards
    - Process disruptions and downtime
    - Legal consequences

    Ensure you have coordination with plant operations before scanning.
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="plc-scan",
        description="PLC Security Scanner - ICS/OT Security Assessment Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  plc-scan --target 192.168.1.10           Scan a single PLC\n"
            "  plc-scan --target 192.168.1.0/24         Scan a subnet\n"
            "  plc-scan --target 192.168.1.1-50 --quick Quick scan of a range\n"
            "  plc-scan --target 10.0.0.5 --s7-only     S7 PLC assessment only\n"
            "  plc-scan --target 10.0.0.0/24 -o report  Generate report files\n"
        ),
    )

    parser.add_argument(
        "--target", "-t",
        required=True,
        help="Target specification: IP, CIDR range, IP range, or hostname",
    )
    parser.add_argument(
        "--output", "-o",
        default=None,
        help="Output file base name (generates .json and .html reports)",
    )
    parser.add_argument(
        "--quick", "-q",
        action="store_true",
        help="Quick scan: only check most common ICS ports (102, 502, 4840, etc.)",
    )
    parser.add_argument(
        "--s7-only",
        action="store_true",
        help="Only perform S7/Siemens PLC assessment (skip network discovery)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=3.0,
        help="Socket timeout in seconds (default: 3.0)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=20,
        help="Max concurrent scanning threads (default: 20)",
    )
    parser.add_argument(
        "--no-banner-grab",
        action="store_true",
        help="Skip banner grabbing on open ports",
    )
    parser.add_argument(
        "--no-protocol-probe",
        action="store_true",
        help="Skip protocol-specific probing",
    )
    parser.add_argument(
        "--json-only",
        action="store_true",
        help="Only generate JSON report (no HTML)",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="count",
        default=0,
        help="Increase verbosity (-v for INFO, -vv for DEBUG)",
    )
    parser.add_argument(
        "--accept-disclaimer",
        action="store_true",
        help="Accept the usage disclaimer (skip interactive prompt)",
    )

    return parser


def setup_logging(verbosity: int) -> None:
    level = logging.WARNING
    if verbosity == 1:
        level = logging.INFO
    elif verbosity >= 2:
        level = logging.DEBUG

    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def print_findings_summary(result: ScanResult) -> None:
    """Print a colored summary of findings to the console."""
    summary = result.summary()
    severity_counts = summary["findings_by_severity"]

    print("\n" + "=" * 60)
    print("  SCAN RESULTS SUMMARY")
    print("=" * 60)
    print(f"  Hosts discovered:     {summary['total_hosts']}")
    print(f"  PLCs identified:      {summary['hosts_with_plc']}")
    print(f"  Total findings:       {summary['total_findings']}")
    print("-" * 60)
    print(f"  CRITICAL:  {severity_counts.get('CRITICAL', 0)}")
    print(f"  HIGH:      {severity_counts.get('HIGH', 0)}")
    print(f"  MEDIUM:    {severity_counts.get('MEDIUM', 0)}")
    print(f"  LOW:       {severity_counts.get('LOW', 0)}")
    print(f"  INFO:      {severity_counts.get('INFO', 0)}")
    print("=" * 60)

    # Print detailed findings grouped by severity
    for severity_name in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        severity_findings = [f for f in result.findings if f.severity.value == severity_name]
        if not severity_findings:
            continue
        print(f"\n--- {severity_name} ---")
        for f in severity_findings:
            cve = f" [{f.cve}]" if f.cve else ""
            print(f"  [{severity_name}]{cve} {f.title}")
            print(f"    Component: {f.affected_component}")
            print(f"    {f.description[:120]}...")
            print()


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    setup_logging(args.verbose)
    logger = logging.getLogger("plc_scanner")

    print(BANNER)

    # Disclaimer check
    if not args.accept_disclaimer:
        print(DISCLAIMER)
        try:
            response = input("Do you accept these terms and have authorization? [y/N]: ")
            if response.strip().lower() not in ("y", "yes"):
                print("Scan cancelled. You must accept the terms to proceed.")
                return 1
        except (EOFError, KeyboardInterrupt):
            print("\nScan cancelled.")
            return 1

    # Initialize scan result
    scan_id = f"scan-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:8]}"
    result = ScanResult(
        scan_id=scan_id,
        start_time=datetime.now(),
        target_range=args.target,
        scan_config={
            "quick": args.quick,
            "s7_only": args.s7_only,
            "timeout": args.timeout,
            "workers": args.workers,
        },
    )

    print(f"\n[*] Starting scan: {scan_id}")
    print(f"[*] Target: {args.target}")

    if args.s7_only:
        # S7-only mode: directly probe port 102
        print("[*] Mode: S7 PLC assessment only")
        from plc_security_scanner.utils.network import resolve_target_range
        from plc_security_scanner.utils.models import HostInfo, OpenPort

        ips = resolve_target_range(args.target)
        for ip in ips:
            print(f"[*] Probing S7 on {ip}:102...")
            plc_info = scan_s7_plc(ip, timeout=args.timeout)
            if plc_info.reachable:
                print(f"[+] S7 PLC found: {ip} ({plc_info.family.value})")
                print(f"    Module: {plc_info.module_type}")
                print(f"    Firmware: {plc_info.firmware_version}")
                print(f"    Order #: {plc_info.order_number}")
                print(f"    Protection: {plc_info.protection_level}")

                host = HostInfo(
                    ip=ip,
                    open_ports=[OpenPort(port=102, protocol="tcp", service="S7comm")],
                    plc_info=plc_info,
                    detected_protocols=["S7comm"],
                )
                result.hosts.append(host)
                result.findings.extend(run_all_s7_checks(host))
            else:
                print(f"[-] No S7 response from {ip}")

    else:
        # Full network scan mode
        print(f"[*] Mode: {'Quick' if args.quick else 'Full'} network scan")
        print(f"[*] Discovering hosts and open ports...")

        hosts = discover_network(
            target=args.target,
            quick=args.quick,
            timeout=args.timeout,
            max_workers=args.workers,
            grab_banners=not args.no_banner_grab,
        )

        print(f"[+] Found {len(hosts)} hosts with open ports")

        # Protocol detection
        if not args.no_protocol_probe:
            print("[*] Probing for industrial protocols...")
            for host in hosts:
                protocols = detect_protocols(host, timeout=args.timeout)
                if protocols:
                    print(f"[+] {host.ip}: {', '.join(protocols)}")

        # S7 PLC enumeration
        print("[*] Enumerating Siemens S7 PLCs...")
        for host in hosts:
            if any(p.port == 102 for p in host.open_ports):
                print(f"[*] Scanning S7 PLC at {host.ip}...")
                plc_info = scan_s7_plc(host.ip, timeout=args.timeout)
                host.plc_info = plc_info
                if plc_info.reachable:
                    print(f"[+] {host.ip}: {plc_info.family.value} | "
                          f"FW: {plc_info.firmware_version} | "
                          f"Protection: {plc_info.protection_level}")

        result.hosts = hosts

        # Run security checks
        print("[*] Running security checks...")
        for host in hosts:
            result.findings.extend(run_all_s7_checks(host))
        result.findings.extend(run_network_checks(hosts))

    result.end_time = datetime.now()

    # Print summary
    print_findings_summary(result)

    # Generate reports
    if args.output:
        base = args.output.rsplit(".", 1)[0] if "." in args.output else args.output
        json_path = generate_json_report(result, f"{base}.json")
        print(f"\n[+] JSON report: {json_path}")

        if not args.json_only:
            html_path = generate_html_report(result, f"{base}.html")
            print(f"[+] HTML report: {html_path}")
    else:
        # Always generate JSON to stdout-friendly location
        default_name = f"plc_scan_{result.scan_id}"
        json_path = generate_json_report(result, f"{default_name}.json")
        html_path = generate_html_report(result, f"{default_name}.html")
        print(f"\n[+] JSON report: {json_path}")
        print(f"[+] HTML report: {html_path}")

    duration = (result.end_time - result.start_time).total_seconds()
    print(f"\n[*] Scan completed in {duration:.1f}s")

    return 0


if __name__ == "__main__":
    sys.exit(main())
