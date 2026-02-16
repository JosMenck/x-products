"""Report generation for scan results.

Produces JSON and HTML reports summarizing discovered hosts,
security findings, and remediation recommendations.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path

from plc_security_scanner.utils.models import ScanResult, Severity

logger = logging.getLogger(__name__)


def generate_json_report(result: ScanResult, output_path: str) -> str:
    """Generate a JSON report file.

    Args:
        result: Complete scan result
        output_path: File path for the report

    Returns:
        Path to the generated report
    """
    report_data = result.to_dict()
    report_data["report_generated"] = datetime.now().isoformat()
    report_data["tool"] = "PLC Security Scanner v0.1.0"

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report_data, indent=2, default=str), encoding="utf-8")

    logger.info("JSON report written to %s", output_path)
    return str(path)


def _severity_color(severity: str) -> str:
    """Map severity to HTML color."""
    colors = {
        "CRITICAL": "#dc3545",
        "HIGH": "#fd7e14",
        "MEDIUM": "#ffc107",
        "LOW": "#28a745",
        "INFO": "#17a2b8",
    }
    return colors.get(severity, "#6c757d")


def _severity_badge(severity: str) -> str:
    """Generate an HTML badge for a severity level."""
    color = _severity_color(severity)
    return (
        f'<span style="background-color:{color};color:white;padding:2px 8px;'
        f'border-radius:4px;font-size:0.85em;font-weight:bold">{severity}</span>'
    )


def generate_html_report(result: ScanResult, output_path: str) -> str:
    """Generate an HTML report file.

    Args:
        result: Complete scan result
        output_path: File path for the report

    Returns:
        Path to the generated report
    """
    summary = result.summary()

    findings_by_severity = {}
    for f in result.findings:
        sev = f.severity.value
        if sev not in findings_by_severity:
            findings_by_severity[sev] = []
        findings_by_severity[sev].append(f)

    # Build findings HTML
    findings_html_parts = []
    for severity_name in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        if severity_name not in findings_by_severity:
            continue
        findings = findings_by_severity[severity_name]
        for f in findings:
            cve_html = f'<br><strong>CVE:</strong> {f.cve}' if f.cve else ""
            recommendation_html = f.recommendation.replace("\n", "<br>")
            findings_html_parts.append(f"""
            <div class="finding" style="border-left:4px solid {_severity_color(severity_name)};
                 padding:12px 16px;margin:12px 0;background:#f8f9fa;border-radius:4px">
                <div style="display:flex;justify-content:space-between;align-items:center">
                    <h3 style="margin:0">{f.title}</h3>
                    {_severity_badge(severity_name)}
                </div>
                <p style="margin:8px 0"><strong>Component:</strong> {f.affected_component}</p>
                <p style="margin:8px 0"><strong>Category:</strong> {f.category}{cve_html}</p>
                <p style="margin:8px 0">{f.description}</p>
                <div style="background:#e9ecef;padding:8px 12px;border-radius:4px;margin-top:8px">
                    <strong>Recommendation:</strong><br>{recommendation_html}
                </div>
            </div>
            """)

    findings_html = "\n".join(findings_html_parts)

    # Build hosts table
    hosts_rows = []
    for h in result.hosts:
        ports_str = ", ".join(f"{p.port}/{p.service}" for p in h.open_ports)
        protos_str = ", ".join(h.detected_protocols) if h.detected_protocols else "N/A"
        plc_str = ""
        if h.plc_info and h.plc_info.reachable:
            p = h.plc_info
            plc_str = f"{p.family.value} | FW: {p.firmware_version} | Protection: {p.protection_level}"
        hosts_rows.append(f"""
        <tr>
            <td>{h.ip}</td>
            <td>{h.hostname}</td>
            <td>{ports_str}</td>
            <td>{protos_str}</td>
            <td>{plc_str}</td>
        </tr>
        """)
    hosts_table = "\n".join(hosts_rows)

    # Summary counters
    sev_counts = summary.get("findings_by_severity", {})
    critical_count = sev_counts.get("CRITICAL", 0)
    high_count = sev_counts.get("HIGH", 0)
    medium_count = sev_counts.get("MEDIUM", 0)
    low_count = sev_counts.get("LOW", 0)
    info_count = sev_counts.get("INFO", 0)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PLC Security Scan Report - {result.scan_id}</title>
    <style>
        * {{ margin:0; padding:0; box-sizing:border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
                line-height:1.6; color:#333; background:#fff; }}
        .container {{ max-width:1100px; margin:0 auto; padding:20px; }}
        h1 {{ color:#1a1a2e; border-bottom:3px solid #e94560; padding-bottom:10px; margin-bottom:20px; }}
        h2 {{ color:#1a1a2e; margin:24px 0 12px 0; }}
        .summary-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr));
                         gap:12px; margin:16px 0; }}
        .summary-card {{ text-align:center; padding:16px; border-radius:8px; color:white;
                         font-weight:bold; }}
        .summary-card .count {{ font-size:2em; display:block; }}
        .summary-card .label {{ font-size:0.85em; opacity:0.9; }}
        table {{ width:100%; border-collapse:collapse; margin:12px 0; }}
        th, td {{ padding:10px 12px; border:1px solid #dee2e6; text-align:left; font-size:0.9em; }}
        th {{ background:#1a1a2e; color:white; }}
        tr:nth-child(even) {{ background:#f8f9fa; }}
        .meta {{ color:#666; font-size:0.9em; margin:4px 0; }}
        .disclaimer {{ background:#fff3cd; border:1px solid #ffc107; padding:12px; border-radius:4px;
                       margin:20px 0; font-size:0.9em; }}
        @media print {{ body {{ font-size:12px; }} .container {{ max-width:100%; }} }}
    </style>
</head>
<body>
<div class="container">
    <h1>PLC Security Scan Report</h1>
    <p class="meta"><strong>Scan ID:</strong> {result.scan_id}</p>
    <p class="meta"><strong>Target:</strong> {result.target_range}</p>
    <p class="meta"><strong>Start:</strong> {result.start_time.isoformat()}</p>
    <p class="meta"><strong>End:</strong> {result.end_time.isoformat() if result.end_time else 'N/A'}</p>
    <p class="meta"><strong>Generated:</strong> {datetime.now().isoformat()}</p>

    <div class="disclaimer">
        <strong>Disclaimer:</strong> This report is generated by an automated security scanning tool
        and should be reviewed by a qualified ICS/OT security professional. Findings should be
        validated before taking remediation actions on production systems.
    </div>

    <h2>Summary</h2>
    <div class="summary-grid">
        <div class="summary-card" style="background:#6c757d">
            <span class="count">{summary['total_hosts']}</span>
            <span class="label">Hosts Found</span>
        </div>
        <div class="summary-card" style="background:#0d6efd">
            <span class="count">{summary['hosts_with_plc']}</span>
            <span class="label">PLCs Identified</span>
        </div>
        <div class="summary-card" style="background:{_severity_color('CRITICAL')}">
            <span class="count">{critical_count}</span>
            <span class="label">Critical</span>
        </div>
        <div class="summary-card" style="background:{_severity_color('HIGH')}">
            <span class="count">{high_count}</span>
            <span class="label">High</span>
        </div>
        <div class="summary-card" style="background:{_severity_color('MEDIUM')}">
            <span class="count">{medium_count}</span>
            <span class="label">Medium</span>
        </div>
        <div class="summary-card" style="background:{_severity_color('LOW')}">
            <span class="count">{low_count}</span>
            <span class="label">Low</span>
        </div>
        <div class="summary-card" style="background:{_severity_color('INFO')}">
            <span class="count">{info_count}</span>
            <span class="label">Info</span>
        </div>
    </div>

    <h2>Discovered Hosts</h2>
    <table>
        <thead>
            <tr>
                <th>IP Address</th>
                <th>Hostname</th>
                <th>Open Ports</th>
                <th>Protocols</th>
                <th>PLC Info</th>
            </tr>
        </thead>
        <tbody>
            {hosts_table}
        </tbody>
    </table>

    <h2>Security Findings ({summary['total_findings']} total)</h2>
    {findings_html}

    <hr style="margin:30px 0">
    <p class="meta" style="text-align:center">
        Generated by PLC Security Scanner v0.1.0 |
        For authorized security assessments only
    </p>
</div>
</body>
</html>"""

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")

    logger.info("HTML report written to %s", output_path)
    return str(path)
