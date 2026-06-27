import json
from datetime import datetime


def get_summary(findings):
    """Get severity summary from findings list."""
    summary = {
        "total": len(findings),
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0
    }

    for finding in findings:
        severity = finding.get("severity", "Low")
        if severity == "Critical":
            summary["critical"] += 1
        elif severity == "High":
            summary["high"] += 1
        elif severity == "Medium":
            summary["medium"] += 1
        elif severity == "Low":
            summary["low"] += 1
        else:
            summary["info"] += 1

    return summary


def generate_report(findings, filename="scan_report.txt", target_url=""):
    """Generate a text file security scan report."""
    summary = get_summary(findings)

    with open(filename, "w") as file:
        file.write("=" * 60 + "\n")
        file.write("         WEB SECURITY SCANNER REPORT\n")
        file.write("=" * 60 + "\n\n")

        file.write(f"Target URL: {target_url}\n")
        file.write(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        file.write(f"Total Findings: {summary['total']}\n\n")

        file.write("-" * 40 + "\n")
        file.write("SEVERITY SUMMARY\n")
        file.write("-" * 40 + "\n")
        file.write(f"  Critical: {summary['critical']}\n")
        file.write(f"  High:     {summary['high']}\n")
        file.write(f"  Medium:   {summary['medium']}\n")
        file.write(f"  Low:      {summary['low']}\n")
        file.write(f"  Info:     {summary['info']}\n\n")

        file.write("=" * 60 + "\n")
        file.write("DETAILED FINDINGS\n")
        file.write("=" * 60 + "\n\n")

        # Sort by severity
        severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
        sorted_findings = sorted(
            findings,
            key=lambda x: severity_order.get(x.get("severity", "Low"), 5)
        )

        for i, finding in enumerate(sorted_findings, 1):
            file.write(f"Finding #{i}\n")
            file.write("-" * 40 + "\n")
            file.write(f"  Severity: {finding.get('severity', 'N/A')}\n")
            file.write(f"  Type:     {finding.get('type', 'N/A')}\n")
            file.write(f"  Issue:    {finding.get('issue', 'N/A')}\n")
            file.write(f"  URL:      {finding.get('url', 'N/A')}\n")
            file.write("\n")

        file.write("=" * 60 + "\n")
        file.write("End of Report\n")
        file.write("=" * 60 + "\n")

    return filename


def generate_json_report(findings, filename="scan_report.json", target_url=""):
    """Generate a JSON security scan report."""
    summary = get_summary(findings)

    report = {
        "target_url": target_url,
        "scan_date": datetime.now().isoformat(),
        "summary": summary,
        "findings": findings
    }

    with open(filename, "w") as file:
        json.dump(report, file, indent=2)

    return filename