import json
import subprocess
import tempfile
from django.db import transaction
from core.models import SecurityFinding
from pathlib import Path


def run_trivy_scan(target_path):

    with tempfile.NamedTemporaryFile(
        mode="w+",
        suffix=".json",
        delete=False
    ) as report_file:
        report_path = report_file.name

    try:
        result = subprocess.run(
            [
                "trivy",
                "fs",
                "--scanners", "vuln",
                "--format", "json",
                "--output", report_path,
                str(target_path)
            ],
            capture_output=True,
            text=True,
            timeout=120
        )

        if not Path(report_path).exists():
            raise RuntimeError(
                f"Trivy did not generate a report: {result.stderr}"
            )

        with open(report_path, "r") as file:
            report = json.load(file)

        return report

    finally:
        Path(report_path).unlink(missing_ok=True)

def save_trivy_findings(scan, report):

    unique_findings = {}

    for result in report.get("Results", []):

        target = result.get("Target", "Unknown")

        vulnerabilities = result.get("Vulnerabilities") or []

        for vulnerability in vulnerabilities:

            issue_id = vulnerability.get("VulnerabilityID")

            package_name = vulnerability.get("PkgName", "Unknown")
            installed_version = vulnerability.get("InstalledVersion", "Unknown")
            fixed_version = vulnerability.get("FixedVersion", "Not specified")

            severity = vulnerability.get("Severity", "UNDEFINED").upper()

            if severity not in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
                severity = "UNDEFINED"

            title = vulnerability.get("Title", "No title available")
            description = vulnerability.get(
                "Description",
                "No description available"
            )

            key = (target, package_name, issue_id)

            if key in unique_findings:
                continue

            finding_description = (
                f"{title}. {description} "
                f"Package: {package_name}. "
                f"Installed version: {installed_version}. "
                f"Fixed version: {fixed_version}."
            )

            unique_findings[key] = SecurityFinding(
                scan=scan,
                tool="Trivy",
                issue_id=issue_id or "UNKNOWN",
                severity=severity,
                confidence="UNDEFINED",
                file_path=f"{target} - {package_name}=={installed_version}",
                line_number=0,
                description=finding_description
            )

    findings = list(unique_findings.values())

    with transaction.atomic():

        SecurityFinding.objects.filter(
            scan=scan,
            tool="Trivy"
        ).delete()

        SecurityFinding.objects.bulk_create(findings)

    return len(findings)