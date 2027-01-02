import json
import subprocess
import tempfile
from pathlib import Path
from django.db import transaction
from core.models import SecurityFinding

def run_pip_audit_scan():

    with tempfile.NamedTemporaryFile(
        mode="w+",
        suffix=".json",
        delete=False
    ) as report_file:

        report_path = report_file.name

    try:
        result = subprocess.run(
            [
                "pip-audit",
                "--format",
                "json",
                "--output",
                report_path
            ],
            capture_output=True,
            text=True,
            timeout=120
        )

        if not Path(report_path).exists():
            raise RuntimeError(
                f"pip-audit did not generate a report: {result.stderr}"
            )

        with open(report_path, "r") as file:
            report = json.load(file)

        return report

    finally:
        Path(report_path).unlink(missing_ok=True)

def save_pip_audit_findings(scan, report):

    unique_findings = {}

    for package in report["dependencies"]:

        package_name = package["name"]
        package_version = package["version"]

        for vulnerability in package["vulns"]:

            issue_id = vulnerability["id"]

            key = (package_name, issue_id)

            if key in unique_findings:
                continue

            fix_versions = vulnerability.get("fix_versions", [])

            description = (
                f"Package: {package_name} "
                f"(Installed version: {package_version}). "
                f"{vulnerability.get('description', 'No description available')} "
                f"Fixed versions: {', '.join(fix_versions) if fix_versions else 'Not specified'}"
            )

            unique_findings[key] = SecurityFinding(
                scan=scan,
                tool="pip-audit",
                issue_id=issue_id,
                severity="UNDEFINED",
                confidence="UNDEFINED",
                file_path=f"Dependency: {package_name}=={package_version}",
                line_number=0,
                description=description
            )

    findings = list(unique_findings.values())

    with transaction.atomic():

        SecurityFinding.objects.filter(
            scan=scan,
            tool="pip-audit"
        ).delete()

        SecurityFinding.objects.bulk_create(findings)

    return len(findings)