import json
import subprocess
import tempfile
from django.db import transaction
from core.models import SecurityFinding
from pathlib import Path


def run_bandit_scan(target_path):

    with tempfile.NamedTemporaryFile(
        mode="w+",
        suffix=".json",
        delete=False
    ) as report_file:

        report_path = report_file.name

    try:
        result = subprocess.run(
            [
                "bandit",
                "-r",
                str(target_path),
                "-f",
                "json",
                "-o",
                report_path
            ],
            capture_output=True,
            text=True,
            timeout=120
        )

        with open(report_path, "r") as file:
            report = json.load(file)

        return report

    finally:
        Path(report_path).unlink(missing_ok=True)

def save_bandit_findings(scan, report):

    findings_data = report.get("results", [])

    findings = []

    for item in findings_data:

        finding = SecurityFinding(
            scan=scan,
            tool="Bandit",
            issue_id=item["test_id"],
            severity=item["issue_severity"].upper(),
            confidence=item["issue_confidence"].upper(),
            file_path=item["filename"],
            line_number=item["line_number"],
            description=item["issue_text"]
        )

        findings.append(finding)

    with transaction.atomic():

        # Replace previous Bandit findings for this scan
        SecurityFinding.objects.filter(
            scan=scan,
            tool="Bandit"
        ).delete()

        SecurityFinding.objects.bulk_create(findings)

    return len(findings)