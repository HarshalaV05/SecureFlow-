import json
import subprocess
import tempfile

from pathlib import Path
from django.db import transaction
from core.models import SecurityFinding

def run_gitleaks_scan(target_path):

    with tempfile.NamedTemporaryFile(
        mode="w+",
        suffix=".json",
        delete=False
    ) as report_file:

        report_path = report_file.name

    try:
        result = subprocess.run(
            [
                "gitleaks",
                "dir",
                str(target_path),
                "--report-format",
                "json",
                "--report-path",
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

def save_gitleaks_findings(scan, report):

    findings = []

    for item in report:
        finding = SecurityFinding(
            scan=scan,
            tool="Gitleaks",
            issue_id=item["RuleID"],
            severity="UNDEFINED",
            confidence="UNDEFINED",
            file_path=item["File"],
            line_number=item["StartLine"],
            description=item["Description"]
        )

        findings.append(finding)

    with transaction.atomic():

        SecurityFinding.objects.filter(
            scan=scan,
            tool="Gitleaks"
        ).delete()

        SecurityFinding.objects.bulk_create(findings)

    return len(findings)