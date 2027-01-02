import json

# Open the Bandit JSON report
with open("security_tests/bandit-report.json", "r") as file:
    report = json.load(file)

# Extract individual findings
findings = report["results"]

print("Total Security Findings:", len(findings))

for finding in findings:
    print("--------------------------------")
    print("Issue ID:", finding["test_id"])
    print("Severity:", finding["issue_severity"])
    print("Confidence:", finding["issue_confidence"])
    print("File:", finding["filename"])
    print("Line:", finding["line_number"])
    print("Description:", finding["issue_text"])
