
import json
from pathlib import Path

folder = Path(__file__).resolve().parent

# Step 1: Read the Semgrep report
with open(folder / "findings.json", "r", encoding="utf-8") as file:
    report = json.load(file)

# Step 2: Get all findings
findings = report["results"]

print(f"Total findings: {len(findings)}")

# Step 3: Extract information from each finding
for finding in findings:
    metadata = finding["extra"]["metadata"]

    rule_id = finding["check_id"]
    file_path = finding["path"]
    line_number = finding["start"]["line"]
    severity = finding["extra"]["severity"]
    message = finding["extra"]["message"]
    cwe = metadata.get("cwe", [])
    confidence = metadata.get("confidence", "UNKNOWN")

    print("\n--- SECURITY FINDING ---")
    print(f"Rule: {rule_id}")
    print(f"File: {file_path}")
    print(f"Line: {line_number}")
    print(f"Severity: {severity}")
    print(f"CWE: {cwe}")
    print(f"Rule confidence: {confidence}")
    print(f"Message: {message}")

    # Step 4: Read nearby source code
    source_lines = Path(file_path).read_text(
        encoding="utf-8"
    ).splitlines()

    start = max(0, line_number - 3)
    end = min(len(source_lines), line_number + 1)

    print("\nRelevant code context:")

    for index in range(start, end):
        print(f"{index + 1}: {source_lines[index]}")
