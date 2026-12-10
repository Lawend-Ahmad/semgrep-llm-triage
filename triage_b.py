import json # Semgrep's output is a JSON file. This library lets Python read and work with JSON.
import csv # The ground truth and pilot cases are CSV files. This handles them.
import os
import time
from pathlib import Path
from dotenv import load_dotenv
import anthropic

# Load the API key from the .env file
load_dotenv()
client = anthropic.Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))

folder = Path(__file__).resolve().parent

# Load ground truth labels from OWASP Benchmark
ground_truth = {}
csv_path = folder.parent / "BenchmarkJava" / "expectedresults-1.2.csv"

with open(csv_path, encoding="utf-8", newline="") as file:
    for row in csv.reader(file):
        if not row or row[0].startswith("#"):
            continue
        test_name, category, vulnerable, cwe = row[:4]
        if category == "sqli":
            ground_truth[test_name] = vulnerable.strip().lower() == "true"

# Load the 40 pilot case names
pilot_cases = []
with open(folder / "pilot_cases.csv", encoding="utf-8", newline="") as file:
    for row in csv.DictReader(file):
        pilot_cases.append(row["test_name"])

# Load Semgrep findings
with open(folder / "benchmark-40.json", encoding="utf-8") as file:
    semgrep_report = json.load(file)

# Build a lookup: test name -> list of findings
findings_by_case = {}
for finding in semgrep_report["results"]:
    file_path = finding["path"].replace("\\", "/")
    test_name = Path(file_path).stem
    if test_name not in findings_by_case:
        findings_by_case[test_name] = []
    findings_by_case[test_name].append(finding)
    
def extract_code_context(finding, lines_before=5, lines_after=5):
    file_path = finding["path"].replace("\\", "/")
    full_path = folder.parent / "BenchmarkJava" / file_path
    flagged_line = finding["start"]["line"]

    try:
        source_lines = full_path.read_text(encoding="utf-8").splitlines()
        start = max(0, flagged_line - 1 - lines_before)
        end = min(len(source_lines), flagged_line + lines_after)
        context_lines = source_lines[start:end]
        numbered = [f"{start + i + 1}: {line}" for i, line in enumerate(context_lines)]
        return "\n".join(numbered)
    except FileNotFoundError:
        return "Source code not available"

def build_prompt(test_name, finding):
    rule_id = finding["check_id"]
    message = finding["extra"]["message"]
    line = finding["start"]["line"]
    cwe_list = finding["extra"]["metadata"].get("cwe", [])
    cwe = cwe_list[0] if cwe_list else "CWE-89"
    code_context = extract_code_context(finding)

    return f"""You are a security analyst reviewing a Semgrep static analysis warning for a Java web application.

Rule: {rule_id}
CWE: {cwe}
File: {test_name}.java
Flagged line: {line}
Message: {message}

Relevant source code (line {line} is flagged):
{code_context}

Examine the source code carefully. Decide whether this is a genuine SQL Injection vulnerability or a false positive.
Consider: Is the input actually sanitised before reaching the SQL query? Is the tainted value always replaced with a safe value?

Respond with valid JSON only — no explanation outside the JSON:
{{
  "verdict": "TP" or "FP" or "Uncertain",
  "confidence": "High" or "Medium" or "Low",
  "reason": "one sentence explaining your decision"
}}"""

def ask_claude(prompt):
    try:
        response = client.messages.create(
            model="claude-haiku-5-5",
            max_tokens=4096,
            messages=[{"role": "user", "content": prompt}]
        )

        raw = next(block.text for block in response.content if hasattr(block, "text")).strip()
        result = json.loads(raw)

        if result.get("verdict") not in ("TP", "FP", "Uncertain"):
            raise ValueError(f"Unexpected verdict: {result.get('verdict')}")

        return result

    except json.JSONDecodeError:
        return {"verdict": "Uncertain", "confidence": "Low", "reason": "Claude returned invalid JSON"}
    except Exception as e:
        return {"verdict": "Uncertain", "confidence": "Low", "reason": f"API error: {str(e)}"}

results = []

print(f"Processing {len(pilot_cases)} test cases...\n")

for test_name in pilot_cases:
    actually_vulnerable = ground_truth[test_name]
    findings = findings_by_case.get(test_name, [])

    # Case 1: Semgrep found a warning — ask Claude
    if findings:
        finding = findings[0]
        prompt = build_prompt(test_name, finding)
        claude_response = ask_claude(prompt)
        verdict = claude_response["verdict"]
        confidence = claude_response["confidence"]
        reason = claude_response["reason"]

    # Case 2: Semgrep found nothing — no warning to triage
    else:
        verdict = "No finding"
        confidence = "N/A"
        reason = "Semgrep did not flag this case"

    results.append({
        "test_name": test_name,
        "actually_vulnerable": actually_vulnerable,
        "semgrep_flagged": len(findings) > 0,
        "claude_verdict": verdict,
        "confidence": confidence,
        "reason": reason
    })

    print(f"{test_name}: vulnerable={actually_vulnerable}, semgrep={len(findings) > 0}, claude={verdict} ({confidence})")
    time.sleep(0.5)

# Save all results to a JSON file
output_path = folder / "results_condition_b.json"
with open(output_path, "w", encoding="utf-8") as file:
    json.dump(results, file, indent=2)

print(f"\nResults saved to: {output_path}")

# Evaluate against ground truth
tp = fp = fn = tn = 0

for r in results:
    actually_vulnerable = r["actually_vulnerable"]
    verdict = r["claude_verdict"]
    semgrep_flagged = r["semgrep_flagged"]

    if not semgrep_flagged:
        # Semgrep never flagged this — Claude had nothing to review
        if actually_vulnerable:
            fn += 1  # Semgrep missed a real vulnerability
        else:
            tn += 1  # Correctly not flagged
    elif verdict in ("TP", "Uncertain"):
        # Claude kept the warning
        if actually_vulnerable:
            tp += 1
        else:
            fp += 1
    elif verdict == "FP":
        # Claude dismissed the warning
        if actually_vulnerable:
            fn += 1  # Dangerous: real vulnerability dismissed
        else:
            tn += 1  # Correct: false positive removed

precision = tp / (tp + fp) if (tp + fp) > 0 else 0
recall = tp / (tp + fn) if (tp + fn) > 0 else 0
f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0

print("\n--- CONDITION B RESULTS ---")
print(f"True Positives:  {tp}")
print(f"False Positives: {fp}")
print(f"False Negatives: {fn}")
print(f"True Negatives:  {tn}")
print(f"Precision: {precision:.2%}")
print(f"Recall:    {recall:.2%}")
print(f"F1-Score:  {f1:.2%}")
print("\nSemgrep baseline — Precision: 51.43%, Recall: 90.00%")