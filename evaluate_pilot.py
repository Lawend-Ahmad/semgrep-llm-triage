
import csv
import json
from pathlib import Path

# Our project folder
folder = Path(__file__).resolve().parent

# 1. Read benchmark ground truth
ground_truth = {}

csv_path = folder.parent / "BenchmarkJava" / "expectedresults-1.2.csv"

with open(csv_path, encoding="utf-8", newline="") as file:
    reader = csv.reader(file)

    for row in reader:
        if not row or row[0].startswith("#"):
            continue

        test_name, category, vulnerable, cwe = row[:4]

        if category == "sqli":
            ground_truth[test_name] = vulnerable.strip().lower() == "true"

# 2. Read Semgrep findings
json_path = folder / "benchmark-40.json"

with open(json_path, encoding="utf-8") as file:
    report = json.load(file)

# 3. Read pilot test cases
with open(folder / "pilot_cases.csv", newline="", encoding="utf-8") as file:
    pilot_cases = [
        row["test_name"]
        for row in csv.DictReader(file)
    ]

if len(pilot_cases) != 40 or len(set(pilot_cases)) != 40:
    raise RuntimeError("Expected 40 unique test cases")

if not set(pilot_cases).issubset(ground_truth):
    raise RuntimeError("Some test cases have no SQL Injection ground truth")

# 4. Collect test cases with SQL Injection findings
detected = set()

for finding in report["results"]:
    rule_id = finding["check_id"]

    if ".sqli." not in rule_id:
        continue

    file_path = finding["path"].replace("\\", "/")
    test_name = Path(file_path).stem

    detected.add(test_name)

scanned = {
    Path(path.replace("\\", "/")).stem
    for path in report["paths"]["scanned"]
}

# 5. Evaluate all 40 selected benchmark cases
missing = set(pilot_cases) - scanned

if missing:
    raise RuntimeError(
        f"These cases were not scanned: {sorted(missing)}"
    )

tp = fp = fn = tn = 0

for test_name in pilot_cases:
    actually_vulnerable = ground_truth[test_name]
    scanner_detected = test_name in detected

    if actually_vulnerable and scanner_detected:
        result = "TP"
        tp += 1
    elif not actually_vulnerable and scanner_detected:
        result = "FP"
        fp += 1
    elif actually_vulnerable and not scanner_detected:
        result = "FN"
        fn += 1
    else:
        result = "TN"
        tn += 1

    print(f"{test_name}: {result}")

# 6. Calculate metrics
precision = tp / (tp + fp) if (tp + fp) else 0
recall = tp / (tp + fn) if (tp + fn) else 0

print("\n--- EVALUATION RESULTS ---")
print(f"True Positives:  {tp}")
print(f"False Positives: {fp}")
print(f"False Negatives: {fn}")
print(f"True Negatives:  {tn}")
print(f"Precision: {precision:.2%}")
print(f"Recall:    {recall:.2%}")
