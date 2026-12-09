
import csv
import random
from pathlib import Path

folder = Path(__file__).resolve().parent
benchmark = folder.parent / "BenchmarkJava"

ground_truth_file = benchmark / "expectedresults-1.2.csv"

vulnerable_cases = []
safe_cases = []

# Read the benchmark labels
with open(ground_truth_file, encoding="utf-8", newline="") as file:
    reader = csv.reader(file)

    for row in reader:
        if not row or row[0].startswith("#"):
            continue

        test_name, category, vulnerable, cwe = row[:4]

        # For now, investigate only SQL Injection
        if category != "sqli":
            continue

        if vulnerable.strip().lower() == "true":
            vulnerable_cases.append(test_name)
        else:
            safe_cases.append(test_name)

# Make the random selection reproducible
rng = random.Random(42)

selected = (
    rng.sample(vulnerable_cases, 20)
    + rng.sample(safe_cases, 20)
)

# Save the selected cases and their file paths
output_file = folder / "pilot_cases.csv"

with open(output_file, "w", encoding="utf-8", newline="") as file:
    writer = csv.writer(file)
    writer.writerow(["test_name", "path"])

    for test_name in sorted(selected):
        path = (
            Path("src/main/java/org/owasp/benchmark/testcode")
            / f"{test_name}.java"
        )

        if not (benchmark / path).is_file():
            raise FileNotFoundError(benchmark / path)

        writer.writerow([test_name, str(path)])

print(f"Selected {len(selected)} test cases.")
print("20 vulnerable cases")
print("20 safe cases")
print(f"Saved selection to: {output_file}")
