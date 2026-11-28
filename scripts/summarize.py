"""Turn out/*.json scan reports into totals only. Never prints repo names next to findings."""
import json
import statistics
import sys
from collections import Counter
from pathlib import Path

out = Path(sys.argv[1] if len(sys.argv) > 1 else "out")
reports = [json.loads(p.read_text()) for p in sorted(out.glob("*.json")) if p.stat().st_size]
times = [int(line.split()[1]) for line in (out / "times.txt").read_text().splitlines()
         if line.strip()] if (out / "times.txt").exists() else []

findings = [f for r in reports for f in r["findings"]]
by_category = Counter(f["category"] for f in findings)
by_severity = Counter(f["severity"] for f in findings)
multi = sum(1 for f in findings if len(f["scanners"]) > 1)
failed = Counter(name for r in reports for name, s in r["scanners"].items() if not s["ok"])
clean = sum(1 for r in reports if not r["findings"])

print(f"# Week 1 results\n\n- Repos scanned: {len(reports)} ({clean} with zero findings)")
print(f"- Findings after merge: {len(findings)}")
if findings:
    print(f"- Found by 2+ scanners: {multi} ({multi / len(findings):.0%})")
if times:
    print(f"- Scan time per repo: median {statistics.median(times)} s, max {max(times)} s")
print(f"- Scanner failures: {dict(failed) or 'none'}")
print(f"- Uncategorized findings: {by_category.get('uncategorized', 0)}")
serious = Counter(f["category"] for f in findings
                  if f["severity"] in ("critical", "high", "medium"))
print("\n| Category | All findings | Critical, high or medium |\n| --- | --- | --- |")
for cat, n in by_category.most_common():
    print(f"| {cat} | {n} | {serious.get(cat, 0)} |")
print("\n| Severity | Findings |\n| --- | --- |")
for sev in ["critical", "high", "medium", "low", "info"]:
    if by_severity[sev]:
        print(f"| {sev} | {by_severity[sev]} |")
