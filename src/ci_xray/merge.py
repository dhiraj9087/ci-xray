import hashlib
from collections import defaultdict

import yaml

from ci_xray.models import Finding, RawFinding, Severity

Rule = dict[str, str]          # {"category": ..., "title": ...}
Catalog = dict[str, Rule]      # "scanner:rule_id" -> Rule

ORDER = [Severity.critical, Severity.high, Severity.medium, Severity.low, Severity.info]


def load_catalog(path: str) -> Catalog:
    with open(path) as f:
        data: Catalog = yaml.safe_load(f)
    return data


def fingerprint(category: str, file: str, line: int | None) -> str:
    bucket = (line or 0) // 3  # lines 9-11 land in the same bucket
    return hashlib.sha256(f"{category}|{file}|{bucket}".encode()).hexdigest()


def merge(raw: list[RawFinding], catalog: Catalog) -> list[Finding]:
    groups: dict[str, list[tuple[RawFinding, Rule]]] = defaultdict(list)
    for r in raw:
        rule = (catalog.get(f"{r.scanner}:{r.rule_id}")
                or catalog.get(f"{r.scanner}:*")          # catch-all, e.g. every gitleaks rule
                or {"category": "uncategorized", "title": r.rule_id})
        key = fingerprint(rule["category"], r.file, r.line)
        # Merge only across scanners. If this scanner already reported something in
        # this group (e.g. two unpinned actions on lines 12 and 13), it's a separate problem.
        while any(s.scanner == r.scanner for s, _ in groups[key]):
            key = hashlib.sha256(f"{key}+".encode()).hexdigest()
        groups[key].append((r, rule))
    findings = []
    for fp, items in groups.items():
        worst = min((r.severity for r, _ in items), key=ORDER.index)
        first, rule = items[0]
        findings.append(Finding(fingerprint=fp, category=rule["category"], severity=worst,
                                file=first.file, line=first.line, title=rule["title"],
                                sources=[r for r, _ in items]))
    return sorted(findings, key=lambda f: (ORDER.index(f.severity), f.file, f.line or 0))