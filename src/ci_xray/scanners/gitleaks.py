import json

from ci_xray.models import RawFinding, Severity


def parse_gitleaks(text: str) -> list[RawFinding]:
    # Never copy "Secret" or "Match" -- they hold the leaked value.
    return [
        RawFinding(scanner="gitleaks", rule_id=item["RuleID"], severity=Severity.critical,
                   file=item["File"], line=item.get("StartLine"),
                   message=item.get("Description", "Hard-coded secret"))
        for item in json.loads(text or "[]")
    ]
