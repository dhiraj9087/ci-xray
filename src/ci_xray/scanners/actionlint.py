import json

from ci_xray.models import RawFinding, Severity


def _rule_id(e: dict[str, str]) -> str:
    # actionlint reports script injection as a generic "expression" error.
    # Give it its own id so the catalog can merge it with zizmor and poutine.
    if e["kind"] == "expression" and "potentially untrusted" in e["message"]:
        return "untrusted-input"
    return e["kind"]


def parse_actionlint(text: str) -> list[RawFinding]:
    out: list[RawFinding] = []
    for e in json.loads(text or "[]"):
        rule = _rule_id(e)
        sev = Severity.high if rule == "untrusted-input" else Severity.low
        out.append(RawFinding(scanner="actionlint", rule_id=rule, severity=sev,
                              file=e["filepath"], line=e.get("line"), message=e["message"]))
    return out