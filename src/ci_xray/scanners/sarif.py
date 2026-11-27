import json

from ci_xray.models import RawFinding, Severity

# SARIF "level" -> our severity, used when a scanner gives nothing better
LEVEL_MAP = {"error": Severity.high, "warning": Severity.medium,
             "note": Severity.low, "none": Severity.info}


def parse_sarif(text: str, scanner: str) -> list[RawFinding]:
    doc = json.loads(text)
    out: list[RawFinding] = []
    for run in doc.get("runs", []):
        for res in run.get("results", []):
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            props = res.get("properties", {})
            sev = props.get(f"{scanner}/severity")  # zizmor puts its own severity here
            severity = Severity(sev.lower()) if sev and sev.lower() in Severity.__members__ \
                else LEVEL_MAP.get(res.get("level", "warning"), Severity.medium)
            out.append(RawFinding(
                scanner=scanner,
                rule_id=res["ruleId"].removeprefix(f"{scanner}/"),
                severity=severity,
                file=loc.get("artifactLocation", {}).get("uri", "?"),
                line=loc.get("region", {}).get("startLine"),
                message=res.get("message", {}).get("text", ""),
            ))
    return out