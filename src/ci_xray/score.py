from collections import defaultdict

from ci_xray.models import Finding, Severity

# Bump this whenever weights, caps or the catalog change, so scores are only
# ever compared with scores from the same ruleset.
RULESET_VERSION = "2026.11.1"

WEIGHTS = {Severity.critical: 25, Severity.high: 10, Severity.medium: 4,
           Severity.low: 1, Severity.info: 0}
CATEGORY_CAP = 40     # one noisy category can cost at most 40 points
LINT_FACTOR = 0.5     # style issues count half
BANDS = [(90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F")]


def score(findings: list[Finding]) -> tuple[int, str]:
    lost: dict[str, float] = defaultdict(float)
    for f in findings:
        factor = LINT_FACTOR if f.category == "lint" else 1.0
        lost[f.category] += WEIGHTS[f.severity] * factor
    points = max(0, round(100 - sum(min(CATEGORY_CAP, v) for v in lost.values())))
    grade = next(g for floor, g in BANDS if points >= floor)
    if grade in ("A", "B") and any(f.severity is Severity.critical for f in findings):
        grade = "C"  # any critical finding caps the grade at C
    return points, grade