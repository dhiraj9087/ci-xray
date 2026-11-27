from pathlib import Path

from ci_xray.scanners.actionlint import parse_actionlint
from ci_xray.scanners.gitleaks import parse_gitleaks
from ci_xray.scanners.sarif import parse_sarif

GOLDEN = Path(__file__).parent / "golden"


def test_zizmor_sarif() -> None:
    found = parse_sarif((GOLDEN / "zizmor.sarif").read_text(), "zizmor")
    assert {f.rule_id for f in found} >= {"template-injection", "unpinned-uses"}
    assert all(f.file.startswith(".github/") for f in found)


def test_gitleaks_never_keeps_the_secret() -> None:
    text = (GOLDEN / "gitleaks.json").read_text()
    found = parse_gitleaks(text)
    assert found, "golden file should contain at least one leak"
    for f in found:
        assert "Secret" not in f.model_dump_json()
        assert f.severity.value == "critical"


def test_actionlint_json() -> None:
    found = parse_actionlint((GOLDEN / "actionlint.json").read_text())
    assert found and found[0].scanner == "actionlint"