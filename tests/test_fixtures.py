import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ci_xray.cli import app

REPO = Path(__file__).parent / "fixtures" / "repo"
SCANNERS = ["zizmor", "poutine", "actionlint", "gitleaks"]

# fixture file -> categories it must produce (extra findings are allowed)
EXPECTED = {
    "title-injection.yml": {"template-injection"},
    "issue-body-injection.yml": {"template-injection"},
    "pr-target-checkout.yml": {"dangerous-trigger", "untrusted-checkout"},
    "write-all.yml": {"excessive-permissions"},
    "unpinned.yml": {"unpinned-action"},
    "persist-creds.yml": {"credential-persistence"},
    "hardcoded-key.yml": {"hardcoded-secret"},
    "cache-release.yml": {"cache-poisoning"},
    "self-hosted-pr.yml": {"self-hosted-runner"},
    "bad-syntax.yml": {"lint"},
}


@pytest.mark.skipif(not all(shutil.which(s) for s in SCANNERS),
                    reason="needs all four scanners installed")
def test_every_fixture_is_caught() -> None:
    result = CliRunner().invoke(app, ["scan", str(REPO)])
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert all(s["ok"] for s in report["scanners"].values()), report["scanners"]
    found: dict[str, set[str]] = {}
    for f in report["findings"]:
        found.setdefault(Path(f["file"]).name, set()).add(f["category"])
    for name, categories in EXPECTED.items():
        assert categories <= found.get(name, set()), f"{name}: got {found.get(name)}"
    assert "clean.yml" not in found  # the clean workflow must stay clean