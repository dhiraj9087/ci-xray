"""These run only when XRAY_SANDBOX_IMAGE is set and Docker is running."""
import shutil
import subprocess
from pathlib import Path

import pytest

from ci_xray import runner
from ci_xray.config import settings

FIXTURES = Path(__file__).parent / "fixtures" / "repo"

pytestmark = pytest.mark.skipif(
    not settings.sandbox_image or shutil.which("docker") is None,
    reason="set XRAY_SANDBOX_IMAGE and start Docker to run sandbox tests")


def in_sandbox(code: str) -> subprocess.CompletedProcess[str]:
    """Run a Python snippet inside the sandbox, with the fixture repo mounted."""
    assert settings.sandbox_image
    cmd = runner.sandbox_command(settings.sandbox_image, FIXTURES.resolve(), "xray-test",
                                 ["python3", "-c", code])
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60)


def test_runs_as_nobody() -> None:
    assert in_sandbox("import os; print(os.getuid(), os.getgid())").stdout.split() == \
        ["65534", "65534"]


def test_has_no_network() -> None:
    r = in_sandbox("import socket; socket.create_connection(('1.1.1.1', 443), timeout=3)")
    assert r.returncode != 0
    assert "Network is unreachable" in r.stderr or "OSError" in r.stderr


def test_cannot_write_to_the_repo_or_the_image() -> None:
    for path in ("/scan/pwned", "/usr/local/bin/pwned"):
        r = in_sandbox(f"open('{path}', 'w')")
        assert r.returncode != 0, path
        assert "Read-only file system" in r.stderr or "Permission denied" in r.stderr


def test_tmp_is_writable_but_not_executable() -> None:
    code = ("import os, stat; p = '/tmp/x.sh'; open(p, 'w').write('#!/bin/sh\\necho hi');"
            "os.chmod(p, 0o755); os.execv(p, [p])")
    r = in_sandbox(code)
    assert r.returncode != 0
    assert "Permission denied" in r.stderr


def test_zizmor_scans_fixtures_inside_the_sandbox() -> None:
    result = runner.run_scanner("zizmor", FIXTURES)
    assert result.ok, result.error
    assert '"results"' in result.output


def test_timeout_removes_the_container(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "TIMEOUT_S", 2)
    monkeypatch.setattr(runner, "build_command",
                        lambda *a: ["python3", "-c", "import time; time.sleep(60)"])
    result = runner.run_scanner("zizmor", FIXTURES)
    assert result.error == "timeout after 2s"
    left = subprocess.run(["docker", "ps", "-aq", "--filter", "name=xray-zizmor-"],
                          capture_output=True, text=True).stdout.strip()
    assert left == ""
