import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from ci_xray.config import settings

TIMEOUT_S = 60
# Our own zizmor config: auditor persona minus the noisiest audits.
ZIZMOR_CONFIG = Path(__file__).resolve().parents[2] / "rules" / "zizmor.yml"
SANDBOX_ZIZMOR_CONFIG = "/etc/ci-xray/zizmor.yml"  # baked into the scanner image


@dataclass
class ScannerResult:
    scanner: str
    ok: bool
    output: str = ""
    error: str = ""
    duration_ms: int = 0


def workflow_files(root: Path) -> list[str]:
    """Workflow files relative to root. actionlint needs them listed explicitly,
    because on its own it only looks at the root of a git repository."""
    wf = root / ".github" / "workflows"
    if not wf.is_dir():
        return []
    return sorted(str(p.relative_to(root)) for p in wf.iterdir()
                  if p.suffix in (".yml", ".yaml"))


def build_command(name: str, report: str, root: Path, zizmor_config: str) -> list[str]:
    # Every command runs from the repo root, so all file paths come out
    # relative, like ".github/workflows/ci.yml".
    if name == "zizmor":
        return ["zizmor", "--offline", "--no-exit-codes", "--persona", "auditor",
                "--config", zizmor_config, "--format", "sarif", "."]
    if name == "poutine":
        return ["poutine", "analyze_local", "--format", "sarif", "."]
    if name == "actionlint":
        return ["actionlint", "-format", "{{json .}}", *workflow_files(root)]
    if name == "gitleaks":
        return ["gitleaks", "dir", ".github", "--report-format", "json",
                "--report-path", report, "--redact", "--no-banner", "--exit-code", "0"]
    raise ValueError(f"unknown scanner {name}")


def sandbox_command(image: str, root: Path, container: str, argv: list[str]) -> list[str]:
    """Wrap a scanner command in a throwaway container that can't do any harm."""
    return [
        "docker", "run", "--rm", "--name", container,
        "--network", "none",                        # no internet, no LAN, no metadata service
        "--read-only",                              # the image's filesystem can't be changed
        "--user", "65534:65534",                    # nobody, never root
        "--cap-drop", "ALL",                        # no Linux capabilities at all
        "--security-opt", "no-new-privileges",      # setuid binaries can't escalate
        "--cpus", "1", "--memory", "512m", "--memory-swap", "512m",
        "--pids-limit", "128",                      # stops fork bombs
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",  # noqa: S108 (container-private tmpfs)
        "--env", "HOME=/tmp",
        # The clone belongs to another user ID; let git (used by poutine) read it anyway.
        "--env", "GIT_CONFIG_COUNT=1", "--env", "GIT_CONFIG_KEY_0=safe.directory",
        "--env", "GIT_CONFIG_VALUE_0=*",
        "--mount", f"type=bind,source={root},target=/scan,readonly",
        "--workdir", "/scan",
        image, *argv,
    ]


def run_scanner(name: str, root: Path) -> ScannerResult:
    if not (root / ".github").is_dir() or (name == "actionlint" and not workflow_files(root)):
        # Nothing to scan is a clean result, in the shape each parser expects.
        empty = '{"runs": []}' if name in ("zizmor", "poutine") else "[]"
        return ScannerResult(name, ok=True, output=empty)
    image = settings.sandbox_image
    container = f"xray-{name}-{uuid.uuid4().hex[:12]}"
    start = time.monotonic()
    with tempfile.TemporaryDirectory() as tmp:
        if image:
            # Nothing in the container is writable except /tmp, so gitleaks writes its
            # report to stdout instead of a file.
            argv = build_command(name, "/dev/stdout", root, SANDBOX_ZIZMOR_CONFIG)
            cmd = sandbox_command(image, root.resolve(), container, argv)
        else:
            report = Path(tmp) / "report.json"
            cmd = build_command(name, str(report), root, str(ZIZMOR_CONFIG))
        try:
            proc = subprocess.run(cmd, cwd=root, capture_output=True, text=True,
                                  timeout=TIMEOUT_S)
        except FileNotFoundError:
            return ScannerResult(name, ok=False, error="not installed")
        except subprocess.TimeoutExpired:
            if image:  # killing the docker client doesn't stop the container itself
                subprocess.run(["docker", "rm", "-f", container], capture_output=True)
            return ScannerResult(name, ok=False, error=f"timeout after {TIMEOUT_S}s")
        local_report = Path(tmp) / "report.json"
        output = (local_report.read_text() if name == "gitleaks" and not image
                  and local_report.exists() else proc.stdout)
    ms = int((time.monotonic() - start) * 1000)
    if name == "zizmor" and "no inputs collected" in proc.stderr:
        # .github/ exists but has nothing zizmor can audit (kubernetes uses Prow, not Actions)
        return ScannerResult(name, ok=True, output='{"runs": []}', duration_ms=ms)
    # Exit codes differ per tool (actionlint exits 1 when it finds problems),
    # so judge success by whether we got parseable output.
    if not output.strip().startswith(("{", "[")):
        return ScannerResult(name, ok=False, error=proc.stderr.strip()[-500:], duration_ms=ms)
    return ScannerResult(name, ok=True, output=output, duration_ms=ms)
