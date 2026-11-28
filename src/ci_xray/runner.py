import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

TIMEOUT_S = 60
# Our own zizmor config: auditor persona minus the noisiest audits.
ZIZMOR_CONFIG = Path(__file__).resolve().parents[2] / "rules" / "zizmor.yml"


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


def build_command(name: str, report: Path, root: Path) -> list[str]:
    # Every command runs with cwd = repo root, so all file paths come out
    # relative, like ".github/workflows/ci.yml".
    if name == "zizmor":
        return ["zizmor", "--offline", "--no-exit-codes", "--persona", "auditor",
                "--config", str(ZIZMOR_CONFIG), "--format", "sarif", "."]
    if name == "poutine":
        return ["poutine", "analyze_local", "--format", "sarif", "."]
    if name == "actionlint":
        return ["actionlint", "-format", "{{json .}}", *workflow_files(root)]
    if name == "gitleaks":
        return ["gitleaks", "dir", ".github", "--report-format", "json",
                "--report-path", str(report), "--redact", "--no-banner", "--exit-code", "0"]
    raise ValueError(f"unknown scanner {name}")


def run_scanner(name: str, root: Path) -> ScannerResult:
    if not (root / ".github").is_dir() or (name == "actionlint" and not workflow_files(root)):
        # Nothing to scan is a clean result, in the shape each parser expects.
        empty = '{"runs": []}' if name in ("zizmor", "poutine") else "[]"
        return ScannerResult(name, ok=True, output=empty)
    start = time.monotonic()
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.json"
        try:
            proc = subprocess.run(build_command(name, report, root), cwd=root,
                                  capture_output=True, text=True, timeout=TIMEOUT_S)
        except FileNotFoundError:
            return ScannerResult(name, ok=False, error="not installed")
        except subprocess.TimeoutExpired:
            return ScannerResult(name, ok=False, error=f"timeout after {TIMEOUT_S}s")
        output = report.read_text() if name == "gitleaks" and report.exists() else proc.stdout
    ms = int((time.monotonic() - start) * 1000)
    if name == "zizmor" and "no inputs collected" in proc.stderr:
    # .github/ exists but has nothing zizmor can audit (kubernetes uses Prow, not Actions)
        return ScannerResult(name, ok=True, output='{"runs": []}', duration_ms=ms)
    # Exit codes differ per tool (actionlint exits 1 when it finds problems),
    # so judge success by whether we got parseable output.
    if not output.strip().startswith(("{", "[")):
        return ScannerResult(name, ok=False, error=proc.stderr.strip()[-500:], duration_ms=ms)
    return ScannerResult(name, ok=True, output=output, duration_ms=ms)