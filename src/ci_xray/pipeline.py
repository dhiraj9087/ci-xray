from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ci_xray.merge import load_catalog, merge
from ci_xray.models import Finding, RawFinding
from ci_xray.runner import ScannerResult, run_scanner
from ci_xray.scanners.actionlint import parse_actionlint
from ci_xray.scanners.gitleaks import parse_gitleaks
from ci_xray.scanners.sarif import parse_sarif

DEFAULT_CATALOG = Path(__file__).resolve().parents[2] / "rules" / "catalog.yaml"

PARSERS: dict[str, Callable[[str], list[RawFinding]]] = {
    "zizmor": lambda out: parse_sarif(out, "zizmor"),
    "poutine": lambda out: parse_sarif(out, "poutine"),
    "actionlint": parse_actionlint,
    "gitleaks": parse_gitleaks,
}


def scan_folder(root: Path, catalog: Path = DEFAULT_CATALOG,
                ) -> tuple[list[ScannerResult], list[Finding]]:
    """Run all four scanners on a checked-out repo, then parse and merge."""
    with ThreadPoolExecutor(max_workers=len(PARSERS)) as pool:
        results = list(pool.map(lambda name: run_scanner(name, root), PARSERS))
    raw = [f for r in results if r.ok for f in PARSERS[r.scanner](r.output)]
    return results, merge(raw, load_catalog(str(catalog)))
