"""Measure how often a model's fixes pass verification.

The benchmark is a folder of workflows (tests/bench/before), each with one or more
problems we offer AI fixes for. Every problem is sent to the model and verified exactly
as a real fix would be. The result is the pass rate that decides whether a model is good
enough to put behind the "Suggest a fix" button (target: 70%).

tests/bench/after holds a correct fix for every case, written by hand; a test checks that
each one verifies, so a low score means the model failed, not the benchmark.
"""
import time
import traceback
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ci_xray.fixes import FIXABLE, FixModel
from ci_xray.models import Finding
from ci_xray.pipeline import scan_folder
from ci_xray.verify import ScanFn, scan_one, suggest

CASES = Path(__file__).resolve().parents[2] / "tests" / "bench" / "before"


@dataclass
class Problem:
    case: str            # file name, or "owner/repo: path" for a real scan
    file_path: str       # .github/workflows/...
    content: str
    category: str
    line: int | None
    messages: Sequence[str] = field(default_factory=tuple)


@dataclass
class Result:
    case: str
    category: str
    line: int | None
    verified: bool
    seconds: float
    log: list[str]
    error: str = ""
    diff: str = ""       # what the model proposed, to see why it failed
    by: str = ""         # "rule" or "model": who wrote the fix that passed
    reply: str = ""      # the model's raw answer (local file only)


def distinct(findings: Iterable[Finding]) -> list[Finding]:
    """One attempt per fixable kind of problem per file: a single fix for two injections
    in the same step clears both, so counting each would count the same fix twice."""
    seen: dict[tuple[str, str], Finding] = {}
    for f in sorted(findings, key=lambda f: (f.file, f.line or 0)):
        if f.category in FIXABLE:
            seen.setdefault((f.file, f.category), f)
    return list(seen.values())


def case_problems(cases: Path = CASES, scan: ScanFn = scan_folder) -> list[Problem]:
    problems = []
    for path in sorted(cases.glob("*.yml")):
        rel = f".github/workflows/{path.name}"
        content = path.read_text()
        for f in distinct(scan_one(rel, content, scan)):
            problems.append(Problem(path.name, rel, content, f.category, f.line,
                                    [s.message for s in f.sources]))
    return problems


def run(model: FixModel | None, problems: Sequence[Problem], scan: ScanFn = scan_folder,
        progress: bool = True) -> list[Result]:
    results = []
    for n, p in enumerate(problems, 1):
        start = time.monotonic()
        try:
            o = suggest(model, category=p.category, file_path=p.file_path, line=p.line,
                        content=p.content, messages=p.messages, scan=scan)
            r = Result(p.case, p.category, p.line, o.verified,
                       round(time.monotonic() - start, 1), o.log, diff=o.diff,
                       by=o.by if o.verified else "", reply=o.reply)
        except Exception as e:  # model timed out, scanner broke: record it, keep going
            r = Result(p.case, p.category, p.line, False, round(time.monotonic() - start, 1),
                       [], f"{type(e).__name__}: {e}",
                       diff=traceback.format_exc(limit=3)[-1500:])
        results.append(r)
        if progress:
            mark = f"PASS:{r.by}" if r.verified else ("ERROR" if r.error else "fail")
            print(f"[{n}/{len(problems)}] {mark:10} {r.seconds:5.1f}s  {p.case}  "
                  f"{p.category}:{p.line}  {(r.error or ' '.join(r.log))[:100]}", flush=True)
    return results


def summary(results: Sequence[Result]) -> dict[str, object]:
    by_cat: dict[str, list[int]] = {}
    for r in results:
        passed, total = by_cat.setdefault(r.category, [0, 0])
        by_cat[r.category] = [passed + r.verified, total + 1]
    passed = sum(r.verified for r in results)
    times = sorted(r.seconds for r in results)
    return {
        "passed": passed,
        "total": len(results),
        "rate": round(passed / len(results), 2) if results else 0.0,
        "errors": sum(bool(r.error) for r in results),
        "median_seconds": times[len(times) // 2] if times else 0.0,
        "by_category": {c: f"{p}/{t}" for c, (p, t) in sorted(by_cat.items())},
        "passed_by": {who: sum(r.by == who for r in results) for who in ("rule", "model")},
    }


def as_json(results: Sequence[Result]) -> list[dict[str, object]]:
    return [asdict(r) for r in results]
