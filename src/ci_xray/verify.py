"""Decide whether an AI-suggested fix may be shown to anyone.

A fix is shown only when scanning the patched file proves it works. The workflow file is
scanned on its own twice, before and after the fix, with the same four sandboxed scanners
as a normal scan. The fix passes when the problem it targets is reported fewer times and
nothing else is reported more often. The model's own explanation counts for nothing.
"""
import hashlib
import tempfile
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

import yaml

from ci_xray.config import settings
from ci_xray.explain import explain
from ci_xray.fixes import (
    MAX_CHANGED_LINES,
    MAX_FILE_BYTES,
    SYSTEM_PROMPT,
    FixModel,
    build_prompt,
    changed_lines,
    make_diff,
    parse_reply,
)
from ci_xray.models import Finding
from ci_xray.pipeline import scan_folder
from ci_xray.runner import ScannerResult

ScanFn = Callable[[Path], tuple[list[ScannerResult], list[Finding]]]


class ScanError(RuntimeError):
    """The scanners themselves failed, so nothing can be concluded about the fix."""


@dataclass
class Outcome:
    verified: bool
    diff: str = ""
    explanation: str = ""
    log: list[str] = field(default_factory=list)  # why it passed or was rejected


def file_hash(content: str) -> str:
    return hashlib.sha256(content.encode()).hexdigest()


def check_path(file_path: str) -> PurePosixPath:
    p = PurePosixPath(file_path)
    if p.is_absolute() or ".." in p.parts or p.parts[:1] != (".github",):
        raise ValueError(f"refusing to write outside .github/: {file_path!r}")
    return p


def count_problems(file_path: str, content: str, scan: ScanFn = scan_folder) -> Counter[str]:
    """Scan one workflow file on its own; return how often each category is reported."""
    rel = check_path(file_path)
    settings.work_dir.mkdir(parents=True, exist_ok=True)
    # Under work_dir, because on a Mac Colima only shares the home folder with containers.
    with tempfile.TemporaryDirectory(dir=settings.work_dir) as tmp:
        target = Path(tmp, *rel.parts)
        target.parent.mkdir(parents=True)
        target.write_text(content)
        results, findings = scan(Path(tmp))
    failed = [f"{r.scanner}: {r.error}" for r in results if not r.ok]
    if failed:
        raise ScanError("; ".join(failed)[:1000])
    return Counter(f.category for f in findings if f.file == str(rel))


def verify(file_path: str, original: str, fixed: str, category: str,
           scan: ScanFn = scan_folder) -> Outcome:
    diff = make_diff(file_path, original, fixed)
    if not diff:
        return Outcome(False, log=["The model returned the file unchanged."])
    n = changed_lines(diff)
    if n > MAX_CHANGED_LINES:
        return Outcome(False, diff, log=[f"The fix changes {n} lines; at most "
                                         f"{MAX_CHANGED_LINES} are allowed."])
    try:
        parsed = yaml.safe_load(fixed)
    except yaml.YAMLError as e:
        return Outcome(False, diff, log=[f"The fixed file is not valid YAML: {e}"[:300]])
    if not isinstance(parsed, dict):
        return Outcome(False, diff, log=["The fixed file is not a workflow."])

    before = count_problems(file_path, original, scan)
    after = count_problems(file_path, fixed, scan)
    name = explain(category).name
    if before[category] == 0:
        return Outcome(False, diff, log=[
            f"Scanning {file_path} on its own doesn't report '{name}', so the fix "
            "can't be checked."])
    log = [f"'{name}': reported {before[category]} time(s) before, {after[category]} after."]
    if after[category] >= before[category]:
        return Outcome(False, diff, log=log + ["The problem is still there."])
    worse = sorted(c for c in after if after[c] > before[c])
    if worse:
        return Outcome(False, diff, log=log + [
            "The fix adds new problems: " + ", ".join(explain(c).name for c in worse) + "."])
    return Outcome(True, diff, log=log + ["No other problem got worse."])


def suggest(model: FixModel, *, category: str, file_path: str, line: int | None,
            content: str, scan: ScanFn = scan_folder) -> Outcome:
    """Ask the model for a fix, then verify it. Raises ScanError if scanning breaks."""
    if len(content.encode()) > MAX_FILE_BYTES:
        return Outcome(False, log=[f"{file_path} is over {MAX_FILE_BYTES // 1000} KB, "
                                   "too big for an AI fix."])
    text = explain(category)
    reply = model.complete(SYSTEM_PROMPT, build_prompt(
        problem=text.name, why=text.why, how=text.fix, file_path=file_path, line=line,
        content=content))
    fixed, explanation = parse_reply(reply)
    if fixed is None:
        return Outcome(False, explanation=explanation,
                       log=["The model's reply had no corrected file in it."])
    outcome = verify(file_path, content, fixed, category, scan)
    outcome.explanation = explanation
    return outcome
