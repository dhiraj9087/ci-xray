"""Decide whether an AI-suggested fix may be shown to anyone.

A fix is shown only when scanning the patched file proves it works. The workflow file is
scanned on its own twice, before and after the fix, with the same four sandboxed scanners
as a normal scan. The fix passes when the problem it targets is reported fewer times and
nothing else is reported more often. The model's own explanation counts for nothing.
"""
import hashlib
import tempfile
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from pathlib import Path, PurePosixPath

import yaml

from ci_xray.codefix import (
    apply_plan,
    code_fix,
    describe_jobs,
    find_step,
    parse_plan,
    write_scopes,
)
from ci_xray.config import settings
from ci_xray.explain import explain
from ci_xray.fixes import (
    FIXABLE,
    MAX_CHANGED_LINES,
    MAX_FILE_BYTES,
    MODEL_HINTS,
    PLAN_CATEGORIES,
    PLAN_SYSTEM_PROMPT,
    SYSTEM_PROMPT,
    FixModel,
    build_prompt,
    changed_lines,
    keep_local,
    make_diff,
    parse_reply,
    retry_note,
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
    by: str = "model"     # "rule" when a built-in rule (codefix.py) wrote the fix
    reply: str = ""       # the model's last raw answer, to see why it failed


def file_hash(content: str) -> str:
    return hashlib.sha256(content.encode()).hexdigest()


def check_path(file_path: str) -> PurePosixPath:
    p = PurePosixPath(file_path)
    if p.is_absolute() or ".." in p.parts or p.parts[:1] != (".github",):
        raise ValueError(f"refusing to write outside .github/: {file_path!r}")
    return p


# Results for files scanned with the real scanners, by path and content. Scanners give
# the same answer for the same file, and the benchmark scans each original many times.
_seen: dict[tuple[str, str], list[Finding]] = {}


def scan_one(file_path: str, content: str, scan: ScanFn = scan_folder) -> list[Finding]:
    """Scan one workflow file on its own, in a scratch folder."""
    key = (file_path, file_hash(content))
    if scan is scan_folder and key in _seen:
        return _seen[key]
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
    mine = [f for f in findings if f.file == str(rel)]
    if scan is scan_folder:
        if len(_seen) > 500:
            _seen.clear()
        _seen[key] = mine
    return mine


Report = tuple[str, str, int]  # (scanner, category, line)


def reports(file_path: str, content: str, scan: ScanFn = scan_folder) -> list[Report]:
    """Every scanner report for one workflow file, before merging.

    Merged findings are the wrong thing to count here: inserting two lines can move
    reports into different 3-line buckets, so one merged finding becomes two and looks
    like a new problem. Each scanner's own reports don't change that way."""
    out: list[Report] = []
    for f in scan_one(file_path, content, scan):
        if not f.sources:
            out.append(("?", f.category, f.line or 0))
        out += [(src.scanner, f.category, src.line or 0) for src in f.sources]
    return out


def count_problems(file_path: str, content: str, scan: ScanFn = scan_folder) -> Counter[str]:
    """How often each category is reported for one workflow file scanned on its own."""
    return Counter(c for _, c, _ in reports(file_path, content, scan))


def _new_index(old: list[str], new: list[str], i: int) -> int:
    """Where line i of the old file ended up in the new one."""
    for tag, i1, i2, j1, _ in SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
        if i1 <= i < i2:
            return j1 + (i - i1 if tag == "equal" else 0)
    return min(i, len(new) - 1)


def verify(file_path: str, original: str, fixed: str, category: str,
           line: int | None = None, scan: ScanFn = scan_folder) -> Outcome:
    if not make_diff(file_path, original, fixed):
        return Outcome(False, log=["The model returned the file unchanged."])
    fixed, dropped = keep_local(original, fixed, line, category)
    notes = [f"Undid {dropped} unrelated change(s) away from the problem."
             ] if dropped else []
    diff = make_diff(file_path, original, fixed)
    if not diff:
        return Outcome(False, log=notes + ["Nothing was changed near the problem."])
    outcome = _check(file_path, original, fixed, category, line, diff, scan)
    outcome.log = notes + outcome.log
    return outcome


def _check(file_path: str, original: str, fixed: str, category: str, line: int | None,
           diff: str, scan: ScanFn) -> Outcome:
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
    if category == "excessive-permissions":
        # Scanners only see that permissions got smaller, not whether a job still has
        # what it needs. A write scope may move to the job that uses it, never vanish.
        had, has = write_scopes(original), write_scopes(fixed)
        lost = sorted(had - has) if had is not None and has is not None else []
        if lost:
            return Outcome(False, diff, log=[
                "The fix takes away write access the workflow uses: " + ", ".join(lost)
                + ". Give it to the job that needs it instead of removing it."])

    before, after = reports(file_path, original, scan), reports(file_path, fixed, scan)
    name = explain(category).name
    old_lines, new_lines = original.splitlines(), fixed.splitlines()
    step = find_step(old_lines, line - 1) if line else None
    if step is not None:
        # The problem is in one step: that step must be completely clean afterwards.
        new_step = find_step(new_lines, _new_index(old_lines, new_lines, step.start))
        if new_step is None:
            return Outcome(False, diff, log=["The fix broke the step the problem is in."])
        was = sum(c == category and step.start < n <= step.end + 1 for _, c, n in before)
        now = sum(c == category and new_step.start < n <= new_step.end + 1
                  for _, c, n in after)
        where = "in that step"
        stuck = bool(now)
    else:
        # No single step (e.g. workflow-level permissions): every scanner that reported
        # the problem must report it less often, so one scanner can't hide another.
        was_by = Counter(s for s, c, _ in before if c == category)
        now_by = Counter(s for s, c, _ in after if c == category)
        was, now = sum(was_by.values()), sum(now_by.values())
        stuck = any(now_by[s] >= n for s, n in was_by.items())
        where = "in the file"
    if was == 0:
        return Outcome(False, diff, log=[
            f"Scanning {file_path} on its own doesn't report '{name}' there, so the fix "
            "can't be checked."])
    log = [f"'{name}' {where}: {was} scanner report(s) before the fix, {now} after."]
    if stuck:
        return Outcome(False, diff, log=log + ["The problem is still there."])
    old_count = Counter((s, c) for s, c, _ in before)
    new_count = Counter((s, c) for s, c, _ in after)
    worse = sorted({c for (s, c), n in new_count.items() if n > old_count[(s, c)]})
    if worse:
        return Outcome(False, diff, log=log + [
            "The fix adds new problems: " + ", ".join(explain(c).name for c in worse) + "."])
    return Outcome(True, diff, log=log + ["No other problem got worse."])


ATTEMPTS = 2  # a rejected answer gets one more try, with the reason it was rejected


def suggest(model: FixModel | None, *, category: str, file_path: str, line: int | None,
            content: str, messages: Sequence[str] = (),
            scan: ScanFn = scan_folder, attempts: int = ATTEMPTS,
            rules: bool = True) -> Outcome:
    """Ask the model for a fix and verify it; if it's rejected, show the model why and
    let it try again. Raises ScanError if scanning breaks."""
    if category not in FIXABLE:
        return Outcome(False, log=[f"No AI fix for '{explain(category).name}': it needs a "
                                   "person to decide."])
    if len(content.encode()) > MAX_FILE_BYTES:
        return Outcome(False, log=[f"{file_path} is over {MAX_FILE_BYTES // 1000} KB, "
                                   "too big for an AI fix."])
    first: list[str] = []
    rule = code_fix(category, content, line) if rules else None
    if rule is not None:  # a mechanical fix: plain code does it better than a small model
        outcome = verify(file_path, content, rule[0], category, line, scan)
        if outcome.verified:
            outcome.explanation, outcome.by = rule[1], "rule"
            outcome.log.append("Fixed by a built-in rule, not AI.")
            return outcome
        first = ["The built-in rule's fix didn't pass (" + " ".join(outcome.log)
                 + ")" + (", so the model got a try." if model else ".")]
    if model is None:
        return Outcome(False, log=first + [
            "No built-in rule could fix this safely, and AI suggestions are switched off "
            "on this server. The advice above still applies."])
    text = explain(category)
    how = MODEL_HINTS.get(category, text.fix)
    if category in PLAN_CATEGORIES and (jobs := describe_jobs(content)):
        how += "\n\n" + jobs
    prompt = build_prompt(problem=text.name, why=text.why, how=how, file_path=file_path,
                          line=line, content=content, messages=messages)
    plan_mode = category in PLAN_CATEGORIES
    system = PLAN_SYSTEM_PROMPT if plan_mode else SYSTEM_PROMPT
    outcome = Outcome(False)
    for attempt in range(1, attempts + 1):
        note = retry_note(outcome.log, outcome.diff) if attempt > 1 else ""
        reply = model.complete(system, prompt + note)
        block, explanation = parse_reply(reply)
        fixed = block
        if block is not None and plan_mode:
            plan = parse_plan(block)
            fixed = apply_plan(content, plan) if plan is not None else None
        if fixed is None:
            what = "usable permissions plan" if plan_mode else "corrected file"
            outcome = Outcome(False, explanation=explanation,
                              log=[f"The model's reply had no {what} in it."])
        else:
            outcome = verify(file_path, content, fixed, category, line, scan)
            outcome.explanation = explanation
        outcome.reply = reply[:4000]
        if outcome.verified:
            break
    if attempts > 1:
        outcome.log.append(f"Attempt {attempt} of {attempts}.")
    outcome.log = first + outcome.log
    return outcome
