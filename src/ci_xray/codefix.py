"""Fixes written as plain code, for problems whose fix is mechanical.

Untrusted input in a script and credentials left by actions/checkout have one correct,
mechanical fix each, so code does them better than a small model: always the same, in
milliseconds. The file is edited line by line, not loaded and re-dumped as YAML, so
comments, quoting and layout stay exactly as the author wrote them.

When a workflow is written in a way these rules don't handle (flow-style mappings, YAML-
quoted scripts, an expression inside single quotes), they return None and the model gets
a try instead. Every fix, from a rule or a model, is still verified by a re-scan.
"""
import re
from collections.abc import Callable
from dataclasses import dataclass

import yaml

EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
_HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_]\w*)\1")
_KEY = re.compile(r"^([A-Za-z0-9_-]+):(.*)$")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _blank(line: str) -> bool:
    text = line.strip()
    return not text or text.startswith("#")


@dataclass
class Step:
    start: int                 # index of the "- " line
    end: int                   # index of the step's last non-blank line
    key_indent: int            # column of the step's keys (dash + 2)
    keys: dict[str, int]       # key -> line index


def find_step(lines: list[str], idx: int) -> Step | None:
    """The step in a `steps:` list that contains line idx (0-based), if any."""
    if not 0 <= idx < len(lines):
        return None
    lowest = _indent(lines[idx])
    for j in range(idx, -1, -1):
        line = lines[j]
        if _blank(line):
            continue
        col = _indent(line)
        if line.lstrip().startswith("- ") and (col < lowest or j == idx):
            break
        lowest = min(lowest, col)
    else:
        return None
    start, dash = j, _indent(lines[j])
    parent = ""
    for k in range(start - 1, -1, -1):  # skip earlier steps; "steps:" may share the dash column
        line = lines[k]
        if _blank(line) or _indent(line) > dash or (
                _indent(line) == dash and line.lstrip().startswith("- ")):
            continue
        parent = line
        break
    if parent.strip() != "steps:" or _indent(parent) > dash:
        return None
    end = start
    for k in range(start + 1, len(lines)):
        if not _blank(lines[k]) and _indent(lines[k]) <= dash:
            break
        if not _blank(lines[k]):
            end = k
    key_indent = dash + 2
    keys: dict[str, int] = {}
    for k in range(start, end + 1):
        text = lines[k][key_indent:] if k == start else lines[k]
        if k != start and (_blank(text) or _indent(text) != key_indent):
            continue
        m = _KEY.match(text.strip())
        if m:
            keys.setdefault(m.group(1), k)
    return Step(start, end, key_indent, keys)


def _block_end(lines: list[str], key_line: int, key_indent: int, limit: int) -> int:
    """Last line of the value that starts at key_line (a block scalar or a mapping)."""
    end = key_line
    for k in range(key_line + 1, limit + 1):
        if not _blank(lines[k]) and _indent(lines[k]) <= key_indent:
            break
        if not _blank(lines[k]):
            end = k
    return end


def _inline_value(line: str) -> str:
    m = _KEY.match(line.strip().removeprefix("- ").strip())
    return m.group(2).split(" #")[0].strip() if m else ""


def _children(lines: list[str], key_line: int, end: int) -> tuple[int, dict[str, int]]:
    """Indent and keys of the mapping under key_line (which ends at end)."""
    found: dict[str, int] = {}
    indent = -1
    for k in range(key_line + 1, end + 1):
        if _blank(lines[k]):
            continue
        if indent < 0:
            indent = _indent(lines[k])
        if _indent(lines[k]) == indent:
            m = _KEY.match(lines[k].strip())
            if m:
                found[m.group(1)] = k
    return indent, found


def fix_checkout_credentials(content: str, line: int) -> str | None:
    lines = content.splitlines()
    step = find_step(lines, line - 1)
    if step is None or "uses" not in step.keys:
        return None
    if "actions/checkout" not in _inline_value(lines[step.keys["uses"]]):
        return None
    pad = " " * step.key_indent
    if "with" not in step.keys:
        lines[step.end + 1:step.end + 1] = [f"{pad}with:", f"{pad}  persist-credentials: false"]
    else:
        w = step.keys["with"]
        if _inline_value(lines[w]):
            return None  # with: { ... } on one line
        end = _block_end(lines, w, step.key_indent, step.end)
        indent, kids = _children(lines, w, end)
        indent = indent if indent >= 0 else step.key_indent + 2
        if "persist-credentials" in kids:
            lines[kids["persist-credentials"]] = " " * indent + "persist-credentials: false"
        else:
            lines.insert(end + 1, " " * indent + "persist-credentials: false")
    return "\n".join(lines) + ("\n" if content.endswith("\n") else "")


def env_name(expr: str, taken: set[str]) -> str:
    """A readable variable name for an expression: github.event.issue.title -> ISSUE_TITLE."""
    path = re.search(r"[A-Za-z_][\w-]*(?:\.[\w*-]+)*", expr)
    parts = path.group(0).split(".") if path else ["value"]
    base = re.sub(r"[^A-Z0-9]+", "_", "_".join(parts[-2:]).upper()).strip("_") or "VALUE"
    name, n = base, 2
    while name in taken:
        name, n = f"{base}_{n}", n + 1
    return name


Replace = tuple[int, int, str]  # (start, end, new text) within one line


def _scan_quotes(masked: str, start: int, quotes: str) -> tuple[list[str | None],
                                                                list[tuple[int, int]]]:
    """Quote state at each position, and the (open, close) of every quoted string.

    masked is the line with each ${{ }} blanked out, so quotes inside an expression
    (like 'ce' in ${{ inputs.edition != 'ce' }}) don't count."""
    state: list[str | None] = [None] * len(masked)
    strings: list[tuple[int, int]] = []
    current: str | None = None
    opened = 0
    i = start
    while i < len(masked):
        c = masked[i]
        state[i] = current
        if c == "\\" and current != "'":
            i += 2
            continue
        if current is None and c in quotes:
            current, opened = c, i
        elif current is not None and c == current:
            strings.append((opened, i))
            current = None
        i += 1
    if current is not None:
        strings.append((opened, -1))  # still open at the end of the line
    return state, strings


def _mask(text: str, spans: list[re.Match[str]]) -> str:
    masked = list(text)
    for m in spans:
        masked[m.start():m.end()] = "\0" * (m.end() - m.start())
    return "".join(masked)


def _enclosing(strings: list[tuple[int, int]], pos: int) -> tuple[int, int]:
    return next((o, c) for o, c in strings if o < pos and (c > pos or c == -1))


def _rewrite_shell(text: str, start: int, var: "VarFn") -> list[Replace] | None:
    spans = list(EXPR.finditer(text, start))
    masked = _mask(text, spans)
    state, strings = _scan_quotes(masked, start, "'\"")
    edits: list[Replace] = []
    converted: set[tuple[int, int]] = set()
    for m in spans:
        name = var(m.group(1))
        where = state[m.start()]
        if where in (None, '"'):
            # Unquoted stays unquoted: ${{ }} was split into words before, and a command
            # like `run: ${{ matrix.tool }} dist/` relies on that. Only the injection goes.
            edits.append((m.start(), m.end(), "${" + name + "}"))
        else:  # inside '...': turn the string into "..." if that changes nothing else
            o, c = _enclosing(strings, m.start())
            literal = masked[o + 1:c].replace("\0", "")
            if c == -1 or any(ch in literal for ch in "$`\\\""):
                return None
            if (o, c) not in converted:
                converted.add((o, c))
                edits += [(o, o + 1, '"'), (c, c + 1, '"')]
            edits.append((m.start(), m.end(), "${" + name + "}"))
    return edits


def _rewrite_js(text: str, start: int, var: "VarFn") -> list[Replace] | None:
    spans = list(EXPR.finditer(text, start))
    masked = _mask(text, spans)
    state, strings = _scan_quotes(masked, start, "'\"`")
    edits: list[Replace] = []
    converted: set[tuple[int, int]] = set()
    for m in spans:
        name = var(m.group(1))
        where = state[m.start()]
        if where is None:
            return None  # used as code (a number, a JSON value): a string would change it
        o, c = _enclosing(strings, m.start())
        literal = masked[o + 1:c].replace("\0", "")
        if c == -1:
            return None
        if where == "`":
            edits.append((m.start(), m.end(), "${process.env." + name + "}"))
        elif not literal and (o, c) == (m.start() - 1, m.end()):
            edits.append((o, c + 1, f"process.env.{name}"))  # "${{ x }}" is the whole string
        elif any(ch in literal for ch in "`\\") or "${" in literal:
            return None
        else:  # "text ${{ x }}" becomes `text ${process.env.X}`
            if (o, c) not in converted:
                converted.add((o, c))
                edits += [(o, o + 1, "`"), (c, c + 1, "`")]
            edits.append((m.start(), m.end(), "${process.env." + name + "}"))
    return edits


def _script_block(lines: list[str], step: Step) -> tuple[int, int, bool] | None:
    """(first line, last line, is JavaScript) of the step's script, if it has one."""
    if "run" in step.keys:
        k = step.keys["run"]
        if _inline_value(lines[k])[:1] in ("'", '"'):
            return None  # a YAML-quoted script: rewriting quotes inside it isn't safe
        return k, _block_end(lines, k, step.key_indent, step.end), False
    if "actions/github-script" in _inline_value(lines[step.keys.get("uses", step.start)]):
        w = step.keys.get("with")
        if w is None:
            return None
        end = _block_end(lines, w, step.key_indent, step.end)
        indent, kids = _children(lines, w, end)
        if "script" not in kids:
            return None
        k = kids["script"]
        return k, _block_end(lines, k, indent, end), True
    return None


VarFn = Callable[[str], str]


def _runs_in_bash(lines: list[str], step: Step) -> bool:
    """Is the step's script sure to run in bash or sh? "${NAME}" means something else in
    PowerShell, the default shell on Windows runners, so anything unclear is skipped."""
    if "shell" in step.keys:
        return _inline_value(lines[step.keys["shell"]]).split(" ")[0] in ("bash", "sh")
    for d, text in enumerate(lines):  # a defaults: block may choose another shell
        if text.strip() == "defaults:":
            for t in lines[d + 1:]:
                if not _blank(t) and _indent(t) <= _indent(text):
                    break
                if re.match(r"\s*shell:", t) and not re.match(r"\s*shell:\s*(bash|sh)\b", t):
                    return False
    # Without a shell: Windows runners use PowerShell. Runners only become Windows when
    # "windows" is named somewhere (a label, or a matrix value), so look for it.
    return not any("windows" in t.lower() for t in lines if not t.lstrip().startswith("#"))


def fix_script_injection(content: str, line: int) -> str | None:
    lines = content.splitlines()
    step = find_step(lines, line - 1)
    if step is None:
        return None
    block = _script_block(lines, step)
    if block is None:
        return None
    first, last, javascript = block
    if not javascript and not _runs_in_bash(lines, step):
        return None

    env: dict[str, str] = {}             # expression -> variable name
    taken: set[str] = set()
    env_line = step.keys.get("env")
    env_end = env_indent = -1
    if env_line is not None:
        if _inline_value(lines[env_line]):
            return None  # env: { ... } on one line
        env_end = _block_end(lines, env_line, step.key_indent, step.end)
        env_indent, kids = _children(lines, env_line, env_end)
        for name, k in kids.items():
            taken.add(name)
            m = EXPR.fullmatch(lines[k].split(":", 1)[1].strip())
            if m:
                env.setdefault(m.group(1), name)  # reuse an existing variable
    new_vars: list[tuple[str, str]] = []
    replaced = 0

    def var(expr: str) -> str:
        if expr not in env:
            env[expr] = env_name(expr, taken)
            taken.add(env[expr])
            new_vars.append((env[expr], expr))
        return env[expr]

    heredoc: tuple[str, bool] | None = None   # (terminator, quoted?) while inside one
    for k in range(first, last + 1):
        text = lines[k]
        start = text.index(":") + 1 if k == first else 0
        if heredoc is not None:  # body of a here-document: quotes would be printed as is
            if text.strip() == heredoc[0]:
                heredoc = None
            elif EXPR.search(text):
                if heredoc[1]:
                    return None  # <<'EOF' never expands variables
                lines[k] = EXPR.sub(lambda m: "${" + var(m.group(1)) + "}", text)
                replaced += 1
            continue
        if not javascript and (h := _HEREDOC.search(text, start)):
            heredoc = (h.group(2), bool(h.group(1)))
        if not EXPR.search(text, start):
            continue
        edits = (_rewrite_js if javascript else _rewrite_shell)(text, start, var)
        if edits is None:
            return None
        for a, b, new in sorted(edits, reverse=True):
            text = text[:a] + new + text[b:]
        lines[k] = text
        replaced += 1

    if not replaced:
        return None

    if not new_vars:
        pass  # every expression already had a variable in env:
    elif env_line is None:
        pad = " " * step.key_indent
        added = [f"{pad}env:"] + [f"{pad}  {n}: ${{{{ {e} }}}}" for n, e in new_vars]
        lines[step.end + 1:step.end + 1] = added
    else:
        indent = env_indent if env_indent >= 0 else step.key_indent + 2
        lines[env_end + 1:env_end + 1] = [f"{' ' * indent}{n}: ${{{{ {e} }}}}"
                                          for n, e in new_vars]
    return "\n".join(lines) + ("\n" if content.endswith("\n") else "")


def push_down_permissions(content: str, line: int) -> str | None:
    """Move workflow-level write permissions onto the jobs that inherit them.

    Every job keeps exactly the access it had (job permissions replace the top level,
    so each gets the full set), but write access is no longer handed to every job
    that's added later. Never wrong, just not minimal: trimming is left to a person.
    Only for problems in the top-level block; write-all is left alone."""
    try:
        wf = yaml.safe_load(content)
    except yaml.YAMLError:
        return None
    if not isinstance(wf, dict) or not isinstance(wf.get("jobs"), dict):
        return None
    top = wf.get("permissions")
    if not isinstance(top, dict) or "write" not in top.values():
        return None
    lines = content.splitlines()
    jobs_line = next((k for k, t in enumerate(lines) if re.match(r"^jobs:\s*(#.*)?$", t)), 0)
    if line > jobs_line:
        return None  # the problem is in a job's own permissions: that needs judgment
    inheriting = {name: dict(top) for name, job in wf["jobs"].items()
                  if isinstance(job, dict) and "permissions" not in job}
    plan = Plan({k: v for k, v in top.items() if v != "write"}, inheriting)
    return apply_plan(content, plan)


RULES = {
    "excessive-permissions": (push_down_permissions,
                              "Moved the workflow-wide write permissions onto the jobs that "
                              "use them. Each job keeps exactly the access it had, but new "
                              "jobs no longer get write access by default. Remove any a job "
                              "doesn't need."),
    "template-injection": (fix_script_injection,
                           "Moved each ${{ }} expression out of the script into an env: "
                           "variable on the same step, so the shell treats it as plain text."),
    "credential-persistence": (fix_checkout_credentials,
                               "Set persist-credentials: false on actions/checkout, so the "
                               "token isn't left in .git/config."),
}


def code_fix(category: str, content: str, line: int | None) -> tuple[str, str] | None:
    """(fixed file, explanation) from a built-in rule, or None if no rule applies."""
    rule = RULES.get(category)
    if rule is None or line is None:
        return None
    fixed = rule[0](content, line)
    return None if fixed is None or fixed == content else (fixed, rule[1])


# --- Permissions: the model decides, code edits -------------------------------------
# Rewriting a whole 300-line workflow took a small model minutes. For permissions the
# model only has to decide who needs what, so it answers with a short plan:
#   permissions: {contents: read}
#   jobs: {publish: {permissions: {contents: write}}}
# and the code below writes that plan into the file.

_SCOPE = re.compile(r"^[a-z][a-z-]*$")
Permissions = dict[str, str]


def _valid_permissions(value: object) -> bool:
    if value == {}:
        return True
    return isinstance(value, dict) and all(
        isinstance(k, str) and _SCOPE.match(k) and v in ("read", "write", "none")
        for k, v in value.items())


@dataclass
class Plan:
    top: Permissions | None          # the workflow's permissions; None leaves them alone
    jobs: dict[str, Permissions]     # job id -> its permissions


def parse_plan(text: str) -> Plan | None:
    """The permissions plan in the model's reply, or None. Never accepts write-all.

    Small models often answer with the whole workflow instead of the short plan they
    were asked for. That still contains the plan: the permissions at the top and on
    each job. Everything else in the reply is ignored, never copied into the file."""
    try:
        reply = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    if not isinstance(reply, dict):
        return None
    top = reply.get("permissions")
    if top is not None and not _valid_permissions(top):
        return None
    jobs: dict[str, Permissions] = {}
    raw_jobs = reply.get("jobs") or {}
    if not isinstance(raw_jobs, dict):
        return None
    for name, job in raw_jobs.items():
        if not isinstance(name, str) or not isinstance(job, dict) or "permissions" not in job:
            continue
        if not _valid_permissions(job["permissions"]):
            return None
        jobs[name] = job["permissions"]
    if top is None and not jobs:
        return None
    return Plan(top, jobs)


def _render(perms: Permissions, indent: int) -> list[str]:
    pad = " " * indent
    if not perms:
        return [f"{pad}permissions: {{}}"]
    return [f"{pad}permissions:"] + [f"{pad}  {k}: {v}" for k, v in perms.items()]


def apply_plan(content: str, plan: Plan) -> str | None:
    """Write a permissions plan into the workflow, leaving everything else alone."""
    lines = content.splitlines()
    jobs_line = next((k for k, t in enumerate(lines) if re.match(r"^jobs:\s*(#.*)?$", t)), None)
    if jobs_line is None:
        return None
    job_lines: dict[str, int] = {}
    job_indent = -1
    for k in range(jobs_line + 1, len(lines)):
        if _blank(lines[k]):
            continue
        if _indent(lines[k]) == 0:
            break
        if job_indent < 0:
            job_indent = _indent(lines[k])
        m = re.match(r"^\s*([\w-]+):\s*(#.*)?$", lines[k])
        if _indent(lines[k]) == job_indent and m:
            job_lines[m.group(1)] = k

    edits: list[tuple[int, int, list[str]]] = []  # replace lines[a:b] with new lines
    for name, perms in plan.jobs.items():
        if name not in job_lines:
            return None  # the model invented a job
        jl = job_lines[name]
        end = _block_end(lines, jl, job_indent, len(lines) - 1)
        child = next((_indent(lines[k]) for k in range(jl + 1, end + 1)
                      if not _blank(lines[k])), job_indent + 2)
        existing = next((k for k in range(jl + 1, end + 1)
                         if _indent(lines[k]) == child and not _blank(lines[k])
                         and re.match(r"^\s*permissions:", lines[k])), None)
        new = _render(perms, child)
        if existing is None:
            edits.append((jl + 1, jl + 1, new))
        else:
            edits.append((existing, _block_end(lines, existing, child, end) + 1, new))
    if plan.top is not None:
        top = next((k for k, t in enumerate(lines[:jobs_line]) if re.match(r"^permissions:", t)),
                   None)
        if top is None:
            edits.append((jobs_line, jobs_line, _render(plan.top, 0)))
        else:
            edits.append((top, _block_end(lines, top, 0, jobs_line - 1) + 1,
                          _render(plan.top, 0)))
    for a, b, new in sorted(edits, key=lambda e: e[0], reverse=True):
        lines[a:b] = new
    return "\n".join(lines) + ("\n" if content.endswith("\n") else "")


def write_scopes(content: str) -> set[str] | None:
    """Every scope some job can write with, after top-level permissions are inherited.
    None when write-all is used anywhere, since then nobody can tell what's needed."""
    try:
        wf = yaml.safe_load(content)
    except yaml.YAMLError:
        return set()
    if not isinstance(wf, dict):
        return set()
    top = wf.get("permissions")
    jobs = [j for j in (wf.get("jobs") or {}).values() if isinstance(j, dict)]
    if "write-all" in [top] + [j.get("permissions") for j in jobs]:
        return None
    scopes: set[str] = set()
    for perms in [j.get("permissions", top) for j in jobs] or [top]:
        if isinstance(perms, dict):
            scopes |= {k for k, v in perms.items() if v == "write"}
    return scopes


def describe_jobs(content: str) -> str:
    """A short summary for the prompt: each job id, what it uses, its permissions.
    Small models choose much better from a list than from a 300-line file."""
    try:
        wf = yaml.safe_load(content)
    except yaml.YAMLError:
        return ""
    if not isinstance(wf, dict) or not isinstance(wf.get("jobs"), dict):
        return ""
    lines = [f"Top-level permissions now: {wf.get('permissions', 'not set')}",
             "Jobs in this file (use these ids exactly):"]
    for name, job in wf["jobs"].items():
        if not isinstance(job, dict):
            continue
        steps = [s for s in job.get("steps") or [] if isinstance(s, dict)]
        uses = sorted({str(s["uses"]).split("@")[0] for s in steps if "uses" in s})
        runs = [str(s["run"]).strip().splitlines()[0][:60] for s in steps if "run" in s][:3]
        what = "; ".join(filter(None, [
            f"uses {', '.join(uses[:5])}" if uses else "",
            f"runs {' | '.join(runs)}" if runs else "",
            f"calls {job['uses']}" if "uses" in job else ""]))
        lines.append(f"- {name}: {what or 'no steps'}; permissions now: "
                     f"{job.get('permissions', 'inherits top-level')}")
    return "\n".join(lines)
