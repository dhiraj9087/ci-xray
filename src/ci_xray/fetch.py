import os
import re
import subprocess
from pathlib import Path

REPO_RE = re.compile(
    r"^(?:https://github\.com/)?([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$")
# Big monorepos keep bundled JavaScript for their own actions in .github/actions/
# (vercel/next.js: 97 files, 5.5 MB), so these limits stop abuse, not real repos.
MAX_FILES = 1_000
MAX_BYTES = 25_000_000
GIT_ENV = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}  # fail, don't prompt, on private/missing repos


def parse_repo(value: str) -> tuple[str, str]:
    m = REPO_RE.match(value.strip())
    if not m:
        raise ValueError("Use owner/repo or https://github.com/owner/repo")
    return m.group(1), m.group(2)


def _git(*args: str, timeout: int = 60) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True,
                          text=True, timeout=timeout, env=GIT_ENV).stdout.strip()


def head_sha(owner: str, repo: str) -> str:
    """The commit the default branch points to, without downloading anything."""
    out = _git("ls-remote", f"https://github.com/{owner}/{repo}.git", "HEAD", timeout=30)
    if not out:
        raise ValueError("repository has no commits")
    return out.split()[0]


def sparse_clone(owner: str, repo: str, dest: Path, ref: str = "HEAD") -> str:
    """Fetch only .github/ at one commit (default: HEAD). Returns the commit SHA.

    A queued scan passes the exact SHA it was created for, so the worker scans that
    commit even if someone pushes in between.
    """
    url = f"https://github.com/{owner}/{repo}.git"  # built here, never taken from user input
    _git("init", "--quiet", str(dest))
    _git("-C", str(dest), "remote", "add", "origin", url)
    _git("-C", str(dest), "sparse-checkout", "set", "--no-cone", "/.github/")
    _git("-C", str(dest), "fetch", "--quiet", "--depth", "1", "--filter=blob:none", "origin", ref)
    _git("-C", str(dest), "checkout", "--quiet", "FETCH_HEAD")
    gh = dest / ".github"
    files = [p for p in gh.rglob("*") if p.is_file()] if gh.is_dir() else []
    if len(files) > MAX_FILES or sum(p.stat().st_size for p in files) > MAX_BYTES:
        raise ValueError(".github/ is too large to scan")
    return _git("-C", str(dest), "rev-parse", "HEAD")


def read_repo_file(root: Path, rel: str) -> str:
    """Read a file from a clone, refusing anything that leads outside it.

    A repo can contain a symlink like .github/workflows/x.yml -> /etc/passwd. Scanners
    only ever see the clone inside their container, but an AI fix reads the file on
    this machine and shows a diff of it, so a symlink must never be followed out.
    """
    base = root.resolve()
    path = (root / rel).resolve()
    if not path.is_relative_to(base):
        raise ValueError(f"{rel} points outside the repository")
    return path.read_text()
