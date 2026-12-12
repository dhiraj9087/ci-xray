"""Limits for a public site: how often one visitor may start work, and how much may wait.

Every scan clones a repository and runs four scanners on this machine, so without
limits one visitor (or a script) could keep it busy for everyone. Counts live in
Redis, in fixed one-hour windows per visitor.
"""
import time
from dataclasses import dataclass

from fastapi import Request
from redis import Redis

from ci_xray.config import settings

WINDOW_S = 3600


@dataclass
class Limited(Exception):
    message: str
    retry_after: int  # seconds


def visitor(request: Request) -> str:
    """The visitor's address. Behind Cloudflare every request arrives from the tunnel,
    so the real address is in CF-Connecting-IP, which Cloudflare sets and overwrites."""
    if settings.behind_cloudflare and (ip := request.headers.get("cf-connecting-ip")):
        return ip.strip()
    return request.client.host if request.client else "unknown"


def _redis() -> Redis:
    return Redis.from_url(settings.redis_url)


def check(request: Request, what: str, per_hour: int) -> None:
    """Count one more `what` for this visitor; raise Limited past the limit."""
    r = _redis()
    window = int(time.time()) // WINDOW_S
    key = f"rl:{what}:{visitor(request)}:{window}"
    count = int(r.incr(key))
    if count == 1:
        r.expire(key, WINDOW_S)
    if count > per_hour:
        wait = WINDOW_S - int(time.time()) % WINDOW_S
        raise Limited(f"You've started {per_hour} {what} this hour, the most allowed. "
                      f"Try again in {wait // 60 + 1} minutes.", wait)
    waiting = sum(r.llen(f"rq:queue:{q}") for q in ("scans", "fixes"))
    if waiting >= settings.max_queued:
        raise Limited("CI X-ray is busy right now. Try again in a few minutes.", 120)


def scans(request: Request) -> None:
    check(request, "scans", settings.scans_per_hour)


def fixes(request: Request) -> None:
    check(request, "fixes", settings.fixes_per_hour)
