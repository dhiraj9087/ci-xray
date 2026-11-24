from enum import StrEnum

from pydantic import BaseModel, field_validator


class Severity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class RawFinding(BaseModel):
    """One result exactly as a scanner reported it."""
    scanner: str
    rule_id: str
    severity: Severity
    file: str
    line: int | None = None
    message: str

    @field_validator("file")
    @classmethod
    def normalize_path(cls, v: str) -> str:
        # Scanners disagree on paths: zizmor's SARIF is relative to the git root
        # ("tests/fixtures/repo/.github/..."), others to the scanned folder.
        # Cut everything before ".github/" so the same file always matches.
        i = v.find(".github/")
        return v[i:] if i >= 0 else v.removeprefix("./")


class Finding(BaseModel):
    """One merged finding after normalize + dedupe."""
    fingerprint: str
    category: str
    severity: Severity
    file: str
    line: int | None
    title: str
    sources: list[RawFinding]

    @property
    def scanners(self) -> list[str]:
        return sorted({s.scanner for s in self.sources})