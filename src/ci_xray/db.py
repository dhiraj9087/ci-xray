import enum
import uuid
from collections.abc import Iterator
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    func,
)
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    relationship,
    sessionmaker,
)

from ci_xray.config import settings
from ci_xray.models import Severity


class Base(DeclarativeBase):
    pass


class ScanStatus(enum.StrEnum):
    queued = "queued"
    running = "running"
    done = "done"
    failed = "failed"


class Repository(Base):
    __tablename__ = "repositories"
    __table_args__ = (UniqueConstraint("owner", "name"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    owner: Mapped[str] = mapped_column(String(39))
    name: Mapped[str] = mapped_column(String(100))
    opted_out: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True),
                                                 server_default=func.now())
    scans: Mapped[list["Scan"]] = relationship(back_populates="repository")


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        UniqueConstraint("repo_id", "commit_sha", "ruleset_version"),  # this is the cache key
        CheckConstraint("score BETWEEN 0 AND 100", name="score_range"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    repo_id: Mapped[int] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"))
    commit_sha: Mapped[str] = mapped_column(String(40))
    ruleset_version: Mapped[str] = mapped_column(String(20))
    status: Mapped[ScanStatus] = mapped_column(Enum(ScanStatus, name="scan_status"),
                                               default=ScanStatus.queued)
    score: Mapped[int | None] = mapped_column(SmallInteger)
    grade: Mapped[str | None] = mapped_column(String(1))
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True),
                                                 server_default=func.now())
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    repository: Mapped[Repository] = relationship(back_populates="scans")
    scanner_runs: Mapped[list["ScannerRun"]] = relationship(cascade="all, delete-orphan")
    findings: Mapped[list["FindingRow"]] = relationship(cascade="all, delete-orphan")


class ScannerRun(Base):
    __tablename__ = "scanner_runs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    scanner: Mapped[str] = mapped_column(String(20))
    ok: Mapped[bool]
    duration_ms: Mapped[int]
    error: Mapped[str | None] = mapped_column(Text)


class FindingRow(Base):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("scan_id", "fingerprint"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"),
                                               index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    category: Mapped[str] = mapped_column(String(40))
    severity: Mapped[Severity] = mapped_column(Enum(Severity, name="severity"))
    file_path: Mapped[str] = mapped_column(Text)
    line: Mapped[int | None]
    title: Mapped[str] = mapped_column(Text)
    sources: Mapped[list["FindingSource"]] = relationship(cascade="all, delete-orphan")


class FindingSource(Base):
    """Which scanner (and which of its rules) raised a merged finding."""
    __tablename__ = "finding_sources"

    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"),
                                            primary_key=True)
    scanner: Mapped[str] = mapped_column(String(20), primary_key=True)
    rule_id: Mapped[str] = mapped_column(String(100))
    message: Mapped[str] = mapped_column(Text)


engine = create_engine(settings.database_url, pool_pre_ping=True)
SessionLocal = sessionmaker(engine, expire_on_commit=False)


def get_session() -> Iterator[Session]:
    """FastAPI dependency: one session per request (tests swap this for a rolled-back one)."""
    with SessionLocal() as s:
        yield s
