"""Common records. Importers create them; matching and verdict code reads only these.

A field is empty (None) when the source does not say, or when sources disagree.
"""

from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class Source(Enum):
    ALERT = "alert"
    TELEMETRY = "telemetry"
    SYSMON = "sysmon"
    HOOKS = "hooks"


NEEDED = (Source.ALERT, Source.TELEMETRY, Source.SYSMON)


@dataclass(frozen=True, slots=True)
class Gap:
    """A time in which records may be missing. None means the gap is open on that side."""

    start: datetime | None
    end: datetime | None
    reason: str


@dataclass(frozen=True, slots=True)
class SourceFile:
    source: Source
    name: str
    protected: bool  # Exported from a separate log system, as the person who gave it says.
    records: int
    first: datetime | None
    last: datetime | None
    gaps: tuple[Gap, ...]


@dataclass(frozen=True, slots=True)
class ProcessStart:
    """One process start, as the process log saw it."""

    guid: str
    pid: int
    started: datetime
    image: str
    command_line: str
    parent_guid: str | None
    parent_image: str
    record_id: str
    computer: str
    command_line_cut: bool = False  # The log kept only the beginning.


@dataclass(frozen=True, slots=True)
class AgentAction:
    """One shell command the agent says it ran.

    ``opened`` is the permission decision and ``closed`` the result. ``closed`` is None
    while there is no result.
    """

    action_id: str
    tool: str
    command: str | None
    opened: datetime | None
    closed: datetime | None
    decided_by: str | None
    computer: str | None = None
    notes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class FlaggedProcess:
    """A process an alert points at."""

    pid: int
    started: datetime
    image: str | None = None
    command_line: str | None = None
    computer: str | None = None


@dataclass(frozen=True, slots=True)
class Alert:
    alert_id: str | None
    title: str | None
    severity: str | None
    created: datetime | None
    processes: tuple[FlaggedProcess, ...]
    notes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Evidence:
    """Everything that was read, with secrets already removed."""

    files: tuple[SourceFile, ...]
    alerts: tuple[Alert, ...]
    processes: tuple[ProcessStart, ...]
    actions: tuple[AgentAction, ...]
    secrets_removed: int

    @property
    def missing(self) -> tuple[Source, ...]:
        """Needed files that were not given."""
        given = {file.source for file in self.files}
        return tuple(source for source in NEEDED if source not in given)
