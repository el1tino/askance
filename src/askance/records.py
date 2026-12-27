"""Common records. Importers create them; matching and verdict code reads only these.

A field is empty (None) when the source does not say, or when sources disagree.
"""

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from enum import Enum


def show_time(time: datetime) -> str:
    return time.isoformat(sep=" ", timespec="milliseconds").replace("+00:00", " UTC")


class Source(Enum):
    ALERT = "alert"
    TELEMETRY = "telemetry"
    SYSMON = "sysmon"
    HOOKS = "hooks"


NEEDED = (Source.ALERT, Source.TELEMETRY, Source.SYSMON)


class Approval(Enum):
    PERSON = "a person approved this exact action"
    AUTOMATIC = "allowed automatically"
    UNCLEAR = "not clear whether a person approved it"


@dataclass(frozen=True, slots=True)
class Period:
    """A time a file covers, for one computer or one agent program."""

    computer: str | None
    start: datetime
    end: datetime


@dataclass(frozen=True, slots=True)
class Gap:
    """A time in which records may be missing. None means the gap is open on that side."""

    start: datetime | None
    end: datetime | None
    reason: str
    wrong_times: bool = False  # Records are there, but their times cannot be trusted.

    def show(self) -> str:
        start = f"from {show_time(self.start)} " if self.start else ""
        end = f"until {show_time(self.end)}" if self.end else ""
        where = f" ({(start + end).strip()})" if start or end else ""
        return f"{self.reason}{where}"


_FIRST = 5


def first_of_each[Item](
    items: Iterable[Item], kind: Callable[[Item], object]
) -> tuple[list[Item], int]:
    """The first items and the first of each kind, and how many others there are.

    Thousands of the same kind would bury everything else.
    """
    shown: list[Item] = []
    kinds: set[object] = set()
    more = 0
    for item in items:
        this = kind(item)
        if len(shown) < _FIRST or this not in kinds:
            shown.append(item)
        else:
            more += 1
        kinds.add(this)
    return shown, more


def few_gaps(source: Source, gaps: Iterable[Gap]) -> tuple[list[Gap], str | None]:
    """The first gaps and the first of each kind, and a sentence about the others.

    A log that was filtered when it was saved has a gap after almost every record. Thousands
    of them would bury everything else, also the one that says Sysmon was stopped.
    """
    shown, more = first_of_each(gaps, lambda gap: re.sub(r"[\d,]+", "", gap.reason))
    if not more:
        return shown, None
    amount = "is 1 more gap" if more == 1 else f"are {more:,} more gaps"
    text = f"There {amount} like these in the {source.value} file."
    if source is Source.SYSMON:
        text += " If the log was filtered when it was saved, save the whole log."
    return shown, text


@dataclass(frozen=True, slots=True)
class SourceFile:
    """All files of one kind that were given."""

    source: Source
    names: tuple[str, ...]
    protected: bool  # Exported from a separate log system, as the person who gave it says.
    records: int
    periods: tuple[Period, ...]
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
    sensitive: tuple[str, ...] = ()  # What it touches on the sensitive list.
    helper: str | None = None  # Its name on the administrator's list of helpers.
    parent_pid: int | None = None


@dataclass(frozen=True, slots=True)
class AgentAction:
    """One shell command the agent says it ran.

    ``opened`` is the permission decision and ``closed`` the result. ``closed`` is None
    while there is no result. ``approval`` is None if the records do not say, or if they
    contradict each other. ``decided_by`` is what the source itself wrote, for display.
    """

    action_id: str
    tool: str
    command: str | None
    opened: datetime | None
    closed: datetime | None
    decided_by: str | None
    approval: Approval | None = None
    computer: str | None = None
    rests_on: tuple[Source, ...] = ()  # The files this record was made from.
    sensitive: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()  # Why this record is incomplete or contradicts itself.


@dataclass(frozen=True, slots=True)
class HookRun:
    """A moment in which the agent ran hooks. Hooks start programs without an action."""

    event: str
    started: datetime
    ended: datetime | None
    computer: str | None
    set_in: tuple[str, ...]  # Where these hooks are configured, in Askance's words.


@dataclass(frozen=True, slots=True)
class FlaggedProcess:
    """A process an alert points at."""

    pid: int
    started: datetime
    image: str | None = None
    command_line: str | None = None
    computer: str | None = None
    parent_pid: int | None = None
    parent_image: str | None = None


@dataclass(frozen=True, slots=True)
class Alert:
    alert_id: str | None
    title: str | None
    severity: str | None
    created: datetime | None
    processes: tuple[FlaggedProcess, ...]
    sensitive: tuple[str, ...] = ()  # What Defender says was touched.
    notes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Evidence:
    """Everything that was read, with secrets already removed."""

    files: tuple[SourceFile, ...]
    alerts: tuple[Alert, ...]
    processes: tuple[ProcessStart, ...]
    actions: tuple[AgentAction, ...]
    hook_runs: tuple[HookRun, ...]
    secrets_removed: int

    @property
    def missing(self) -> tuple[Source, ...]:
        """Needed files that were not given."""
        given = {file.source for file in self.files}
        return tuple(source for source in NEEDED if source not in given)
