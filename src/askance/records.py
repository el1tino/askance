"""Common records. Importers create them; matching and verdict code reads only these."""

from dataclasses import dataclass
from datetime import datetime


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
    command_line_cut: bool = False  # The log kept only the beginning.


@dataclass(frozen=True, slots=True)
class AgentAction:
    """One shell command the agent says it ran.

    ``opened`` is the permission decision and ``closed`` the result. ``closed`` is None
    while there is no result. ``command`` is None if the source did not record it.
    """

    action_id: str
    tool: str
    command: str | None
    opened: datetime
    closed: datetime | None
    decided_by: str | None


@dataclass(frozen=True, slots=True)
class FlaggedProcess:
    """The process an alert points at."""

    pid: int
    started: datetime
