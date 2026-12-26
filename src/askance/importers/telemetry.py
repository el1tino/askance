"""Read shell actions from Claude Code telemetry.

The file is what the OpenTelemetry Collector's file exporter writes: one batch of OTLP
JSON per line. All events must be exported, not only the tool events, because gaps are
found by the number Claude Code gives each event.
"""

import json
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from askance.importers.common import (
    SHELL_TOOLS,
    UNREADABLE,
    ImportProblem,
    Reading,
    count,
    lines,
    optional_text,
    read_text,
    read_time,
    text,
)
from askance.records import AgentAction, Gap

_DECISION = "tool_decision"
_RESULT = "tool_result"

COMMANDS_DISAGREE = "the records of this action show different commands"
APPROVAL_DISAGREES = "the events of this action disagree about who approved it"
NO_DECISION = "there is no decision for this action"


@dataclass(frozen=True, slots=True)
class TelemetryReading(Reading[AgentAction]):
    rejected: frozenset[str] = frozenset()  # Actions that never ran.


@dataclass(frozen=True, slots=True)
class _Event:
    name: str
    time: datetime
    number: int | None
    session: str | None
    computer: str | None
    action: "_Action | None"  # Only for the events of shell tools.


@dataclass(frozen=True, slots=True)
class _Action:
    action_id: str
    tool: str
    decision: str | None
    source: str | None
    command: str | None


def read_telemetry(path: Path) -> TelemetryReading:
    events: dict[_Event, None] = {}  # An event that was delivered twice counts once.
    gaps = []
    broken: list[int] = []
    last_time: datetime | None = None
    for line_number, line in lines(read_text(path)):
        try:
            batch = list(_events(json.loads(line)))
        except UNREADABLE:
            broken.append(line_number)
            continue
        if not batch:
            continue
        gaps += [Gap(last_time, batch[0].time, _unreadable(number)) for number in broken]
        broken = []
        last_time = max(event.time for event in batch)
        events |= dict.fromkeys(batch)
    gaps += [Gap(last_time, None, _unreadable(number)) for number in broken]
    if not events:
        raise ImportProblem(f"{path.name}: there are no Claude Code events in this file")

    ordered = sorted(events, key=lambda event: (event.time, event.number or 0))
    actions, rejected = _actions(ordered)
    return TelemetryReading(
        records=tuple(actions),
        first=ordered[0].time,
        last=ordered[-1].time,
        gaps=(*gaps, *_missing_numbers(ordered)),
        rejected=frozenset(rejected),
    )


def _unreadable(line_number: int) -> str:
    return f"line {line_number} cannot be read"


def _events(batch: dict[str, Any]) -> Iterator[_Event]:
    for resource in batch.get("resourceLogs", []):
        about = _attributes(resource.get("resource", {}))
        for scope in resource.get("scopeLogs", []):
            for record in scope.get("logRecords", []):
                attributes = _attributes(record)
                if "event.name" not in attributes:
                    continue  # Another program's log.
                name = text(attributes["event.name"])
                number = attributes.get("event.sequence")
                yield _Event(
                    name=name,
                    time=read_time(attributes["event.timestamp"]),
                    number=None if number is None else int(number),
                    session=optional_text(attributes.get("session.id")),
                    computer=optional_text(about.get("host.name")),
                    action=_read_action(name, attributes),
                )


def _attributes(holder: dict[str, Any]) -> dict[str, Any]:
    """OTLP JSON wraps each value in its type: {"stringValue": "x"}."""
    return {
        item["key"]: next(iter(item["value"].values()), None)
        for item in holder.get("attributes", [])
    }


def _read_action(name: str, attributes: dict[str, Any]) -> _Action | None:
    if name not in (_DECISION, _RESULT) or attributes.get("tool_name") not in SHELL_TOOLS:
        return None
    details = json.loads(optional_text(attributes.get("tool_parameters")) or "{}")
    source = attributes.get("source" if name == _DECISION else "decision_source")
    return _Action(
        action_id=text(attributes["tool_use_id"]),
        tool=attributes["tool_name"],
        decision=optional_text(attributes.get("decision")),
        source=optional_text(source),
        command=optional_text(details.get("full_command")),
    )


def _actions(events: list[_Event]) -> tuple[list[AgentAction], set[str]]:
    seen: dict[str, list[tuple[_Event, _Action]]] = defaultdict(list)
    for event in events:
        if event.action is not None:
            seen[event.action.action_id].append((event, event.action))

    actions, rejected = [], set()
    for action_id, found in seen.items():
        finished = any(event.name == _RESULT for event, _ in found)
        answers = {action.decision for event, action in found if event.name == _DECISION}
        if answers == {"reject"} and not finished:
            rejected.add(action_id)
        else:
            actions.append(_join(found, answers))
    return actions, rejected


def _join(found: list[tuple[_Event, _Action]], answers: set[str | None]) -> AgentAction:
    """Make one action from its decision and its result."""
    decided = [event.time for event, _ in found if event.name == _DECISION]
    finished = [event.time for event, _ in found if event.name == _RESULT]
    # A decision must name its source. A result may leave it out.
    sources = {
        action.source
        for event, action in found
        if event.name == _DECISION or action.source is not None
    }
    notes = []
    approved_by = None
    if not decided:
        notes.append(NO_DECISION)
    elif answers != {"accept"} or len(sources) != 1:
        notes.append(APPROVAL_DISAGREES)
    else:
        [approved_by] = sources

    commands = {action.command for _, action in found} - {None}
    if len(commands) > 1:
        notes.append(COMMANDS_DISAGREE)
    event, action = found[0]
    return AgentAction(
        action_id=action.action_id,
        tool=action.tool,
        command=commands.pop() if len(commands) == 1 else None,
        opened=min(decided, default=None),
        closed=max(finished, default=None),
        decided_by=approved_by,
        computer=event.computer,
        notes=tuple(notes),
    )


def _missing_numbers(events: list[_Event]) -> list[Gap]:
    """Find numbers that were skipped.

    Each Claude Code process counts its events from 0. The number goes on when a session
    is cleared and gets a new ID, and starts again when a session is resumed. Nothing
    names the process, so each event is given to the process whose last number fits.
    """
    unnumbered = sum(event.number is None for event in events)
    if unnumbered:
        what = count(unnumbered, "telemetry event")
        return [Gap(None, None, f"{what} cannot be checked for gaps")]

    gaps = []
    running: list[_Event] = []  # The last event of each process.
    for event in events:
        number = event.number or 0
        same_computer = [last for last in running if last.computer == event.computer]
        same_session = [last for last in same_computer if last.session == event.session]
        before = next(
            (last for last in (*same_session, *same_computer) if last.number == number - 1), None
        )
        if before is None and number > 0:
            earlier = [last for last in same_session if (last.number or 0) < number]
            before = max(earlier, key=lambda last: last.number or 0, default=None)
            missing = number - 1 - (before.number or 0) if before else number
            verb = "is" if missing == 1 else "are"
            reason = f"{count(missing, 'telemetry event')} {verb} missing"
            gaps.append(Gap(before.time if before else None, event.time, reason))
        if before is not None:
            running.remove(before)
        running.append(event)
    return gaps
