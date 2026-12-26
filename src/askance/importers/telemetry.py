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
    ImportProblem,
    Reading,
    count,
    lines,
    read_text,
    read_time,
)
from askance.records import AgentAction, Gap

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
    attributes: dict[str, Any]


def read_telemetry(path: Path) -> TelemetryReading:
    events: dict[tuple[object, ...], _Event] = {}
    gaps = []
    broken: list[int] = []
    last_time: datetime | None = None
    for line_number, line in lines(read_text(path)):
        try:
            batch = list(_events(json.loads(line)))
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            broken.append(line_number)
            continue
        if not batch:
            continue
        gaps += [Gap(last_time, batch[0].time, _unreadable(number)) for number in broken]
        broken = []
        last_time = max(event.time for event in batch)
        for event in batch:  # An event that was delivered twice counts once.
            key = (event.computer, event.session, event.number, event.name, event.time)
            events[(*key, event.attributes.get("tool_use_id"))] = event
    gaps += [Gap(last_time, None, _unreadable(number)) for number in broken]
    if not events:
        raise ImportProblem(f"{path.name}: there are no Claude Code events in this file")

    ordered = sorted(events.values(), key=lambda event: (event.time, event.number or 0))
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
                number = attributes.get("event.sequence")
                yield _Event(
                    name=attributes["event.name"],
                    time=read_time(attributes["event.timestamp"]),
                    number=None if number is None else int(number),
                    session=attributes.get("session.id"),
                    computer=about.get("host.name"),
                    attributes=attributes,
                )


def _attributes(holder: dict[str, Any]) -> dict[str, Any]:
    """OTLP JSON wraps each value in its type: {"stringValue": "x"}."""
    return {
        item["key"]: next(iter(item["value"].values()), None)
        for item in holder.get("attributes", [])
    }


def _actions(events: list[_Event]) -> tuple[list[AgentAction], set[str]]:
    decisions: dict[str, list[_Event]] = defaultdict(list)
    results: dict[str, list[_Event]] = defaultdict(list)
    for event in events:
        if event.attributes.get("tool_name") in SHELL_TOOLS:
            if event.name == "tool_decision":
                decisions[event.attributes["tool_use_id"]].append(event)
            elif event.name == "tool_result":
                results[event.attributes["tool_use_id"]].append(event)

    actions, rejected = [], set()
    for action_id in dict.fromkeys([*decisions, *results]):
        decided, finished = decisions[action_id], results[action_id]
        answers = {event.attributes.get("decision") for event in decided}
        if answers == {"reject"} and not finished:
            rejected.add(action_id)
        else:
            actions.append(_action(action_id, decided, finished, answers))
    return actions, rejected


def _action(
    action_id: str, decided: list[_Event], finished: list[_Event], answers: set[Any]
) -> AgentAction:
    notes = []
    sources = {event.attributes.get("source") for event in decided}
    sources |= {event.attributes.get("decision_source") for event in finished} - {None}
    approved_by = None
    if not decided:
        notes.append(NO_DECISION)
    elif answers != {"accept"} or len(sources) != 1:
        notes.append(APPROVAL_DISAGREES)
    else:
        [approved_by] = sources

    commands = {_command(event) for event in (*decided, *finished)} - {None}
    if len(commands) > 1:
        notes.append(COMMANDS_DISAGREE)
    some = (*decided, *finished)[0]
    return AgentAction(
        action_id=action_id,
        tool=some.attributes["tool_name"],
        command=commands.pop() if len(commands) == 1 else None,
        opened=min((event.time for event in decided), default=None),
        closed=max((event.time for event in finished), default=None),
        decided_by=approved_by,
        computer=some.computer,
        notes=tuple(notes),
    )


def _command(event: _Event) -> str | None:
    command = json.loads(event.attributes.get("tool_parameters") or "{}").get("full_command")
    return command if isinstance(command, str) else None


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
