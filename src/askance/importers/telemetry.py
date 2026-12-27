"""Read shell actions from Claude Code telemetry.

The files are what the OpenTelemetry Collector's file exporter writes: one batch of OTLP
JSON per line. It can start a new file when one is full. All events must be exported, not
only the tool events, because gaps are found by the number Claude Code gives each event.
"""

import json
from bisect import bisect_left, insort
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from askance.importers.common import (
    SHELL_TOOLS,
    UNREADABLE,
    ImportProblem,
    Reading,
    clock_changes,
    count,
    lines,
    optional_text,
    read_text,
    read_time,
    text,
    unreadable,
)
from askance.records import AgentAction, Approval, Gap, HookRun, Period, Source

_DECISION = "tool_decision"
_RESULT = "tool_result"
_HOOK_SET = "hook_registered"
_HOOK_STARTS = "hook_execution_start"
_HOOK_ENDS = "hook_execution_complete"

_CLICKED = {"user_temporary", "user_permanent"}
_AUTOMATIC = {"config", "hook"}
_SET_IN = {
    "projectSettings": "project folder",
    "localSettings": "project folder",
    "userSettings": "user settings",
    "flagSettings": "command line",
    "policySettings": "administrator",
    "pluginHook": "plugin",
}

SENT_TWICE = "there is more than one decision or result for this action"
COMPUTERS_DISAGREE = "the events of this action name different computers"
COMMANDS_DISAGREE = "the records of this action show different commands"
APPROVAL_DISAGREES = "the events of this action disagree about who approved it"
NO_DECISION = "there is no decision for this action"


@dataclass(frozen=True, slots=True)
class TelemetryReading(Reading[AgentAction]):
    rejected: frozenset[str] = frozenset()  # Actions that never ran.
    hook_runs: tuple[HookRun, ...] = ()


@dataclass(frozen=True, slots=True)
class _Event:
    name: str
    time: datetime
    number: int | None
    session: str | None
    computer: str | None
    interactive: bool | None  # Was a person at the prompt? Only some events say.
    action: "_Action | None"  # Only for the events of shell tools.
    hook: tuple[str, str | None] | None  # The hook event, and where the hook is set.


@dataclass(frozen=True, slots=True)
class _Action:
    action_id: str
    tool: str
    decision: str | None
    source: str | None
    command: str | None


@dataclass(slots=True)
class _Run:
    """One Claude Code program, from its first event in the file to its last."""

    events: list[_Event] = field(default_factory=list)
    certain: bool = True  # False if an event could also be from another program.

    @property
    def last(self) -> _Event:
        return self.events[-1]

    @property
    def interactive(self) -> bool:
        """Was a person at the prompt? Only if everything says so."""
        return self.certain and {event.interactive for event in self.events} - {None} == {True}


def read_telemetry(*paths: Path) -> TelemetryReading:
    events: dict[_Event, None] = {}  # An event that was delivered twice counts once.
    gaps: list[Gap] = []
    for path in paths:
        gaps += _read_file(path, paths, events)
    return _reading(list(events), gaps)


def _read_file(path: Path, paths: Sequence[Path], events: dict[_Event, None]) -> Iterator[Gap]:
    """Add the events of one file to ``events``, and yield where it is damaged."""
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
        first_time = min(event.time for event in batch)
        # Several programs write to one file, so a later line can hold earlier events.
        start, end = sorted((last_time or first_time, first_time))
        for number in broken:
            yield Gap(start if last_time else None, end, unreadable(number, path, paths))
        broken = []
        last_time = max(event.time for event in batch)
        events |= dict.fromkeys(batch)
    for number in broken:
        yield Gap(last_time, None, unreadable(number, path, paths))
    if last_time is None:
        raise ImportProblem(f"{path.name}: there are no Claude Code events in this file")


def _reading(events: list[_Event], gaps: list[Gap]) -> TelemetryReading:
    runs, more_gaps = _runs(events)
    actions, rejected = _actions(runs)
    return TelemetryReading(
        records=tuple(actions),
        periods=tuple(
            Period(
                run.last.computer,
                min(event.time for event in run.events),
                max(event.time for event in run.events),
            )
            for run in runs
        ),
        gaps=(*gaps, *more_gaps),
        rejected=frozenset(rejected),
        hook_runs=tuple(
            sorted((hook for run in runs for hook in _hook_runs(run)), key=lambda h: h.started)
        ),
    )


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
                    interactive=_interactive(attributes.get("query_source")),
                    action=_read_action(name, attributes),
                    hook=_read_hook(name, attributes),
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
        command=optional_text(details.get("full_command")) or _whole_command(attributes),
    )


def _whole_command(attributes: dict[str, Any]) -> str | None:
    """For the PowerShell tool the command is only in ``tool_input``. Claude Code cuts long
    values there, but also says how long everything was. Half a command must not be used."""
    given = optional_text(attributes.get("tool_input"))
    size = attributes.get("tool_input_size_bytes")
    if given is None or size is None or len(given.encode(errors="surrogatepass")) != int(size):
        return None
    return optional_text(json.loads(given).get("command"))


def _interactive(query_source: Any) -> bool | None:
    """The main conversation is named after the kind of session it runs in."""
    if not isinstance(query_source, str):
        return None
    if query_source.startswith("repl_main_thread"):
        return True
    return False if query_source == "sdk" else None


def _read_hook(name: str, attributes: dict[str, Any]) -> tuple[str, str | None] | None:
    if name not in (_HOOK_SET, _HOOK_STARTS, _HOOK_ENDS):
        return None
    where = _SET_IN.get(text(attributes["hook_source"]), "unknown") if name == _HOOK_SET else None
    return text(attributes["hook_event"]), where


def _hook_runs(run: _Run) -> Iterator[HookRun]:
    set_in: dict[str, set[str]] = defaultdict(set)
    for event in run.events:
        if event.hook and event.hook[1]:
            set_in[event.hook[0]].add(event.hook[1])
    found = []
    next_end: dict[str, datetime] = {}  # Going backwards, for each kind of hook.
    for event in reversed(run.events):
        if event.hook and event.name == _HOOK_ENDS:
            next_end[event.hook[0]] = event.time
        elif event.hook and event.name == _HOOK_STARTS:
            kind = event.hook[0]
            where = tuple(sorted(set_in[kind]))
            found.append(HookRun(kind, event.time, next_end.get(kind), event.computer, where))
    yield from reversed(found)


def _actions(runs: list[_Run]) -> tuple[list[AgentAction], set[str]]:
    seen: dict[str, list[tuple[_Event, _Action]]] = defaultdict(list)
    interactive: dict[str, set[bool]] = defaultdict(set)
    for run in runs:
        for event in run.events:
            if event.action is not None:
                seen[event.action.action_id].append((event, event.action))
                interactive[event.action.action_id].add(run.interactive)

    actions, rejected = [], set()
    for action_id, found in seen.items():
        finished = any(event.name == _RESULT for event, _ in found)
        answers = {action.decision for event, action in found if event.name == _DECISION}
        if answers == {"reject"} and not finished:
            rejected.add(action_id)
        else:
            actions.append(_join(found, answers, interactive[action_id] == {True}))
    return sorted(actions, key=lambda a: a.opened or a.closed or datetime.max), rejected


def _join(
    found: list[tuple[_Event, _Action]], answers: set[str | None], interactive: bool
) -> AgentAction:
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
    decided_by = approval = None
    if not decided:
        notes.append(NO_DECISION)
    elif answers != {"accept"} or len(sources) != 1:
        notes.append(APPROVAL_DISAGREES)
    else:
        [decided_by] = sources
        approval = _approval(decided_by, interactive)

    if len(decided) > 1 or len(finished) > 1:
        notes.append(SENT_TWICE)
        decided_by = approval = None
    if len({event.computer for event, _ in found}) > 1:
        notes.append(COMPUTERS_DISAGREE)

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
        decided_by=decided_by,
        approval=approval,
        computer=event.computer,
        rests_on=(Source.TELEMETRY,),
        notes=tuple(notes),
    )


def _approval(decided_by: str | None, interactive: bool) -> Approval:
    if decided_by in _AUTOMATIC:
        return Approval.AUTOMATIC
    # Without a person at the prompt, Claude Code reports a saved rule as a click too.
    return Approval.PERSON if decided_by in _CLICKED and interactive else Approval.UNCLEAR


def _runs(events: list[_Event]) -> tuple[list[_Run], list[Gap]]:
    """Give each event to the program that sent it, and find numbers that were skipped.

    Each Claude Code program counts its events from 0. The number goes on when a session
    is cleared and gets a new ID, and starts again when a session is resumed. Nothing
    names the program, so each event is given to the one whose last number fits.
    """
    sessions: dict[tuple[str | None, str | None], list[_Event]] = defaultdict(list)
    for event in sorted(events, key=lambda event: (event.time, event.number or 0)):
        sessions[event.computer, event.session].append(event)

    unnumbered = sum(event.number is None for event in events)
    if unnumbered:
        what = count(unnumbered, "telemetry event")
        runs = [_Run(some) for some in sessions.values()]
        return runs, [Gap(None, None, f"{what} cannot be checked for gaps")]

    ordered, gaps = _in_order(sessions.values())
    running = _Running()
    for event in ordered:
        number = event.number or 0
        run, others_fit = running.waiting_for(event)
        if run is None and number > 0:
            run, others_fit = running.closest_before(event)
            missing = number - 1 - (run.last.number or 0) if run else number
            verb = "is" if missing == 1 else "are"
            reason = f"{count(missing, 'telemetry event')} {verb} missing"
            start, end = sorted((run.last.time if run else event.time, event.time))
            gaps.append(Gap(start if run else None, end, reason))
        if run is not None and others_fit:
            run.certain = False
        running.add(event, run)
    return running.runs, gaps


class _Running:
    """The programs seen so far, found by the last event of each.

    Looking at every program for every event would take hours for a file made to do that.
    """

    def __init__(self) -> None:
        self.runs: list[_Run] = []
        self._places: dict[int, int] = {}  # Where a program is in ``runs``.
        # Time of the last event and place of the program, in order. Of two at the same time
        # the first one comes last.
        self._groups: dict[tuple[str | int | None, ...], list[tuple[datetime, int]]] = {}
        self._numbers: dict[tuple[str | None, str | None], list[int]] = defaultdict(list)

    def add(self, event: _Event, run: _Run | None) -> None:
        """``event`` was sent by ``run``, or by a program that was not seen before."""
        if run is None:
            run = _Run()
            self._places[id(run)] = len(self.runs)
            self.runs.append(run)
        else:
            self._forget(run)
        run.events.append(event)
        for key in self._keys(event, event.number or 0):
            insort(self._groups.setdefault(key, []), (event.time, -self._places[id(run)]))
        insort(self._numbers[event.computer, event.session], event.number or 0)

    def _forget(self, run: _Run) -> None:
        last = run.last
        for key in self._keys(last, last.number or 0):
            group = self._groups[key]
            del group[bisect_left(group, (last.time, -self._places[id(run)]))]
        numbers = self._numbers[last.computer, last.session]
        del numbers[bisect_left(numbers, last.number or 0)]

    def waiting_for(self, event: _Event) -> tuple[_Run | None, bool]:
        """The program whose last number fits, and whether others fit too. One from the same
        session comes first, then the one that sent something last."""
        same_session, same_computer = self._keys(event, (event.number or 0) - 1)
        group = self._groups.get(same_session) or self._groups.get(same_computer)
        return (self.runs[-group[-1][1]], len(group) > 1) if group else (None, False)

    def closest_before(self, event: _Event) -> tuple[_Run | None, bool]:
        """The program of this session that came closest to the number of ``event``, and
        whether it could be from others too. If several came equally close, the one that was
        silent for longest, because that shows the longest gap."""
        numbers = self._numbers[event.computer, event.session]
        smaller = bisect_left(numbers, event.number or 0)
        if not smaller:
            return None, False
        same_session, _ = self._keys(event, numbers[smaller - 1])
        return self.runs[-self._groups[same_session][0][1]], smaller > 1

    @staticmethod
    def _keys(event: _Event, number: int) -> tuple[tuple[str | int | None, ...], ...]:
        return (event.computer, event.session, number), (event.computer, number)


def _in_order(sessions: Iterable[list[_Event]]) -> tuple[list[_Event], list[Gap]]:
    """Put events in the order they happened. Times alone do not show it if the clock was
    set back. The numbers do, unless one is used twice, as in a resumed session."""
    keys: list[tuple[datetime, int, _Event]] = []
    gaps: list[Gap] = []
    for events in sessions:
        numbers = [event.number or 0 for event in events]
        if len(set(numbers)) == len(numbers):
            events = sorted(events, key=lambda event: event.number or 0)
            gaps += clock_changes(event.time for event in events)
        latest = events[0].time
        for event in events:
            latest = max(latest, event.time)
            keys.append((latest, event.number or 0, event))
    return [event for *_, event in sorted(keys, key=lambda key: key[:2])], gaps
