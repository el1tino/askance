"""Read process starts from a Sysmon log saved as XML.

The log must be exported whole for its time range. Sysmon numbers its records, so records
that were filtered out look the same as records that were deleted: both are a gap.
"""

import io
import xml.etree.ElementTree as ET
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

from askance.importers.common import (
    ImportProblem,
    Reading,
    clock_changes,
    count,
    read_text,
    read_time,
)
from askance.records import Gap, Period, ProcessStart

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_PROVIDER = "Microsoft-Windows-Sysmon"
_PROCESS_START = "1"
_STATE_CHANGED = "4"
_CONFIGURATION_CHANGED = "16"
_ERROR = "255"
_NO_GUID = "{00000000-0000-0000-0000-000000000000}"
# Sysmon keeps about 30,500 characters of a command line and puts "..." after them.
_CUT_LENGTH = 30_000


@dataclass(frozen=True, slots=True)
class _Event:
    number: int
    kind: str
    time: datetime
    computer: str
    state: str | None  # Set if Sysmon was started or stopped.
    process: ProcessStart | None  # Set if a process started.


def read_sysmon(*paths: Path) -> Reading[ProcessStart]:
    events: dict[_Event, None] = {}  # Two exports can overlap. The same event counts once.
    for path in paths:
        found = [_event(path, element) for element in _elements(path) if _is_sysmon(element)]
        if not found:
            raise ImportProblem(f"{path.name}: there are no Sysmon events in this file")
        events |= dict.fromkeys(found)
    ordered = sorted(events, key=lambda event: (event.number, event.time))
    unusable, contradictions = _contradictions(ordered)
    computers: dict[str, list[_Event]] = defaultdict(list)
    for event in ordered:
        computers[event.computer].append(event)
    return Reading(
        records=tuple(
            event.process for event in events if event.process is not None and event not in unusable
        ),
        periods=tuple(
            Period(name, min(event.time for event in some), max(event.time for event in some))
            for name, some in computers.items()
        ),
        gaps=(*contradictions, *(gap for some in computers.values() for gap in _gaps(some))),
    )


def _contradictions(events: Iterable[_Event]) -> tuple[set[_Event], list[Gap]]:
    """Records that cannot all be true. Nothing says which one is, so none of them is used."""
    numbers: dict[tuple[str, int], list[_Event]] = defaultdict(list)
    processes: dict[str, list[_Event]] = defaultdict(list)
    for event in events:
        numbers[event.computer, event.number].append(event)
        if event.process is not None:
            processes[event.process.guid].append(event)
    unusable: set[_Event] = set()
    gaps = []
    for (_, number), some in numbers.items():
        if len(some) > 1:
            unusable.update(some)
            what = f"{len(some)} different Sysmon records have the number {number}"
            gaps.append(_unusable(some, what))
    for some in processes.values():
        told = {replace(event.process, record_id="") for event in some if event.process}
        if len(told) > 1 and not unusable.issuperset(some):
            unusable.update(some)
            shown = ", ".join(str(event.number) for event in some[:3]) + ", ..." * (len(some) > 3)
            what = f"{len(some)} Sysmon records tell one process differently (numbers {shown})"
            gaps.append(_unusable(some, what))
    return unusable, gaps


def _unusable(events: list[_Event], what: str) -> Gap:
    times = [event.time for event in events]
    times += [event.process.started for event in events if event.process]
    return Gap(min(times), max(times), f"{what}, so Askance uses none of them")


def _elements(path: Path) -> Iterator[ET.Element]:
    """One event at a time, because the whole tree would need several times as much memory."""
    text = read_text(path)
    if "<!DOCTYPE" in text:
        # A small file with its own definitions can expand until memory runs out.
        raise ImportProblem(f"{path.name}: a Sysmon export has no DOCTYPE, refusing to read it")
    if text.lstrip().startswith("<Event "):  # wevtutil leaves out the outer element.
        text = f"<Events>{text}</Events>"
    try:
        for _, element in ET.iterparse(io.StringIO(text)):  # noqa: S314 (checked above)
            if element.tag == f"{_NS}Event":
                yield element
                element.clear()
    except ET.ParseError as error:
        raise ImportProblem(f"{path.name}: this is not valid XML ({error})") from error


def _is_sysmon(element: ET.Element) -> bool:
    provider = element.find(f"{_NS}System/{_NS}Provider")
    return provider is not None and provider.get("Name") == _PROVIDER


def _event(path: Path, element: ET.Element) -> _Event:
    system = element.find(f"{_NS}System")
    number = element.findtext(f"{_NS}System/{_NS}EventRecordID")
    try:
        assert system is not None  # noqa: S101 (_is_sysmon found the provider in it)
        created = system.find(f"{_NS}TimeCreated")
        kind = system.findtext(f"{_NS}EventID") or ""
        computer = system.findtext(f"{_NS}Computer") or ""
        data = {field.get("Name", ""): field.text or "" for field in element.iter(f"{_NS}Data")}
        return _Event(
            number=int(number or ""),
            kind=kind,
            time=read_time(created.get("SystemTime") if created is not None else ""),
            computer=computer,
            state=data.get("State") if kind == _STATE_CHANGED else None,
            process=_process(data, int(number or ""), computer) if kind == _PROCESS_START else None,
        )
    except KeyError as missing:
        problem = f"Sysmon record {number}: the field {missing} is missing"
        raise ImportProblem(f"{path.name}: {problem}") from missing
    except (ValueError, TypeError) as error:
        raise ImportProblem(f"{path.name}: Sysmon record {number}: {error}") from error


def _process(data: dict[str, str], number: int, computer: str) -> ProcessStart:
    parent_guid, parent_pid = data["ParentProcessGuid"], data.get("ParentProcessId")
    logged = data["CommandLine"]
    return ProcessStart(
        guid=data["ProcessGuid"],
        pid=int(data["ProcessId"]),
        started=datetime.fromisoformat(data["UtcTime"]).replace(tzinfo=UTC),
        image=data["Image"],
        command_line=logged.replace("%%", "%"),  # Sysmon doubles every one.
        parent_guid=None if parent_guid == _NO_GUID else parent_guid,
        parent_image=data["ParentImage"],
        record_id=str(number),
        computer=computer,
        command_line_cut=len(logged) > _CUT_LENGTH and logged.endswith("..."),
        parent_pid=int(parent_pid) if parent_pid else None,
    )


def _gaps(ordered: list[_Event]) -> list[Gap]:
    """``ordered`` are the events of one computer, by their number."""
    gaps = list(clock_changes(event.time for event in ordered))
    stopped: datetime | None = None
    alive: datetime | None = None  # Sysmon was running at this time.
    for before, event in zip([None, *ordered], ordered, strict=False):
        if before is not None and event.number > before.number + 1:
            missing = count(event.number - before.number - 1, "Sysmon record")
            verb = "is" if missing.startswith("1 ") else "are"
            start, end = sorted((before.time, event.time))
            gaps.append(Gap(start, end, f"{missing} {verb} missing"))
        state = event.state
        if state == "Stopped" and stopped is None:
            stopped = event.time
        elif state == "Started" and stopped is not None:
            gaps.append(Gap(stopped, event.time, "Sysmon was stopped"))
            stopped = None
        elif state == "Started" and alive is not None:
            reason = "Sysmon was not running, and no record says since when"
            gaps.append(Gap(alive, event.time, reason))
        if event.kind == _ERROR:  # For example, if it had to drop records under heavy load.
            gaps.append(
                Gap(alive, event.time, "Sysmon reported an error, so records may be missing")
            )
        if event.kind != _CONFIGURATION_CHANGED:  # Also written while Sysmon starts.
            alive = event.time
    if stopped is not None:
        gaps.append(Gap(stopped, None, "Sysmon was stopped"))
    return gaps
