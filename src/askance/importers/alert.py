"""Read Microsoft Defender alerts saved as JSON, in the form Microsoft Graph returns."""

import json
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from askance.importers.common import (
    UNREADABLE,
    ImportProblem,
    Reading,
    optional_text,
    read_text,
    read_time,
)
from askance.records import Alert, FlaggedProcess, Gap
from askance.sensitive import find_in_alert

_PROCESS = "#microsoft.graph.security.processEvidence"
_DEVICE = "#microsoft.graph.security.deviceEvidence"


def read_alerts(*paths: Path) -> Reading[Alert]:
    readings = [_read_file(path) for path in paths]
    return Reading(
        records=tuple(dict.fromkeys(alert for reading in readings for alert in reading.records)),
        gaps=tuple(gap for reading in readings for gap in reading.gaps),
    )


def _read_file(path: Path) -> Reading[Alert]:
    text = read_text(path)
    try:
        content = json.loads(text)
    except (ValueError, RecursionError) as error:
        raise ImportProblem(f"{path.name}: this is not valid JSON ({error})") from error
    more = isinstance(content, dict) and content.get("@odata.nextLink")
    if isinstance(content, dict) and isinstance(content.get("value"), list):
        content = content["value"]
    elif not isinstance(content, list):
        content = [content]
    found = [item for item in content if isinstance(item, dict) and {"evidence", "title"} & {*item}]
    if not found:
        raise ImportProblem(f"{path.name}: there are no alerts in this file")
    left_out = len(content) - len(found)
    gaps = []
    if left_out:
        what = "1 entry is not an alert and was"
        what = what if left_out == 1 else f"{left_out} entries are not alerts and were"
        gaps.append(Gap(None, None, f"{what} left out"))
    if more:
        gaps.append(Gap(None, None, "this is only a part of a longer list of alerts"))
    try:
        return Reading(records=tuple(_alert(item) for item in found), gaps=tuple(gaps))
    except UNREADABLE as error:
        raise ImportProblem(f"{path.name}: an alert cannot be read ({error})") from error


def _alert(item: dict[str, Any]) -> Alert:
    evidence = item.get("evidence")
    notes: list[str] = []
    if evidence is None:
        notes.append("the file does not contain the evidence of this alert")
        evidence = []
    if not isinstance(evidence, list) or not all(isinstance(part, dict) for part in evidence):
        raise ValueError(
            "its evidence was cut off when the file was saved. "
            "In PowerShell, use ConvertTo-Json -Depth 20"
        )
    devices = _devices(part for part in evidence if part.get("@odata.type") == _DEVICE)
    processes = [part for part in evidence if part.get("@odata.type") == _PROCESS]
    usable = [
        part for part in processes if part.get("processId") and part.get("processCreationDateTime")
    ]
    left_out = len(processes) - len(usable)
    if left_out:
        what = "1 process" if left_out == 1 else f"{left_out} processes"
        has = "has" if left_out == 1 else "have"
        notes.append(f"{what} in the alert {has} no process ID or start time")
    if any(len(devices[_device_id(part)]) > 1 for part in usable):
        notes.append("the alert names several computers, and not which one a process ran on")
    created = item.get("createdDateTime")
    return Alert(
        alert_id=optional_text(item.get("id")),
        title=optional_text(item.get("title")),
        severity=optional_text(item.get("severity")),
        created=read_time(created) if created else None,
        processes=tuple(_process(part, devices) for part in usable),
        sensitive=find_in_alert(
            optional_text(item.get("title")) or "",
            _texts(item, "categories") + _texts(item, "category"),  # The second one is older.
            _texts(item, "mitreTechniques"),
        ),
        notes=tuple(notes),
    )


def _texts(item: dict[str, Any], name: str) -> list[str]:
    value = item.get(name)
    values = value if isinstance(value, list) else [value]
    return [value for value in values if isinstance(value, str)]


def _device_id(part: dict[str, Any]) -> str | None:
    return optional_text(part.get("mdeDeviceId"))


def _devices(parts: Iterable[dict[str, Any]]) -> dict[str | None, dict[str, str]]:
    """The names of the computers that each ID stands for. It should be one, but an alert can
    also leave the IDs out. A short and a long name can mean the same computer."""
    devices: dict[str | None, dict[str, str]] = defaultdict(dict)
    for part in parts:
        name = optional_text(part.get("deviceDnsName") or part.get("hostName"))
        if name:
            devices[_device_id(part)][name.split(".")[0].lower()] = name
    return devices


def _process(part: dict[str, Any], devices: dict[str | None, dict[str, str]]) -> FlaggedProcess:
    parent_pid = part.get("parentProcessId")
    names = list(devices[_device_id(part)].values())
    return FlaggedProcess(
        pid=int(part["processId"]),
        started=read_time(part["processCreationDateTime"]),
        image=_path(part.get("imageFile")),
        command_line=optional_text(part.get("processCommandLine")),
        computer=names[0] if len(names) == 1 else None,
        parent_pid=int(parent_pid) if parent_pid else None,
        parent_image=_path(part.get("parentProcessImageFile")),
    )


def _path(details: dict[str, Any] | None) -> str | None:
    """The full path of a program, or only its name if the alert says no more."""
    details = details or {}
    folder, name = optional_text(details.get("filePath")), optional_text(details.get("fileName"))
    return f"{folder}\\{name}" if folder and name else name
