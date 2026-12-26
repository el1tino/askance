"""Read Microsoft Defender alerts saved as JSON, in the form Microsoft Graph returns."""

import json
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
from askance.records import Alert, FlaggedProcess
from askance.sensitive import find_in_alert

_PROCESS = "#microsoft.graph.security.processEvidence"
_DEVICE = "#microsoft.graph.security.deviceEvidence"


def read_alerts(path: Path) -> Reading[Alert]:
    text = read_text(path)
    try:
        content = json.loads(text)
    except (ValueError, RecursionError) as error:
        raise ImportProblem(f"{path.name}: this is not valid JSON ({error})") from error
    if isinstance(content, dict) and isinstance(content.get("value"), list):
        content = content["value"]
    elif not isinstance(content, list):
        content = [content]
    found = [item for item in content if isinstance(item, dict) and "evidence" in item]
    if not found:
        raise ImportProblem(f"{path.name}: there are no alerts in this file")
    try:
        return Reading(records=tuple(_alert(item) for item in found))
    except UNREADABLE as error:
        raise ImportProblem(f"{path.name}: an alert cannot be read ({error})") from error


def _alert(item: dict[str, Any]) -> Alert:
    evidence = item["evidence"]
    devices = {
        optional_text(part.get("mdeDeviceId")): optional_text(
            part.get("deviceDnsName") or part.get("hostName")
        )
        for part in evidence
        if part.get("@odata.type") == _DEVICE
    }
    processes = [part for part in evidence if part.get("@odata.type") == _PROCESS]
    usable = [
        part for part in processes if part.get("processId") and part.get("processCreationDateTime")
    ]
    left_out = len(processes) - len(usable)
    notes: tuple[str, ...] = ()
    if left_out:
        what = "1 process" if left_out == 1 else f"{left_out} processes"
        has = "has" if left_out == 1 else "have"
        notes = (f"{what} in the alert {has} no process ID or start time",)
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
        notes=notes,
    )


def _texts(item: dict[str, Any], name: str) -> list[str]:
    value = item.get(name)
    values = value if isinstance(value, list) else [value]
    return [value for value in values if isinstance(value, str)]


def _process(part: dict[str, Any], devices: dict[str | None, str | None]) -> FlaggedProcess:
    image = part.get("imageFile") or {}
    folder, name = optional_text(image.get("filePath")), optional_text(image.get("fileName"))
    return FlaggedProcess(
        pid=int(part["processId"]),
        started=read_time(part["processCreationDateTime"]),
        image=f"{folder}\\{name}" if folder and name else name,
        command_line=optional_text(part.get("processCommandLine")),
        computer=devices.get(optional_text(part.get("mdeDeviceId"))),
    )
