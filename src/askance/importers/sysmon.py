"""Read process starts from a Sysmon log exported as XML."""

import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path

from askance.records import ProcessStart

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_PROCESS_START = "1"
_NO_GUID = "{00000000-0000-0000-0000-000000000000}"
# Sysmon keeps about 30,500 characters of a command line and puts "..." after them.
_CUT_LENGTH = 30_000


def read_process_starts(path: Path) -> list[ProcessStart]:
    text = path.read_text(encoding="utf-8-sig")
    if "<!DOCTYPE" in text:
        # A small file with its own definitions can expand until memory runs out.
        raise ValueError(f"{path.name}: a Sysmon export has no DOCTYPE, refusing to read it")
    return [
        _process_start(event)
        for event in ET.fromstring(text).iter(f"{_NS}Event")  # noqa: S314 (checked above)
        if event.findtext(f"{_NS}System/{_NS}EventID") == _PROCESS_START
    ]


def _process_start(event: ET.Element) -> ProcessStart:
    data = {field.get("Name"): field.text or "" for field in event.iter(f"{_NS}Data")}
    try:
        parent_guid = data["ParentProcessGuid"]
        logged = data["CommandLine"]
        return ProcessStart(
            guid=data["ProcessGuid"],
            pid=int(data["ProcessId"]),
            started=datetime.fromisoformat(data["UtcTime"]).replace(tzinfo=UTC),
            image=data["Image"],
            command_line=logged.replace("%%", "%"),  # Sysmon doubles every one.
            parent_guid=None if parent_guid == _NO_GUID else parent_guid,
            parent_image=data["ParentImage"],
            command_line_cut=len(logged) > _CUT_LENGTH and logged.endswith("..."),
        )
    except KeyError as missing:
        raise ValueError(f"Sysmon process start without the field {missing}") from missing
