"""Keep only what the lab test started, and remove computer and user names."""

import re
import xml.etree.ElementTree as ET

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def clean(text: str, *, root: str, computer: str, user: str) -> str:
    """``root`` is the process GUID of the test. Only its descendants are kept.

    The kept records are numbered again from 1. Otherwise everything that was left out
    here would look like a gap in the log.
    """
    events = ET.fromstring(text)  # noqa: S314 (our own runner's log)
    kept = {root}
    result = []
    found_root = False
    for event in events:  # Oldest first, so a parent always comes before its children.
        data = {field.get("Name"): field.text for field in event.iter(f"{NS}Data")}
        guid = data.get("ProcessGuid") or ""
        found_root |= guid == root
        if guid != root and (guid in kept or data.get("ParentProcessGuid") in kept):
            kept.add(guid)
            result.append(event)
            number = event.find(f"{NS}System/{NS}EventRecordID")
            if number is not None:
                number.text = str(len(result))
    if not found_root:
        raise ValueError(f"the root process {root} is not in the log")

    ET.register_namespace("", NS.strip("{}"))
    cleaned = "\n".join(ET.tostring(event, encoding="unicode").strip() for event in result)
    # Windows shortens long names for old programs: someone -> SOMEON~1.
    for name, replacement in ((computer, "DEV-PC"), (user, "dev"), (f"{user[:6]}~1", "dev")):
        cleaned = re.sub(re.escape(name), replacement, cleaned, flags=re.IGNORECASE)
    # The first part of a process GUID identifies the machine.
    cleaned = cleaned.replace(root.split("-")[0], "{00000000")
    return f"<Events>\n{cleaned}\n</Events>\n"
