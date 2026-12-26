"""Read Claude Code hook records: one hook input per line, as Claude Code sends it.

Hook input has no time and does not say who approved an action. It only gives the full
command, which the telemetry may lack.
"""

import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from askance.importers.common import (
    SHELL_TOOLS,
    UNREADABLE,
    ImportProblem,
    Reading,
    lines,
    read_text,
    text,
)
from askance.records import Gap


@dataclass(frozen=True, slots=True)
class HookRecord:
    action_id: str
    tool: str
    commands: tuple[str, ...]


def read_hooks(path: Path) -> Reading[HookRecord]:
    tools: dict[str, str] = {}
    commands: dict[str, list[str]] = defaultdict(list)
    gaps = []
    others = found = 0
    for number, line in lines(read_text(path)):
        try:
            record = json.loads(line)
            if "hook_event_name" not in record:
                others += 1
                continue
            found += 1
            if record.get("tool_name") not in SHELL_TOOLS or "tool_use_id" not in record:
                continue
            if record["tool_name"] == "Monitor" and "command" not in record["tool_input"]:
                continue  # It can also watch a web connection.
            action_id = text(record["tool_use_id"])
            command = text(record["tool_input"]["command"])
        except UNREADABLE:
            gaps.append(Gap(None, None, f"line {number} cannot be read"))
            continue
        tools[action_id] = record["tool_name"]
        commands[action_id].append(command)
    if others and not found:
        raise ImportProblem(f"{path.name}: there are no Claude Code hook records in this file")
    return Reading(
        records=tuple(
            HookRecord(action_id, tool, tuple(dict.fromkeys(commands[action_id])))
            for action_id, tool in tools.items()
        ),
        gaps=tuple(gaps),
    )
