"""Read Claude Code hook records: one hook input per line, as Claude Code sends it.

Hook input has no time and does not say who approved an action. It only gives the full
command, which the telemetry may lack.
"""

import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from askance.importers.common import SHELL_TOOLS, Reading, lines, read_text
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
    for number, line in lines(read_text(path)):
        try:
            record = json.loads(line)
            if record.get("tool_name") not in SHELL_TOOLS or "tool_use_id" not in record:
                continue
            command = record["tool_input"]["command"]
            if not isinstance(command, str):
                raise TypeError("the command is not text")
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            gaps.append(Gap(None, None, f"line {number} cannot be read"))
            continue
        tools[record["tool_use_id"]] = record["tool_name"]
        commands[record["tool_use_id"]].append(command)
    return Reading(
        records=tuple(
            HookRecord(action_id, tool, tuple(dict.fromkeys(commands[action_id])))
            for action_id, tool in tools.items()
        ),
        gaps=tuple(gaps),
    )
