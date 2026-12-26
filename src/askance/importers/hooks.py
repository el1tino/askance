"""Read Claude Code hook records: one hook input per line, as Claude Code sends it.

Hook input has no time and does not say who approved an action. It only gives the full
command, which the telemetry may lack.
"""

import json
from collections import defaultdict
from collections.abc import Iterator, Sequence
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
    unreadable,
)
from askance.records import Gap


@dataclass(frozen=True, slots=True)
class HookRecord:
    action_id: str
    tool: str
    commands: tuple[str, ...]


def read_hooks(*paths: Path) -> Reading[HookRecord]:
    records: dict[str, list[tuple[str, str]]] = defaultdict(list)  # Tool and command.
    gaps: list[Gap] = []
    for path in paths:
        gaps += _read_file(path, paths, records)
    return Reading(
        records=tuple(
            HookRecord(
                action_id, found[-1][0], tuple(dict.fromkeys(command for _, command in found))
            )
            for action_id, found in records.items()
        ),
        gaps=tuple(gaps),
    )


def _read_file(
    path: Path, paths: Sequence[Path], records: dict[str, list[tuple[str, str]]]
) -> Iterator[Gap]:
    """Add the records of one file to ``records``, and yield where it is damaged."""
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
            yield Gap(None, None, unreadable(number, path, paths))
            continue
        records[action_id].append((record["tool_name"], command))
    if others and not found:
        raise ImportProblem(f"{path.name}: there are no Claude Code hook records in this file")
