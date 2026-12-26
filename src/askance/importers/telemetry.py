"""Read shell actions from Claude Code telemetry.

For now this reads one JSON object per line, with the event attributes as documented.
Phase 2 adds the envelope that real exports put around them.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from askance.records import AgentAction

_SHELL_TOOLS = {"Bash", "PowerShell"}


def read_actions(path: Path) -> list[AgentAction]:
    decisions: dict[str, dict[str, Any]] = {}
    closed: dict[str, datetime] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        event = json.loads(line)
        if event.get("tool_name") not in _SHELL_TOOLS:
            continue
        if event["event.name"] == "tool_decision":
            decisions[event["tool_use_id"]] = event
        elif event["event.name"] == "tool_result":
            closed[event["tool_use_id"]] = _time(event)
    if orphans := closed.keys() - decisions.keys():
        raise ValueError(f"{path.name}: result with no decision: {', '.join(sorted(orphans))}")
    return [
        AgentAction(
            action_id=action_id,
            tool=event["tool_name"],
            command=json.loads(event.get("tool_parameters", "{}")).get("full_command"),
            opened=_time(event),
            closed=closed.get(action_id),
            decided_by=event.get("source"),
        )
        for action_id, event in decisions.items()
        if event["decision"] == "accept"
    ]


def _time(event: dict[str, Any]) -> datetime:
    return datetime.fromisoformat(event["event.timestamp"])
