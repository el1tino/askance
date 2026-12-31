"""Show which recorded action fits each program the agent started. It needs no alert.

Usage: uv run python lab/matching/links.py TELEMETRY SYSMON [HOOKS]

The output contains commands. Do not share it without reading it first.
"""

import ntpath
import sys
from collections.abc import Collection, Iterator
from pathlib import Path

from askance.importers import read_evidence
from askance.importers.common import ImportProblem
from askance.matching import Link, match
from askance.records import Evidence, FlaggedProcess, Source
from askance.text import safe


def report(evidence: Evidence, agent_names: Collection[str]) -> Iterator[str]:
    clear = set()
    for process in sorted(evidence.processes, key=lambda process: process.started):
        if ntpath.basename(process.parent_image).lower() not in agent_names:
            continue
        flagged = FlaggedProcess(process.pid, process.started, process.image)
        found = match(flagged, evidence.processes, evidence.actions, agent_names)
        actions = ", ".join(safe(action.action_id) for action in found.candidates)
        name = safe(ntpath.basename(process.image))
        yield f"{process.started:%Y-%m-%d %H:%M:%S} UTC {name} {found.link.value} {actions}"
        yield f"    {safe(process.command_line)}"
        if found.link is Link.CONFIRMED:
            clear |= {action.action_id for action in found.candidates}

    for action in evidence.actions:
        if action.action_id not in clear:
            yield f"Action {safe(action.action_id)} ({safe(action.tool)}): no program fits clearly"
            yield f"    {safe(action.command)}"
    total = len(evidence.actions)
    yield f"Recorded actions with a program that clearly fits: {len(clear)} of {total}"


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    kinds = (Source.TELEMETRY, Source.SYSMON, Source.HOOKS)
    files = {kind: Path(name) for kind, name in zip(kinds, sys.argv[1:], strict=False)}
    try:
        print(*report(read_evidence(files), {"claude.exe"}), sep="\n")
    except ImportProblem as problem:
        sys.exit(str(problem))
