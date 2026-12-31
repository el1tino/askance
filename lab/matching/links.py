"""Show which recorded action fits each program the agent started. It needs no alert.

Usage: uv run python lab/matching/links.py TELEMETRY SYSMON [HOOKS]

The output contains commands. Do not share it without reading it first.
"""

import io
import ntpath
import sys
from collections.abc import Iterator
from pathlib import Path

from askance.importers import ImportProblem, read_evidence
from askance.matching import Link, match
from askance.records import Evidence, FlaggedProcess, Source, show_time
from askance.text import safe
from askance.verdict import program_name

AGENT_NAMES = {"claude.exe"}


def report(evidence: Evidence) -> Iterator[str]:
    clear = set()
    for process in sorted(evidence.processes, key=lambda process: process.started):
        if ntpath.basename(process.parent_image).lower() not in AGENT_NAMES:
            continue
        flagged = FlaggedProcess(process.pid, process.started, process.image)
        found = match(flagged, evidence.processes, evidence.actions, AGENT_NAMES)
        actions = ", ".join(safe(action.action_id) for action in found.candidates)
        program = f"{show_time(process.started)} {safe(program_name(process))}"
        yield f"{program} {found.link.value} {actions}"
        yield f"    {safe(process.command_line)}"
        if found.link is Link.CONFIRMED:
            clear.add(found.candidates[0].action_id)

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
    if isinstance(sys.stdout, io.TextIOWrapper):  # Older Windows consoles lack many letters.
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        print(*report(read_evidence(files)), sep="\n")
    except ImportProblem as problem:
        sys.exit(safe(str(problem)))  # It may quote the file.
