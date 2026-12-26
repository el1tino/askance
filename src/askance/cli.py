"""Command line entry point."""

import argparse
import io
import ntpath
import sys
import unicodedata
from collections.abc import Iterator, Sequence
from datetime import datetime
from importlib.metadata import version
from pathlib import Path

from askance.importers import ImportProblem, read_evidence
from askance.importers.common import count
from askance.matching import Link, Match, match
from askance.records import NEEDED, Evidence, Source, SourceFile


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="askance",
        description="Was this Defender alert caused by an AI coding agent, and was it expected?",
    )
    parser.add_argument("--version", action="version", version=f"askance {version('askance')}")
    commands = parser.add_subparsers(dest="command", required=True, title="commands")
    inspect = commands.add_parser(
        "inspect", help="read exported files and show what is in them, without a verdict"
    )
    inspect.add_argument("--alert", type=Path, help="Defender alert, as JSON from Microsoft Graph")
    inspect.add_argument("--telemetry", type=Path, help="Claude Code telemetry, as OTLP JSON lines")
    inspect.add_argument("--sysmon", type=Path, help="the whole Sysmon log, saved as XML")
    inspect.add_argument("--hooks", type=Path, help="Claude Code hook records, one per line")
    inspect.add_argument(
        "--protected",
        nargs="+",
        default=[],
        metavar="FILE",
        choices=[source.value for source in Source],
        help="files exported from a separate log system: alert, telemetry, sysmon, hooks. "
        "All others count as changeable.",
    )
    inspect.add_argument(
        "--agent", default="claude.exe", help="program name of the agent (default: %(default)s)"
    )
    options = parser.parse_args(argv)

    given: dict[Source, Path | None] = {source: getattr(options, source.value) for source in Source}
    files = {source: path for source, path in given.items() if path is not None}
    if not files:
        parser.error("no files were given")
    try:
        evidence = read_evidence(files, {Source(name) for name in options.protected})
    except ImportProblem as problem:
        parser.error(str(problem))

    if isinstance(sys.stdout, io.TextIOWrapper):  # Older Windows consoles lack many letters.
        sys.stdout.reconfigure(errors="backslashreplace")
    for line in _report(evidence, options.agent.lower()):
        print(line)


def _report(evidence: Evidence, agent: str) -> Iterator[str]:
    yield "Files"
    given = {file.source: file for file in evidence.files}
    for source in Source:
        if source in given:
            yield from _file(given[source])
        elif source in NEEDED:
            yield f"  {source.value:<10} not given: the verdict can never be Explained"
        else:
            yield f"  {source.value:<10} not given (optional)"
    yield f"\nSecrets replaced by placeholders: {evidence.secrets_removed}"

    for alert in evidence.alerts:
        yield f"\nAlert {_safe(alert.alert_id)}: {_safe(alert.title)}"
        yield from (f"  Note: {_safe(note)}" for note in alert.notes)
        for flagged in alert.processes:
            yield f"  Flagged process {flagged.pid}, started {_time(flagged.started)}"
            found = match(flagged, evidence.processes, evidence.actions, {agent})
            if found.link is Link.NO_ACTION and Source.TELEMETRY in evidence.missing:
                yield "  Link: cannot be checked without telemetry"
            else:
                yield from _link(found)
    yield "\nThis is not a verdict. It only shows what was read and what fits together."


def _file(file: SourceFile) -> Iterator[str]:
    mark = "protected" if file.protected else "changeable"
    first = min((period.start for period in file.periods), default=None)
    last = max((period.end for period in file.periods), default=None)
    covered = f", {_time(first)} to {_time(last)}" if first and last else ""
    yield f"  {file.source.value:<10} {mark}, {count(file.records, 'record')}{covered}"
    for gap in file.gaps:
        start = f"from {_time(gap.start)} " if gap.start else ""
        end = f"until {_time(gap.end)}" if gap.end else ""
        where = f" ({(start + end).strip()})" if start or end else ""
        yield f"  {'':<10} GAP: {gap.reason}{where}"


def _link(found: Match) -> Iterator[str]:
    if found.chain:
        programs = [ntpath.basename(process.image) for process in found.chain]
        top = ntpath.basename(found.trail_ends_at or "?")
        yield f"  Started by: {_safe(' < '.join([*programs, top]))}"
    if not found.candidates:
        yield f"  Link: {found.link.value}"
    for action in found.candidates:
        command = _safe(action.command) if action.command is not None else "command not known"
        yield f"  Link: {found.link.value}: {_safe(action.action_id)}: {command}"
        yield from (f"  Note: {_safe(note)}" for note in action.notes)


def _time(time: datetime) -> str:
    return time.isoformat(sep=" ", timespec="milliseconds").replace("+00:00", " UTC")


def _safe(text: str | None) -> str:
    """Recorded text is hostile: it must not move the cursor or fake a line of output."""
    return "".join(
        character
        if unicodedata.category(character) not in {"Cc", "Cf", "Zl", "Zp", "Cs"}
        else f"\\x{ord(character):02x}"
        if ord(character) < 256
        else f"\\u{ord(character):04x}"
        for character in text or "?"
    )
