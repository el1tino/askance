"""Command line entry point."""

import argparse
import io
import ntpath
import sys
import unicodedata
from collections.abc import Iterator, Sequence
from importlib.metadata import version
from pathlib import Path

from askance.importers import ImportProblem, read_evidence
from askance.importers.common import count
from askance.importers.helpers import read_helpers
from askance.matching import Link, Match, match
from askance.records import NEEDED, Evidence, Source, SourceFile, show_time
from askance.verdict import Finding, judge

_LONGEST = 500  # Characters of a recorded text that are shown.


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="askance",
        description="Was this Defender alert caused by an AI coding agent, and was it expected?",
    )
    parser.add_argument("--version", action="version", version=f"askance {version('askance')}")
    commands = parser.add_subparsers(dest="command", required=True, title="commands")
    verdict = commands.add_parser("verdict", help="give a verdict on every alert, with reasons")
    verdict.add_argument(
        "--helpers", type=Path, help="administrator's list of known helper programs, as TOML"
    )
    inspect = commands.add_parser(
        "inspect", help="read exported files and show what is in them, without a verdict"
    )
    for command in (verdict, inspect):
        _add_files(command, alert_needed=command is verdict)
    options = parser.parse_args(argv)

    given: dict[Source, Path | None] = {source: getattr(options, source.value) for source in Source}
    files = {source: path for source, path in given.items() if path is not None}
    if not files:
        parser.error("no files were given")
    protected = {Source(name) for name in options.protected}
    try:
        helpers = read_helpers(options.helpers) if getattr(options, "helpers", None) else ()
        evidence = read_evidence(files, protected, helpers)
    except ImportProblem as problem:
        parser.error(str(problem))

    if isinstance(sys.stdout, io.TextIOWrapper):  # Older Windows consoles lack many letters.
        sys.stdout.reconfigure(errors="backslashreplace")
    show = _verdicts if options.command == "verdict" else _report
    for line in show(evidence, options.agent.lower()):
        print(line)


def _add_files(command: argparse.ArgumentParser, *, alert_needed: bool) -> None:
    command.add_argument(
        "--alert",
        type=Path,
        required=alert_needed,
        help="Defender alert, as JSON from Microsoft Graph",
    )
    command.add_argument("--telemetry", type=Path, help="Claude Code telemetry, as OTLP JSON lines")
    command.add_argument("--sysmon", type=Path, help="the whole Sysmon log, saved as XML")
    command.add_argument("--hooks", type=Path, help="Claude Code hook records, one per line")
    command.add_argument(
        "--protected",
        nargs="+",
        default=[],
        metavar="FILE",
        choices=[source.value for source in Source],
        help="files exported from a separate log system: alert, telemetry, sysmon, hooks. "
        "All others count as changeable.",
    )
    command.add_argument(
        "--agent", default="claude.exe", help="program name of the agent (default: %(default)s)"
    )


def _verdicts(evidence: Evidence, agent: str) -> Iterator[str]:
    for alert in evidence.alerts:
        judgement = judge(alert, evidence, {agent})
        yield f"Alert {_safe(alert.alert_id)}: {_safe(alert.title)}"
        yield f"Verdict: {judgement.verdict.value}"
        yield from (f"  - {_safe(reason)}" for reason in judgement.reasons)
        for finding in judgement.findings:
            yield from _finding(finding, alone=len(judgement.findings) == 1)
        yield ""
    yield from _files(evidence)
    yield "\nExplained does not mean safe. It means: a person approved this, and the records fit."
    yield "Askance never closes or changes an alert. That stays your decision."


def _finding(finding: Finding, *, alone: bool) -> Iterator[str]:
    result = "" if alone else f": {finding.verdict.value}"
    yield f"\n  Process {finding.flagged.pid}, started {show_time(finding.flagged.started)}{result}"
    yield from (f"  - {_safe(reason)}" for reason in finding.reasons)
    if finding.missing:
        yield "  Missing"
        yield from (f"  - {_safe(item)}" for item in finding.missing)
    if finding.match.chain:
        yield "  Evidence"
    for process in finding.match.chain:
        about = f"Sysmon record {process.record_id}, {show_time(process.started)}"
        name = ntpath.basename(process.image)
        yield f"  - {_safe(f'{about}, {name}: {process.command_line}')}"
    for action in finding.match.candidates:
        yield f"  - {_safe(f'Action {action.action_id}, {action.tool}: {action.command}')}"
        opened = show_time(action.opened) if action.opened else "no record"
        closed = show_time(action.closed) if action.closed else "no record"
        yield _safe(f"    allowed {opened} by {action.decided_by}, finished {closed}")


def _report(evidence: Evidence, agent: str) -> Iterator[str]:
    yield from _files(evidence)

    for alert in evidence.alerts:
        yield f"\nAlert {_safe(alert.alert_id)}: {_safe(alert.title)}"
        yield from (f"  Note: {_safe(note)}" for note in alert.notes)
        for flagged in alert.processes:
            yield f"  Flagged process {flagged.pid}, started {show_time(flagged.started)}"
            found = match(flagged, evidence.processes, evidence.actions, {agent})
            if found.link is Link.NO_ACTION and Source.TELEMETRY in evidence.missing:
                yield "  Link: cannot be checked without telemetry"
            else:
                yield from _link(found)
    yield "\nThis is not a verdict. It only shows what was read and what fits together."


def _files(evidence: Evidence) -> Iterator[str]:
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


def _file(file: SourceFile) -> Iterator[str]:
    mark = "protected" if file.protected else "changeable"
    first = min((period.start for period in file.periods), default=None)
    last = max((period.end for period in file.periods), default=None)
    covered = f", {show_time(first)} to {show_time(last)}" if first and last else ""
    yield f"  {file.source.value:<10} {mark}, {count(file.records, 'record')}{covered}"
    for gap in file.gaps:
        yield f"  {'':<10} GAP: {gap.show()}"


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


def _safe(text: str | None) -> str:
    """Recorded text is hostile: it must not move the cursor or fake a line of output."""
    text = "?" if text is None else text
    if len(text) > _LONGEST:
        text = f"{text[:_LONGEST]} ({len(text) - _LONGEST} more characters)"
    return "".join(
        character
        if unicodedata.category(character) not in {"Cc", "Cf", "Zl", "Zp", "Cs"}
        else f"\\x{ord(character):02x}"
        if ord(character) < 256
        else f"\\u{ord(character):04x}"
        for character in text
    )
