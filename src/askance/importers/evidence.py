"""Read all files of one case and turn them into common records without secrets.

What depends on the full text is decided here too, before secrets are removed: what is on
the sensitive list, and which programs are known helpers.
"""

from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import fields, is_dataclass, replace
from pathlib import Path
from typing import Any

from askance.importers.alert import read_alerts
from askance.importers.common import ImportProblem, Reading
from askance.importers.helpers import Helper
from askance.importers.hooks import HookRecord, read_hooks
from askance.importers.secrets import SecretRemover
from askance.importers.sysmon import read_sysmon
from askance.importers.telemetry import COMMANDS_DISAGREE, TelemetryReading, read_telemetry
from askance.records import AgentAction, Alert, Evidence, ProcessStart, Source, SourceFile
from askance.sensitive import find as find_sensitive

_SHORTENED = 1000
# These say who started what, where and when. A planted command like "x --token claude"
# must not turn claude.exe into a placeholder and hide the agent.
_LEFT_ALONE = {
    "action_id", "computer", "decided_by", "event", "guid", "helper", "image", "name",
    "parent_guid", "parent_image", "record_id", "sensitive", "set_in", "tool",
}  # fmt: skip
HOOKS_ONLY = "only the hook records show this action"
NOT_IN_HOOKS = "the hook records do not show this action"


def read_evidence(
    files: Mapping[Source, Path],
    protected: Collection[Source] = frozenset(),
    helpers: Collection[Helper] = (),
) -> Evidence:
    """``protected`` names the files that were exported from a separate log system."""
    for source in protected:
        if source not in files:
            raise ImportProblem(f"{source.value} is marked as protected, but no file was given")

    alerts: Reading[Alert] = Reading(())
    processes: Reading[ProcessStart] = Reading(())
    actions = TelemetryReading(())
    hooks: Reading[HookRecord] = Reading(())
    if path := files.get(Source.ALERT):
        alerts = read_alerts(path)
    if path := files.get(Source.TELEMETRY):
        actions = read_telemetry(path)
    if path := files.get(Source.SYSMON):
        processes = read_sysmon(path)
    if path := files.get(Source.HOOKS):
        hooks = read_hooks(path)

    readings: dict[Source, Reading[Any]] = {
        Source.ALERT: alerts,
        Source.TELEMETRY: actions,
        Source.SYSMON: processes,
        Source.HOOKS: hooks,
    }
    evidence = Evidence(
        files=tuple(
            SourceFile(
                source=source,
                name=files[source].name,
                protected=source in protected,
                records=len(reading.records),
                periods=reading.periods,
                gaps=reading.gaps,
            )
            for source, reading in readings.items()
            if source in files
        ),
        alerts=alerts.records,
        processes=tuple(_tag_process(process, helpers) for process in processes.records),
        actions=tuple(
            replace(action, sensitive=find_sensitive(action.command or ""))
            for action in _with_hooks(actions, hooks.records if Source.HOOKS in files else None)
        ),
        hook_runs=actions.hook_runs,
        secrets_removed=0,
    )
    return _without_secrets(evidence, hooks.records)


def _tag_process(process: ProcessStart, helpers: Collection[Helper]) -> ProcessStart:
    fitting = (h.name for h in helpers if h.fits(process.image, process.command_line))
    return replace(
        process,
        sensitive=find_sensitive(f"{process.image} {process.command_line}"),
        helper=next(fitting, None),
    )


def _with_hooks(
    telemetry: TelemetryReading, hooks: Iterable[HookRecord] | None
) -> Iterator[AgentAction]:
    """``hooks`` is None if no hook records were given."""
    if hooks is None:
        yield from telemetry.records
        return
    by_id = {record.action_id: record for record in hooks}
    for action in telemetry.records:
        record = by_id.pop(action.action_id, None)
        if record is None:
            yield replace(action, notes=(*action.notes, NOT_IN_HOOKS))
            continue
        if COMMANDS_DISAGREE in action.notes:
            yield action
            continue
        commands = {*record.commands, *([action.command] if action.command is not None else [])}
        if len(commands) == 1 and action.command is None:
            rests_on = (*action.rests_on, Source.HOOKS)
            yield replace(action, command=commands.pop(), rests_on=rests_on)
        elif len(commands) == 1:
            yield action
        else:
            note = "the hook records and the telemetry show different commands"
            yield replace(action, command=None, notes=(*action.notes, note))
    for record in by_id.values():
        if record.action_id not in telemetry.rejected:
            yield AgentAction(
                action_id=record.action_id,
                tool=record.tool,
                command=record.commands[0] if len(record.commands) == 1 else None,
                opened=None,
                closed=None,
                decided_by=None,
                rests_on=(Source.HOOKS,),
                notes=(HOOKS_ONLY,),
            )


def _without_secrets(evidence: Evidence, hooks: Iterable[HookRecord]) -> Evidence:
    """Every other text field is cleaned, so a new field cannot be forgotten."""
    remover = SecretRemover()
    for name, text in _texts((evidence, tuple(hooks))):
        if name == "command_line":
            remover.learn_command_line(text)
        else:
            remover.learn(text)
    cleaned: Evidence = _clean(evidence, remover)
    return replace(
        cleaned,
        processes=tuple(_shorten(process) for process in cleaned.processes),
        secrets_removed=remover.count,
    )


def _texts(item: Any, name: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(item, str):
        yield name, item
    elif isinstance(item, tuple):
        for part in item:
            yield from _texts(part, name)
    elif is_dataclass(item):
        for field in fields(item):
            if field.name not in _LEFT_ALONE:
                yield from _texts(getattr(item, field.name), field.name)


def _clean(item: Any, remover: SecretRemover) -> Any:
    if isinstance(item, str):
        return remover.clean(item)
    if isinstance(item, tuple):
        return tuple(_clean(part, remover) for part in item)
    if is_dataclass(item) and not isinstance(item, type):
        changes = {
            field.name: _clean(getattr(item, field.name), remover)
            for field in fields(item)
            if field.name not in _LEFT_ALONE
        }
        return replace(item, **changes)
    return item


def _shorten(process: ProcessStart) -> ProcessStart:
    """A cut command cannot be compared, and half a secret may be left at its end."""
    if not process.command_line_cut:
        return process
    return replace(process, command_line=process.command_line[:_SHORTENED] + "...")
