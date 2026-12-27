"""Decide what an alert means, with fixed rules.

``Not explained`` is the default. Every other verdict has to be proven, and every verdict
says why. The rules are described in docs/DESIGN.md.
"""

import ntpath
from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from askance.commands import is_usual_shell, same_arguments
from askance.matching import CLOCK_STEP, Link, Match, action_of, match, same_computer
from askance.records import (
    NEEDED,
    AgentAction,
    Alert,
    Approval,
    Evidence,
    FlaggedProcess,
    Gap,
    HookRun,
    ProcessStart,
    Source,
    few_gaps,
    first_of_each,
    show_time,
)
from askance.text import quote


class Verdict(Enum):
    EXPLAINED = "Explained"
    REVIEW = "Agent action, needs review"
    NOT_EXPLAINED = "Not explained"
    HIJACK = "Possible hijack"


# If an alert is about several processes, the most cautious verdict counts.
CAUTION = [Verdict.EXPLAINED, Verdict.REVIEW, Verdict.NOT_EXPLAINED, Verdict.HIJACK]


@dataclass(frozen=True, slots=True)
class Finding:
    """The verdict on one flagged process."""

    flagged: FlaggedProcess
    verdict: Verdict
    reasons: tuple[str, ...]
    missing: tuple[str, ...]  # What evidence is missing or cannot be trusted.
    match: Match


@dataclass(frozen=True, slots=True)
class Judgement:
    """The verdict on a whole alert."""

    alert: Alert
    verdict: Verdict
    reasons: tuple[str, ...]  # Reasons that are not about one process.
    findings: tuple[Finding, ...]


@dataclass(slots=True)
class _Case:
    """Everything that speaks against ``Explained``."""

    doubts: list[str] = field(default_factory=list)  # A person has to look at these.
    missing: list[str] = field(default_factory=list)  # These leave the question open.


def judge(alert: Alert, evidence: Evidence, agent_names: Collection[str]) -> Judgement:
    """``agent_names`` are lower-case program names, such as ``claude.exe``."""
    findings = tuple(
        _judge_process(flagged, alert, evidence, agent_names) for flagged in alert.processes
    )
    reasons = list(alert.notes)
    if not alert.processes:
        reasons.append("The alert names no process that could be looked up.")
    verdicts = [finding.verdict for finding in findings]
    if reasons:
        verdicts.append(Verdict.NOT_EXPLAINED)
    return Judgement(alert, max(verdicts, key=CAUTION.index), tuple(reasons), findings)


def _judge_process(
    flagged: FlaggedProcess, alert: Alert, evidence: Evidence, agent_names: Collection[str]
) -> Finding:
    found = match(flagged, evidence.processes, evidence.actions, agent_names)
    child = found.agent_child
    missing = [f"The {source.value} file was not given." for source in evidence.missing]

    def finding(verdict: Verdict, reasons: Iterable[str], more: Iterable[str] = ()) -> Finding:
        return Finding(flagged, verdict, tuple(reasons), (*missing, *more), found)

    if found.link is Link.NOT_RECORDED:
        if Source.SYSMON in evidence.missing:
            return finding(Verdict.NOT_EXPLAINED, ["Nothing shows what started this process."])
        return finding(Verdict.NOT_EXPLAINED, *_not_recorded(flagged, evidence))

    seen = ntpath.basename(found.chain[0].image)
    if flagged.image and not same_program(flagged.image, seen):
        named = quote(ntpath.basename(flagged.image))
        reason = (
            f"The alert names {named}, but the Sysmon log shows {quote(seen)} for this process."
        )
        return finding(Verdict.NOT_EXPLAINED, [reason])

    conflicts = list(contradictions(flagged, found.chain[0]))
    missing += conflicts
    if child is None and seen.lower() in agent_names:
        verdict, reasons, holes = _agent_itself(found.chain[0], evidence, agent_names)
        return finding(Verdict.NOT_EXPLAINED if conflicts else verdict, reasons, holes)
    if child is None:
        return finding(Verdict.NOT_EXPLAINED, *_no_agent(found, evidence, agent_names))

    if Source.TELEMETRY in evidence.missing:
        reason = f"The agent started {program_name(child)}, but nothing shows what the agent did."
        return finding(Verdict.NOT_EXPLAINED, [reason])

    if found.link is Link.NO_ACTION:
        verdict, reasons, holes = _no_action(child, evidence)
        if conflicts and verdict is Verdict.REVIEW:
            verdict = Verdict.NOT_EXPLAINED
        return finding(verdict, reasons, holes)

    case = _Case()
    _check_evidence(case, flagged, found, child, evidence)
    _check_action(case, found, child, evidence)
    if alert.sensitive:
        case.doubts.append(
            f"Defender's alert is about a sensitive place: {_list(alert.sensitive)}."
        )
    reasons = list(_what_happened(found, child))
    if case.missing or conflicts:
        reasons.append("The evidence is not complete, so this link does not count as proven.")
        return finding(Verdict.NOT_EXPLAINED, [*reasons, *case.doubts], case.missing)
    if case.doubts:
        return finding(Verdict.REVIEW, [*reasons, *case.doubts])
    if found.link is Link.CONFIRMED and found.candidates[0].approval is Approval.PERSON:
        return finding(Verdict.EXPLAINED, reasons)
    return finding(Verdict.NOT_EXPLAINED, [*reasons, "No rule covers this combination."])


def contradictions(flagged: FlaggedProcess, process: ProcessStart) -> Iterator[str]:
    """What the alert and the Sysmon log tell differently about the same process.

    A program can fake its parent and its command line, and two logs may not both fall for it.
    """
    if _other_command_line(flagged, process):
        yield "The alert and the Sysmon log show different command lines for this process."
    alert_says, log_says = flagged.parent_image, process.parent_image
    if (alert_says and log_says not in ("", "-") and not same_program(alert_says, log_says)) or (
        flagged.parent_pid and process.parent_pid and flagged.parent_pid != process.parent_pid
    ):
        yield (
            f"The alert says that {_parent(alert_says, flagged.parent_pid)} started this process. "
            f"The Sysmon log says {_parent(log_says, process.parent_pid)}."
        )


def _other_command_line(flagged: FlaggedProcess, process: ProcessStart) -> str | None:
    line = flagged.command_line
    if not line or process.command_line_cut:
        return None
    return None if same_arguments(line, process.command_line, process.image) else line


def defender_shows(finding: Finding) -> str | None:
    """The command line in the alert, if it is not the one in the Sysmon log."""
    chain = finding.match.chain
    return _other_command_line(finding.flagged, chain[0]) if chain else None


def same_program(one: str, other: str) -> bool:
    return ntpath.basename(one).lower() == ntpath.basename(other).lower()


def _parent(image: str | None, pid: int | None = None) -> str:
    name = "a program" if image in (None, "", "-") else quote(ntpath.basename(image or ""))
    return f"{name} (process {pid})" if pid else name


# No recorded action


def _not_recorded(flagged: FlaggedProcess, evidence: Evidence) -> tuple[list[str], list[str]]:
    when = show_time(flagged.started)
    reasons = [f"The Sysmon log does not clearly show process {flagged.pid}, started {when}."]
    others = sorted(
        (
            process
            for process in evidence.processes
            if process.pid == flagged.pid and same_computer(process.computer, flagged.computer)
        ),
        key=lambda process: abs(process.started - flagged.started),
    )
    if others:
        other = others[0]
        reasons.append(
            f"The closest record with this process ID is {program_name(other)}, "
            f"started {show_time(other.started)}. Windows uses process IDs again."
        )
    at = flagged.started
    return reasons, list(_holes(evidence, Source.SYSMON, flagged.computer, at, at))


def _agent_itself(
    agent: ProcessStart, evidence: Evidence, agent_names: Collection[str]
) -> tuple[Verdict, list[str], list[str]]:
    """No single approval covers a whole agent, so this is never ``Explained``."""
    action = action_of(agent, evidence.processes, evidence.actions, agent_names)
    if action is None:
        reason = f"The flagged program has the name of the agent, {program_name(agent)}."
        hole = "No recorded action clearly fits it, so nothing shows that it is really the agent."
        return Verdict.NOT_EXPLAINED, [reason], [hole]
    return (
        Verdict.REVIEW,
        [
            f"The flagged program is the agent itself, started by {_parent(agent.parent_image)}.",
            f"Action {quote(action.action_id)} fits a program that it started, so the records are "
            "from this agent.",
            "The records show which commands it started, but not what it did by itself.",
        ],
        [],
    )


def no_such_agent(evidence: Evidence, agent_names: Collection[str]) -> str | None:
    """A wrong name would make every action of the agent look like that of another program."""
    names = {
        ntpath.basename(image).lower()
        for process in evidence.processes
        for image in (process.image, process.parent_image)
    }
    if not evidence.processes or not names.isdisjoint(agent_names):
        return None
    name = _list(quote(name) for name in sorted(agent_names))
    return f"The Sysmon log shows no program named {name}. Is that the name of the agent?"


def _no_agent(
    found: Match, evidence: Evidence, agent_names: Collection[str]
) -> tuple[list[str], list[str]]:
    last = found.chain[-1]
    top = ntpath.basename(found.trail_ends_at or "")
    top = quote(top) if top else "an unknown program"
    missing = [f"The Sysmon log does not show what started {top}."]
    if wrong_name := no_such_agent(evidence, agent_names):
        missing.append(wrong_name)
    # Its record may be in a gap. Nobody knows when it started, only that it was earlier.
    earlier = gaps_between(evidence, Source.SYSMON, None, last.started)
    missing += _show_gaps(Source.SYSMON, (gap for gap in earlier if not gap.wrong_times))
    return [
        f"No link to the agent. The trail ends at {top}, which started {program_name(last)}."
    ], missing


def _no_action(child: ProcessStart, evidence: Evidence) -> tuple[Verdict, list[str], list[str]]:
    started = f"The agent started {program_name(child)} at {show_time(child.started)}"
    if child.helper is not None:
        reasons = [
            f"{started}. This is the known helper {quote(child.helper)}.",
            "No recorded action belongs to it, so nobody was asked about it.",
            *_sensitive_programs(child, evidence, ()),
        ]
        return Verdict.REVIEW, reasons, []

    at = child.started
    holes = list(_holes(evidence, Source.TELEMETRY, child.computer, at, at))
    then = gaps_between(evidence, Source.SYSMON, at, at)
    holes += _show_gaps(Source.SYSMON, (gap for gap in then if gap.wrong_times))
    if holes:
        reason = f"{started}. The telemetry cannot show whether that was a recorded action."
        return Verdict.NOT_EXPLAINED, [reason], holes

    reasons = [f"{started}, but no recorded action fits. The telemetry covers this time."]
    kinds = dict.fromkeys((run.event, run.set_in) for run in hooks_running(child, evidence))
    shown, more = first_of_each(kinds, lambda _: "hooks")
    for event, set_in in shown:
        where = _list(set_in) or "an unknown place"
        reasons.append(
            f"The agent was running {quote(event)} hooks then. They are set in: {where}."
        )
    if more:
        reasons.append(f"The agent was running {more:,} more kinds of hooks then.")
    reasons.append(
        "This can also be a command a person typed with ! inside the agent, or a helper "
        "that is not on the list of known helpers."
    )
    return Verdict.HIJACK, reasons, []


def hooks_running(child: ProcessStart, evidence: Evidence) -> Iterator[HookRun]:
    """The hooks that ran when ``child`` was started."""
    for run in evidence.hook_runs:
        if (
            same_computer(run.computer, child.computer)
            and run.started - child.started <= CLOCK_STEP
            and (run.ended is None or child.started - run.ended <= CLOCK_STEP)
        ):
            yield run


# A recorded action


def few_actions(found: Match) -> tuple[list[AgentAction], str | None]:
    """The first actions that fit, and a sentence about the others."""
    shown, more = first_of_each(found.candidates, lambda action: action.approval)
    actions = "action" if more == 1 else "actions"
    return shown, f"{more:,} more recorded {actions} could have started it." if more else None


def _few(told: Iterable[tuple[str, str]], others: str) -> Iterator[str]:
    """``told`` holds the kind of each sentence and the sentence."""
    shown, more = first_of_each(told, lambda sentence: sentence[0])
    yield from (sentence for _, sentence in shown)
    if more:
        yield f"There {'is' if more == 1 else 'are'} {more:,} more {others}."


def _what_happened(found: Match, child: ProcessStart) -> Iterator[str]:
    """Say what the records show. They are not proof: the telemetry can be faked."""
    started = f"{program_name(child)} at {show_time(child.started)}"
    clicked = all(action.approval is Approval.PERSON for action in found.candidates)
    if found.link is Link.CONFIRMED:
        [action] = found.candidates
        who = "a person approved" if clicked else "the agent ran"
        yield f"The telemetry says {who} action {quote(action.action_id)}."
        yield f"It started {started}."
    else:
        yield f"The agent started {started}."
    if len(found.chain) > 1:
        note = " Nobody was asked about it separately." if clicked else ""
        flagged = program_name(found.chain[0])
        yield f"The flagged program, {flagged}, was started by that command.{note}"


def _check_evidence(
    case: _Case, flagged: FlaggedProcess, found: Match, child: ProcessStart, evidence: Evidence
) -> None:
    """Do the files cover the whole time, from the decision to the flagged process?"""
    times = [child.started, found.chain[0].started]
    problems = []
    for action in found.candidates:
        times += (time for time in (action.opened, action.closed) if time is not None)
        notes = action.notes
        if action.approval is None and not notes:
            notes = ("no record of who allowed it",)
        problems += [(note, f"Action {quote(action.action_id)}: {note}.") for note in notes]
    case.missing += _few(problems, "problems like these, with other actions")
    for source in (Source.TELEMETRY, Source.SYSMON):
        case.missing += _holes(evidence, source, child.computer, min(times), max(times))

    needed = {*NEEDED, *(source for action in found.candidates for source in action.rests_on)}
    changeable = [f.source.value for f in evidence.files if f.source in needed and not f.protected]
    if changeable:
        case.doubts.append(
            f"These files are changeable, so they prove little: {_list(changeable)}."
        )
    if any(action.computer is None for action in found.candidates):
        case.doubts.append("The telemetry does not say which computer it is from.")
    if flagged.computer is None:
        case.doubts.append("The alert does not say which computer it is from.")


def _check_action(case: _Case, found: Match, child: ProcessStart, evidence: Evidence) -> None:
    """Is it certain which action it was, that a person approved it, and is it harmless?"""
    if len(found.candidates) > 1:
        case.doubts.append(f"{len(found.candidates)} recorded actions could have started it.")
    elif found.link is Link.AMBIGUOUS:
        case.doubts.append("The records show this command once, but it was started more than once.")
    elif found.link is Link.UNCONFIRMED:
        case.doubts.append(_why_unconfirmed(found.candidates[0], child))
    if not is_usual_shell(child.image):
        case.doubts.append(f"This shell is not in one of the usual folders: {quote(child.image)}")

    known: set[str] = set()
    doubts = []
    for action in found.candidates:
        name = f"Action {quote(action.action_id)}"
        if action.approval in (Approval.AUTOMATIC, Approval.UNCLEAR):
            source = f" ({quote(action.decided_by)})" if action.decided_by else ""
            doubts.append((action.approval.value, f"{name}: {action.approval.value}{source}."))
        if action.closed is None:
            no_result = "the telemetry shows no result, so it may still be running"
            doubts.append((no_result, f"{name}: {no_result}."))
        if action.sensitive:
            places = _list(action.sensitive)
            doubts.append((places, f"{name} matches the sensitive list: {places}."))
            known.update(action.sensitive)
    case.doubts += _few(doubts, "reasons like these, about other actions")
    case.doubts += _sensitive_programs(child, evidence, known)


def _why_unconfirmed(action: AgentAction, child: ProcessStart) -> str:
    start = f"Action {quote(action.action_id)} fits by time, but"
    if action.command is None:
        return f"{start} the records do not show its command."
    if child.command_line_cut:
        return f"{start} Sysmon cut the command line, so the texts cannot be compared."
    if action.opened is None:
        return f"{start} without a decision nobody can say when it was allowed to start."
    return (
        f"{start} the command line of {program_name(child)} contains the command and also other "
        "text. That can be a new kind of wrapper, or a command that somebody added."
    )


def _sensitive_programs(
    child: ProcessStart, evidence: Evidence, known: Collection[str]
) -> Iterator[str]:
    """Look at everything the action started, not only at the flagged program."""
    below: dict[str | None, list[ProcessStart]] = defaultdict(list)
    for process in evidence.processes:
        below[process.parent_guid].append(process)
    waiting, seen = [child], set()
    told = set(known)
    cut = False
    while waiting:
        process = waiting.pop()
        if process.guid in seen:
            continue
        seen.add(process.guid)
        waiting += below[process.guid]
        cut = cut or process.command_line_cut
        new = [kind for kind in process.sensitive if kind not in told]
        if new:
            told.update(new)
            yield f"{program_name(process)} matches the sensitive list: {_list(new)}."
    if cut:
        yield "Sysmon cut a long command line, so part of it is not known."


# Coverage


def _holes(
    evidence: Evidence, source: Source, computer: str | None, start: datetime, end: datetime
) -> Iterator[str]:
    """Name everything that keeps ``source`` from showing the whole time."""
    periods = [
        period for file in evidence.files if file.source is source for period in file.periods
    ]
    here = [period for period in periods if same_computer(period.computer, computer)]
    if computer and periods and not here:
        yield f"The {source.value} file has no records from {quote(computer)}."
    elif not any(period.start <= start and end <= period.end for period in here):
        span = f"from {show_time(start)} to {show_time(end)}"
        when = show_time(start) if start == end else f"the whole time {span}"
        yield f"The {source.value} file does not cover {when}."
    yield from _show_gaps(source, gaps_between(evidence, source, start, end))


def gaps_between(
    evidence: Evidence, source: Source, start: datetime | None, end: datetime
) -> Iterator[Gap]:
    """Every gap that touches this time. Without ``start``, every gap up to ``end``."""
    for file in evidence.files:
        for gap in file.gaps if file.source is source else ():
            begins_later = gap.start is not None and gap.start > end
            ended_before = start is not None and gap.end is not None and gap.end < start
            if not begins_later and not ended_before:
                yield gap


def _show_gaps(source: Source, gaps: Iterable[Gap]) -> Iterator[str]:
    shown, others = few_gaps(source, gaps)
    yield from (f"Gap in the {source.value} file: {gap.show()}." for gap in shown)
    if others:
        yield others


def _list(items: Iterable[str]) -> str:
    return ", ".join(items)


def program_name(process: ProcessStart) -> str:
    return quote(ntpath.basename(process.image))
