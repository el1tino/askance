"""What the pages show, in plain words. Nothing here decides anything."""

import ntpath
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime

from askance.matching import Link, Match
from askance.records import (
    AgentAction,
    Alert,
    Approval,
    Evidence,
    Gap,
    ProcessStart,
    Source,
    few_gaps,
    first_of_each,
)
from askance.text import quote
from askance.verdict import (
    CAUTION,
    Finding,
    Judgement,
    Verdict,
    few_actions,
    gaps_between,
    hooks_running,
    program_name,
)

_MEANING = {
    Verdict.EXPLAINED: "A person approved this exact action, and protected records fit. "
    "Explained does not mean safe.",
    Verdict.REVIEW: "The agent did it, but a person should look.",
    Verdict.HIJACK: "It ran through the agent, but the agent recorded no such action.",
}
_APPROVAL = {
    Approval.PERSON: "A person approves action {}",
    Approval.AUTOMATIC: "Action {} is allowed automatically",
    Approval.UNCLEAR: "Action {} is allowed, not clear by whom",
    None: "Action {} starts, the records do not say who allowed it",
}
_APPROVED_BY = {
    Approval.PERSON: "A person. They approved this exact action.",
    Approval.AUTOMATIC: "Nobody. It was allowed automatically.",
    Approval.UNCLEAR: "Not clear. The records do not show that a person was asked.",
    None: "Not known. The records do not say, or they contradict each other.",
}


def clock(time: datetime) -> str:
    return time.strftime("%H:%M:%S.%f")[:-3]


@dataclass(frozen=True, slots=True)
class Row:
    """One moment, as the agent and as Windows recorded it."""

    time: datetime | None  # None means: at some time before.
    agent: str | None = None
    windows: str | None = None
    note: str | None = None  # Something neither of the two recorded.
    link: str | None = None  # Set where the agent starts a program: do both accounts fit?
    flagged: bool = False


@dataclass(frozen=True, slots=True)
class Step:
    """One program in the process chain."""

    name: str
    path: str
    process: ProcessStart | None  # None: the log has no record of it.
    role: str | None


def meaning(judgement: Judgement) -> str:
    """The verdict in one sentence."""
    if judgement.verdict is not Verdict.NOT_EXPLAINED:
        return _MEANING[judgement.verdict]
    links = {f.match.link for f in judgement.findings if f.verdict is Verdict.NOT_EXPLAINED}
    if links == {Link.NO_AGENT} and not judgement.reasons:
        return "No link to an action of the agent was found."
    return "The evidence is incomplete or does not fit together."


def urgency(judgement: Judgement) -> int:
    """For sorting: the most urgent alerts come first."""
    return -CAUTION.index(judgement.verdict)


def picture(judgement: Judgement) -> str:
    """The picture of an alert is that of its most cautious process."""
    if not judgement.findings:
        return "nothing"
    worst = max(judgement.findings, key=lambda finding: CAUTION.index(finding.verdict))
    return shape(worst.match, judgement.verdict)


def shape(found: Match, verdict: Verdict) -> str:
    """How the agent's side looks next to what Windows recorded."""
    if found.link in (Link.NO_AGENT, Link.NOT_RECORDED):
        return "nothing"
    if found.link is Link.NO_ACTION:
        return "missing"
    return "fits" if verdict is Verdict.EXPLAINED else "open"


def timeline(finding: Finding, alert: Alert, evidence: Evidence) -> list[Row]:
    rows = [*_agent(finding, evidence), *_windows(finding, evidence)]
    times = [row.time for row in rows if row.time is not None]
    for source in (Source.TELEMETRY, Source.SYSMON):
        rows += _gaps(source, gaps_between(evidence, source, min(times), max(times)))
    if alert.created is not None:
        rows.append(Row(alert.created, note="Defender raises the alert"))
    return sorted(rows, key=lambda row: (row.time is not None, row.time))


def _gaps(source: Source, gaps: Iterable[Gap]) -> Iterator[Row]:
    shown, others = few_gaps(source, gaps)
    texts = [(gap.start, f"Gap: {gap.show()}") for gap in shown]
    if others:
        texts.append((shown[-1].start, others))
    for time, text in texts:
        yield Row(time, agent=text) if source is Source.TELEMETRY else Row(time, windows=text)


def _agent(finding: Finding, evidence: Evidence) -> Iterator[Row]:
    found = finding.match
    if found.link is Link.NO_ACTION and found.agent_child is not None:
        shown, more = first_of_each(hooks_running(found.agent_child, evidence), lambda _: "hooks")
        for run in shown:
            yield Row(run.started, agent=f"The agent runs {quote(run.event)} hooks")
        if more:
            yield Row(shown[-1].started, agent=f"The agent runs {more:,} more hooks")
    for action in few_actions(found)[0]:
        name = quote(action.action_id)
        if action.opened is not None:
            yield Row(action.opened, agent=_APPROVAL[action.approval].format(name))
        if action.closed is not None:
            yield Row(action.closed, agent=f"Action {name} is finished")


def _windows(finding: Finding, evidence: Evidence) -> Iterator[Row]:
    found, child = finding.match, finding.match.agent_child
    if not found.chain:
        text = f"No clear record of process {finding.flagged.pid}"
        yield Row(finding.flagged.started, windows=text, flagged=True)
    for process in evidence.processes:
        if child is not None and process.guid == child.parent_guid:
            yield Row(process.started, windows=f"{program_name(process)} starts")
    for process in reversed(found.chain):
        link, account = _link(finding, found) if process is child else (None, None)
        yield Row(
            process.started,
            agent=account,
            windows=f"{program_name(process)} starts",
            link=link,
            flagged=process is found.chain[0],
        )


def _link(finding: Finding, found: Match) -> tuple[str, str]:
    """Do both accounts tell the same about this start?"""
    if found.link is Link.NO_ACTION:
        if finding.verdict is Verdict.NOT_EXPLAINED:
            return "not known", "Nothing shows what the agent did"
        return found.link.value, "No recorded action"
    if found.link is Link.CONFIRMED:
        return found.link.value, "Same time and same command"
    if found.link is Link.UNCONFIRMED:
        name = quote(found.candidates[0].action_id)
        return found.link.value, f"Fits action {name} by time, but not by its whole text"
    return found.link.value, "Not clear which action or start this was"


def trail(finding: Finding, evidence: Evidence) -> list[Step]:
    """From the first known program down to the flagged one."""
    found, child = finding.match, finding.match.agent_child
    if not found.chain:
        return []
    path = found.trail_ends_at or ""
    top = ntpath.basename(path) or "an unknown program"
    if child is None:
        steps = [Step(top, path, None, "The trail ends here. Its own start is not recorded.")]
    else:
        records = {process.guid: process for process in evidence.processes}
        steps = [Step(top, path, records.get(child.parent_guid or ""), "The agent")]
    for process in reversed(found.chain):
        role = "Flagged by Defender" if process is found.chain[0] else None
        steps.append(Step(ntpath.basename(process.image), process.image, process, role))
    return steps


def approved_by(action: AgentAction) -> str:
    """Who approved this recorded action?"""
    return _APPROVED_BY[action.approval]


def approval(finding: Finding) -> str:
    """Who approved it? For findings without a recorded action."""
    found = finding.match
    if found.link is Link.NO_AGENT and finding.verdict is Verdict.REVIEW:
        return "Does not apply. This is the agent itself, not one action."
    if found.link is Link.NO_AGENT:
        return "Does not apply. No action of the agent is involved."
    if found.agent_child is None or finding.verdict is Verdict.NOT_EXPLAINED:
        return "Not known. The files do not show it."
    if found.agent_child.helper is not None:
        return "Nobody was asked. It is on the list of known helpers."
    return "Nobody. No recorded action fits this start."
