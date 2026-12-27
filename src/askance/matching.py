"""Link the process in an alert to the agent action that started it."""

import ntpath
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass
from datetime import timedelta
from enum import Enum
from itertools import islice

from askance.commands import Text, compare, inner_command, normalize
from askance.records import AgentAction, FlaggedProcess, ProcessStart

# The alert and Sysmon each write down when the process started.
START_TOLERANCE = timedelta(seconds=1)
# Windows' ordinary clock moves in steps of about 16 ms, so a process can seem to start
# just before the decision that allowed it.
CLOCK_STEP = timedelta(milliseconds=20)


class Link(Enum):
    CONFIRMED = "confirmed"  # One action fits, by time and by command text.
    UNCONFIRMED = "unconfirmed"  # One action fits by time; the text cannot be compared.
    AMBIGUOUS = "ambiguous"  # More than one action or process fits.
    NO_ACTION = "no action"  # The agent started it, but recorded no such action.
    NO_AGENT = "no agent"  # The trail does not lead to an agent.
    NOT_RECORDED = "not recorded"  # The flagged process is not clearly in the process log.


@dataclass(frozen=True, slots=True)
class Match:
    link: Link
    chain: tuple[ProcessStart, ...] = ()  # From the flagged process up to the agent's child.
    agent_child: ProcessStart | None = None
    candidates: tuple[AgentAction, ...] = ()
    trail_ends_at: str | None = None  # The last program the trail reached.


def match(
    flagged: FlaggedProcess,
    processes: Iterable[ProcessStart],
    actions: Iterable[AgentAction],
    agent_names: Collection[str],
) -> Match:
    """``agent_names`` are lower-case program names, such as ``claude.exe``."""
    by_guid = {process.guid: process for process in processes}
    found = [
        process
        for process in by_guid.values()
        if process.pid == flagged.pid
        and abs(process.started - flagged.started) <= START_TOLERANCE
        and same_computer(process.computer, flagged.computer)
    ]
    if len(found) > 1 and flagged.image:  # Windows can use a process ID again at once.
        name = ntpath.basename(flagged.image).lower()
        found = [process for process in found if ntpath.basename(process.image).lower() == name]
    if len(found) != 1:
        return Match(Link.NOT_RECORDED)

    chain = found
    seen = {found[0].guid}
    while ntpath.basename(chain[-1].parent_image).lower() not in agent_names:
        parent = by_guid.get(chain[-1].parent_guid or "")
        if parent is None or parent.guid in seen:
            return Match(Link.NO_AGENT, tuple(chain), trail_ends_at=chain[-1].parent_image)
        chain.append(parent)
        seen.add(parent.guid)

    child = chain[-1]
    # Everything else that an agent program started on this computer, by its exact command.
    others: dict[str | None, list[ProcessStart]] = defaultdict(list)
    for process in by_guid.values():
        if (
            ntpath.basename(process.parent_image).lower() in agent_names
            and process.guid != child.guid
            and not process.command_line_cut  # Then no text counts as the same.
            and same_computer(process.computer, child.computer)
        ):
            others[inner_command(process.image, process.command_line)].append(process)
    for same_command in others.values():
        same_command.sort(key=lambda process: process.started)

    def has_other_shell(action: AgentAction) -> bool:
        if action.command is None:
            return False
        same_command = _in_time(others.get(normalize(action.command), []), action)
        return any(_fit(action, other) is Text.SAME for other in same_command)

    # One action starts one shell. If that shell is another process, then a text that only
    # may be the same is not from this action.
    fitting = [(action, _fit(action, child)) for action in actions]
    candidates = tuple(
        action
        for action, text in fitting
        if text is Text.SAME or (text is Text.UNKNOWN and not has_other_shell(action))
    )
    if not candidates:
        link = Link.NO_ACTION
    elif len(candidates) > 1:
        link = Link.AMBIGUOUS
    elif _fit(candidates[0], child) is Text.UNKNOWN:
        link = Link.UNCONFIRMED
    elif has_other_shell(candidates[0]):
        link = Link.AMBIGUOUS
    else:
        link = Link.CONFIRMED
    return Match(link, tuple(chain), child, candidates, chain[-1].parent_image)


def action_of(
    agent: ProcessStart,
    processes: Iterable[ProcessStart],
    actions: Iterable[AgentAction],
    agent_names: Collection[str],
) -> AgentAction | None:
    """A recorded action that clearly ran in a program ``agent`` started.

    It shows that the records come from this agent, and not from another program that only
    has the same name. If two programs started fitting shells, it shows nothing.
    """
    shells: dict[str | None, list[ProcessStart]] = defaultdict(list)
    for process in {process.guid: process for process in processes}.values():
        if ntpath.basename(process.parent_image).lower() in agent_names:
            shells[inner_command(process.image, process.command_line)].append(process)
    for same_command in shells.values():
        same_command.sort(key=lambda shell: shell.started)
    for action in actions:
        if action.command is None:
            continue
        same_command = shells.get(normalize(action.command), [])
        fitting = (s for s in _in_time(same_command, action) if _fit(action, s) is Text.SAME)
        found = list(islice(fitting, 2))
        if len(found) == 1 and found[0].parent_guid == agent.guid:
            return action
    return None


def _in_time(ordered: list[ProcessStart], action: AgentAction) -> Iterator[ProcessStart]:
    """The processes that started while ``action`` ran. Looking at all of them for every
    action would take hours for a file made to do that."""
    if action.opened is None:
        return
    first = bisect_left(ordered, action.opened - CLOCK_STEP, key=lambda process: process.started)
    for process in islice(ordered, first, None):
        if action.closed is not None and process.started > action.closed:
            return
        yield process


def _fit(action: AgentAction, child: ProcessStart) -> Text:
    """Compare time first, then text. Outside the action's window nothing fits."""
    if not same_computer(action.computer, child.computer):
        return Text.DIFFERENT
    if action.opened is not None and action.opened - child.started > CLOCK_STEP:
        return Text.DIFFERENT
    if action.closed is not None and child.started > action.closed:
        return Text.DIFFERENT
    if child.command_line_cut:
        return Text.UNKNOWN
    text = compare(action.command, child.image, child.command_line)
    if action.opened is None and text is Text.SAME:
        return Text.UNKNOWN  # It may have run at another time.
    return text


def same_computer(one: str | None, other: str | None) -> bool:
    """Compare short names. A source that does not name the computer rules nothing out."""
    if not one or not other:
        return True
    return one.split(".")[0].lower() == other.split(".")[0].lower()
