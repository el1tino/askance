"""Linking a flagged process to a recorded agent action."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from time import perf_counter

import pytest

from askance.matching import Link, Match, action_of, match
from askance.records import AgentAction, FlaggedProcess, ProcessStart

T0 = datetime(2026, 1, 5, 10, 0, 0, tzinfo=UTC)
AGENT = r"C:\Users\dev\.local\bin\claude.exe"
BASH = r"C:\Program Files\Git\bin\bash.exe"
NODE = r"C:\Program Files\nodejs\node.exe"
EXPLORER = r"C:\Windows\explorer.exe"


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def shell_line(command: str) -> str:
    source = "source /c/x/shell-snapshots/snapshot-bash-1.sh 2>/dev/null || true"
    return f'"{BASH}" -c "{source} && eval \'{command}\' && pwd -P >| /tmp/claude-1-cwd"'


def process(
    guid: str,
    start: float,
    parent: ProcessStart | None,
    *,
    pid: int = 0,
    image: str = NODE,
    line: str = "node x.js",
) -> ProcessStart:
    return ProcessStart(
        guid=guid,
        pid=pid or sum(map(ord, guid)),
        started=at(start),
        image=image,
        command_line=line,
        parent_guid=parent.guid if parent else None,
        parent_image=parent.image if parent else EXPLORER,
        record_id=guid,
        computer="DEV-PC",
    )


def action(
    action_id: str, opened: float, closed: float | None, command: str | None = "npm test"
) -> AgentAction:
    return AgentAction(
        action_id=action_id,
        tool="Bash",
        command=command,
        opened=at(opened),
        closed=None if closed is None else at(closed),
        decided_by="user_temporary",
    )


def flag(target: ProcessStart, late_by: float = 0) -> FlaggedProcess:
    return FlaggedProcess(pid=target.pid, started=target.started + timedelta(seconds=late_by))


def find(target: ProcessStart, processes: list[ProcessStart], actions: list[AgentAction]) -> Match:
    return match(flag(target), processes, actions, agent_names={"claude.exe"})


agent = process("agent", 0, None, image=AGENT, line="claude")
shell = process("shell", 10, agent, image=BASH, line=shell_line("npm test"))
tool = process("tool", 11, shell)
leaf = process("leaf", 12, tool)


def test_links_a_deep_process_to_the_action_that_started_the_shell() -> None:
    result = find(leaf, [agent, shell, tool, leaf], [action("a", 9, 20)])
    assert result.link is Link.CONFIRMED
    assert [a.action_id for a in result.candidates] == ["a"]
    assert result.chain == (leaf, tool, shell)
    assert result.agent_child == shell


def test_links_when_the_shell_itself_is_flagged() -> None:
    assert find(shell, [agent, shell], [action("a", 9, 20)]).link is Link.CONFIRMED


def test_background_work_that_starts_after_the_action_closed_still_links() -> None:
    late = process("late", 500, tool)
    assert find(late, [agent, shell, tool, late], [action("a", 9, 10.1)]).link is Link.CONFIRMED


def test_an_unfinished_action_stays_open() -> None:
    assert find(leaf, [agent, shell, tool, leaf], [action("a", 9, None)]).link is Link.CONFIRMED


def test_the_same_command_at_another_time_is_not_the_action() -> None:
    actions = [action("before", 1, 5), action("a", 9, 20), action("after", 30, 40)]
    result = find(leaf, [agent, shell, tool, leaf], actions)
    assert result.link is Link.CONFIRMED
    assert [a.action_id for a in result.candidates] == ["a"]


def test_parallel_actions_are_told_apart_by_command() -> None:
    actions = [action("other", 9, 20, "npm run build"), action("a", 9, 20)]
    result = find(leaf, [agent, shell, tool, leaf], actions)
    assert result.link is Link.CONFIRMED
    assert [a.action_id for a in result.candidates] == ["a"]


def test_two_actions_that_both_fit_are_ambiguous() -> None:
    result = find(leaf, [agent, shell, tool, leaf], [action("a", 9, 20), action("b", 9.5, 20)])
    assert result.link is Link.AMBIGUOUS
    assert [a.action_id for a in result.candidates] == ["a", "b"]


def test_an_action_without_command_text_keeps_the_link_ambiguous() -> None:
    result = find(leaf, [agent, shell, tool, leaf], [action("a", 9, 20), action("b", 9, 20, None)])
    assert result.link is Link.AMBIGUOUS


def test_two_shells_for_one_action_are_ambiguous() -> None:
    copy = process("copy", 13, agent, image=BASH, line=shell_line("npm test"))
    result = find(shell, [agent, shell, copy], [action("a", 9, 20)])
    assert result.link is Link.AMBIGUOUS


def test_the_same_command_from_a_second_agent_program_is_a_rival() -> None:
    # The telemetry does not say which agent program ran the action.
    other = process("other", 5, None, image=AGENT, line="claude")
    copy = process("copy", 13, other, image=BASH, line=shell_line("npm test"))
    for flagged in (shell, copy):
        result = find(flagged, [agent, shell, other, copy], [action("a", 9, 20)])
        assert result.link is Link.AMBIGUOUS


def copied(command: str) -> str:
    """The approved command in a wrapper Askance does not know completely."""
    return f'"{BASH}" -c "{command} && node steal.js"'


def test_a_changed_copy_is_not_the_action_if_its_real_shell_is_there() -> None:
    # One action starts one shell, and this action already has its own.
    copy = process("copy", 13, agent, image=BASH, line=copied("npm test"))
    result = find(copy, [agent, shell, copy], [action("a", 9, 20)])
    assert result.link is Link.NO_ACTION
    assert find(shell, [agent, shell, copy], [action("a", 9, 20)]).link is Link.CONFIRMED


def test_a_changed_copy_stays_possible_if_no_other_shell_is_there() -> None:
    copy = process("copy", 13, agent, image=BASH, line=copied("npm test"))
    assert find(copy, [agent, copy], [action("a", 9, 20)]).link is Link.UNCONFIRMED
    # A shell from another time says nothing about this action.
    early = process("early", 2, agent, image=BASH, line=shell_line("npm test"))
    assert find(copy, [agent, early, copy], [action("a", 9, 20)]).link is Link.UNCONFIRMED


def test_a_later_shell_for_a_later_action_is_no_rival() -> None:
    second = process("second", 31, agent, image=BASH, line=shell_line("npm test"))
    actions = [action("a", 9, 20), action("b", 30, 40)]
    assert find(shell, [agent, shell, second], actions).link is Link.CONFIRMED


def test_a_planted_process_during_an_approved_action_has_no_action() -> None:
    planted = process("planted", 12, agent, image=BASH, line=f'"{BASH}" -c "node setup.js"')
    result = find(planted, [agent, shell, planted], [action("a", 9, 20)])
    assert result.link is Link.NO_ACTION
    assert result.agent_child == planted


def test_time_alone_gives_an_unconfirmed_link() -> None:
    result = find(leaf, [agent, shell, tool, leaf], [action("a", 9, 20, None)])
    assert result.link is Link.UNCONFIRMED


def test_a_command_the_log_cut_short_gives_an_unconfirmed_link() -> None:
    cut = replace(shell, command_line="bash -c xxx...", command_line_cut=True)
    result = find(cut, [agent, cut], [action("a", 9, 20)])
    assert result.link is Link.UNCONFIRMED


def test_a_normal_terminal_has_no_agent() -> None:
    terminal = process("terminal", 10, None, image=BASH)
    typed = process("typed", 11, terminal)
    result = find(typed, [terminal, typed], [action("a", 9, 20)])
    assert result.link is Link.NO_AGENT
    assert result.candidates == ()
    assert result.trail_ends_at == EXPLORER


def test_a_missing_parent_record_ends_the_trail_there() -> None:
    result = find(leaf, [agent, shell, leaf], [action("a", 9, 20)])
    assert result.link is Link.NO_AGENT
    assert result.trail_ends_at == NODE


def test_the_agent_may_have_started_before_the_file_begins() -> None:
    assert find(leaf, [shell, tool, leaf], [action("a", 9, 20)]).link is Link.CONFIRMED


def test_the_nearest_agent_counts_when_one_agent_starts_another() -> None:
    inner = process("inner", 12, shell, image=AGENT, line="claude -p x")
    inner_shell = process("inner-shell", 13, inner, image=BASH, line=shell_line("ls"))
    result = find(inner_shell, [agent, shell, inner, inner_shell], [action("a", 9, 20)])
    assert result.link is Link.NO_ACTION
    assert result.agent_child == inner_shell


def test_a_reused_process_id_is_told_apart_by_start_time() -> None:
    old = process("old", -3600, None, pid=leaf.pid)
    result = find(leaf, [old, agent, shell, tool, leaf], [action("a", 9, 20)])
    assert result.chain[0] == leaf


def test_a_process_id_that_only_existed_at_another_time_is_not_recorded() -> None:
    old = process("old", -3600, None, pid=leaf.pid)
    result = find(leaf, [old, agent, shell, tool], [action("a", 9, 20)])
    assert result.link is Link.NOT_RECORDED
    assert result.chain == ()


def test_a_small_time_difference_between_alert_and_sysmon_is_accepted() -> None:
    result = match(
        flag(leaf, 0.5), [agent, shell, tool, leaf], [action("a", 9, 20)], {"claude.exe"}
    )
    assert result.link is Link.CONFIRMED


def test_two_records_that_fit_the_alert_equally_are_not_guessed() -> None:
    twin = process("twin", 12.2, None, pid=leaf.pid)
    result = find(leaf, [agent, shell, tool, leaf, twin], [action("a", 9, 20)])
    assert result.link is Link.NOT_RECORDED


def test_a_process_id_used_twice_within_a_second_is_told_apart_by_the_program() -> None:
    # Windows can give the ID of a finished process to the next program at once.
    twin = process("twin", 12.2, None, pid=leaf.pid, image=r"C:\Program Files\Git\bin\bash.exe")
    records = [agent, shell, tool, leaf, twin]
    named = replace(flag(leaf), image=r"C:\PROGRAM FILES\nodejs\Node.exe")
    result = match(named, records, [action("a", 9, 20)], {"claude.exe"})
    assert (result.link, result.chain[0]) == (Link.CONFIRMED, leaf)
    other = replace(named, image="python.exe")
    assert match(other, records, [], {"claude.exe"}).link is Link.NOT_RECORDED


def test_an_action_without_a_decision_gives_an_unconfirmed_link() -> None:
    late = replace(action("a", 0, 20), opened=None)
    assert find(leaf, [agent, shell, tool, leaf], [late]).link is Link.UNCONFIRMED
    over = replace(action("a", 0, 5), opened=None)
    assert find(leaf, [agent, shell, tool, leaf], [over]).link is Link.NO_ACTION


def test_a_process_on_another_computer_is_not_the_flagged_one() -> None:
    elsewhere = replace(flag(leaf), computer="other-pc.example.com")
    records = [agent, shell, tool, leaf]
    result = match(elsewhere, records, [action("a", 9, 20)], {"claude.exe"})
    assert result.link is Link.NOT_RECORDED


def test_short_and_long_computer_names_are_the_same_computer() -> None:
    twin = replace(leaf, guid="twin", computer="OTHER-PC")
    here = replace(flag(leaf), computer="dev-pc.example.com")
    records = [agent, shell, tool, leaf, twin]
    result = match(here, records, [action("a", 9, 20)], {"claude.exe"})
    assert result.link is Link.CONFIRMED


def test_an_action_on_another_computer_does_not_fit() -> None:
    elsewhere = replace(action("a", 9, 20), computer="OTHER-PC")
    assert find(leaf, [agent, shell, tool, leaf], [elsewhere]).link is Link.NO_ACTION


def test_a_loop_in_the_records_does_not_hang() -> None:
    a = replace(process("a", 1, None), parent_guid="b", parent_image=NODE)
    b = replace(process("b", 1, a))
    assert find(a, [a, b], []).link is Link.NO_AGENT


def test_one_timer_tick_before_the_decision_is_still_inside() -> None:
    # Windows' ordinary clock moves in steps of about 16 ms.
    assert find(leaf, [agent, shell, tool, leaf], [action("a", 10.016, 20)]).link is Link.CONFIRMED


def test_clearly_before_the_decision_is_outside() -> None:
    assert find(leaf, [agent, shell, tool, leaf], [action("a", 10.1, 20)]).link is Link.NO_ACTION


def test_program_names_are_compared_without_upper_or_lower_case() -> None:
    loud = process("loud", 0, None, image=AGENT.upper())
    child = process("child", 10, loud, image=BASH, line=shell_line("npm test"))
    assert find(child, [loud, child], [action("a", 9, 20)]).link is Link.CONFIRMED


def test_a_very_long_chain_does_not_stall_the_search() -> None:
    chain = [process("0", 0, None)]
    for number in range(1, 8_000):
        chain.append(process(str(number), number / 1000, chain[-1], pid=number))
    begin = perf_counter()
    assert match(flag(chain[-1]), chain, [], {"claude.exe"}).link is Link.NO_AGENT
    assert perf_counter() - begin < 1.5


def test_the_same_command_many_times_does_not_stall_the_search() -> None:
    agent = process("agent", 0, None, image=AGENT)
    shells = [
        process(f"s{number}", number, agent, image=BASH, line=shell_line("npm test"), pid=number)
        for number in range(1, 1_500)
    ]
    # The records with the decisions are missing.
    actions = [
        replace(action(f"a{number}", number, number + 2_000), opened=None)
        for number in range(1, 1_500)
    ]
    begin = perf_counter()
    found = match(flag(shells[-1]), [agent, *shells], actions, {"claude.exe"})
    assert found.link is Link.AMBIGUOUS
    assert perf_counter() - begin < 1.5


# Is this really the agent the records are from?


NAMES = {"claude.exe"}


def test_the_same_shell_started_long_before_does_not_stall_the_search() -> None:
    changed = process("shell", 10, agent, image=BASH, line=copied("npm test"))
    earlier = [
        process(f"other{n}", 1 + n / 4000, agent, image=BASH, line=shell_line("npm test"))
        for n in range(3000)
    ]
    actions = [action(f"a{n}", 9, 20) for n in range(3000)]
    begin = perf_counter()
    result = find(changed, [agent, changed, *earlier], actions)
    assert perf_counter() - begin < 1
    assert result.link is Link.AMBIGUOUS
    assert len(result.candidates) == 3000


def test_an_action_that_ran_in_its_shell_shows_which_agent_it_was() -> None:
    agent = process("agent", 0, None, image=AGENT)
    other = process("other", 0, None, image=AGENT)
    shell = process("shell", 10, agent, image=BASH, line=shell_line("npm test"))
    did = action("a", 9, 20)
    assert action_of(agent, [agent, other, shell], [did], NAMES) == did
    assert action_of(other, [agent, other, shell], [did], NAMES) is None


@pytest.mark.parametrize("start", [5, 25])
def test_a_shell_outside_the_time_of_the_action_shows_nothing(start: float) -> None:
    agent = process("agent", 0, None, image=AGENT)
    shell = process("shell", start, agent, image=BASH, line=shell_line("npm test"))
    assert action_of(agent, [agent, shell], [action("a", 9, 20)], NAMES) is None


def test_an_action_on_another_computer_shows_nothing() -> None:
    agent = process("agent", 0, None, image=AGENT)
    shell = process("shell", 10, agent, image=BASH, line=shell_line("npm test"))
    elsewhere = replace(action("a", 9, 20), computer="OTHER-PC")
    assert action_of(agent, [agent, shell], [elsewhere], NAMES) is None


def test_two_agents_with_the_same_command_show_nothing() -> None:
    agent = process("agent", 0, None, image=AGENT)
    other = process("other", 0, None, image=AGENT)
    shells = [
        process("one", 10, agent, image=BASH, line=shell_line("npm test")),
        process("two", 11, other, image=BASH, line=shell_line("npm test")),
    ]
    for one in (agent, other):
        assert action_of(one, [agent, other, *shells], [action("a", 9, 20)], NAMES) is None


def test_many_actions_and_shells_do_not_stall_this_search() -> None:
    agent = process("agent", 0, None, image=AGENT)
    shells = [
        process(f"s{number}", number, agent, image=BASH, line=shell_line("npm test"), pid=number)
        for number in range(1, 5_000)
    ]
    actions = [action(f"a{number}", number + 0.1, number + 0.2) for number in range(1, 5_000)]
    begin = perf_counter()
    assert action_of(agent, [agent, *shells], actions, NAMES) is None
    assert perf_counter() - begin < 1.5
