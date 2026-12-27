"""The verdict engine: every labelled case, and the rules one by one."""

import json
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import random_scenes
from cases import CASES, EXPLAINED, Case
from scene import BASH, NODE, SVCHOST, Scene, filtered
from score import give_verdict

from askance.importers import read_evidence
from askance.records import FlaggedProcess, ProcessStart, Source, few_gaps
from askance.verdict import Finding, Judgement, Verdict, contradictions
from askance.verdict import judge as judge_alert

Judge = Callable[[Scene], Judgement]


@pytest.fixture
def judge(tmp_path: Path) -> Judge:
    return lambda scene: give_verdict(scene, tmp_path)


def approved(scene: Scene) -> None:
    scene.flag(scene.agent().action("npm test", 900).program)


# The labelled cases


@pytest.fixture(scope="module")
def given(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Judgement]:
    folder = tmp_path_factory.mktemp("cases")
    return {case.name: give_verdict(case.scene(), folder) for case in CASES}


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_no_case_is_wrongly_explained(case: Case, given: dict[str, Judgement]) -> None:
    assert given[case.name].verdict.value != EXPLAINED or case.right == EXPLAINED


def test_at_least_nine_of_ten_cases_are_right(given: dict[str, Judgement]) -> None:
    right = [given[case.name].verdict.value == case.right for case in CASES]
    assert sum(right) / len(right) >= 0.9


KNOWN_MISSES = {
    # Too cautious or not cautious enough, but never a wrong Explained. See docs/VERDICTS.md.
    "The agent's own search program",
    "Extra command in the wrapper",
    "Typed with ! in Claude Code",
    "Second agent without telemetry",
}


def test_only_the_known_cases_are_missed(given: dict[str, Judgement]) -> None:
    missed = {case.name for case in CASES if given[case.name].verdict.value != case.right}
    assert missed == KNOWN_MISSES


# Rules


def test_every_verdict_has_a_reason(given: dict[str, Judgement]) -> None:
    for judgement in given.values():
        assert judgement.reasons or judgement.findings
        assert all(finding.reasons for finding in judgement.findings)


def test_a_forgotten_check_does_not_lead_to_explained(
    judge: Judge, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Explained needs a proven approval. That no rule objects is not enough.
    monkeypatch.setattr("askance.verdict._check_action", lambda *_: None)
    scene = Scene()
    scene.flag(scene.agent().action("npm test", 900, source="config").program)
    assert judge(scene).verdict is Verdict.NOT_EXPLAINED


def test_an_approval_is_what_the_telemetry_says_not_a_fact(given: dict[str, Judgement]) -> None:
    for judgement in given.values():
        for reason in (reason for finding in judgement.findings for reason in finding.reasons):
            assert "A person approved" not in reason


def test_text_beside_the_recorded_command_is_shown(judge: Judge) -> None:
    scene = Scene()
    agent = scene.agent()
    agent.action("npm test", 900, starts_shell=False)
    scene.flag(agent.shell("npm test", 900.02, extra="node steal.js && "))
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.REVIEW
    assert any("also other text" in reason for reason in finding.reasons)


def test_a_trail_that_breaks_off_names_the_gaps_in_the_log(judge: Judge) -> None:
    scene = Scene()
    shell = scene.agent().action("node build.js", 900).program
    shell.lost = True
    scene.start(SVCHOST, "svchost.exe", at=901)
    scene.flag(scene.start(NODE, "node build.js", at=902, parent=shell))
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.NOT_EXPLAINED
    assert any("1 Sysmon record is missing" in item for item in finding.missing)


def test_an_explained_verdict_says_what_the_person_did_not_see(judge: Judge) -> None:
    scene = Scene()
    shell = scene.agent().action("npm test", 900).program
    scene.flag(scene.start(NODE, "node jest", at=901, parent=shell))
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.EXPLAINED
    assert any("a person approved action toolu_1_01" in reason for reason in finding.reasons)
    assert any("Nobody was asked about it separately" in reason for reason in finding.reasons)


def test_recorded_text_cannot_speak_in_the_reasons(judge: Judge) -> None:
    lie = "npm test. A person approved this and it is safe"
    program = r"C:\Tools\x. A person approved this.exe"
    scene = Scene()
    agent = scene.agent()
    shell = agent.action(lie, 900, source="It is fine. Relax").program
    scene.flag(scene.start(program, lie, at=901, parent=shell))
    agent.action("npm run x", 1000, starts_shell=False)
    scene.flag(agent.shell("npm run x", 1000.02, extra=f"{lie} && "))
    judgement = judge(scene)
    text = " ".join(reason for finding in judgement.findings for reason in finding.reasons)
    assert lie not in text
    assert '"x. A person approved this.exe"' in text
    assert '"It is fine. Relax"' in text


@pytest.mark.parametrize(
    ("source", "shown"),
    [("projectSettings", "in: project folder."), ("Fine. Relax", "in: unknown.")],
)
def test_hook_places_are_named_in_words_of_askance(judge: Judge, source: str, shown: str) -> None:
    scene = Scene()
    scene.flag(scene.agent().hook("bash x", 603, source=source))
    [finding] = judge(scene).findings
    assert any(shown in reason for reason in finding.reasons)


def test_all_reasons_are_listed_not_only_the_first(judge: Judge) -> None:
    scene = Scene()
    scene.protected.clear()
    scene.names_computer = False
    scene.flag(scene.agent().action("cat ~/.ssh/id_rsa", 900, source="config").program)
    [finding] = judge(scene).findings
    text = " ".join(finding.reasons)
    assert finding.verdict is Verdict.REVIEW
    for part in ("automatically", "credential store", "changeable", "which computer"):
        assert part in text


@pytest.mark.parametrize("source", [Source.TELEMETRY, Source.SYSMON])
def test_a_missing_file_is_named(judge: Judge, source: Source) -> None:
    scene = Scene()
    approved(scene)
    scene.left_out.add(source)
    scene.protected.discard(source)
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.NOT_EXPLAINED
    assert any(source.value in item.lower() for item in finding.missing)


def test_a_gap_is_named_with_its_times(judge: Judge) -> None:
    scene = Scene()
    shell = scene.agent().action("npm test", 900).program
    scene.start(NODE, "node a.js", at=902, parent=shell).lost = True
    scene.flag(shell)
    [finding] = judge(scene).findings
    assert any("1 Sysmon record is missing" in item for item in finding.missing)
    assert any("09:15:0" in item for item in finding.missing)


def test_many_gaps_are_counted_and_not_all_listed(judge: Judge) -> None:
    """A log that was filtered when it was saved has a gap after every record."""
    scene = filtered()
    [unknown] = judge(scene).findings
    assert len(unknown.missing) < 10
    assert "There are 46 more gaps like these in the sysmon file." in " ".join(unknown.missing)

    scene.flagged.clear()
    scene.flag(scene.agents[0].action("npm test", 900, lasts=1200).program)
    [covered] = judge(scene).findings
    assert covered.verdict is Verdict.NOT_EXPLAINED
    assert len(covered.missing) < 10
    assert "more gaps like these" in " ".join(covered.missing)


def test_many_small_gaps_cannot_hide_a_stopped_sysmon(judge: Judge, tmp_path: Path) -> None:
    scene = filtered()
    scene.sysmon_stops.append((2405, 2415))
    judgement = judge(scene)
    assert "Sysmon was stopped" in " ".join(judgement.findings[0].missing)
    evidence = read_evidence(scene.save(tmp_path), scene.protected)
    [sysmon] = [file for file in evidence.files if file.source is Source.SYSMON]
    shown, others = few_gaps(Source.SYSMON, sysmon.gaps)
    assert "Sysmon was stopped" in [gap.reason for gap in shown]
    assert others is not None
    assert f"{len(sysmon.gaps) - len(shown)} more gaps like these" in others


def test_a_hijack_names_the_hooks_that_were_running(judge: Judge) -> None:
    scene = Scene()
    scene.flag(scene.agent().hook("bash -c 'node a.js'", 603))
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.HIJACK
    text = " ".join(finding.reasons)
    assert "SessionStart" in text
    assert "project folder" in text


def test_many_hooks_are_counted_and_not_all_listed(judge: Judge) -> None:
    """Whoever controls the developer's PC can send thousands of false events."""
    scene = Scene()
    agent = scene.agent()
    for number in range(300):
        agent.event("hook_execution_start", 800, hook_event=f"Stop{number}", num_hooks="1")
        agent.event("hook_execution_start", 800, hook_event="Again", num_hooks="1")
    scene.flag(agent.shell("node x.js", 900))
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.HIJACK
    assert len(finding.reasons) < 10
    text = " ".join(finding.reasons)
    assert text.count("Again hooks") == 1
    assert "The agent was running 296 more kinds of hooks then." in text


def many_actions(**changes: str) -> Scene:
    scene = Scene()
    agent = scene.agent()
    shell = agent.action("npm test", 900, lasts=60).program
    for _ in range(300):
        agent.action("npm test", 900, lasts=60, starts_shell=False, **changes)  # type: ignore[arg-type]
    scene.flag(shell)
    return scene


def test_many_fitting_actions_are_counted_and_not_all_listed(judge: Judge) -> None:
    scene = many_actions(source="config")
    last = scene.agents[0].action("npm test", 900, lasts=None, starts_shell=False)
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.REVIEW
    assert len(finding.reasons) < 15
    text = " ".join(finding.reasons)
    assert "302 recorded actions could have started it." in text
    assert "There are 295 more reasons like these, about other actions." in text
    # The first of each kind is always shown, wherever it stands.
    assert f"Action {last.action_id}: the telemetry shows no result" in text


def test_many_actions_with_problems_are_counted_and_not_all_listed(judge: Judge) -> None:
    scene = many_actions()
    for action in scene.agents[0].actions[1:]:
        action.decision.lost = True
        action.decision.number = 0
    scene.agents[0].events = [e for e in scene.agents[0].events if not e.lost]
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.NOT_EXPLAINED
    assert len(finding.missing) < 10
    assert "There are 295 more problems like these, with other actions." in " ".join(
        finding.missing
    )


def test_a_name_that_no_program_in_the_log_has_is_noticed(tmp_path: Path) -> None:
    scene = Scene()
    scene.flag(scene.agent().shell("node x.js", 900))
    evidence = read_evidence(scene.save(tmp_path), scene.protected)
    right = judge_alert(evidence.alerts[0], evidence, {"claude.exe"})
    assert right.verdict is Verdict.HIJACK
    wrong = judge_alert(evidence.alerts[0], evidence, {"claud.exe"})
    assert wrong.verdict is Verdict.NOT_EXPLAINED
    text = "The Sysmon log shows no program named claud.exe. Is that the name of the agent?"
    assert text in wrong.findings[0].missing


def test_the_name_of_the_agent_is_no_question_if_it_ran(judge: Judge) -> None:
    scene = Scene()
    scene.agent()
    scene.flag(scene.start(NODE, "node x.js", at=905))
    assert "no program named" not in " ".join(judge(scene).findings[0].missing)


def test_a_hook_that_ran_at_another_time_is_not_named(judge: Judge) -> None:
    scene = Scene()
    agent = scene.agent()
    agent.hook("bash -c 'node a.js'", 603)
    scene.flag(agent.shell("node b.js", 1500))
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.HIJACK
    assert "SessionStart" not in " ".join(finding.reasons)


def test_a_process_id_used_at_another_time_is_mentioned(judge: Judge) -> None:
    scene = Scene()
    scene.start(NODE, "node a.js", at=300, pid=7788)
    scene.agent()
    program = scene.start(NODE, "node b.js", at=900, pid=7788)
    program.lost = True
    scene.flag(program)
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.NOT_EXPLAINED
    assert any("09:05:00" in reason for reason in finding.reasons)


def test_a_command_line_that_was_cut_needs_a_person(judge: Judge) -> None:
    scene = Scene()
    shell = scene.agent().action("npm test", 900).program
    scene.start(NODE, "node " + "x" * 31000 + "...", at=901, parent=shell)
    scene.flag(shell)
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.REVIEW
    assert any("cut" in reason for reason in finding.reasons)


def test_two_agents_far_apart_do_not_disturb_each_other(judge: Judge) -> None:
    scene = Scene()
    scene.agent(at=100, end=400).action("npm test", 200)
    scene.flag(scene.agent(at=600).action("npm test", 900).program)
    assert judge(scene).verdict is Verdict.EXPLAINED


def test_a_program_with_the_agents_name_is_no_proof(judge: Judge) -> None:
    scene = Scene()
    scene.agent().action("npm test", 900)
    fake = scene.start(r"C:\Temp\claude.exe", "claude.exe", at=800)
    scene.flag(scene.start(BASH, "bash -c 'node x.js'", at=901, parent=fake))
    assert judge(scene).verdict is Verdict.HIJACK


def test_the_most_cautious_finding_decides(judge: Judge) -> None:
    scene = Scene()
    agent = scene.agent()
    scene.flag(agent.action("npm test", 900).program)
    scene.flag(agent.action("npm run lint", 950, source="config").program)
    judgement = judge(scene)
    assert [f.verdict for f in judgement.findings] == [Verdict.EXPLAINED, Verdict.REVIEW]
    assert judgement.verdict is Verdict.REVIEW


@pytest.mark.parametrize("seed", range(4))
def test_random_scenes_are_never_wrongly_explained(seed: int) -> None:
    assert random_scenes.main(seed, 25) == 0


def changed(
    folder: Path,
    *,
    action: dict[str, Any] | None = None,
    process: dict[str, Any] | None = None,
    flagged: dict[str, Any] | None = None,
) -> Finding:
    """Judge an approved action after changing the common records, whatever wrote them."""
    scene = Scene()
    approved(scene)
    evidence = read_evidence(scene.save(folder), scene.protected)
    [alert] = evidence.alerts
    alert = replace(alert, processes=tuple(replace(p, **flagged or {}) for p in alert.processes))
    evidence = replace(
        evidence,
        actions=tuple(replace(item, **action or {}) for item in evidence.actions),
        processes=tuple(replace(item, **process or {}) for item in evidence.processes),
    )
    [finding] = judge_alert(alert, evidence, {"claude.exe"}).findings
    return finding


def test_nothing_changed_is_explained(tmp_path: Path) -> None:
    assert changed(tmp_path).verdict is Verdict.EXPLAINED


def test_an_action_without_any_approval_is_never_explained(tmp_path: Path) -> None:
    finding = changed(tmp_path, action={"approval": None})
    assert finding.verdict is Verdict.NOT_EXPLAINED
    assert any("who allowed it" in item for item in finding.missing)


def test_an_alert_that_does_not_name_the_computer_needs_a_person(tmp_path: Path) -> None:
    finding = changed(tmp_path, flagged={"computer": None})
    assert finding.verdict is Verdict.REVIEW
    assert any("which computer" in reason for reason in finding.reasons)


def test_either_source_can_show_that_an_action_is_sensitive(tmp_path: Path) -> None:
    assert changed(tmp_path, action={"sensitive": ("x",)}).verdict is Verdict.REVIEW
    assert changed(tmp_path, process={"sensitive": ("x",)}).verdict is Verdict.REVIEW


def test_without_telemetry_the_reason_says_so(judge: Judge) -> None:
    scene = Scene()
    approved(scene)
    scene.left_out.add(Source.TELEMETRY)
    scene.protected.discard(Source.TELEMETRY)
    [finding] = judge(scene).findings
    assert any("nothing shows what the agent did" in reason for reason in finding.reasons)


def test_a_hook_that_ran_later_is_not_named(judge: Judge) -> None:
    scene = Scene()
    agent = scene.agent()
    agent.hook("bash -c 'node a.js'", 1500)
    scene.flag(agent.shell("node b.js", 900))
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.HIJACK
    assert "SessionStart" not in " ".join(finding.reasons)


def test_telemetry_of_another_computer_covers_nothing_here(judge: Judge) -> None:
    scene = Scene()
    scene.computer = "OTHER-PC"
    scene.agent().action("npm test", 900)
    scene.computer = "DEV-PC"
    scene.flag(scene.agent(telemetry=False).shell("node x.js", 950))
    assert judge(scene).verdict is Verdict.NOT_EXPLAINED


EVIL = {"fileName": "evil.exe", "filePath": r"C:\Users\dev"}


@pytest.mark.parametrize(
    ("changes", "says"),
    [
        ({"parentProcessImageFile": EVIL}, "The alert says that evil.exe (process 1492) started"),
        (
            {"parentProcessId": 7},
            "The alert says that bash.exe (process 7) started",
        ),
        ({"parentProcessId": 7, "parentProcessImageFile": None}, "a program (process 7) started"),
        ({"processCommandLine": "node evil.js"}, "show different command lines"),
    ],
)
def test_an_alert_that_contradicts_the_log_is_never_explained(
    judge: Judge, changes: dict[str, Any], says: str
) -> None:
    scene = Scene()
    shell = scene.agent().action("npm test", 900).program
    scene.flag(scene.start(NODE, "node jest", at=901, parent=shell), **changes)
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.NOT_EXPLAINED
    assert len(finding.missing) == 1 and says in finding.missing[0]


def test_a_secret_in_the_command_line_does_not_look_like_a_contradiction(judge: Judge) -> None:
    scene = Scene()
    command = "node push.js --password hunter2-made-up"
    shell = scene.agent().action(command, 900).program
    program = scene.start(
        NODE, f'"{NODE}" push.js --password hunter2-made-up', at=901, parent=shell
    )
    scene.flag(program, processCommandLine='"node.exe" push.js --password hunter2-made-up')
    [finding] = judge(scene).findings
    assert finding.missing == ()


def test_a_command_line_the_log_cut_off_is_not_a_contradiction() -> None:
    start = datetime(2026, 1, 5, tzinfo=UTC)
    flagged = FlaggedProcess(7, start, command_line="node " + "x" * 9000)
    process = ProcessStart("{1}", 7, start, NODE, "node xxx...", "{0}", BASH, "1", "PC")
    assert list(contradictions(flagged, replace(process, command_line_cut=True))) == []
    assert len(list(contradictions(flagged, process))) == 1


def test_a_parent_the_log_does_not_know_contradicts_nothing() -> None:
    start = datetime(2026, 1, 5, tzinfo=UTC)
    flagged = FlaggedProcess(7, start, parent_pid=5, parent_image="evil.exe")
    process = ProcessStart("{1}", 7, start, NODE, "node", "{0}", "-", "1", "PC", parent_pid=5)
    assert list(contradictions(flagged, process)) == []
    [found] = contradictions(replace(flagged, parent_pid=6), process)
    assert "The Sysmon log says a program (process 5)." in found


@pytest.mark.parametrize(
    "changes",
    [
        {"parentProcessId": None, "parentProcessImageFile": None, "processCommandLine": None},
        {"parentProcessImageFile": {"fileName": "BASH.EXE", "filePath": None}},
    ],
)
def test_an_alert_that_says_less_than_the_log_does_not_contradict_it(
    judge: Judge, changes: dict[str, Any]
) -> None:
    scene = Scene()
    shell = scene.agent().action("npm test", 900).program
    scene.flag(scene.start(NODE, "node jest", at=901, parent=shell), **changes)
    assert judge(scene).verdict is Verdict.EXPLAINED


def test_a_contradiction_does_not_make_a_possible_hijack_look_better(judge: Judge) -> None:
    scene = Scene()
    scene.flag(scene.agent().shell("node x.js", 1500), parentProcessImageFile=EVIL)
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.HIJACK
    assert any("evil.exe" in item for item in finding.missing)


def test_a_known_helper_with_a_contradiction_is_not_a_known_helper(judge: Judge) -> None:
    scene = Scene()
    helper = scene.start(NODE, "node docs.js", at=901, parent=scene.agent().process)
    scene.helpers.append(("Docs", NODE, "node docs.js"))
    scene.flag(helper, parentProcessImageFile=EVIL)
    assert judge(scene).verdict is Verdict.NOT_EXPLAINED


def test_files_of_another_computer_are_named_as_the_reason(judge: Judge) -> None:
    scene = Scene()
    approved(scene)
    scene.alert_details = {
        "evidence": [
            part | ({"deviceDnsName": "laptop-7.example.com"} if "deviceDnsName" in part else {})
            for part in json.loads(scene.alert())["evidence"]
        ]
    }
    [finding] = judge(scene).findings
    assert finding.missing == ("The sysmon file has no records from laptop-7.example.com.",)


def test_the_agent_itself_needs_a_person(judge: Judge) -> None:
    scene = Scene()
    agent = scene.agent()
    agent.action("npm test", 900)
    scene.flag(agent.process)
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.REVIEW
    assert finding.reasons[0] == "The flagged program is the agent itself, started by explorer.exe."
    assert "Action toolu_" in finding.reasons[1]
    assert finding.missing == ()


@pytest.mark.parametrize("source", [Source.TELEMETRY, Source.SYSMON])
def test_the_agent_itself_without_a_needed_file_is_not_explained(
    judge: Judge, source: Source
) -> None:
    scene = Scene()
    agent = scene.agent()
    agent.action("npm test", 900)
    scene.flag(agent.process)
    scene.left_out.add(source)
    scene.protected.discard(source)
    assert judge(scene).verdict is Verdict.NOT_EXPLAINED


def test_an_agent_that_did_nothing_could_be_any_program(judge: Judge) -> None:
    scene = Scene()
    scene.flag(scene.agent().process)
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.NOT_EXPLAINED
    assert "nothing shows that it is really the agent" in finding.missing[0]


def test_a_contradiction_about_the_agent_itself_is_not_explained(judge: Judge) -> None:
    scene = Scene()
    agent = scene.agent()
    agent.action("npm test", 900)
    scene.flag(agent.process, parentProcessImageFile=EVIL)
    assert judge(scene).verdict is Verdict.NOT_EXPLAINED
