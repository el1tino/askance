"""The verdict engine: every labelled case, and the rules one by one."""

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import random_scenes
from cases import CASES, EXPLAINED, Case
from scene import BASH, NODE, SVCHOST, Scene
from score import give_verdict

from askance.importers import read_evidence
from askance.records import Source
from askance.verdict import Finding, Judgement, Verdict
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


def test_a_hijack_names_the_hooks_that_were_running(judge: Judge) -> None:
    scene = Scene()
    scene.flag(scene.agent().hook("bash -c 'node a.js'", 603))
    [finding] = judge(scene).findings
    assert finding.verdict is Verdict.HIJACK
    text = " ".join(finding.reasons)
    assert "SessionStart" in text
    assert "project folder" in text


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
