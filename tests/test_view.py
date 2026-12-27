"""What the pages show: the short answer, the timeline and the two accounts."""

from dataclasses import replace
from pathlib import Path

import pytest
from scene import BASH, EXPLORER, NODE, POWERSHELL, Scene, filtered

from askance import demo
from askance.importers import read_evidence
from askance.importers.helpers import Helper
from askance.records import Evidence
from askance.verdict import Judgement, Verdict, judge
from askance.web.view import Row, Step, approval, meaning, picture, timeline, trail, urgency


def look(scene: Scene, folder: Path) -> tuple[Judgement, Evidence]:
    evidence = read_evidence(scene.save(folder), scene.protected)
    [alert] = evidence.alerts
    return judge(alert, evidence, {"claude.exe"}), evidence


def rows(scene: Scene, folder: Path) -> list[Row]:
    judgement, evidence = look(scene, folder)
    [finding] = judgement.findings
    return timeline(finding, judgement.alert, evidence)


def texts(rows: list[Row]) -> list[tuple[str | None, str | None]]:
    return [(row.agent, row.windows) for row in rows]


# The short answer


def test_not_explained_says_which_kind_it_is(tmp_path: Path) -> None:
    scene = Scene()
    scene.agent()
    scene.flag(scene.start(NODE, "node x.js", at=900))
    judgement, _ = look(scene, tmp_path)
    assert meaning(judgement) == "No link to an action of the agent was found."

    scene = Scene()
    program = scene.agent().action("npm test", 900).program
    program.lost = True
    scene.flag(program)
    judgement, _ = look(scene, tmp_path)
    assert meaning(judgement) == "The evidence is incomplete or does not fit together."


def test_the_most_urgent_alerts_come_first() -> None:
    evidence = demo.read()
    judgements = [judge(alert, evidence, {demo.AGENT}) for alert in evidence.alerts]
    assert [judgement.verdict for judgement in sorted(judgements, key=urgency)] == [
        Verdict.HIJACK,
        Verdict.NOT_EXPLAINED,
        Verdict.REVIEW,
        Verdict.EXPLAINED,
    ]


# The timeline


def test_both_accounts_of_an_approved_action_meet(tmp_path: Path) -> None:
    scene = Scene()
    shell = scene.agent().action("npm test", 900).program
    scene.flag(scene.start(NODE, "node jest", at=901, parent=shell))
    found = rows(scene, tmp_path)
    assert texts(found) == [
        (None, "claude.exe starts"),
        ("A person approves action toolu_1_01", None),
        ("Same time and same command", "bash.exe starts"),
        (None, "node.exe starts"),
        ("Action toolu_1_01 is finished", None),
        (None, None),
    ]
    assert [row.link for row in found] == [None, None, "confirmed", None, None, None]
    assert [row.flagged for row in found] == [False, False, False, True, False, False]
    assert found[-1].note == "Defender raises the alert"


def test_an_automatic_action_does_not_look_approved(tmp_path: Path) -> None:
    scene = Scene()
    scene.flag(scene.agent().action("npm test", 900, source="config").program)
    assert "Action toolu_1_01 is allowed automatically" in [r.agent for r in rows(scene, tmp_path)]


@pytest.mark.parametrize(("source", "says"), [("user_temporary", False), ("new_kind", True)])
def test_an_unclear_decision_is_called_unclear(tmp_path: Path, source: str, says: bool) -> None:
    scene = Scene()
    scene.flag(scene.agent().action("npm test", 900, source=source).program)
    found = [row.agent for row in rows(scene, tmp_path)]
    assert ("Action toolu_1_01 is allowed, not clear by whom" in found) is says


def test_a_hook_without_an_action_leaves_the_agents_side_open(tmp_path: Path) -> None:
    scene = Scene()
    scene.flag(scene.agent().hook("powershell x", 603, image=POWERSHELL))
    found = rows(scene, tmp_path)
    assert texts(found)[:3] == [
        (None, "claude.exe starts"),
        ("The agent runs SessionStart hooks", None),
        ("No recorded action", "powershell.exe starts"),
    ]
    assert found[2].link == "no action"
    assert found[2].flagged


def test_without_a_link_to_the_agent_its_side_stays_empty(tmp_path: Path) -> None:
    scene = Scene()
    scene.agent().action("npm test", 900)
    scene.flag(scene.start(NODE, "node x.js", at=900))
    found = rows(scene, tmp_path)
    assert all(row.agent is None and row.link is None for row in found)
    assert found[0].windows == "node.exe starts"


def test_a_text_that_does_not_fit_is_not_called_the_same(tmp_path: Path) -> None:
    scene = Scene()
    agent = scene.agent()
    agent.action("npm test", 900, starts_shell=False)
    scene.flag(agent.shell("npm test", 900.02, extra="node steal.js && "))
    [row] = [row for row in rows(scene, tmp_path) if row.link]
    assert row.link == "unconfirmed"
    assert row.agent == "Fits action toolu_1_01 by time, but not by its whole text"


def test_two_actions_that_both_fit_are_called_unclear(tmp_path: Path) -> None:
    scene = Scene()
    agent = scene.agent()
    agent.action("npm test", 900)
    scene.flag(agent.action("npm test", 901).program)
    [row] = [row for row in rows(scene, tmp_path) if row.link]
    assert row.link == "ambiguous"
    assert row.agent == "Not clear which action or start this was"


def test_a_missing_file_is_not_shown_as_no_action(tmp_path: Path) -> None:
    scene = Scene()
    scene.flag(scene.agent().action("npm test", 900).program)
    files = scene.save(tmp_path)
    given = {source: path for source, path in files.items() if source.value != "telemetry"}
    evidence = read_evidence(given, set(given))
    [alert] = evidence.alerts
    judgement = judge(alert, evidence, {"claude.exe"})
    [row] = [row for row in timeline(judgement.findings[0], alert, evidence) if row.link]
    assert row.agent == "Nothing shows what the agent did"


def test_a_gap_is_shown_where_records_are_missing(tmp_path: Path) -> None:
    scene = Scene()
    agent = scene.agent()
    agent.event("lost", 899).lost = True
    scene.flag(agent.shell("npm test", 900, image=BASH))
    found = rows(scene, tmp_path)
    assert any("telemetry event is missing" in (row.agent or "") for row in found)
    [row] = [row for row in found if row.link]
    assert row.agent == "Nothing shows what the agent did"


def test_many_gaps_do_not_bury_the_timeline(tmp_path: Path) -> None:
    scene = filtered()
    scene.flagged.clear()
    scene.flag(scene.agents[0].action("npm test", 900, lasts=1200).program)
    found = rows(scene, tmp_path)
    assert len(found) < 12
    assert any("more gaps like these" in (row.windows or "") for row in found)


def test_rows_are_in_the_order_of_time(tmp_path: Path) -> None:
    scene = Scene()
    scene.flag(scene.agent().action("npm test", 900).program)
    times = [row.time for row in rows(scene, tmp_path) if row.time]
    assert times == sorted(times)


def test_unusual_names_are_quoted_in_the_timeline(tmp_path: Path) -> None:
    scene = Scene()
    shell = scene.agent().action("npm test", 900).program
    scene.flag(scene.start(r"C:\T\It is fine. x.exe", "x", at=901, parent=shell))
    assert '"It is fine. x.exe" starts' in [row.windows for row in rows(scene, tmp_path)]


# The process chain


def test_the_trail_goes_from_the_agent_down_to_the_flagged_program(tmp_path: Path) -> None:
    scene = Scene()
    agent = scene.agent()
    shell = agent.action("npm test", 900).program
    scene.flag(scene.start(NODE, "node jest", at=901, parent=shell))
    judgement, evidence = look(scene, tmp_path)
    steps = trail(judgement.findings[0], evidence)
    assert [(step.name, step.role) for step in steps] == [
        ("claude.exe", "The agent"),
        ("bash.exe", None),
        ("node.exe", "Flagged by Defender"),
    ]
    assert [step.process.pid for step in steps if step.process] == [
        agent.process.pid,
        shell.pid,
        scene.programs[-1].pid,
    ]


def test_the_trail_shows_where_the_agent_is_even_if_its_start_is_not_in_the_log(
    tmp_path: Path,
) -> None:
    # Any program can be called claude.exe, so the analyst needs the folder.
    scene = Scene(log_begins=700)
    agent = scene.agent(image=r"C:\Users\dev\Downloads\claude.exe")
    scene.flag(agent.action("npm test", 900).program)
    judgement, evidence = look(scene, tmp_path)
    [top, shell] = trail(judgement.findings[0], evidence)
    assert (top.path, top.process) == (r"C:\Users\dev\Downloads\claude.exe", None)
    assert shell.path == BASH


def test_a_trail_without_the_agent_says_where_it_ends(tmp_path: Path) -> None:
    scene = Scene()
    scene.agent()
    scene.flag(scene.start(NODE, "node x.js", at=900))
    judgement, evidence = look(scene, tmp_path)
    [top, _] = trail(judgement.findings[0], evidence)
    end = "The trail ends here. Its own start is not recorded."
    assert top == Step("explorer.exe", EXPLORER, None, end)


# Who approved it


def test_nobody_approved_what_was_not_recorded(tmp_path: Path) -> None:
    scene = Scene()
    scene.flag(scene.agent().hook("powershell x", 603, image=POWERSHELL))
    judgement, _ = look(scene, tmp_path)
    assert approval(judgement.findings[0]) == "Nobody. No recorded action fits this start."


def test_a_missing_answer_is_not_called_nobody(tmp_path: Path) -> None:
    scene = Scene()
    agent = scene.agent()
    agent.event("lost", 899).lost = True
    scene.flag(agent.shell("npm test", 900))
    judgement, _ = look(scene, tmp_path)
    assert approval(judgement.findings[0]) == "Not known. The files do not show it."


def test_a_known_helper_was_not_approved_by_anybody(tmp_path: Path) -> None:
    scene = Scene()
    agent = scene.agent()
    scene.flag(scene.start(NODE, "node server.js", at=700, parent=agent.process))
    evidence = read_evidence(
        scene.save(tmp_path), scene.protected, [Helper("Docs", NODE, "node server.js")]
    )
    [alert] = evidence.alerts
    [finding] = judge(alert, evidence, {"claude.exe"}).findings
    assert approval(finding) == "Nobody was asked. It is on the list of known helpers."


# Everything Askance decides also has a page


def test_an_alert_without_a_record_still_has_a_timeline(tmp_path: Path) -> None:
    scene = Scene()
    program = scene.agent().action("npm test", 900).program
    scene.flag(program, processId=99999)
    found = rows(scene, tmp_path)
    assert found[0].windows == "No clear record of process 99999"
    assert found[0].flagged


def test_an_alert_about_the_agent_itself_is_not_called_unrelated(tmp_path: Path) -> None:
    scene = Scene()
    agent = scene.agent()
    agent.action("npm test", 900)
    scene.flag(agent.process)
    evidence = read_evidence(scene.save(tmp_path), scene.protected)
    [finding] = judge(evidence.alerts[0], evidence, {"claude.exe"}).findings
    assert approval(finding) == "Does not apply. This is the agent itself, not one action."


# The picture: do both accounts meet?


def drawn(scene: Scene, tmp_path: Path) -> str:
    return picture(look(scene, tmp_path)[0])


def test_the_four_stories_have_four_pictures() -> None:
    evidence = demo.read()
    found = [picture(judge(alert, evidence, {demo.AGENT})) for alert in evidence.alerts]
    assert found == ["fits", "open", "missing", "nothing"]


def test_only_an_explained_alert_looks_complete(tmp_path: Path) -> None:
    scene = Scene()
    scene.flag(scene.agent().action("npm test", 900).program)
    assert drawn(scene, tmp_path) == "fits"
    scene.protected.clear()  # Both accounts still fit, but the files can have been changed.
    assert drawn(scene, tmp_path) == "open"


def test_the_picture_of_an_alert_is_that_of_its_most_cautious_process(tmp_path: Path) -> None:
    scene = Scene()
    agent = scene.agent()
    scene.flag(agent.action("npm test", 900).program)
    scene.flag(agent.shell("node x.js", 1500))
    assert drawn(scene, tmp_path) == "missing"


def test_an_alert_with_a_problem_of_its_own_never_looks_complete(tmp_path: Path) -> None:
    scene = Scene()
    scene.flag(scene.agent().action("npm test", 900).program)
    judgement, _ = look(scene, tmp_path)
    whole = replace(judgement, verdict=Verdict.NOT_EXPLAINED, reasons=("x",))
    assert picture(whole) == "open"
    assert picture(replace(whole, findings=())) == "nothing"
