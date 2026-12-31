"""The lab script that shows which recorded action fits each program the agent started."""

from pathlib import Path

from links import report
from scene import NODE, Scene

from askance.importers import read_evidence


def lines(scene: Scene, folder: Path) -> list[str]:
    return list(report(read_evidence(scene.save(folder)), {"claude.exe"}))


def test_every_program_of_the_agent_is_shown_with_its_action(tmp_path: Path) -> None:
    scene = Scene()
    agent = scene.agent()
    test = agent.action("npm test", 900)
    scene.start(NODE, "node test.js", at=901, parent=test.program)  # Not started by the agent.
    agent.shell("node planted.js", 950)
    shown = lines(scene, tmp_path)
    assert [line.split()[2:5] for line in shown if "bash.exe" in line and "UTC" in line] == [
        ["UTC", "bash.exe", "confirmed"],
        ["UTC", "bash.exe", "no"],
    ]
    assert not any("node.exe" in line for line in shown)
    assert shown[-1] == "Recorded actions with a program that clearly fits: 1 of 1"


def test_an_action_without_a_program_is_named(tmp_path: Path) -> None:
    scene = Scene()
    agent = scene.agent()
    agent.action("npm test", 900)
    agent.action("cat notes.txt", 910, starts_shell=False)
    shown = lines(scene, tmp_path)
    assert sum("no program fits clearly" in line for line in shown) == 1
    assert any("cat notes.txt" in line for line in shown)
    assert shown[-1] == "Recorded actions with a program that clearly fits: 1 of 2"


def test_hidden_characters_in_a_command_are_written_as_codes(tmp_path: Path) -> None:
    scene = Scene()
    scene.agent().action("echo \u202eabc", 900)
    shown = "".join(lines(scene, tmp_path))
    assert "\u202e" not in shown
    assert "\\u202e" in shown
