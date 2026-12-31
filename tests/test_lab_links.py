"""The lab script that shows which recorded action fits each program the agent started."""

import os
import subprocess
import sys
from pathlib import Path

import links
from scene import NODE, Scene

from askance.importers import read_evidence
from askance.records import Source


def lines(scene: Scene, folder: Path) -> list[str]:
    return list(links.report(read_evidence(scene.save(folder))))


def run(telemetry: Path, sysmon: Path) -> subprocess.CompletedProcess[str]:
    """Start the script like a user whose console knows Western European letters only."""
    return subprocess.run(  # noqa: S603 (our own command)
        [sys.executable, links.__file__, telemetry, sysmon],
        env={**os.environ, "PYTHONIOENCODING": "cp1252"},
        capture_output=True,
        encoding="cp1252",
        check=False,
    )


def test_every_program_of_the_agent_is_shown_with_its_action(tmp_path: Path) -> None:
    scene = Scene()
    agent = scene.agent()
    test = agent.action("npm test", 900)
    scene.start(NODE, "node test.js", at=901, parent=test.program)  # Not started by the agent.
    agent.shell("node planted.js", 950)
    shown = lines(scene, tmp_path)
    assert [line.split()[3:5] for line in shown if " UTC " in line] == [
        ["bash.exe", "confirmed"],
        ["bash.exe", "no"],
    ]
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


def test_a_letter_that_the_console_lacks_does_not_stop_the_list(tmp_path: Path) -> None:
    scene = Scene()
    scene.agent().action("echo \u0416", 900)
    files = scene.save(tmp_path)
    done = run(files[Source.TELEMETRY], files[Source.SYSMON])
    assert (done.returncode, done.stderr) == (0, "")
    assert "echo \\u0416" in done.stdout


def test_an_unreadable_file_is_named_without_hidden_characters(tmp_path: Path) -> None:
    scene = Scene()
    scene.agent().action("npm test", 900)
    files = scene.save(tmp_path)
    log = files[Source.SYSMON]
    text = log.read_text("utf-8").replace("<EventRecordID>", "<EventRecordID>\x7f", 1)
    log.write_text(text, "utf-8")
    done = run(files[Source.TELEMETRY], log)
    assert done.returncode == 1
    assert "\\x7f" in done.stderr
    assert "\x7f" not in done.stderr
