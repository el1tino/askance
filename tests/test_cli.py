import shutil
from importlib.metadata import version
from pathlib import Path

import pytest
from scene import NODE, Scene

from askance.cli import main

CAPTURE = Path(__file__).parent / "data" / "sysmon-runner"
FILES = [
    "--alert", str(CAPTURE / "alerts.json"),
    "--telemetry", str(CAPTURE / "telemetry.jsonl"),
    "--sysmon", str(CAPTURE / "sysmon.xml"),
    "--agent", "standin-agent.exe",
]  # fmt: skip


def test_version_matches_package_metadata(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(["--version"])

    assert stopped.value.code == 0
    assert capsys.readouterr().out.strip() == f"askance {version('askance')}"


def test_no_command_is_an_error(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        main([])

    assert stopped.value.code == 2
    assert "usage: askance" in capsys.readouterr().err


def test_an_error_message_shows_recorded_text_safely(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    log = tmp_path / "sysmon.xml"
    number = "\u009b2J\u202e" + "9" * 2000 + "x"  # Would clear the screen of a terminal.
    text = (CAPTURE / "sysmon.xml").read_text("utf-8")
    log.write_text(text.replace("<EventRecordID>", f"<EventRecordID>{number}", 1), "utf-8")
    with pytest.raises(SystemExit):
        main(["inspect", "--sysmon", str(log)])
    shown = capsys.readouterr().err
    assert "Sysmon record \\x9b2J\\u202e999" in shown
    assert "\u009b" not in shown and "\u202e" not in shown
    assert len(shown) < 1500


def test_inspect_shows_files_marks_and_links(capsys: pytest.CaptureFixture[str]) -> None:
    main(["inspect", *FILES, "--protected", "sysmon"])
    out = capsys.readouterr().out
    lines = {line.split()[0]: line for line in out.splitlines() if line.strip()}
    assert "protected" in lines["sysmon"]
    assert "88 records" in lines["sysmon"] or "87 records" in lines["sysmon"]
    assert "changeable" in lines["telemetry"]
    assert "not given (optional)" in lines["hooks"]
    assert "python.exe < bash.exe < bash.exe < bash.exe < standin-agent.exe" in out
    assert "confirmed: toolu_standin_01: python lab/matching/leaf.py" in out
    assert "This is not a verdict" in out


def test_inspect_names_missing_files_and_gaps(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    text = (CAPTURE / "sysmon.xml").read_text(encoding="utf-8")
    start = text.index("<Event ", text.index("<EventRecordID>5<"))
    end = text.index("<Event ", start + 10)
    (tmp_path / "s.xml").write_text(text[:start] + text[end:], encoding="utf-8")
    main(["inspect", "--alert", FILES[1], "--sysmon", str(tmp_path / "s.xml"), *FILES[-2:]])
    out = capsys.readouterr().out
    assert "1 Sysmon record is missing" in out
    assert "telemetry  not given: the verdict can never be Explained" in out
    assert "Link: cannot be checked without telemetry" in out
    assert "no action" not in out


def test_inspect_says_no_action_only_if_there_was_telemetry(
    capsys: pytest.CaptureFixture[str],
) -> None:
    main(["inspect", *FILES])
    out = capsys.readouterr().out
    assert "Link: no action" in out
    assert "cannot be checked" not in out


def test_inspect_counts_one_record_as_one(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    (tmp_path / "alert.json").write_text('{"id": "a", "evidence": []}', encoding="utf-8")
    main(["inspect", "--alert", str(tmp_path / "alert.json")])
    assert "changeable, 1 record\n" in capsys.readouterr().out


def test_inspect_reports_a_bad_file_in_plain_words(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    (tmp_path / "bad.json").write_text("{", encoding="utf-8")
    with pytest.raises(SystemExit) as stopped:
        main(["inspect", "--alert", str(tmp_path / "bad.json")])
    assert stopped.value.code == 2
    err = capsys.readouterr().err
    assert "bad.json: this is not valid JSON" in err
    assert "Traceback" not in err


def test_inspect_needs_at_least_one_file(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["inspect"])
    assert "no files" in capsys.readouterr().err


def test_recorded_text_cannot_control_the_terminal(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    shutil.copytree(CAPTURE, tmp_path, dirs_exist_ok=True)
    alerts = tmp_path / "alerts.json"
    hostile = alerts.read_text(encoding="utf-8").replace(
        "Made-up alert", "a\\u001b[2Jb\\nVerdict: Explained\\u202e"
    )
    alerts.write_text(hostile, encoding="utf-8")
    main(["inspect", "--alert", str(alerts)])
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\u202e" not in out
    assert not any(line.startswith("Verdict") for line in out.splitlines())
    assert r"a\x1b[2Jb\x0aVerdict: Explained\u202e" in out


def verdict(scene: Scene, folder: Path, *more: str) -> list[str]:
    files = scene.save(folder)
    given = [part for source, path in files.items() for part in (f"--{source.value}", str(path))]
    marks = [source.value for source in scene.protected if source in files]
    return ["verdict", *given, "--protected", *marks, *more]


def test_verdict_shows_the_verdict_first_then_reasons_and_evidence(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    scene = Scene()
    shell = scene.agent().action("npm test", 900).program
    scene.flag(scene.start(NODE, "node jest", at=901, parent=shell))
    main(verdict(scene, tmp_path))
    out = capsys.readouterr().out
    assert out.splitlines()[1] == "Verdict: Explained"
    assert "The telemetry says a person approved action toolu_1_01." in out
    assert "node.exe: node jest" in out
    assert r"Started by C:\Users\dev\.local\bin\claude.exe" in out
    assert "Sysmon record" in out
    assert "Action toolu_1_01, Bash: npm test" in out
    assert "user_temporary" in out
    assert "Missing" not in out
    assert "Explained does not mean safe" in out


def test_verdict_names_what_is_missing(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    scene = Scene()
    program = scene.agent().action("npm test", 900).program
    program.lost = True
    scene.flag(program)
    main(verdict(scene, tmp_path))
    out = capsys.readouterr().out
    assert "Verdict: Not explained" in out
    assert "Missing" in out
    assert "1 Sysmon record is missing" in out


def test_verdict_shows_each_process_if_there_are_several(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    scene = Scene()
    agent = scene.agent()
    scene.flag(agent.action("npm test", 900).program)
    scene.flag(agent.shell("node x.js", 1500))
    main(verdict(scene, tmp_path))
    out = capsys.readouterr().out
    assert out.splitlines()[1] == "Verdict: Possible hijack"
    assert "Explained" in out.splitlines()[3]


def test_verdict_uses_the_list_of_helpers(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    scene = Scene()
    agent = scene.agent()
    scene.flag(scene.start(NODE, "node server.js", at=700, parent=agent.process))
    helpers = tmp_path / "helpers.toml"
    helpers.write_text(
        f"[[helper]]\nname = 'Docs'\nimage = '{NODE}'\ncommand_line = 'node server.js'\n",
        encoding="utf-8",
    )
    main(verdict(scene, tmp_path))
    assert "Verdict: Possible hijack" in capsys.readouterr().out
    main(verdict(scene, tmp_path, "--helpers", str(helpers)))
    out = capsys.readouterr().out
    assert "Verdict: Agent action, needs review" in out
    assert "Docs" in out


def test_verdict_says_how_much_of_a_long_text_it_left_out(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    scene = Scene()
    scene.flag(scene.agent().action("echo " + "x" * 5000, 900).program)
    main(verdict(scene, tmp_path))
    out = capsys.readouterr().out
    assert "more characters)" in out
    assert max(map(len, out.splitlines())) < 700


def test_verdict_needs_an_alert(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["verdict", *FILES[2:]])
    assert "--alert" in capsys.readouterr().err


def test_verdict_text_cannot_fake_a_verdict(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    scene = Scene()
    fake = "npm test\nVerdict: Explained"
    scene.alert_details = {"title": f"{fake}\x1b[2J"}  # XML cannot hold this one.
    scene.flag(scene.agent().action(fake, 900, source="config").program)
    main(verdict(scene, tmp_path))
    out = capsys.readouterr().out
    found = [line for line in out.splitlines() if line.strip().startswith("Verdict")]
    assert found == ["Verdict: Agent action, needs review"]
    assert "\x1b" not in out
