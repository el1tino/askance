import json
import shutil
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path

import pytest
from scene import NODE, Scene, filtered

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


def test_a_file_name_that_cannot_exist_is_explained(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(["verdict", "--alert", "a" * 300 + ".json"])
    assert stopped.value.code == 2
    assert "cannot be opened" in capsys.readouterr().err


def test_a_filtered_log_does_not_flood_the_terminal(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    scene = filtered()
    files = scene.save(tmp_path)
    main(
        [
            "verdict",
            *(part for source, path in files.items() for part in (f"--{source.value}", str(path))),
        ]
    )
    out = capsys.readouterr().out
    assert out.count("Sysmon record is missing") <= 10
    assert "There are 55 more gaps like these in the sysmon file." in out
    assert "save the whole log" in out


def test_a_file_name_cannot_control_the_terminal(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    if sys.platform == "win32":
        pytest.skip("Windows does not allow such a name")
    hooks = tmp_path / "hooks\x1b[2J\u202e.jsonl"
    hooks.write_text("{oops", "utf-8")
    main(["inspect", *FILES, "--hooks", str(hooks), str(hooks)])
    out = capsys.readouterr().out
    assert r"GAP: line 1 of hooks\x1b[2J\u202e.jsonl cannot be read" in out
    assert "\x1b" not in out and "\u202e" not in out


@pytest.mark.parametrize("command", ["inspect", "verdict"])
def test_a_wrong_name_of_the_agent_is_noticed(
    capsys: pytest.CaptureFixture[str], command: str
) -> None:
    text = "The Sysmon log shows no program named claud.exe. Is that the name of the agent?"
    main([command, *FILES[:-1], "claud"])
    assert text in capsys.readouterr().out
    main([command, *FILES])
    assert "no program named" not in capsys.readouterr().out
    main([command, *FILES[:4], "--agent", "claud"])
    assert "no program named" not in capsys.readouterr().out


def test_stopping_while_files_are_read_is_no_crash(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def stopped(*_: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("askance.cli.read_evidence", stopped)
    with pytest.raises((SystemExit, KeyboardInterrupt)) as end:
        main(["verdict", *FILES])
    assert isinstance(end.value, SystemExit)
    assert end.value.code == 130
    assert capsys.readouterr().err == "Stopped.\n"


@pytest.mark.parametrize("command", ["inspect", "verdict"])
def test_many_fitting_actions_do_not_flood_the_terminal(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, command: str
) -> None:
    scene = Scene()
    agent = scene.agent()
    scene.flag(agent.action("npm test", 900, lasts=60).program)
    for _ in range(300):
        agent.action("npm test", 900, lasts=60, starts_shell=False)
    files = scene.save(tmp_path)
    given = [part for source, path in files.items() for part in (f"--{source.value}", str(path))]
    main([command, *given])
    out = capsys.readouterr().out
    assert len(out.splitlines()) < 50
    assert "296 more recorded actions could have started it" in out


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


def refused(capsys: pytest.CaptureFixture[str], *arguments: str) -> str:
    with pytest.raises(SystemExit) as stopped:
        main([*arguments])
    assert stopped.value.code == 2
    return capsys.readouterr().err


@pytest.mark.parametrize(
    "name", ["standin-agent", "STANDIN-AGENT.EXE", r"C:\Users\dev\standin-agent.exe"]
)
def test_the_agent_can_be_written_in_every_usual_way(
    capsys: pytest.CaptureFixture[str], name: str
) -> None:
    main(["verdict", *FILES[:-1], name, "--protected", "alert", "telemetry", "sysmon"])
    assert "Verdict: Explained" in capsys.readouterr().out


@pytest.mark.parametrize("name", ["", " ", "C:\\"])
def test_an_agent_without_a_name_is_refused(capsys: pytest.CaptureFixture[str], name: str) -> None:
    assert "must be the name of a program" in refused(capsys, "verdict", *FILES[:-1], name)


def test_protected_can_be_given_more_than_once(capsys: pytest.CaptureFixture[str]) -> None:
    marks = ["--protected", "alert", "--protected", "telemetry", "sysmon"]
    main(["verdict", *FILES, *marks])
    out = capsys.readouterr().out
    assert "changeable" not in out
    assert "Verdict: Explained" in out


@pytest.mark.parametrize("again", [[], ["--telemetry"]])
def test_several_files_of_one_kind_are_all_used(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, again: list[str]
) -> None:
    lines = (CAPTURE / "telemetry.jsonl").read_text("utf-8").splitlines(keepends=True)
    parts = [tmp_path / "t1.jsonl", tmp_path / "t2.jsonl"]
    parts[0].write_text("".join(lines[:20]), "utf-8")
    parts[1].write_text("".join(lines[20:]), "utf-8")
    marks = ["--protected", "alert", "telemetry", "sysmon"]
    main(["verdict", *FILES, *marks])
    whole = capsys.readouterr().out
    others = [text for text in FILES if "telemetry" not in text]
    main(["verdict", *others, "--telemetry", str(parts[0]), *again, str(parts[1]), *marks])
    several = capsys.readouterr().out
    assert "protected, 2 files, " in several
    assert several.replace("2 files, ", "") == whole


def test_a_second_list_of_helpers_is_refused(capsys: pytest.CaptureFixture[str]) -> None:
    error = refused(capsys, "verdict", *FILES, "--helpers", "a.toml", "--helpers", "b.toml")
    assert "--helpers: can be given only once" in error


def test_reading_large_files_is_announced(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    main(["verdict", *FILES])
    assert capsys.readouterr().err == ""
    monkeypatch.setattr("askance.cli._LARGE", 1000)
    main(["verdict", *FILES])
    assert capsys.readouterr().err == "Reading 0.3 MB of files. This can take a while.\n"


@pytest.mark.parametrize("port", ["abc", "-1", "65536"])
def test_a_wrong_port_is_refused_in_plain_words(
    capsys: pytest.CaptureFixture[str], port: str
) -> None:
    error = refused(capsys, "demo", f"--port={port}")
    assert "must be a number from 0 to 65535" in error
    assert "_port" not in error


def test_a_reader_that_stops_early_causes_no_error() -> None:
    command = [sys.executable, "-c", "from askance.cli import main; main()", "verdict", *FILES]
    with subprocess.Popen(  # noqa: S603 (our own command)
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ) as running:
        assert running.stdout and running.stderr
        running.stdout.close()
        assert running.stderr.read() == b""


def test_verdict_shows_what_defender_says_if_it_differs(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    scene = Scene()
    program = scene.agent().action("npm test", 900).program
    scene.flag(program, processCommandLine="bash -c evil")
    main(verdict(scene, tmp_path))
    assert "  - Defender shows this command line: bash -c evil" in capsys.readouterr().out


def test_a_list_of_alerts_that_goes_on_is_shown(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    page = json.loads((CAPTURE / "alerts.json").read_text("utf-8")) | {"@odata.nextLink": "x"}
    (tmp_path / "a.json").write_text(json.dumps(page), "utf-8")
    main(["inspect", "--alert", str(tmp_path / "a.json")])
    assert "GAP: this is only a part of a longer list of alerts" in capsys.readouterr().out
