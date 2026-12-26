import shutil
from importlib.metadata import version
from pathlib import Path

import pytest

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
