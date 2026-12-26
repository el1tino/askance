"""Reading exported files into common records."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from askance.importers.sysmon import read_process_starts
from askance.importers.telemetry import read_actions

NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
NO_GUID = "{00000000-0000-0000-0000-000000000000}"


def event(event_id: int = 1, **changes: str) -> str:
    data = {
        "UtcTime": "2026-01-05 10:00:01.287",
        "ProcessGuid": "{00000000-4b2a-6b2f-c902-000000000d00}",
        "ProcessId": "5352",
        "Image": r"C:\Windows\System32\cmd.exe",
        "CommandLine": "cmd /c &quot;echo a &amp; echo b&quot;",
        "ParentProcessGuid": "{00000000-4b2a-6b2f-c802-000000000d00}",
        "ParentImage": r"C:\Users\dev\.local\bin\claude.exe",
    } | changes
    fields = "".join(f"<Data Name='{name}'>{value}</Data>" for name, value in data.items())
    return (
        f"<Event xmlns='{NAMESPACE}'><System><EventID>{event_id}</EventID></System>"
        f"<EventData>{fields}</EventData></Event>"
    )


def save(folder: Path, text: str) -> Path:
    path = folder / "file"
    path.write_text(text, encoding="utf-8")
    return path


def test_reads_a_sysmon_process_start(tmp_path: Path) -> None:
    [process] = read_process_starts(save(tmp_path, f"<Events>{event()}</Events>"))
    assert process.guid == "{00000000-4b2a-6b2f-c902-000000000d00}"
    assert process.pid == 5352
    assert process.started == datetime(2026, 1, 5, 10, 0, 1, 287000, tzinfo=UTC)
    assert process.command_line == 'cmd /c "echo a & echo b"'
    assert process.parent_guid == "{00000000-4b2a-6b2f-c802-000000000d00}"
    assert process.parent_image == r"C:\Users\dev\.local\bin\claude.exe"


def test_undoes_the_doubled_percent_signs_sysmon_writes(tmp_path: Path) -> None:
    text = f"<Events>{event(CommandLine='echo 100%% %%PATH%% a%%%%b')}</Events>"
    [process] = read_process_starts(save(tmp_path, text))
    assert process.command_line == "echo 100% %PATH% a%%b"


def test_notes_when_sysmon_cut_a_very_long_command(tmp_path: Path) -> None:
    lines = ["x" * 30533 + "...", "%" * 30532 + "...", "x" * 30000, "echo wait..."]
    text = "".join(event(CommandLine=line) for line in lines)
    processes = read_process_starts(save(tmp_path, f"<Events>{text}</Events>"))
    assert [process.command_line_cut for process in processes] == [True, True, False, False]


def test_other_sysmon_events_are_left_out(tmp_path: Path) -> None:
    assert read_process_starts(save(tmp_path, f"<Events>{event(5)}</Events>")) == []


def test_an_unknown_parent_stays_empty(tmp_path: Path) -> None:
    text = f"<Events>{event(ParentProcessGuid=NO_GUID, ParentImage='-')}</Events>"
    [process] = read_process_starts(save(tmp_path, text))
    assert process.parent_guid is None


def test_a_sysmon_file_with_its_own_definitions_is_refused(tmp_path: Path) -> None:
    bomb = '<!DOCTYPE x [<!ENTITY a "aaaa">]><Events>&a;</Events>'
    with pytest.raises(ValueError, match="DOCTYPE"):
        read_process_starts(save(tmp_path, bomb))


def test_a_sysmon_event_without_a_needed_field_is_an_error(tmp_path: Path) -> None:
    text = f"<Events>{event().replace('ProcessGuid', 'Other')}</Events>"
    with pytest.raises(ValueError, match="ProcessGuid"):
        read_process_starts(save(tmp_path, text))


def decision(action_id: str = "a", **changes: object) -> dict[str, object]:
    return {
        "event.name": "tool_decision",
        "event.timestamp": "2026-01-05T10:00:00.500Z",
        "tool_use_id": action_id,
        "tool_name": "Bash",
        "decision": "accept",
        "source": "user_temporary",
        "tool_parameters": json.dumps({"bash_command": "npm", "full_command": "npm test"}),
    } | changes


def result(action_id: str = "a") -> dict[str, object]:
    return {
        "event.name": "tool_result",
        "event.timestamp": "2026-01-05T10:00:09.000Z",
        "tool_use_id": action_id,
        "tool_name": "Bash",
    }


def save_lines(folder: Path, *events: dict[str, object]) -> Path:
    return save(folder, "\n".join(json.dumps(item) for item in events) + "\n")


def test_joins_decision_and_result_into_one_action(tmp_path: Path) -> None:
    [action] = read_actions(save_lines(tmp_path, decision(), result()))
    assert action.action_id == "a"
    assert action.tool == "Bash"
    assert action.command == "npm test"
    assert action.opened == datetime(2026, 1, 5, 10, 0, 0, 500000, tzinfo=UTC)
    assert action.closed == datetime(2026, 1, 5, 10, 0, 9, tzinfo=UTC)
    assert action.decided_by == "user_temporary"


def test_an_action_without_a_result_stays_open(tmp_path: Path) -> None:
    [action] = read_actions(save_lines(tmp_path, decision()))
    assert action.closed is None


def test_a_rejected_action_never_ran(tmp_path: Path) -> None:
    rejected = decision(decision="reject", source="user_reject")
    assert read_actions(save_lines(tmp_path, rejected)) == []


def test_an_action_without_command_details_has_no_command(tmp_path: Path) -> None:
    line = decision()
    del line["tool_parameters"]
    [action] = read_actions(save_lines(tmp_path, line))
    assert action.command is None


def test_only_shell_tools_can_start_a_command(tmp_path: Path) -> None:
    lines = [decision("a", tool_name="Read"), decision("b", tool_name="PowerShell")]
    assert [a.action_id for a in read_actions(save_lines(tmp_path, *lines))] == ["b"]


def test_a_result_without_a_decision_is_an_error_not_a_silent_gap(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="no decision"):
        read_actions(save_lines(tmp_path, result()))
