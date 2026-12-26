"""Reading exported files into common records."""

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from askance.importers import ImportProblem, read_evidence
from askance.importers.alert import read_alerts
from askance.importers.hooks import read_hooks
from askance.importers.sysmon import read_sysmon
from askance.importers.telemetry import read_telemetry
from askance.records import Evidence, Gap, Source

NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
NO_GUID = "{00000000-0000-0000-0000-000000000000}"
T0 = datetime(2026, 1, 5, 10, 0, 0, tzinfo=UTC)


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def stamp(seconds: float) -> str:
    return at(seconds).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@pytest.fixture
def save(tmp_path: Path) -> Callable[..., Path]:
    def write(text: str, name: str = "file", encoding: str = "utf-8") -> Path:
        path = tmp_path / name
        path.write_text(text, encoding=encoding)
        return path

    return write


Save = Callable[..., Path]


# Sysmon


def sysmon_event(record: int = 1, seconds: float = 0, event_id: int = 1, **changes: str) -> str:
    data = {
        "UtcTime": at(seconds).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "ProcessGuid": f"{{00000000-4b2a-6b2f-c902-{record:012}}}",
        "ProcessId": "5352",
        "Image": r"C:\Windows\System32\cmd.exe",
        "CommandLine": "cmd /c &quot;echo a &amp; echo b&quot;",
        "ParentProcessGuid": "{00000000-4b2a-6b2f-c802-000000000d00}",
        "ParentImage": r"C:\Users\dev\.local\bin\claude.exe",
    } | changes
    fields = "".join(f"<Data Name='{name}'>{value}</Data>" for name, value in data.items())
    return (
        f"<Event xmlns='{NAMESPACE}'><System><Provider Name='Microsoft-Windows-Sysmon'/>"
        f"<EventID>{event_id}</EventID>"
        f"<TimeCreated SystemTime='{stamp(seconds)}'/><EventRecordID>{record}</EventRecordID>"
        f"<Computer>DEV-PC</Computer></System><EventData>{fields}</EventData></Event>"
    )


def sysmon_file(*events: str) -> str:
    return f"<Events>{''.join(events)}</Events>"


def test_reads_a_sysmon_process_start(save: Save) -> None:
    reading = read_sysmon(save(sysmon_file(sysmon_event(7, 1.287))))
    [process] = reading.records
    assert process.record_id == "7"
    assert process.computer == "DEV-PC"
    assert process.pid == 5352
    assert process.started == at(1.287)
    assert process.command_line == 'cmd /c "echo a & echo b"'
    assert process.parent_guid == "{00000000-4b2a-6b2f-c802-000000000d00}"
    assert process.parent_image == r"C:\Users\dev\.local\bin\claude.exe"


def test_other_sysmon_events_count_for_the_time_covered_only(save: Save) -> None:
    reading = read_sysmon(save(sysmon_file(sysmon_event(1, 0), sysmon_event(2, 9, event_id=5))))
    assert len(reading.records) == 1
    assert (reading.first, reading.last) == (at(0), at(9))
    assert reading.gaps == ()


def test_missing_sysmon_records_are_a_gap(save: Save) -> None:
    # Newest first, as Event Viewer may save them.
    text = sysmon_file(sysmon_event(9, 30), sysmon_event(5, 10), sysmon_event(4, 5))
    assert read_sysmon(save(text)).gaps == (Gap(at(10), at(30), "3 Sysmon records are missing"),)


def test_record_numbers_are_counted_for_each_computer(save: Save) -> None:
    other = sysmon_event(900, 1).replace("DEV-PC", "OTHER-PC")
    assert read_sysmon(save(sysmon_file(sysmon_event(1, 0), other, sysmon_event(2, 2)))).gaps == ()


def test_a_stopped_sysmon_is_a_gap_until_it_starts_again(save: Save) -> None:
    text = sysmon_file(
        sysmon_event(1, 0),
        sysmon_event(2, 10, event_id=4, State="Stopped"),
        sysmon_event(3, 60, event_id=4, State="Started"),
        sysmon_event(4, 70, event_id=4, State="Stopped"),
    )
    assert read_sysmon(save(text)).gaps == (
        Gap(at(10), at(60), "Sysmon was stopped"),
        Gap(at(70), None, "Sysmon was stopped"),
    )


def test_a_start_without_a_stop_is_a_gap_since_the_last_sign_of_life(save: Save) -> None:
    # After a crash or a restart, nothing says when Sysmon stopped. A changed configuration
    # (event 16) is written while Sysmon starts, so it is no sign of life.
    text = sysmon_file(
        sysmon_event(1, 0),
        sysmon_event(2, 50, event_id=16),
        sysmon_event(3, 51, event_id=4, State="Started"),
        sysmon_event(4, 60),
    )
    gap = Gap(at(0), at(51), "Sysmon was not running, and no record says since when")
    assert read_sysmon(save(text)).gaps == (gap,)


def test_the_first_start_of_sysmon_is_no_gap(save: Save) -> None:
    text = sysmon_file(
        sysmon_event(1, 0, event_id=16),
        sysmon_event(2, 1, event_id=4, State="Started"),
        sysmon_event(3, 2),
    )
    assert read_sysmon(save(text)).gaps == ()


def test_an_unknown_parent_stays_empty(save: Save) -> None:
    text = sysmon_file(sysmon_event(ParentProcessGuid=NO_GUID, ParentImage="-"))
    [process] = read_sysmon(save(text)).records
    assert process.parent_guid is None


def test_undoes_the_doubled_percent_signs_sysmon_writes(save: Save) -> None:
    text = sysmon_file(sysmon_event(CommandLine="echo 100%% %%PATH%% a%%%%b"))
    [process] = read_sysmon(save(text)).records
    assert process.command_line == "echo 100% %PATH% a%%b"


def test_events_of_other_programs_are_ignored(save: Save) -> None:
    other = sysmon_event(50, 5).replace("Microsoft-Windows-Sysmon", "Microsoft-Windows-Kernel")
    reading = read_sysmon(save(sysmon_file(sysmon_event(1, 0), other)))
    assert (len(reading.records), reading.last, reading.gaps) == (1, at(0), ())


def test_a_command_sysmon_cut_is_marked(save: Save) -> None:
    lines = ["x" * 30533 + "...", "%" * 30532 + "...", "x" * 30000, "echo wait..."]
    events = [sysmon_event(index, CommandLine=line) for index, line in enumerate(lines)]
    processes = read_sysmon(save(sysmon_file(*events))).records
    assert [process.command_line_cut for process in processes] == [True, True, False, False]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-16-le"])
def test_reads_the_encodings_windows_tools_write(save: Save, encoding: str) -> None:
    text = '<?xml version="1.0" encoding="utf-8" standalone="yes"?>' + sysmon_file(
        sysmon_event(CommandLine="echo é")
    )
    [process] = read_sysmon(save(text, encoding=encoding)).records
    assert process.command_line == "echo é"


def test_reads_wevtutil_output_without_a_root_element(save: Save) -> None:
    text = sysmon_event(1, 0) + "\r\n" + sysmon_event(2, 1)
    assert len(read_sysmon(save(text)).records) == 2


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('<!DOCTYPE x [<!ENTITY a "aaaa">]><Events>&a;</Events>', "DOCTYPE"),
        ("<Events><Event>", "not valid XML"),
        ("ElfFile\x00\x00", "save it as XML"),
        ("<Events></Events>", "no Sysmon events"),
        (sysmon_file(sysmon_event().replace("ProcessGuid", "Other")), "ProcessGuid"),
        (sysmon_file(sysmon_event(ProcessId="x")), "Sysmon record 1"),
    ],
)
def test_a_bad_sysmon_file_is_refused_with_a_reason(save: Save, text: str, message: str) -> None:
    with pytest.raises(ImportProblem, match=message):
        read_sysmon(save(text))


# Telemetry


def value(raw: object) -> dict[str, object]:
    """OTLP JSON names the type of each value and writes whole numbers as text."""
    return {"intValue": str(raw)} if isinstance(raw, int) else {"stringValue": raw}


def attributes(items: dict[str, Any]) -> list[dict[str, object]]:
    return [{"key": key, "value": value(raw)} for key, raw in items.items()]


def telemetry_line(*events: dict[str, Any], **resource: str) -> str:
    """One batch, as the OpenTelemetry Collector's file exporter writes it."""
    records = [{"attributes": attributes(event)} for event in events]
    return json.dumps(
        {
            "resourceLogs": [
                {
                    "resource": {"attributes": attributes(resource)},
                    "scopeLogs": [{"logRecords": records}],
                }
            ]
        }
    )


def any_event(sequence: int, seconds: float, name: str = "api_request", **more: Any) -> Any:
    return {
        "event.name": name,
        "event.timestamp": stamp(seconds),
        "event.sequence": sequence,
        "session.id": "s1",
    } | more


def decision(sequence: int = 0, seconds: float = 0, action_id: str = "a", **changes: Any) -> Any:
    details = {
        "tool_use_id": action_id,
        "tool_name": "Bash",
        "decision": "accept",
        "source": "user_temporary",
        "tool_parameters": json.dumps({"bash_command": "npm", "full_command": "npm test"}),
    }
    return any_event(sequence, seconds, "tool_decision", **(details | changes))


def result(sequence: int = 1, seconds: float = 9, action_id: str = "a", **changes: Any) -> Any:
    details = {
        "tool_use_id": action_id,
        "tool_name": "Bash",
        "decision_source": "user_temporary",
        "tool_parameters": json.dumps({"full_command": "npm test"}),
    }
    return any_event(sequence, seconds, "tool_result", **(details | changes))


def test_joins_decision_and_result_from_different_batches(save: Save) -> None:
    host = {"host.name": "DEV-PC"}
    text = telemetry_line(decision(), **host) + "\n" + telemetry_line(result(), **host)
    reading = read_telemetry(save(text))
    [action] = reading.records
    assert action.action_id == "a"
    assert action.tool == "Bash"
    assert action.command == "npm test"
    assert (action.opened, action.closed) == (at(0), at(9))
    assert action.decided_by == "user_temporary"
    assert action.computer == "DEV-PC"
    assert action.notes == ()
    assert (reading.first, reading.last, reading.gaps) == (at(0), at(9), ())


def test_an_action_without_a_result_stays_open(save: Save) -> None:
    [action] = read_telemetry(save(telemetry_line(decision()))).records
    assert action.closed is None


def test_a_rejected_action_never_ran(save: Save) -> None:
    rejected = decision(decision="reject", source="user_reject")
    assert read_telemetry(save(telemetry_line(rejected))).records == ()


def test_an_action_without_command_details_has_no_command(save: Save) -> None:
    event = decision()
    del event["tool_parameters"]
    [action] = read_telemetry(save(telemetry_line(event))).records
    assert action.command is None


def test_only_shell_tools_can_start_a_command(save: Save) -> None:
    text = telemetry_line(
        decision(0, 0, "a", tool_name="Read"), decision(1, 1, "b", tool_name="PowerShell")
    )
    assert [action.action_id for action in read_telemetry(save(text)).records] == ["b"]


def test_a_result_without_a_decision_has_no_start_and_no_approval(save: Save) -> None:
    [action] = read_telemetry(save(telemetry_line(result(0)))).records
    assert action.opened is None
    assert action.decided_by is None
    assert action.closed == at(9)
    assert "no decision" in action.notes[0]


@pytest.mark.parametrize(
    "events",
    [
        [decision(0, 0, source="config"), decision(1, 1), result(2, 9)],
        [decision(0, 0), result(1, 9, decision_source="config")],
        [decision(0, 0, decision="reject", source="user_reject"), decision(1, 1), result(2, 9)],
        [decision(0, 0, decision="reject", source="user_reject"), result(1, 9)],
    ],
)
def test_events_that_disagree_about_approval_leave_it_empty(save: Save, events: list[Any]) -> None:
    [action] = read_telemetry(save(telemetry_line(*events))).records
    assert action.decided_by is None
    assert any("disagree" in note for note in action.notes)


def test_events_that_disagree_about_the_command_leave_it_empty(save: Save) -> None:
    other = result(tool_parameters=json.dumps({"full_command": "npm publish"}))
    [action] = read_telemetry(save(telemetry_line(decision(), other))).records
    assert action.command is None
    assert any("command" in note for note in action.notes)


def test_a_missing_number_is_a_gap(save: Save) -> None:
    text = telemetry_line(any_event(0, 0), any_event(1, 1), any_event(5, 8), any_event(6, 9))
    assert read_telemetry(save(text)).gaps == (Gap(at(1), at(8), "3 telemetry events are missing"),)


def test_numbers_go_on_after_the_session_was_cleared(save: Save) -> None:
    cleared = any_event(2, 2) | {"session.id": "s2"}
    text = telemetry_line(any_event(0, 0), any_event(1, 1), cleared)
    assert read_telemetry(save(text)).gaps == ()


def test_two_agents_at_the_same_time_are_counted_apart(save: Save) -> None:
    other = [any_event(n, n + 0.5) | {"session.id": "s2"} for n in range(3)]
    text = telemetry_line(*[any_event(n, n) for n in range(3)], *other)
    assert read_telemetry(save(text)).gaps == ()


def test_a_resumed_session_starts_counting_again(save: Save) -> None:
    text = telemetry_line(*[any_event(n, n) for n in range(3)], any_event(0, 60), any_event(1, 61))
    assert read_telemetry(save(text)).gaps == ()


def test_a_file_that_begins_in_the_middle_says_so(save: Save) -> None:
    text = telemetry_line(any_event(40, 5), any_event(41, 6))
    assert read_telemetry(save(text)).gaps == (Gap(None, at(5), "40 telemetry events are missing"),)


def test_the_same_event_delivered_twice_is_no_gap(save: Save) -> None:
    line = telemetry_line(any_event(0, 0), any_event(1, 1))
    assert read_telemetry(save(f"{line}\n{line}")).gaps == ()


def test_a_changed_copy_of_an_event_is_not_taken_for_a_second_delivery(save: Save) -> None:
    changed = decision(tool_parameters=json.dumps({"full_command": "npm run other"}))
    [action] = read_telemetry(save(telemetry_line(decision(), changed))).records
    assert action.command is None
    assert "command" in " ".join(action.notes)


@pytest.mark.parametrize(
    "changes",
    [
        {"tool_use_id": {"a": "b"}},
        {"tool_name": ["Bash"]},
        {"decision": ["accept"]},
        {"source": {}},
        {"tool_parameters": 5.5},
        {"tool_parameters": "[]"},
        {"tool_parameters": "{oops"},
        {"tool_parameters": '{"full_command": 5}'},
        {"session.id": []},
        {"event.name": {}},
        {"event.sequence": float("inf")},
    ],
)
def test_a_value_of_the_wrong_type_makes_the_line_unreadable(save: Save, changes: Any) -> None:
    text = telemetry_line(any_event(0, 0)) + "\n" + telemetry_line(decision(1, 1, **changes))
    reading = read_telemetry(save(text))
    assert reading.records == ()
    assert [gap.reason for gap in reading.gaps] == ["line 2 cannot be read"]


def test_a_shell_event_without_an_action_id_makes_the_line_unreadable(save: Save) -> None:
    event = decision(1, 1)
    del event["tool_use_id"]
    text = telemetry_line(any_event(0, 0)) + "\n" + telemetry_line(event)
    assert [gap.reason for gap in read_telemetry(save(text)).gaps] == ["line 2 cannot be read"]


def test_events_without_numbers_cannot_be_checked(save: Save) -> None:
    event = decision()
    del event["event.sequence"]
    [gap] = read_telemetry(save(telemetry_line(event))).gaps
    assert gap == Gap(None, None, "1 telemetry event cannot be checked for gaps")


def test_a_broken_line_is_a_gap_between_its_neighbours(save: Save) -> None:
    good = [telemetry_line(any_event(n, n)) for n in range(2)]
    text = "\n".join([good[0], '{"resourceLogs": [{"re', good[1], "[]"])
    assert read_telemetry(save(text)).gaps == (
        Gap(at(0), at(1), "line 2 cannot be read"),
        Gap(at(1), None, "line 4 cannot be read"),
    )


def test_a_time_without_a_zone_is_not_guessed(save: Save) -> None:
    odd = any_event(1, 1) | {"event.timestamp": "2026-01-05T10:00:01"}
    reading = read_telemetry(save(telemetry_line(any_event(0, 0)) + "\n" + telemetry_line(odd)))
    assert [gap.reason for gap in reading.gaps] == ["line 2 cannot be read"]


def test_logs_of_other_programs_are_ignored(save: Save) -> None:
    other = json.dumps({"resourceLogs": [{"scopeLogs": [{"logRecords": [{"body": {}}]}]}]})
    text = "\n".join([other, '{"resourceMetrics": []}', telemetry_line(any_event(0, 0))])
    reading = read_telemetry(save(text))
    assert reading.gaps == ()
    assert reading.first == at(0)


def test_a_file_without_claude_code_events_is_refused(save: Save) -> None:
    with pytest.raises(ImportProblem, match="no Claude Code events"):
        read_telemetry(save('{"resourceLogs": []}\n'))


def test_deeply_nested_json_does_not_crash_the_reader(save: Save) -> None:
    text = telemetry_line(any_event(0, 0)) + "\n" + "[" * 200_000
    assert len(read_telemetry(save(text)).gaps) == 1


# Hook records


def hook(action_id: str = "a", name: str = "PreToolUse", **changes: Any) -> str:
    record = {
        "session_id": "s1",
        "hook_event_name": name,
        "tool_name": "PowerShell",
        "tool_input": {"command": "Get-Date", "timeout": 1000},
        "tool_use_id": action_id,
    }
    return json.dumps(record | changes)


def test_hook_records_give_the_command_of_each_action(save: Save) -> None:
    text = "\n".join([hook("a"), hook("a", "PostToolUse"), hook("b", tool_name="Read"), "{oops"])
    reading = read_hooks(save(text))
    [record] = reading.records
    assert (record.action_id, record.tool, record.commands) == ("a", "PowerShell", ("Get-Date",))
    assert [gap.reason for gap in reading.gaps] == ["line 4 cannot be read"]


@pytest.mark.parametrize(
    "changes",
    [{"tool_use_id": []}, {"tool_use_id": None}, {"tool_name": []}, {"tool_input": {"command": 1}}],
)
def test_a_hook_value_of_the_wrong_type_makes_the_line_unreadable(save: Save, changes: Any) -> None:
    reading = read_hooks(save(hook(**changes)))
    assert reading.records == ()
    assert [gap.reason for gap in reading.gaps] == ["line 1 cannot be read"]


# Alerts


def process_evidence(**changes: Any) -> dict[str, Any]:
    return {
        "@odata.type": "#microsoft.graph.security.processEvidence",
        "processId": 4780,
        "processCreationDateTime": "2026-01-05T10:00:01.0772577Z",
        "processCommandLine": "node x.js",
        "imageFile": {"fileName": "node.exe", "filePath": r"C:\Program Files\nodejs"},
    } | changes


def alert(*evidence: dict[str, Any], **changes: Any) -> dict[str, Any]:
    device = {
        "@odata.type": "#microsoft.graph.security.deviceEvidence",
        "deviceDnsName": "dev-pc.example.com",
    }
    return {
        "id": "alert-1",
        "title": "Suspicious PowerShell",
        "severity": "medium",
        "createdDateTime": "2026-01-05T10:02:00Z",
        "evidence": [device, *evidence],
    } | changes


@pytest.mark.parametrize("wrap", [lambda a: {"value": [a]}, lambda a: [a], lambda a: a])
def test_reads_an_alert_as_a_list_or_alone(save: Save, wrap: Callable[[Any], Any]) -> None:
    [found] = read_alerts(save(json.dumps(wrap(alert(process_evidence()))))).records
    assert (found.alert_id, found.title, found.severity) == (
        "alert-1",
        "Suspicious PowerShell",
        "medium",
    )
    [process] = found.processes
    assert process.pid == 4780
    assert process.started == datetime(2026, 1, 5, 10, 0, 1, 77257, tzinfo=UTC)
    assert process.command_line == "node x.js"
    assert process.image == r"C:\Program Files\nodejs\node.exe"
    assert process.computer == "dev-pc.example.com"


def test_a_process_without_id_or_time_is_noted_not_guessed(save: Save) -> None:
    text = json.dumps(alert(process_evidence(processId=None), process_evidence()))
    [found] = read_alerts(save(text)).records
    assert len(found.processes) == 1
    assert found.notes == ("1 process in the alert has no process ID or start time",)


@pytest.mark.parametrize(
    ("text", "message"),
    [("{", "not valid JSON"), ('{"value": []}', "no alerts"), ('{"a": 1}', "no alerts")],
)
def test_a_bad_alert_file_is_refused_with_a_reason(save: Save, text: str, message: str) -> None:
    with pytest.raises(ImportProblem, match=message):
        read_alerts(save(text))


@pytest.mark.parametrize(
    "content",
    [
        5,
        None,
        alert(title=["x"]),
        alert(id=5),
        alert(severity={}),
        alert(createdDateTime=5),
        alert(evidence=5),
        alert("text"),  # type: ignore[arg-type]
        alert(process_evidence(processId=float("inf"))),
        alert(process_evidence(processCommandLine=5)),
        alert(process_evidence(imageFile="x")),
        alert(process_evidence(imageFile={"fileName": 5})),
        alert(process_evidence(mdeDeviceId=[])),
    ],
)
def test_an_alert_with_a_value_of_the_wrong_type_is_refused(save: Save, content: object) -> None:
    with pytest.raises(ImportProblem):
        read_alerts(save(json.dumps(content)))


# Everything together


@pytest.fixture
def files(save: Save) -> dict[Source, Path]:
    return {
        Source.ALERT: save(json.dumps(alert(process_evidence())), "alert.json"),
        Source.TELEMETRY: save(telemetry_line(decision(), result()), "telemetry.jsonl"),
        Source.SYSMON: save(sysmon_file(sysmon_event()), "sysmon.xml"),
    }


def test_every_file_is_changeable_unless_marked(files: dict[Source, Path]) -> None:
    assert not any(file.protected for file in read_evidence(files).files)
    marked = read_evidence(files, protected={Source.SYSMON}).files
    assert {file.source: file.protected for file in marked} == {
        Source.ALERT: False,
        Source.TELEMETRY: False,
        Source.SYSMON: True,
    }


def test_marking_a_file_that_was_not_given_is_an_error(files: dict[Source, Path]) -> None:
    with pytest.raises(ImportProblem, match="hooks"):
        read_evidence(files, protected={Source.HOOKS})


def test_missing_needed_files_are_named(files: dict[Source, Path]) -> None:
    assert read_evidence(files).missing == ()
    del files[Source.TELEMETRY]
    evidence = read_evidence(files)
    assert evidence.missing == (Source.TELEMETRY,)
    assert evidence.actions == ()


def test_a_file_that_does_not_exist_is_an_error(files: dict[Source, Path]) -> None:
    files[Source.SYSMON] = Path("nowhere.xml")
    with pytest.raises(ImportProblem, match=r"nowhere\.xml"):
        read_evidence(files)


def test_hooks_fill_in_a_command_the_telemetry_lacks(files: dict[Source, Path], save: Save) -> None:
    event = decision(tool_name="PowerShell", tool_parameters="{}")
    files[Source.TELEMETRY] = save(telemetry_line(event), "t")
    files[Source.HOOKS] = save(hook(), "h")
    [action] = read_evidence(files).actions
    assert action.command == "Get-Date"
    assert action.decided_by == "user_temporary"


def test_hooks_and_telemetry_that_disagree_leave_the_command_empty(
    files: dict[Source, Path], save: Save
) -> None:
    files[Source.HOOKS] = save(hook(tool_name="Bash"), "h")
    [action] = read_evidence(files).actions
    assert action.command is None
    assert any("hook" in note for note in action.notes)


def test_an_action_only_the_hooks_saw_has_no_time_and_no_approval(
    files: dict[Source, Path], save: Save
) -> None:
    files[Source.HOOKS] = save(hook("only-hooks"), "h")
    [_, action] = read_evidence(files).actions
    assert (action.action_id, action.command) == ("only-hooks", "Get-Date")
    assert (action.opened, action.closed, action.decided_by) == (None, None, None)


def test_a_rejected_action_in_the_hooks_does_not_come_back(
    files: dict[Source, Path], save: Save
) -> None:
    rejected = decision(decision="reject", source="user_reject")
    files[Source.TELEMETRY] = save(telemetry_line(rejected), "t")
    files[Source.HOOKS] = save(hook(), "h")
    assert read_evidence(files).actions == ()


def test_planted_secrets_are_gone_from_everything_that_was_read(
    files: dict[Source, Path], save: Save
) -> None:
    secret = "Fake-" + "value-123"
    command = f"deploy --password {secret}"
    files[Source.ALERT] = save(
        json.dumps(
            alert(process_evidence(processCommandLine=command), title=f"Someone used {secret}")
        ),
        "alert",
    )
    parameters = json.dumps({"full_command": command})
    files[Source.TELEMETRY] = save(telemetry_line(decision(tool_parameters=parameters)), "t")
    files[Source.SYSMON] = save(sysmon_file(sysmon_event(CommandLine=f"echo {secret}")), "s")
    files[Source.HOOKS] = save(hook(tool_name="Bash", tool_input={"command": command}), "h")
    evidence: Evidence = read_evidence(files)
    assert secret not in repr(evidence)
    assert evidence.secrets_removed == 1
    assert evidence.actions[0].command == "deploy --password [secret-1]"
    assert evidence.processes[0].command_line == "echo [secret-1]"
    assert evidence.alerts[0].title == "Someone used [secret-1]"


def test_no_half_secret_is_left_where_a_long_command_is_shortened(
    files: dict[Source, Path], save: Save
) -> None:
    secret = "Fake-" + "value-" + "z" * 40
    known = f"--password {secret} "
    line = "x" * 960 + " " + known + "y" * 29475 + " " + known
    cut = line[:30533] + "..."
    assert secret[:20] in cut[30400:]
    assert secret not in cut[30400:]
    files[Source.SYSMON] = save(sysmon_file(sysmon_event(CommandLine=cut)), "s")
    [process] = read_evidence(files).processes
    assert "Fake" not in process.command_line
    assert len(process.command_line) < 1100
    assert process.command_line.endswith("...")


def test_a_planted_secret_cannot_hide_the_agent_or_the_computer(
    files: dict[Source, Path], save: Save
) -> None:
    planted = "x --token claude --password dev-pc --token cmd"
    text = sysmon_file(sysmon_event(1, 0), sysmon_event(2, 1, CommandLine=planted))
    files[Source.SYSMON] = save(text, "s")
    process, other = read_evidence(files).processes
    assert process.parent_image == r"C:\Users\dev\.local\bin\claude.exe"
    assert process.image == r"C:\Windows\System32\cmd.exe"
    assert process.computer == "DEV-PC"
    assert "claude" not in other.command_line
