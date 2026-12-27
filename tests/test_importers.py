"""Reading exported files into common records."""

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from time import perf_counter
from typing import Any

import pytest

from askance.importers import ImportProblem, read_evidence
from askance.importers.alert import read_alerts
from askance.importers.helpers import Helper, read_helpers
from askance.importers.hooks import read_hooks
from askance.importers.sysmon import read_sysmon
from askance.importers.telemetry import read_telemetry
from askance.records import Approval, Evidence, Gap, HookRun, Period, Source
from askance.sensitive import BROWSER, PERSISTENCE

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


def test_an_error_inside_sysmon_is_a_gap(save: Save) -> None:
    # Sysmon writes event 255 if it had to drop something, for example under heavy load.
    text = sysmon_file(
        sysmon_event(1, 0),
        sysmon_event(2, 50, event_id=255, ID="DriverCommunication"),
        sysmon_event(3, 60),
    )
    reason = "Sysmon reported an error, so records may be missing"
    assert read_sysmon(save(text)).gaps == (Gap(at(0), at(50), reason),)


@pytest.mark.parametrize("year", ["0001", "9999"])
def test_an_impossible_year_does_not_stop_the_import(save: Save, year: str) -> None:
    log = sysmon_file(sysmon_event(1, 0), sysmon_event(2, 1))
    log = log.replace("SystemTime='2026", f"SystemTime='{year}", 1)
    assert len(read_sysmon(save(log)).records) == 2
    lines = telemetry_line(decision(0, 0), result(1, 9))
    lines = lines.replace(stamp(0), year + stamp(0)[4:])
    assert len(read_telemetry(save(lines)).records) == 1


def test_a_clock_that_was_set_back_is_a_gap(save: Save) -> None:
    # The record numbers go up while the time goes down.
    times = [(1, 0), (2, 90), (3, 60), (4, 75), (5, 100)]
    text = sysmon_file(*(sysmon_event(record, seconds) for record, seconds in times))
    assert read_sysmon(save(text)).gaps == (Gap(at(60), at(90), "the clock was set back", True),)


def test_records_written_slightly_out_of_order_are_no_clock_change(save: Save) -> None:
    text = sysmon_file(sysmon_event(1, 0.4), sysmon_event(2, 0), sysmon_event(3, 1))
    assert read_sysmon(save(text)).gaps == ()


def test_the_time_covered_is_kept_for_each_computer(save: Save) -> None:
    other = sysmon_event(900, 1).replace("DEV-PC", "OTHER-PC")
    text = sysmon_file(sysmon_event(1, 0), other, sysmon_event(2, 5))
    assert set(read_sysmon(save(text)).periods) == {
        Period("DEV-PC", at(0), at(5)),
        Period("OTHER-PC", at(1), at(1)),
    }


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


def test_a_gap_never_ends_before_it_starts(save: Save) -> None:
    """Several programs write to one file, so a later line can hold earlier events."""
    late, early = telemetry_line(any_event(0, 9)), telemetry_line(any_event(1, 5), any_event(0, 2))
    [gap] = [g for g in read_telemetry(save(f"{late}\n[[\n{early}")).gaps if "line 2" in g.reason]
    assert (gap.start, gap.end) == (at(2), at(9))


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


def test_every_agent_program_covers_its_own_time(save: Save) -> None:
    first = [any_event(n, n) for n in range(3)]
    second = [any_event(n, 100 + n) | {"session.id": "s2"} for n in range(2)]
    text = telemetry_line(*first, *second, **{"host.name": "DEV-PC"})
    assert read_telemetry(save(text)).periods == (
        Period("DEV-PC", at(0), at(2)),
        Period("DEV-PC", at(100), at(101)),
    )


def test_a_clock_that_was_set_back_shows_in_the_event_numbers(save: Save) -> None:
    events = [any_event(0, 0), any_event(1, 60), any_event(2, 30), any_event(3, 90)]
    reading = read_telemetry(save(telemetry_line(*events)))
    assert reading.gaps == (Gap(at(30), at(60), "the clock was set back", True),)


ASKED = {"query_source": "repl_main_thread"}
PRINTED = {"query_source": "sdk"}


@pytest.mark.parametrize(
    ("source", "session", "approval"),
    [
        ("user_temporary", ASKED, Approval.PERSON),
        ("user_permanent", ASKED, Approval.PERSON),
        ("config", ASKED, Approval.AUTOMATIC),
        ("hook", ASKED, Approval.AUTOMATIC),
        ("something_new", ASKED, Approval.UNCLEAR),
        # Without a person at the prompt, a saved rule is reported as a click.
        ("user_temporary", PRINTED, Approval.UNCLEAR),
        ("user_permanent", PRINTED, Approval.UNCLEAR),
        ("config", PRINTED, Approval.AUTOMATIC),
        ("user_temporary", {}, Approval.UNCLEAR),
        ("user_temporary", ASKED | {"query_source": "repl_main_thread:x"}, Approval.PERSON),
    ],
)
def test_a_click_counts_only_in_an_interactive_session(
    save: Save, source: str, session: dict[str, str], approval: Approval
) -> None:
    text = telemetry_line(
        any_event(0, 0, **session),
        decision(1, 1, source=source),
        result(2, 2, decision_source=source),
    )
    [action] = read_telemetry(save(text)).records
    assert action.approval is approval


def test_another_interactive_program_does_not_help(save: Save) -> None:
    # Resumed with `claude -p`: the same session ID, but another program.
    text = telemetry_line(
        any_event(0, 0, **ASKED),
        any_event(0, 100, **PRINTED),
        decision(1, 101),
        result(2, 102),
    )
    [action] = read_telemetry(save(text)).records
    assert action.approval is Approval.UNCLEAR


def test_a_click_does_not_count_if_two_programs_could_have_sent_it(save: Save) -> None:
    text = telemetry_line(
        any_event(0, 0, **PRINTED),
        any_event(0, 100, **ASKED),
        decision(1, 101),
        result(2, 102),
    )
    [action] = read_telemetry(save(text)).records
    assert action.approval is Approval.UNCLEAR


def test_a_click_does_not_count_if_two_programs_could_have_lost_events(save: Save) -> None:
    # A session was resumed without a person while it was still open in a window. Events of
    # the second program are lost, so its click could have come from the first one too.
    text = telemetry_line(
        any_event(0, 0, **ASKED),
        any_event(1, 1),
        any_event(0, 2, **PRINTED),
        decision(3, 5),
        result(4, 6),
    )
    [action] = read_telemetry(save(text)).records
    assert action.approval is Approval.UNCLEAR


def test_an_event_goes_to_the_program_of_its_own_session(save: Save) -> None:
    text = telemetry_line(
        any_event(0, 0, **ASKED, **{"session.id": "window"}),
        any_event(0, 1, **PRINTED, **{"session.id": "other"}),
        decision(1, 2, **{"session.id": "window"}),
        result(2, 3, **{"session.id": "window"}),
    )
    [action] = read_telemetry(save(text)).records
    assert action.approval is Approval.PERSON


def test_of_two_programs_that_fit_the_one_that_sent_something_last_is_taken(save: Save) -> None:
    text = telemetry_line(any_event(0, 0), any_event(0, 5), any_event(1, 6))
    assert read_telemetry(save(text)).periods == (
        Period(None, at(0), at(0)),
        Period(None, at(5), at(6)),
    )


def test_if_two_programs_could_have_lost_events_the_longest_gap_is_shown(save: Save) -> None:
    text = telemetry_line(
        any_event(0, 0), any_event(0, 1), any_event(1, 2), any_event(1, 3), any_event(4, 9)
    )
    assert read_telemetry(save(text)).gaps == (Gap(at(2), at(9), "2 telemetry events are missing"),)


def test_an_action_without_a_clear_decision_has_no_approval(save: Save) -> None:
    [action] = read_telemetry(save(telemetry_line(any_event(0, 0, **ASKED), result(1, 1)))).records
    assert action.approval is None


def test_hooks_that_ran_are_listed_with_where_they_come_from(save: Save) -> None:
    def registered(sequence: int, source: str, on: str = "SessionStart") -> Any:
        return any_event(sequence, 0, "hook_registered", hook_event=on, hook_source=source)

    events = [
        registered(0, "projectSettings"),
        registered(1, "policySettings"),
        registered(2, "userSettings", "PreToolUse"),
        any_event(3, 1, "hook_execution_start", hook_event="SessionStart"),
        any_event(4, 3, "hook_execution_complete", hook_event="SessionStart"),
        any_event(5, 9, "hook_execution_start", hook_event="PreToolUse"),
    ]
    assert read_telemetry(save(telemetry_line(*events, **{"host.name": "DEV-PC"}))).hook_runs == (
        HookRun("SessionStart", at(1), at(3), "DEV-PC", ("administrator", "project folder")),
        HookRun("PreToolUse", at(9), None, "DEV-PC", ("user settings",)),
    )


def test_the_monitor_tool_runs_commands_too(save: Save) -> None:
    text = telemetry_line(decision(tool_name="Monitor", tool_parameters="{}"))
    [action] = read_telemetry(save(text)).records
    assert (action.tool, action.command) == ("Monitor", None)
    assert read_hooks(save(hook(tool_name="Monitor", tool_input={"ws": "x"}))).gaps == ()


def tool_input(command: str, *, size: int | None = None) -> dict[str, Any]:
    given = json.dumps({"command": command, "description": "é"}, ensure_ascii=False)
    size = len(given.encode()) if size is None else size
    return {"tool_name": "PowerShell", "tool_input": given, "tool_input_size_bytes": size}


def test_the_command_can_be_in_the_tool_input(save: Save) -> None:
    done = decision(1, 5) | {"event.name": "tool_result", "tool_parameters": "{}"}
    asked = decision(tool_name="PowerShell", tool_parameters="{}")

    def command(**more: Any) -> str | None:
        [action] = read_telemetry(save(telemetry_line(asked, done | more))).records
        return action.command

    assert command(**tool_input("Get-Date")) == "Get-Date"
    assert command(**tool_input("Get-Date", size=5000)) is None  # It was cut.
    assert command(**tool_input("Get-Date") | {"tool_input_size_bytes": None}) is None
    assert command(tool_name="PowerShell") is None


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


def test_a_file_without_any_hook_record_is_refused(save: Save) -> None:
    with pytest.raises(ImportProblem, match="no Claude Code hook records"):
        read_hooks(save(telemetry_line(any_event(0, 0))))
    assert read_hooks(save("")).records == ()  # Somebody may have emptied it.
    assert read_hooks(save(hook(tool_name="Read"))).records == ()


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


def device(name: str, **changes: Any) -> dict[str, Any]:
    kind = "#microsoft.graph.security.deviceEvidence"
    return {"@odata.type": kind, "deviceDnsName": name} | changes


SEVERAL = "the alert names several computers, and not which one a process ran on"


@pytest.mark.parametrize(
    ("one", "other"),
    [
        (device("dev-pc.example.com"), device("other-pc.example.com")),
        (device("other-pc.example.com"), device("dev-pc.example.com")),
        (device("a", mdeDeviceId=None), device("b")),
    ],
)
def test_a_process_is_not_given_to_one_of_several_computers(
    save: Save, one: Any, other: Any
) -> None:
    text = json.dumps(alert(evidence=[one, other, process_evidence()]))
    [found] = read_alerts(save(text)).records
    assert found.processes[0].computer is None
    assert found.notes == (SEVERAL,)


def test_an_id_that_stands_for_two_computers_is_not_used(save: Save) -> None:
    devices = [device("a", mdeDeviceId="1"), device("b", mdeDeviceId="1")]
    devices.append(device("c", mdeDeviceId="2"))
    first, second = process_evidence(mdeDeviceId="1"), process_evidence(mdeDeviceId="2")
    [found] = read_alerts(save(json.dumps(alert(evidence=[*devices, first, second])))).records
    assert [process.computer for process in found.processes] == [None, "c"]
    assert found.notes == (SEVERAL,)


def test_several_computers_are_no_problem_if_each_has_an_id(save: Save) -> None:
    devices = [device("a", mdeDeviceId="1"), device("b", mdeDeviceId="2")]
    evidence = [*devices, process_evidence(mdeDeviceId="1")]
    [found] = read_alerts(save(json.dumps(alert(evidence=evidence)))).records
    assert found.processes[0].computer == "a"
    assert found.notes == ()


def test_the_short_and_the_long_name_are_one_computer(save: Save) -> None:
    devices = [device("DEV-PC"), device("dev-pc.example.com")]
    [found] = read_alerts(save(json.dumps(alert(evidence=[*devices, process_evidence()])))).records
    assert found.processes[0].computer in {"DEV-PC", "dev-pc.example.com"}
    assert found.notes == ()


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("{", "not valid JSON"),
        ("[" + "9" * 5000 + "]", "not valid JSON"),
        ('{"value": []}', "no alerts"),
        ('{"a": 1}', "no alerts"),
    ],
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


def test_an_alert_without_evidence_is_kept(save: Save) -> None:
    bare = {"id": "alert-2", "title": "No evidence here"}
    empty = {"id": "alert-3", "title": "None", "evidence": None}
    reading = read_alerts(save(json.dumps({"value": [alert(process_evidence()), bare, empty]})))
    assert [found.alert_id for found in reading.records] == ["alert-1", "alert-2", "alert-3"]
    assert reading.records[1].processes == ()
    note = ("the file does not contain the evidence of this alert",)
    assert [found.notes for found in reading.records] == [(), note, note]
    assert reading.gaps == ()


def test_what_is_not_an_alert_is_counted(save: Save) -> None:
    listed = [alert(process_evidence()), {"displayName": "An incident"}, 5]
    assert [gap.show() for gap in read_alerts(save(json.dumps(listed))).gaps] == [
        "2 entries are not alerts and were left out"
    ]
    assert [gap.show() for gap in read_alerts(save(json.dumps(listed[:2]))).gaps] == [
        "1 entry is not an alert and was left out"
    ]


def test_the_first_page_of_a_longer_list_is_noticed(save: Save) -> None:
    page = {"@odata.nextLink": "https://graph.microsoft.com/x", "value": [alert()]}
    [gap] = read_alerts(save(json.dumps(page))).gaps
    assert gap.show() == "this is only a part of a longer list of alerts"


@pytest.mark.parametrize(
    "evidence", ["System.Collections.Hashtable", ["System.Collections.Hashtable"], ["@{x=1}"]]
)
def test_evidence_that_powershell_cut_off_is_explained(save: Save, evidence: object) -> None:
    with pytest.raises(ImportProblem, match="ConvertTo-Json -Depth 20"):
        read_alerts(save(json.dumps(alert(evidence=evidence))))


def test_every_time_is_kept_in_utc(save: Save) -> None:
    other = process_evidence(processCreationDateTime="2026-01-05T12:00:01+02:00")
    [found] = read_alerts(save(json.dumps(alert(other)))).records
    assert found.processes[0].started.isoformat() == "2026-01-05T10:00:01+00:00"


@pytest.mark.parametrize("time", ["0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-14:00"])
def test_a_time_outside_the_calendar_is_refused(save: Save, time: str) -> None:
    with pytest.raises(ImportProblem):
        read_alerts(save(json.dumps(alert(process_evidence(processCreationDateTime=time)))))
    with pytest.raises(ImportProblem):
        read_sysmon(save(sysmon_file(sysmon_event()).replace(stamp(0), time)))


# Several files of one kind


def telemetry_parts() -> list[str]:
    done = decision(3, 9) | {"event.name": "tool_result"}
    return [telemetry_line(any_event(0, 0), decision(1, 5)), telemetry_line(any_event(2, 7), done)]


def named(tmp_path: Path, *texts: str) -> list[Path]:
    paths = []
    for number, text in enumerate(texts, start=1):
        path = tmp_path / f"part-{number}.txt"
        path.write_text(text, encoding="utf-8")
        paths.append(path)
    return paths


@pytest.mark.parametrize("order", [1, -1])
def test_telemetry_in_two_files_reads_like_one(save: Save, tmp_path: Path, order: int) -> None:
    parts = telemetry_parts()
    whole = read_telemetry(save("\n".join(parts)))
    assert read_telemetry(*named(tmp_path, *parts)[::order]) == whole
    assert whole.gaps == ()
    [action] = whole.records
    assert action.opened and action.closed


def test_a_telemetry_file_that_was_left_out_is_a_gap(tmp_path: Path) -> None:
    later = telemetry_line(any_event(5, 20))
    reading = read_telemetry(*named(tmp_path, telemetry_parts()[0], later))
    assert [gap.reason for gap in reading.gaps] == ["3 telemetry events are missing"]


def test_a_damaged_line_in_several_files_names_the_file(tmp_path: Path) -> None:
    first, second = telemetry_parts()
    paths = named(tmp_path, f"{first}\n{{oops", second)
    [gap] = read_telemetry(*paths).gaps
    assert gap.reason == "line 2 of part-1.txt cannot be read"
    assert (gap.start, gap.end) == (at(5), None)
    [gap] = read_hooks(*named(tmp_path, hook("a"), f"{hook('b')}\n{{oops")).gaps
    assert gap.reason == "line 2 of part-2.txt cannot be read"


def test_two_sysmon_exports_can_overlap(save: Save, tmp_path: Path) -> None:
    events = [sysmon_event(n, n) for n in range(1, 5)]
    whole = read_sysmon(save(sysmon_file(*events)))
    parts = [sysmon_file(*events[:3]), sysmon_file(*events[1:])]
    both = read_sysmon(*named(tmp_path, *parts))
    assert both == whole
    assert len(both.records) == 4
    hole = [sysmon_file(*events[:1]), sysmon_file(*events[2:])]
    [gap] = read_sysmon(*named(tmp_path, *hole)).gaps
    assert gap.reason == "1 Sysmon record is missing"


@pytest.mark.parametrize("order", [1, -1])
def test_two_different_records_with_one_number_are_not_used(tmp_path: Path, order: int) -> None:
    real = sysmon_file(sysmon_event(1, 0), sysmon_event(2, 5), sysmon_event(3, 9))
    other = sysmon_file(sysmon_event(2, 5, CommandLine="cmd /c other"))
    reading = read_sysmon(*named(tmp_path, *[real, other][::order]))
    assert {process.record_id for process in reading.records} == {"1", "3"}
    reason = "2 different Sysmon records have the number 2, so Askance uses none of them"
    assert reading.gaps == (Gap(at(5), at(5), reason),)


@pytest.mark.parametrize("order", [1, -1])
def test_two_records_that_tell_one_process_differently_are_not_used(save: Save, order: int) -> None:
    guid = "{00000000-4b2a-6b2f-c902-000000000099}"
    events = [
        sysmon_event(1, 0),
        sysmon_event(2, 5, ProcessGuid=guid),
        sysmon_event(3, 9, ProcessGuid=guid, CommandLine="cmd /c other"),
    ]
    reading = read_sysmon(save(sysmon_file(*events[::order])))
    assert {process.record_id for process in reading.records} == {"1"}
    reason = (
        "2 Sysmon records tell one process differently (numbers 2, 3), so Askance uses none of them"
    )
    assert reading.gaps == (Gap(at(5), at(9), reason),)


def test_a_contradiction_is_as_long_as_the_times_it_is_about(save: Save) -> None:
    # The record was written at second 5, but says that the process started earlier.
    early = at(1).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    text = sysmon_file(sysmon_event(2, 5), sysmon_event(2, 5, UtcTime=early))
    [gap] = read_sysmon(save(text)).gaps
    assert (gap.start, gap.end) == (at(1), at(5))


def test_a_process_told_twice_in_the_same_way_is_no_contradiction(save: Save) -> None:
    guid = "{00000000-4b2a-6b2f-c902-000000000099}"
    first = sysmon_event(2, 5, ProcessGuid=guid)
    again = first.replace("<EventRecordID>2<", "<EventRecordID>3<")
    reading = read_sysmon(save(sysmon_file(first, again)))
    assert len(reading.records) == 2
    assert reading.gaps == ()


def test_alerts_from_several_files_are_each_shown_once(tmp_path: Path) -> None:
    one, two = alert(process_evidence()), alert(process_evidence(), id="alert-2")
    paths = named(tmp_path, json.dumps(one), json.dumps({"value": [two, one]}))
    assert [found.alert_id for found in read_alerts(*paths).records] == ["alert-1", "alert-2"]


def test_a_notice_about_any_of_several_alert_files_is_kept(tmp_path: Path) -> None:
    page = {"@odata.nextLink": "x", "value": [alert(id="alert-2")]}
    paths = named(tmp_path, json.dumps(alert()), json.dumps(page))
    [gap] = read_alerts(*paths).gaps
    assert gap.reason == "this is only a part of a longer list of alerts"


def test_hook_records_from_several_files(tmp_path: Path) -> None:
    reading = read_hooks(*named(tmp_path, hook("a"), hook("b")))
    assert [record.action_id for record in reading.records] == ["a", "b"]


def test_every_one_of_several_files_must_be_of_the_right_kind(tmp_path: Path) -> None:
    event = telemetry_line(any_event(0, 0))
    for read, good, wrong in (
        (read_telemetry, event, "{}"),
        (read_sysmon, sysmon_file(sysmon_event()), "<Events/>"),
        (read_alerts, json.dumps(alert()), "{}"),
        (read_hooks, hook(), event),
    ):
        with pytest.raises(ImportProblem, match=r"part-2\.txt: there are no"):
            read(*named(tmp_path, good, wrong))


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


def test_a_planted_secret_cannot_blank_out_what_askance_says(
    files: dict[Source, Path], save: Save
) -> None:
    planted = "x.exe --password records --token Sysmon --secret missing --api-key medium"
    planted += " --pwd process --auth-key action --account-key decision"
    files[Source.ALERT] = save(
        json.dumps(alert(process_evidence(), process_evidence(processId=None))), "alert"
    )
    files[Source.TELEMETRY] = save(telemetry_line(result()), "t")
    files[Source.SYSMON] = save(
        sysmon_file(sysmon_event(1, CommandLine=planted), sysmon_event(4, 9)), "s"
    )
    evidence = read_evidence(files)
    assert evidence.secrets_removed == 7
    [sysmon] = [file for file in evidence.files if file.source is Source.SYSMON]
    assert [gap.reason for gap in sysmon.gaps] == ["2 Sysmon records are missing"]
    [found] = evidence.alerts
    assert found.severity == "medium"
    assert found.notes == ("1 process in the alert has no process ID or start time",)
    assert evidence.actions[0].notes == ("there is no decision for this action",)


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


def test_an_action_rests_on_the_files_it_was_read_from(
    files: dict[Source, Path], save: Save
) -> None:
    [action] = read_evidence(files).actions
    assert action.rests_on == (Source.TELEMETRY,)
    files[Source.HOOKS] = save(hook(tool_name="Bash", tool_input={"command": "npm test"}), "h")
    [action] = read_evidence(files).actions
    assert action.rests_on == (Source.TELEMETRY,)
    event = decision(tool_name="PowerShell", tool_parameters="{}")
    files[Source.TELEMETRY] = save(telemetry_line(event), "t")
    files[Source.HOOKS] = save(hook(), "h")
    [action] = read_evidence(files).actions
    assert action.rests_on == (Source.TELEMETRY, Source.HOOKS)


def test_an_action_the_hook_records_do_not_show_gets_a_note(
    files: dict[Source, Path], save: Save
) -> None:
    files[Source.HOOKS] = save(hook("another"), "h")
    action, _ = read_evidence(files).actions
    assert action.action_id == "a"
    assert "the hook records do not show this action" in action.notes


def test_sensitive_places_are_found_before_secrets_are_removed(
    files: dict[Source, Path], save: Save
) -> None:
    hidden = "node x.js --password 'Default/Login Data'"
    text = telemetry_line(decision(tool_parameters=json.dumps({"full_command": hidden})))
    files[Source.TELEMETRY] = save(text, "t")
    events = sysmon_event(1, 0), sysmon_event(2, 1, CommandLine="schtasks /create /tn x")
    files[Source.SYSMON] = save(sysmon_file(*events), "s")
    evidence = read_evidence(files)
    [action] = evidence.actions
    assert action.command is not None
    assert "Login Data" not in action.command
    assert action.sensitive == (BROWSER,)
    assert [process.sensitive for process in evidence.processes] == [(), (PERSISTENCE,)]


def test_a_helper_must_match_program_and_command_exactly(
    files: dict[Source, Path], save: Save
) -> None:
    node = r"C:\Program Files\nodejs\node.exe"
    line = "node server.js --token Fake-1234567"
    changes = [
        {"Image": node, "CommandLine": line},
        {"Image": node.upper(), "CommandLine": line},
        {"Image": node, "CommandLine": line + " x"},
        {"Image": r"C:\Temp\node.exe", "CommandLine": line},
    ]
    events = [sysmon_event(number, number, 1, **change) for number, change in enumerate(changes, 1)]
    files[Source.SYSMON] = save(sysmon_file(*events), "s")
    evidence = read_evidence(files, helpers=[Helper("Docs server", node, line)])
    names = [process.helper for process in evidence.processes]
    assert names == ["Docs server", "Docs server", None, None]


def test_reads_the_list_of_helpers(save: Save) -> None:
    text = """
        [[helper]]
        name = "Docs server"
        image = 'C:\\Program Files\\nodejs\\node.exe'
        command_line = "node server.js"
    """
    path = save(text.replace("\\\\", "\\"), "helpers.toml")
    assert read_helpers(path) == (
        Helper("Docs server", r"C:\Program Files\nodejs\node.exe", "node server.js"),
    )


@pytest.mark.parametrize(
    "text",
    [
        "helper = 5",
        "[[helper]]\nname = 'x'",
        "[[helper]]\nname = 'x'\nimage = 5\ncommand_line = 'y'",
        "[[helpers]]\nname = 'x'",
        "[[",
    ],
)
def test_a_bad_list_of_helpers_is_refused(save: Save, text: str) -> None:
    with pytest.raises(ImportProblem, match="helpers"):
        read_helpers(save(text, "helpers.toml"))


def quick(work: Callable[[], object]) -> None:
    """Far below what the work takes if its time grows with the square of the file."""
    begin = perf_counter()
    work()
    assert perf_counter() - begin < 4


def test_many_agent_programs_in_one_file_do_not_stall_the_import(save: Save) -> None:
    many = [any_event(0, number, **{"session.id": f"s{number}"}) for number in range(12_000)]
    path = save("\n".join(map(telemetry_line, many)))
    quick(lambda: read_telemetry(path))


def test_many_hooks_without_an_end_do_not_stall_the_import(save: Save) -> None:
    many = [
        any_event(number, number, "hook_execution_start", hook_event="Stop")
        for number in range(20_000)
    ]
    path = save("\n".join(map(telemetry_line, many)))
    quick(lambda: read_telemetry(path))


def test_an_action_with_two_approvals_contradicts_itself(save: Save) -> None:
    text = telemetry_line(decision(0, 0), result(1, 1), decision(2, 60), result(3, 61))
    [action] = read_telemetry(save(text)).records
    assert action.approval is None
    assert "there is more than one decision or result for this action" in action.notes


def test_an_action_on_two_computers_contradicts_itself(save: Save) -> None:
    lines = [
        telemetry_line(decision(0, 0), **{"host.name": "DEV-PC"}),
        telemetry_line(result(1, 1), **{"host.name": "OTHER-PC"}),
    ]
    [action] = read_telemetry(save("\n".join(lines))).records
    assert "the events of this action name different computers" in action.notes


def test_the_alert_says_what_kind_of_place_was_touched(
    files: dict[Source, Path], save: Save
) -> None:
    text = json.dumps(alert(process_evidence(), categories=["Persistence"]))
    files[Source.ALERT] = save(text, "alert")
    [found] = read_evidence(files).alerts
    assert found.sensitive == (PERSISTENCE,)


@pytest.mark.parametrize("wrong", [5, "Persistence", [5], None, {}])
def test_unusual_alert_categories_do_not_break_the_import(
    files: dict[Source, Path], save: Save, wrong: Any
) -> None:
    files[Source.ALERT] = save(
        json.dumps(alert(process_evidence(), categories=wrong, mitreTechniques=wrong)), "alert"
    )
    assert len(read_evidence(files).alerts) == 1
