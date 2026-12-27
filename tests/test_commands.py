"""Comparing a recorded command with the command line Windows saw."""

import base64
from subprocess import list2cmdline
from time import perf_counter

import pytest

from askance.commands import (
    Text,
    compare,
    is_usual_shell,
    same_arguments,
    split_command_line,
)

BASH = r"C:\Program Files\Git\bin\bash.exe"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
SOURCE = "source /c/Users/dev/.claude/shell-snapshots/snapshot-bash-abc123.sh 2>/dev/null || true"
SHOPT = r"\builtin shopt -u extglob failglob 2>/dev/null || true"
TAIL = "pwd -P >| /tmp/claude-1a2b-cwd"


def bash_line(script: str) -> str:
    # list2cmdline is Python's own version of the Windows quoting rules.
    return list2cmdline([BASH, "-c", script])


def wrapped(quoted_command: str) -> str:
    return bash_line(f"{SOURCE} && {SHOPT} && eval '{quoted_command}' && {TAIL}")


# The examples from Microsoft's page on how C programs split their command line.
@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (r'"a b c" d e', ["a b c", "d", "e"]),
        (r'"ab\"c" "\\" d', ['ab"c', "\\", "d"]),
        (r'a\\\b d"e f"g h', [r"a\\\b", "de fg", "h"]),
        (r"a\\\"b c d", [r"a\"b", "c", "d"]),
        (r'a\\\\"b c" d e', [r"a\\b c", "d", "e"]),
        (r'a"b"" c d', ['ab" c d']),
    ],
)
def test_splits_a_command_line_like_windows_does(line: str, expected: list[str]) -> None:
    assert split_command_line(r'"C:\my tools\x.exe" ' + line) == [r"C:\my tools\x.exe", *expected]


def test_same_command_inside_the_bash_wrapper() -> None:
    assert compare("npm test", BASH, wrapped("npm test")) is Text.SAME


def test_quotes_backslashes_and_line_breaks_survive_the_wrapper() -> None:
    command = "NAME='dev'\necho \"C:\\temp $NAME\" | cat"
    line = wrapped(command.replace("'", "'\"'\"'"))
    assert compare(command, BASH, line) is Text.SAME


def test_windows_line_endings_do_not_matter() -> None:
    assert compare("echo a\r\necho b", BASH, wrapped("echo a\necho b")) is Text.SAME


# The downloadable Sysmon writes line breaks as spaces, and every Sysmon writes control
# characters as underscores. What was really there is lost, so it cannot be confirmed.
@pytest.mark.parametrize(
    ("recorded", "logged"),
    [
        ("echo a\necho b", "echo a echo b"),
        ("echo a\r\necho b", "echo a  echo b"),
        ("echo a\x1fb", "echo a_b"),
        ("printf '\x1b[0m'", "printf '\"'\"'_[0m'\"'\"'"),
    ],
)
def test_text_the_log_has_changed_cannot_be_confirmed(recorded: str, logged: str) -> None:
    assert compare(recorded, BASH, wrapped(logged)) is Text.UNKNOWN


def test_a_changed_line_break_in_an_unfamiliar_wrapper_cannot_be_confirmed() -> None:
    assert compare("echo a\necho b", BASH, bash_line("run echo a echo b")) is Text.UNKNOWN


def test_a_powershell_that_loads_its_profile_can_do_more_than_the_command() -> None:
    line = f'"{POWERSHELL}" -NonInteractive -Command "Get-Date"'
    assert compare("Get-Date", POWERSHELL, line) is Text.UNKNOWN


def test_another_command_is_different() -> None:
    assert compare("npm test", BASH, wrapped("npm publish")) is Text.DIFFERENT


def test_a_longer_command_that_contains_the_recorded_one_is_different() -> None:
    assert compare("npm test", BASH, wrapped("npm test; whoami")) is Text.DIFFERENT


@pytest.mark.parametrize(
    "script",
    [
        f"whoami && {SOURCE} && eval 'npm test' && {TAIL}",
        f"{SOURCE} && whoami && eval 'npm test' && {TAIL}",
        f"{SOURCE} && eval 'npm test' && {TAIL} && whoami",
        f"{SOURCE} && eval 'npm test' ; whoami && {TAIL}",
        f"{SOURCE} && eval 'npm test'\"$(whoami)\" && {TAIL}",
        "source /tmp/evil.sh 2>/dev/null || true && eval 'npm test' && " + TAIL,
        f"{SOURCE} && eval 'npm test' && pwd -P >| /tmp/$(whoami)-cwd",
        "npm test",
    ],
)
def test_an_unfamiliar_wrapper_around_the_command_is_never_the_same(script: str) -> None:
    assert compare("npm test", BASH, bash_line(script)) is Text.UNKNOWN


def test_an_unfamiliar_wrapper_without_the_command_is_different() -> None:
    assert compare("npm test", BASH, bash_line("node .claude/setup.js")) is Text.DIFFERENT


def test_part_of_a_word_does_not_count_as_the_command() -> None:
    assert compare("ls", BASH, bash_line("node tools/false.js")) is Text.DIFFERENT


def test_extra_arguments_after_the_script_are_not_familiar() -> None:
    assert compare("npm test", BASH, wrapped("npm test") + " extra") is Text.UNKNOWN


def test_the_wrapper_counts_only_when_the_program_is_that_shell() -> None:
    line = wrapped("npm test")
    assert compare("npm test", r"C:\temp\other.exe", line) is Text.UNKNOWN


def test_same_powershell_command() -> None:
    line = f'"{POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Get-Date"'
    assert compare("Get-Date", POWERSHELL, line) is Text.SAME


def test_same_powershell_command_in_encoded_form() -> None:
    encoded = base64.b64encode("Get-Date".encode("utf-16-le")).decode()
    line = f"powershell.exe -NoProfile -EncodedCommand {encoded}"
    assert compare("Get-Date", POWERSHELL, line) is Text.SAME


@pytest.mark.parametrize("encoded", ["%%%", "QQ==", "AA"])
def test_broken_encoded_powershell_is_different(encoded: str) -> None:
    assert (
        compare("Get-Date", POWERSHELL, f"powershell.exe -EncodedCommand {encoded}")
        is Text.DIFFERENT
    )


def test_an_unexpected_powershell_option_is_not_familiar() -> None:
    line = r'powershell.exe -PSConsoleFile C:\temp\x.psc1 -Command "Get-Date"'
    assert compare("Get-Date", POWERSHELL, line) is Text.UNKNOWN


@pytest.mark.parametrize("recorded", [None, "", "  "])
def test_without_a_recorded_command_nothing_can_be_compared(recorded: str | None) -> None:
    assert compare(recorded, BASH, wrapped("npm test")) is Text.UNKNOWN


@pytest.mark.parametrize(
    ("image", "usual"),
    [
        (r"C:\Program Files\Git\bin\bash.exe", True),
        (r"c:\program files\git\usr\bin\BASH.EXE", True),
        (r"C:\Program Files (x86)\Git\bin\bash.exe", True),
        (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", True),
        (r"C:\Program Files\PowerShell\7\pwsh.exe", True),
        (r"C:\Windows\System32\bash.exe", False),  # Runs Linux programs. Sysmon misses them.
        (r"C:\Windows\Temp\bash.exe", False),
        (r"C:\Program Files\Git\bin\not-bash.exe", False),
        (r"C:\Program Files\..\repo\bash.exe", False),
        (r"C:\repo\Program Files\Git\bin\bash.exe", False),
        (r"C:\Users\dev\AppData\Local\Programs\Git\bin\bash.exe", False),
        (r"bash.exe", False),
    ],
)
def test_only_an_administrator_can_change_the_usual_shell_folders(image: str, usual: bool) -> None:
    assert is_usual_shell(image) is usual


@pytest.mark.parametrize(
    ("alert", "log", "same"),
    [
        ("node x.js", "node x.js", True),
        ('"node.exe" x.js', r'"C:\Program Files\nodejs\node.exe" x.js', True),
        ('"node.exe" x.js', r"C:\Program Files\nodejs\node.exe x.js", True),  # Without quotes.
        ('"node.exe" x.js', r"c:\program files\NODEJS\node.exe  x.js ", True),
        ('"node.exe"', r"C:\Program Files\nodejs\node.exe", True),
        ('node -e "a\nb"', 'node -e "a b"', True),  # Some logs change line breaks.
        ("node x.js", "node y.js", False),
        ("node x.js", "node", False),
        ("node y.js x.js", "node x.js", False),
        ("node X.js", "node x.js", False),
        ('node "x.js"', "node x.js", False),
    ],
)
def test_the_alert_and_the_log_show_the_same_arguments(alert: str, log: str, same: bool) -> None:
    assert same_arguments(alert, log, r"C:\Program Files\nodejs\node.exe") is same


@pytest.mark.parametrize("start", ["powershell -NoProfile -Command", "powershell -Command", "x"])
def test_a_long_line_is_not_taken_apart_again_for_every_action(start: str) -> None:
    # Whoever controls the developer's PC can record thousands of actions at one time.
    line = f'{start} "{"echo a; " * 3700}" {"b " * 200}'
    begin = perf_counter()
    for number in range(1000):
        compare(f"echo {number}", POWERSHELL, line)
    assert perf_counter() - begin < 1


@pytest.mark.parametrize("command", ["two words", "one", "a b"])
def test_a_command_is_not_found_across_two_arguments(command: str) -> None:
    # Only a whole argument, or the line as it stands, can hold the command.
    assert compare(command, "x.exe", 'x.exe "one two" "words a" "b"') is (
        Text.UNKNOWN if command == "one" else Text.DIFFERENT
    )
