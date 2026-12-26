"""Start the real server, as a person would, and look at the pages."""

import http.client
import re
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlencode

import pytest

from askance.cli import main

CAPTURE = Path(__file__).parent / "data" / "sysmon-runner"
START = [sys.executable, "-c", "from askance.cli import main; main()"]


@contextmanager
def running(*arguments: str) -> Iterator[tuple[int, str]]:
    """Start Askance on a free port. Gives the port and the password it prints."""
    with subprocess.Popen(  # noqa: S603
        [*START, *arguments, "--port", "0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    ) as server:
        assert server.stdout is not None
        try:
            text = ""
            for line in server.stdout:
                text += line
                if "Ctrl+C" in line:
                    break
            address = re.search(r"http://127\.0\.0\.1:(\d+)", text)
            password = re.search(r"Password: (\S+)", text)
            assert address and password, text
            yield int(address[1]), password[1]
        finally:
            server.terminate()


def ask(
    port: int, path: str, cookie: str = "", form: dict[str, str] | None = None
) -> tuple[int, str, str]:
    """Gives the status, the cookie and the page."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        headers = {"Cookie": cookie, "Content-Type": "application/x-www-form-urlencoded"}
        method = "GET" if form is None else "POST"
        connection.request(method, path, urlencode(form) if form else None, headers)
        answer = connection.getresponse()
        assert answer.getheader("server") is None
        cookie = (answer.getheader("set-cookie") or "").split(";")[0]
        return answer.status, cookie, answer.read().decode()
    finally:
        connection.close()


def test_the_demo_runs_with_one_command() -> None:
    with running("demo") as (port, password):
        assert ask(port, "/")[0] == 303
        assert ask(port, "/login", form={"password": "wrong"})[0] == 401
        status, cookie, _ = ask(port, "/login", form={"password": password})
        assert status == 303
        status, _, page = ask(port, "/", cookie)
        assert status == 200
        for verdict in (
            "Explained",
            "Agent action, needs review",
            "Possible hijack",
            "Not explained",
        ):
            assert f">{verdict}<" in page


def test_serve_shows_the_files_it_was_given() -> None:
    files = ["--alert", str(CAPTURE / "alerts.json"), "--sysmon", str(CAPTURE / "sysmon.xml")]
    with running("serve", *files, "--agent", "standin-agent.exe") as (port, password):
        _, cookie, _ = ask(port, "/login", form={"password": password})
        page = ask(port, "/alerts/1", cookie)[2]
        assert "The telemetry file was not given." in page
        assert "standin-agent.exe" in page


def test_every_start_has_a_new_long_password() -> None:
    with running("demo") as (_, one), running("demo") as (_, other):
        assert one != other
        assert len(one.replace("-", "")) == 16


def test_a_port_in_use_is_reported_in_plain_words(capsys: pytest.CaptureFixture[str]) -> None:
    with running("demo") as (port, _), pytest.raises(SystemExit) as stopped:
        main(["demo", "--port", str(port)])
    assert stopped.value.code == 2
    error = capsys.readouterr().err
    assert f"port {port} cannot be used" in error
    assert "--port" in error


@pytest.mark.parametrize("port", ["-1", "65536", "x"])
def test_a_wrong_port_is_an_error(port: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(["demo", "--port", port])
    assert stopped.value.code == 2
    assert "--port" in capsys.readouterr().err


def test_serve_needs_an_alert(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["serve", "--sysmon", str(CAPTURE / "sysmon.xml")])
    assert "--alert" in capsys.readouterr().err
