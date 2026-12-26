"""STAND-IN FOR AN AI CODING AGENT. This is not Claude Code and contains no AI.

It starts harmless commands through the shells and in the kind of wrapper Claude Code
uses, and writes telemetry with the documented field names. The Windows wrapper is
modelled on the one seen on Linux.

It also writes truth.json: which action really started which process. The matching code
never sees that file.
"""

import json
import os
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

BASH = r"C:\Program Files\Git\bin\bash.exe"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
LEAF = "python lab/matching/leaf.py"
WHO_AM_I = (
    "$p = Get-Process -Id $PID; "
    "@{label=$env:ASKANCE_LABEL; pid=$PID; started=$p.StartTime.ToUniversalTime().ToString('o')}"
    ' | ConvertTo-Json | Set-Content "$env:ASKANCE_OUT\\$env:ASKANCE_LABEL.json"'
)


class StandIn:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.lock = threading.Lock()
        self.count = 0
        self.truth: list[dict[str, Any]] = []
        snapshot = folder / "shell-snapshots" / "snapshot-bash-standin.sh"
        snapshot.parent.mkdir()
        snapshot.write_text("# empty\n", encoding="utf-8")
        self.source = "/" + snapshot.as_posix().replace(":", "", 1)
        self.telemetry = (folder / "telemetry.jsonl").open("w", encoding="utf-8", newline="\n")

    def log(self, name: str, **attributes: object) -> None:
        now = datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        with self.lock:
            line = {"event.name": name, "event.timestamp": now, **attributes}
            self.telemetry.write(json.dumps(line, ensure_ascii=False) + "\n")
            self.telemetry.flush()

    def wrap(self, command: str, before: str = "") -> list[str]:
        quoted = command.replace("'", "'\"'\"'")
        script = (
            f"source {self.source} 2>/dev/null || true && "
            f"shopt -u extglob 2>/dev/null || true && {before}"
            f"eval '{quoted}' && pwd -P >| /tmp/standin-cwd"
        )
        return [BASH, "-c", script]

    def start(self, arguments: list[str], label: str) -> subprocess.Popen[bytes]:
        environment = os.environ | {"ASKANCE_LABEL": label}
        return subprocess.Popen(
            arguments,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def decide(self, tool: str, command: str, decision: str, source: str) -> str:
        with self.lock:
            self.count += 1
            action_id = f"toolu_standin_{self.count:02}"
        self.log(
            "tool_decision",
            tool_use_id=action_id,
            tool_name=tool,
            decision=decision,
            source=source,
            tool_parameters=json.dumps({"full_command": command}, ensure_ascii=False),
        )
        return action_id

    def act(
        self,
        command: str,
        tool: str = "Bash",
        *,
        source: str = "user_temporary",
        background: bool = False,
    ) -> str:
        action_id = self.decide(tool, command, "accept", source)
        if tool == "Bash":
            arguments = self.wrap(command)
        else:
            arguments = [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", command]
        process = self.start(arguments, action_id)
        if not background:
            process.wait(timeout=60)
        self.log("tool_result", tool_use_id=action_id, tool_name=tool, success="true")
        return action_id

    def together(self, *commands: tuple[str, str], gap: float = 0) -> list[str]:
        """Run several actions at the same time."""
        found: dict[int, str] = {}

        def one(index: int, command: str, tool: str) -> None:
            found[index] = self.act(command, tool)

        threads = [
            threading.Thread(target=one, args=(index, *item)) for index, item in enumerate(commands)
        ]
        for thread in threads:
            thread.start()
            time.sleep(gap)
        for thread in threads:
            thread.join()
        return [found[index] for index in range(len(commands))]

    def expect(self, kind: str, title: str, link: str, alerts: dict[str, list[str]]) -> None:
        """``alerts`` maps the flagged process to the action or actions that fit."""
        number = sum(item["kind"] == kind for item in self.truth) + 1
        self.truth.append(
            {"kind": kind, "number": number, "title": title, "link": link, "alerts": alerts}
        )

    def run(self, title: str, *action_ids: str) -> None:
        self.expect("run", title, "confirmed", {action_id: [action_id] for action_id in action_ids})


def ten_runs(agent: StandIn) -> None:
    agent.run("One program, through Bash", agent.act(LEAF))
    agent.run("PowerShell, and the shell itself is flagged", agent.act(WHO_AM_I, "PowerShell"))
    agent.run(
        "A command that starts other processes",
        agent.act(f'powershell -NoProfile -Command "cmd /c {LEAF}"'),
    )
    agent.run(
        "A background command, flagged after the action closed",
        agent.act(f"sleep 3; {LEAF}", background=True),
    )
    agent.run(
        "Two actions at the same time",
        *agent.together((f"{LEAF} first", "Bash"), (f"{LEAF} second", "PowerShell")),
    )
    agent.run("The same command as run 1, again", agent.act(LEAF))
    agent.run("The parent is gone before the alert", agent.act(f"cmd //c start //b {LEAF}"))
    agent.decide("Bash", f"{LEAF} asked twice", "reject", "user_reject")
    time.sleep(0.5)
    agent.run("Rejected first, then approved", agent.act(f"{LEAF} asked twice"))
    agent.run(
        "Quotes, symbols and several lines",
        agent.act(
            "NAME='dev \"one\"'\n"
            'echo "C:\\temp\\ $NAME, 100% & <done> | é" > /dev/null\n'
            f'{LEAF} "it\'s $NAME"',
        ),
    )
    agent.run(
        "A short action inside a longer one",
        *agent.together((f"{LEAF} && sleep 3", "Bash"), (f"{LEAF} short", "Bash"), gap=0.5),
    )


def controls(agent: StandIn) -> None:
    """Cases where a confirmed link would be wrong."""

    def plant(arguments: list[str], label: str) -> str:
        """Start a process that no action describes, while an approved one is running."""
        approved = threading.Thread(target=agent.act, args=("sleep 3",))
        approved.start()
        time.sleep(0.5)
        running = f"toolu_standin_{agent.count:02}"
        agent.start(arguments, label).wait(timeout=60)
        approved.join()
        return running

    plant([BASH, "-c", LEAF], "planted-hook")
    title = "A planted hook runs during an approved action"
    agent.expect("control", title, "no action", {"planted-hook": []})

    running = plant(agent.wrap("sleep 3", before=f"{LEAF} && "), "planted-copy")
    title = "A planted hook hides inside a copy of the approved command"
    agent.expect("control", title, "unconfirmed", {"planted-copy": [running]})

    (agent.folder / "person-now").touch()  # capture.py now runs the same command by hand.
    agent.act(f"{LEAF} && sleep 4")
    title = "A person runs the same command in a normal terminal"
    agent.expect("control", title, "no agent", {"person": []})

    twins = agent.together((f"{LEAF} twin", "Bash"), (f"{LEAF} twin", "Bash"))
    title = "Two identical commands at the same moment"
    agent.expect("control", title, "ambiguous", {twin: [twin] for twin in twins})


if __name__ == "__main__":
    standin = StandIn(Path(sys.argv[1]))
    ten_runs(standin)
    controls(standin)
    text = json.dumps(standin.truth, indent=2) + "\n"
    (standin.folder / "truth.json").write_text(text, encoding="utf-8")
