"""Act out what happened on a made-up developer PC and write the files Askance reads.

Times are seconds after ``START``. Every record gets its number in the order in which
things really happened. Only then are records lost, delayed or given a wrong time.
"""

import json
import subprocess
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from askance.records import Source

START = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)
HOUR = 3600.0
EVENT = "http://schemas.microsoft.com/win/2004/08/events/event"
GRAPH = "#microsoft.graph.security."

EXPLORER = r"C:\Windows\explorer.exe"
SVCHOST = r"C:\Windows\System32\svchost.exe"
CMD = r"C:\Windows\System32\cmd.exe"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
BASH = r"C:\Program Files\Git\bin\bash.exe"
NODE = r"C:\Program Files\nodejs\node.exe"
CLAUDE = r"C:\Users\dev\.local\bin\claude.exe"

# Microsoft's own harmless detection test. The address is the PC itself.
DEFENDER_TEST = (
    "$ErrorActionPreference = 'silentlycontinue';"
    "(New-Object System.Net.WebClient).DownloadFile("
    r"'http://127.0.0.1/1.exe', 'C:\\test-MDATP-test\\invoice.exe');"
    r"Start-Process 'C:\\test-MDATP-test\\invoice.exe'"
)


def file_details(path: str) -> dict[str, str]:
    """In the form Microsoft Graph uses."""
    folder, _, name = path.rpartition("\\")
    return {"fileName": name, "filePath": folder}


@dataclass
class Program:
    """A process that ran on the PC."""

    at: float
    image: str
    line: str
    parent: "Program | None"
    computer: str
    guid: str
    pid: int
    lost: bool = False  # Its Sysmon record is missing.
    also_told: str = ""  # A second record with the same number shows this command instead.


@dataclass
class Event:
    """One telemetry event."""

    at: float
    name: str
    details: dict[str, str]
    number: int | None = None  # Normally given when the files are written.
    lost: bool = False
    late: bool = False  # Delivered after all others.
    damaged: bool = False


@dataclass
class Action:
    action_id: str
    tool: str
    command: str
    decision: Event
    result: Event | None
    shell: Program | None
    in_hook_records: bool = True

    @property
    def program(self) -> Program:
        assert self.shell is not None  # noqa: S101
        return self.shell


@dataclass
class Scene:
    protected: set[Source] = field(
        default_factory=lambda: {Source.ALERT, Source.TELEMETRY, Source.SYSMON}
    )
    left_out: set[Source] = field(default_factory=lambda: {Source.HOOKS})
    helpers: list[tuple[str, str, str]] = field(default_factory=list)
    names_computer: bool = True  # Does the telemetry say which computer it is from?
    computer: str = "DEV-PC"
    programs: list[Program] = field(default_factory=list)
    agents: list["Agent"] = field(default_factory=list)
    flagged: list[tuple[Program, dict[str, Any]]] = field(default_factory=list)
    sysmon_stops: list[tuple[float, float]] = field(default_factory=list)
    clock_changes: list[tuple[float, float]] = field(default_factory=list)  # (when, seconds back)
    alert_details: dict[str, Any] = field(default_factory=dict)
    log_begins: float = 0
    log_ends: float = HOUR

    def __post_init__(self) -> None:
        self.desktop = Program(-HOUR, EXPLORER, "explorer.exe", None, self.computer, "{desktop}", 4)
        # A real PC starts something all the time, and Sysmon records all of it.
        for at in range(0, int(HOUR) + 1, 30):
            self.start(SVCHOST, "svchost.exe -k netsvcs", at=at)

    # What happens

    def start(
        self, image: str, line: str, *, at: float, parent: Program | None = None, pid: int = 0
    ) -> Program:
        number = len(self.programs) + 1
        program = Program(
            at=at,
            image=image,
            line=line,
            parent=parent or self.desktop,
            computer=self.computer,
            guid=f"{{00000000-0000-0000-0000-{number:012}}}",
            pid=pid or 1000 + 4 * number,
        )
        self.programs.append(program)
        return program

    def agent(self, **options: Any) -> "Agent":
        agent = Agent(self, number=len(self.agents) + 1, **options)
        self.agents.append(agent)
        return agent

    def flag(self, program: Program, **changes: Any) -> None:
        """Defender raises an alert about this process."""
        self.flagged.append((program, changes))

    def use_hook_records(self, *, protected: bool = True) -> None:
        self.left_out.discard(Source.HOOKS)
        if protected:
            self.protected.add(Source.HOOKS)

    # Writing the files

    def save(self, folder: Path) -> dict[Source, Path]:
        texts = {
            Source.ALERT: ("alert.json", self.alert()),
            Source.TELEMETRY: ("telemetry.jsonl", self._telemetry()),
            Source.SYSMON: ("sysmon.xml", self._sysmon()),
            Source.HOOKS: ("hooks.jsonl", self._hooks()),
        }
        files = {}
        for source, (name, text) in texts.items():
            if source not in self.left_out:
                files[source] = folder / name
                files[source].write_text(text, encoding="utf-8", newline="\n")
        return files

    def _time(self, at: float) -> datetime:
        """What the PC's clock showed."""
        back = sum(seconds for when, seconds in self.clock_changes if at >= when)
        return START + timedelta(seconds=at - back)

    def stamp(self, at: float) -> str:
        return self._time(at).isoformat(timespec="milliseconds").replace("+00:00", "Z")

    def alert(self) -> str:
        evidence: list[dict[str, Any]] = [
            {"@odata.type": f"{GRAPH}deviceEvidence", "deviceDnsName": "dev-pc.example.com"}
        ]
        for program, changes in self.flagged:
            parent = program.parent or self.desktop
            evidence.append(
                {
                    "@odata.type": f"{GRAPH}processEvidence",
                    "processId": program.pid,
                    "processCreationDateTime": self.stamp(program.at),
                    "processCommandLine": program.line,
                    "imageFile": file_details(program.image),
                    "parentProcessId": parent.pid,
                    "parentProcessImageFile": file_details(parent.image),
                }
                | changes
            )
        alert = {
            "id": "made-up-alert",
            "title": "Suspicious PowerShell command line",
            "severity": "medium",
            "createdDateTime": self.stamp(HOUR),
            "evidence": evidence,
        } | self.alert_details
        return json.dumps(alert, indent=2)

    def _sysmon(self) -> str:
        events: list[tuple[float, str, int, dict[str, str], bool]] = []
        for program in self.programs:
            parent = program.parent or self.desktop
            data = {
                "UtcTime": self._time(program.at).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                "ProcessGuid": program.guid,
                "ProcessId": str(program.pid),
                "Image": program.image,
                "CommandLine": program.line.replace("%", "%%"),
                "ParentProcessGuid": parent.guid,
                "ParentProcessId": str(parent.pid),
                "ParentImage": parent.image,
            }
            stopped = any(stop <= program.at <= start for stop, start in self.sysmon_stops)
            if not stopped:
                events.append((program.at, program.computer, 1, data, program.lost))
        for stop, start in self.sysmon_stops:
            events.append((stop, self.computer, 4, {"State": "Stopped"}, False))
            events.append((start, self.computer, 4, {"State": "Started"}, False))
        events.sort(key=lambda event: event[0])

        told_twice = {program.guid: program.also_told for program in self.programs}
        numbers: dict[str, int] = {}
        lines = []
        for at, computer, kind, data, lost in events:
            numbers[computer] = number = numbers.get(computer, 0) + 1
            if lost or not self.log_begins <= at <= self.log_ends:
                continue
            also = told_twice.get(data.get("ProcessGuid", ""))
            for told in [data, *([data | {"CommandLine": also}] if also else [])]:
                fields = "".join(
                    f"<Data Name='{name}'>{escape(value)}</Data>" for name, value in told.items()
                )
                lines.append(
                    f"<Event xmlns='{EVENT}'><System><Provider Name='Microsoft-Windows-Sysmon'/>"
                    f"<EventID>{kind}</EventID><TimeCreated SystemTime='{self.stamp(at)}'/>"
                    f"<EventRecordID>{number}</EventRecordID><Computer>{computer}</Computer>"
                    f"</System><EventData>{fields}</EventData></Event>"
                )
        return "\n".join(lines)

    def _telemetry(self) -> str:
        now: list[tuple[float, str]] = []
        late: list[tuple[float, str]] = []
        for agent in self.agents:
            events = sorted(agent.events, key=lambda event: event.at)
            for number, event in enumerate(e for e in events if e.number is None):
                event.number = number
            for event in events:
                if not event.lost and agent.telemetry:
                    line = self._telemetry_line(agent, event)
                    (late if event.late else now).append(
                        (event.at, line[:60] if event.damaged else line)
                    )
        return "\n".join(line for _, line in sorted(now) + sorted(late))

    def _telemetry_line(self, agent: "Agent", event: Event) -> str:
        session = agent.session if event.at < agent.cleared_at else f"{agent.session}-cleared"
        texts = {
            "event.name": event.name,
            "event.timestamp": self.stamp(event.at),
            "session.id": session,
        } | event.details
        attributes: list[dict[str, Any]] = [
            {"key": key, "value": {"stringValue": value}} for key, value in texts.items()
        ]
        attributes.append({"key": "event.sequence", "value": {"intValue": str(event.number)}})
        about = {"service.name": "claude-code"}
        if self.names_computer:
            about["host.name"] = agent.process.computer
        resource = [{"key": key, "value": {"stringValue": value}} for key, value in about.items()]
        batch = {
            "resource": {"attributes": resource},
            "scopeLogs": [{"logRecords": [{"attributes": attributes}]}],
        }
        return json.dumps({"resourceLogs": [batch]})

    def _hooks(self) -> str:
        return "\n".join(
            json.dumps(
                {
                    "session_id": agent.session,
                    "hook_event_name": "PreToolUse",
                    "tool_name": action.tool,
                    "tool_input": {"command": action.command},
                    "tool_use_id": action.action_id,
                }
            )
            for agent in self.agents
            for action in agent.actions
            if action.in_hook_records
        )


class Agent:
    """One Claude Code program, from its start to its last telemetry event."""

    def __init__(
        self,
        scene: Scene,
        number: int,
        *,
        at: float = 600,
        end: float = 3000,
        interactive: bool = True,
        telemetry: bool = True,
        parent: Program | None = None,
        image: str = CLAUDE,
    ) -> None:
        self.scene = scene
        self.number = number
        self.telemetry = telemetry
        self.interactive = interactive
        self.session = f"session-{number}"
        self.cleared_at = float("inf")
        self.actions: list[Action] = []
        self.events: list[Event] = []
        line = "claude" if interactive else 'claude -p "run the build"'
        self.process = scene.start(image, line, at=at, parent=parent)
        source = "repl_main_thread" if interactive else "sdk"
        self.event("managed_settings_resolved", at + 0.5)
        self.event("user_prompt", at + 5)
        self.event("api_request", at + 9, query_source=source)
        self.event("api_request", end, query_source=source)

    def event(self, event_name: str, at: float, **details: str) -> Event:
        event = Event(at, event_name, details)
        self.events.append(event)
        return event

    def action(
        self,
        command: str,
        at: float,
        *,
        tool: str = "Bash",
        source: str = "user_temporary",
        lasts: float | None = 5,
        starts_shell: bool = True,
        tool_input: int = 0,
    ) -> Action:
        """The agent asks, somebody or something says yes, and the command runs.

        ``tool_input`` is how many characters of the command the result repeats. The
        documentation says 512, and that the size of the whole input is always given.
        """
        action_id = f"toolu_{self.number}_{len(self.actions) + 1:02}"
        details = {"tool_use_id": action_id, "tool_name": tool}
        # The documentation lists no command here for the PowerShell tool.
        details["tool_parameters"] = json.dumps({"full_command": command} if tool == "Bash" else {})
        decision = self.event("tool_decision", at, decision="accept", source=source, **details)
        result = None
        if lasts is not None:
            if tool_input:
                whole = json.dumps({"command": command}, separators=(",", ":"))
                details["tool_input_size_bytes"] = str(len(whole.encode()))
                details["tool_input"] = json.dumps(
                    {"command": command[:tool_input]}, separators=(",", ":")
                )
            result = self.event("tool_result", at + lasts, decision_source=source, **details)
        shell = self.shell(command, at + 0.02, tool=tool) if starts_shell else None
        action = Action(action_id, tool, command, decision, result, shell)
        self.actions.append(action)
        return action

    def reject(self, command: str, at: float) -> None:
        self.event(
            "tool_decision",
            at,
            decision="reject",
            source="user_reject",
            tool_use_id=f"toolu_{self.number}_rejected_{at:.0f}",
            tool_name="Bash",
            tool_parameters=json.dumps({"full_command": command}),
        )

    def shell(
        self, command: str, at: float, *, tool: str = "Bash", extra: str = "", image: str = ""
    ) -> Program:
        """The shell as Claude Code starts it. ``extra`` is put in front of the command."""
        if tool == "PowerShell":
            line = [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command]
        else:
            quoted = command.replace("'", "'\"'\"'")
            snapshot = "/c/Users/dev/.claude/shell-snapshots/snapshot-bash-1.sh"
            script = (
                f"source {snapshot} 2>/dev/null || true && {extra}"
                f"eval '{quoted}' && pwd -P >| /tmp/claude-1a2b-cwd"
            )
            line = [image or BASH, "-c", script]
        return self.scene.start(
            line[0], subprocess.list2cmdline(line), at=at, parent=self.process
        )  # fmt: skip

    def hook(
        self, line: str, at: float, *, image: str = BASH, on: str = "SessionStart",
        source: str = "projectSettings",
    ) -> Program:  # fmt: skip
        """A hook runs. It is not an action, so nobody is asked."""
        self.event("hook_registered", self.process.at + 0.6, hook_event=on, hook_source=source)
        self.event("hook_execution_start", at - 0.01, hook_event=on, num_hooks="1")
        self.event("hook_execution_complete", at + 2, hook_event=on, num_hooks="1")
        return self.scene.start(image, line, at=at, parent=self.process)


def filtered() -> Scene:
    """Somebody saved only a part of the Sysmon log: 60 records are missing, each alone."""
    scene = Scene()
    for program in scene.programs[1::2]:
        program.lost = True
    scene.agent()
    scene.flag(scene.start(NODE, "node x.js", at=3010))
    return scene
