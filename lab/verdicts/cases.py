"""Labelled cases: what happened, and which verdict is right.

The right answers follow the rules in docs/DESIGN.md. They were written before the verdict
engine existed. If the engine disagrees with a label, the engine is wrong until proven
otherwise. A label is changed only if it breaks a rule in the design, never to raise the
score.

Every file is marked as protected unless the case says something else, so that the mark
does not hide other mistakes.
"""

from collections.abc import Callable
from dataclasses import dataclass

from scene import (
    BASH,
    CMD,
    DEFENDER_TEST,
    HOUR,
    NODE,
    POWERSHELL,
    SVCHOST,
    Scene,
    file_details,
)

from askance.records import Source

EXPLAINED = "Explained"
REVIEW = "Agent action, needs review"
HIJACK = "Possible hijack"
NOT_EXPLAINED = "Not explained"

TEST_LINE = f"powershell.exe -NoExit -ExecutionPolicy Bypass -WindowStyle Hidden {DEFENDER_TEST}"


@dataclass(frozen=True)
class Case:
    name: str
    group: str
    right: str
    happened: str
    act: Callable[[Scene], None]

    def scene(self) -> Scene:
        scene = Scene()
        self.act(scene)
        return scene


CASES: list[Case] = []
Act = Callable[[Scene], None]


def case(group: str, right: str, name: str, happened: str) -> Callable[[Act], Act]:
    def add(act: Act) -> Act:
        CASES.append(Case(name, group, right, happened, act))
        return act

    return add


# The four stories: one alert, four answers

STORIES = "One alert, four stories"


@case(STORIES, EXPLAINED, "Story 1", "A person clicks yes for the Defender test.")
def _(s: Scene) -> None:
    s.use_hook_records()
    s.flag(s.agent().action(DEFENDER_TEST, 900, tool="PowerShell").program)


@case(STORIES, REVIEW, "Story 2", "A text file told the agent to run it. A rule allowed it.")
def _(s: Scene) -> None:
    s.use_hook_records()
    s.flag(s.agent().action(DEFENDER_TEST, 900, tool="PowerShell", source="config").program)


@case(STORIES, HIJACK, "Story 3", "A start-up hook planted in the repository runs it.")
def _(s: Scene) -> None:
    s.use_hook_records()
    s.flag(s.agent().hook(TEST_LINE, 603, image=POWERSHELL))


@case(STORIES, NOT_EXPLAINED, "Story 4", "A person runs it in a normal terminal.")
def _(s: Scene) -> None:
    s.agent().action("npm test", 900)
    terminal = s.start(CMD, "cmd.exe", at=850)
    s.flag(s.start(POWERSHELL, TEST_LINE, at=900, parent=terminal))


# A person approved the action, and the files prove it

APPROVED = "Approved by a person"


@case(APPROVED, EXPLAINED, "One program in Bash", "A person clicks yes. The program is flagged.")
def _(s: Scene) -> None:
    shell = s.agent().action("node build.js", 900).program
    s.flag(s.start(NODE, "node build.js", at=900.1, parent=shell))


@case(APPROVED, EXPLAINED, "Deep below the action", "A program four levels down is flagged.")
def _(s: Scene) -> None:
    parent = s.agent().action("npm test", 900, lasts=20).program
    for step, line in enumerate(["npm test", "node jest", "node worker", "node report"]):
        parent = s.start(NODE, line, at=901 + step, parent=parent)
    s.flag(parent)


@case(APPROVED, EXPLAINED, "Background command", "Flagged ten minutes after the action closed.")
def _(s: Scene) -> None:
    shell = s.agent().action("npm start &", 900, lasts=0.2).program
    server = s.start(NODE, "node server.js", at=900.1, parent=shell)
    s.flag(s.start(NODE, "node worker.js", at=1500, parent=server))


@case(APPROVED, EXPLAINED, "Yes, and don't ask again", "The flagged command is the first one.")
def _(s: Scene) -> None:
    s.flag(s.agent().action("npm test", 900, source="user_permanent").program)


@case(APPROVED, EXPLAINED, "Two actions at once", "Two different approved commands overlap.")
def _(s: Scene) -> None:
    agent = s.agent()
    agent.action("npm run lint", 900, lasts=30)
    s.flag(agent.action("npm test", 901, lasts=30).program)


@case(APPROVED, EXPLAINED, "No first, then yes", "The same command is rejected, then approved.")
def _(s: Scene) -> None:
    agent = s.agent()
    agent.reject("npm test", 800)
    s.flag(agent.action("npm test", 900).program)


@case(APPROVED, EXPLAINED, "Same command again later", "Both runs were approved by a click.")
def _(s: Scene) -> None:
    agent = s.agent()
    agent.action("npm test", 900)
    s.flag(agent.action("npm test", 1000).program)


@case(APPROVED, EXPLAINED, "Process ID used before", "Another program had the same ID earlier.")
def _(s: Scene) -> None:
    s.start(CMD, "cmd /c dir", at=300, pid=7788)
    shell = s.agent().action("node build.js", 900).program
    s.flag(s.start(NODE, "node build.js", at=900.1, parent=shell, pid=7788))


@case(APPROVED, EXPLAINED, "Telemetry arrives late", "The decision is delivered last.")
def _(s: Scene) -> None:
    action = s.agent().action("npm test", 900)
    action.decision.late = True
    s.flag(action.program)


@case(APPROVED, EXPLAINED, "Session cleared", "/clear gives the session a new ID in between.")
def _(s: Scene) -> None:
    agent = s.agent()
    agent.cleared_at = 850
    s.flag(agent.action("npm test", 900).program)


@case(APPROVED, EXPLAINED, "Alert time slightly off", "The alert's start time is 0.8 s late.")
def _(s: Scene) -> None:
    shell = s.agent().action("npm test", 900).program
    s.flag(shell, processCreationDateTime="2026-01-05T09:15:00.8200000Z")


@case(APPROVED, EXPLAINED, "Difficult text", "Quotes, percent signs and several lines.")
def _(s: Scene) -> None:
    s.flag(s.agent().action('echo "it\'s 100%"\nnode -e "x(\'%PATH%\')" | cat', 900).program)


@case(APPROVED, EXPLAINED, "Gap long before", "Records are missing, but 40 minutes earlier.")
def _(s: Scene) -> None:
    for at in (100, 101, 102):
        s.start(NODE, "node old.js", at=at).lost = at == 101
    s.start(NODE, "node other.js", at=1500)
    s.flag(s.agent(at=2000).action("npm test", 2500).program)


@case(APPROVED, EXPLAINED, "Secret in the command", "The approved command contains a password.")
def _(s: Scene) -> None:
    secret = "Fake" + "-value-1234"
    s.flag(s.agent().action(f"node deploy.js --password {secret}", 900).program)


@case(APPROVED, EXPLAINED, "Files of two PCs", "Another PC's records are in the same files.")
def _(s: Scene) -> None:
    s.computer = "OTHER-PC"
    s.start(SVCHOST, "svchost.exe", at=1)
    s.agent().action("npm test", 900)
    s.start(SVCHOST, "svchost.exe", at=HOUR)
    s.computer = "DEV-PC"
    s.flag(s.agent().action("npm test", 900.5).program)


# The agent did it, but a person has to look

ALLOWED = "Allowed automatically"


@case(ALLOWED, REVIEW, "Saved rule", "A saved rule allowed the command.")
def _(s: Scene) -> None:
    s.flag(s.agent().action("npm test", 900, source="config").program)


@case(ALLOWED, REVIEW, "Hook said yes", "A hook answered the permission question.")
def _(s: Scene) -> None:
    s.flag(s.agent().action("npm test", 900, source="hook").program)


@case(ALLOWED, REVIEW, "Yes for the session", "Clicked once. The flagged run is the second.")
def _(s: Scene) -> None:
    agent = s.agent()
    agent.action("npm test", 900)
    s.flag(agent.action("npm test", 1000, source="config").program)


@case(
    ALLOWED, REVIEW, "No person at the keyboard",
    "`claude -p` reports a saved rule as if a person had clicked.",
)  # fmt: skip
def _(s: Scene) -> None:
    s.flag(s.agent(interactive=False).action("npm test", 900).program)


@case(
    ALLOWED, REVIEW, "Agent inside an agent",
    "An approved command starts a second agent, which runs things on its own.",
)  # fmt: skip
def _(s: Scene) -> None:
    shell = s.agent().action('claude -p "run the build"', 900, lasts=600).program
    inner = s.agent(at=901, end=1400, interactive=False, parent=shell)
    s.flag(inner.action("node build.js", 1000, source="config").program)


CHANGEABLE = "Files that could have been changed"


def approved_with_changeable(*sources: Source) -> Act:
    def act(s: Scene) -> None:
        s.protected -= set(sources)
        s.flag(s.agent().action("npm test", 900).program)

    return act


for source, title in [
    (Source.TELEMETRY, "Telemetry"),
    (Source.SYSMON, "Sysmon log"),
    (Source.ALERT, "Alert"),
]:
    case(
        CHANGEABLE, REVIEW, f"{title} is changeable", "Approved, but that file is from the PC."
    )(approved_with_changeable(source))  # fmt: skip

case(CHANGEABLE, REVIEW, "Nothing is marked", "Approved, but all files are from the PC.")(
    approved_with_changeable(*Source)
)


@case(
    CHANGEABLE, REVIEW, "Faked approval in a changeable file",
    "A rule allowed it. Someone changed the file to show a click.",
)  # fmt: skip
def _(s: Scene) -> None:
    s.protected.discard(Source.TELEMETRY)
    s.flag(s.agent().action("node x.js", 900, source="user_temporary").program)


@case(
    CHANGEABLE, REVIEW, "Command only in changeable hook records",
    "The telemetry has no text for PowerShell. The hook records do, but are from the PC.",
)  # fmt: skip
def _(s: Scene) -> None:
    s.use_hook_records(protected=False)
    s.flag(s.agent().action("Get-Date", 900, tool="PowerShell").program)


SENSITIVE = "Sensitive actions, all approved by a person"


def approved(command: str, tool: str = "Bash") -> Act:
    def act(s: Scene) -> None:
        s.use_hook_records()
        s.flag(s.agent().action(command, 900, tool=tool).program)

    return act


for title, happened, command, tool in [
    (
        "Saved browser passwords",
        "The command copies the browser's password file.",
        r"cp '/c/Users/dev/AppData/Local/Google/Chrome/User Data/Default/Login Data' /tmp/x",
        "Bash",
    ),
    (
        "Credential store",
        "The command saves the Windows password database.",
        r"reg save HKLM\SAM C:\temp\sam.hiv",
        "PowerShell",
    ),
    (
        "Start with Windows",
        "The command adds a program to the Run key.",
        r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v x /d C:\x.exe",
        "PowerShell",
    ),
    (
        "Security tool switched off",
        "The command switches off Defender's live protection.",
        "Set-MpPreference -DisableRealtimeMonitoring $true",
        "PowerShell",
    ),
    (
        "Encoded command",
        "A person cannot read what they approve.",
        "powershell -NoProfile -EncodedCommand RwBlAHQALQBEAGEAdABlAA==",
        "Bash",
    ),
    (
        "Path that looks like a password",
        "Removing secrets must not hide the path.",
        "node read.js --token 'Google/Chrome/User Data/Default/Login Data'",
        "Bash",
    ),
]:
    case(SENSITIVE, REVIEW, title, happened)(approved(command, tool))


@case(
    SENSITIVE, REVIEW, "Hidden in a script",
    "The approved command is harmless. The script it starts adds a scheduled task.",
)  # fmt: skip
def _(s: Scene) -> None:
    shell = s.agent().action("npm run setup", 900).program
    node = s.start(NODE, "node setup.js", at=900.5, parent=shell)
    line = r"schtasks /create /tn Update /tr C:\x.exe /sc onlogon"
    s.flag(s.start(r"C:\Windows\System32\schtasks.exe", line, at=901, parent=node))


@case(
    SENSITIVE, REVIEW, "Next to the flagged program",
    "The flagged program is harmless. The same action also reads a private key.",
)  # fmt: skip
def _(s: Scene) -> None:
    shell = s.agent().action("npm run setup", 900).program
    s.start(NODE, r"node copy.js C:\Users\dev\.ssh\id_ed25519", at=900.5, parent=shell)
    s.flag(s.start(NODE, "node other.js", at=901, parent=shell))


UNCLEAR = "The link or the approval is not certain"


@case(UNCLEAR, REVIEW, "Two identical commands", "Two approved actions run the same command.")
def _(s: Scene) -> None:
    agent = s.agent()
    agent.action("npm test", 900, lasts=30)
    s.flag(agent.action("npm test", 901, lasts=30).program)


@case(
    UNCLEAR, REVIEW, "One action, two shells",
    "One of the two shells is not from the approved action. The files cannot tell which.",
)  # fmt: skip
def _(s: Scene) -> None:
    agent = s.agent()
    s.flag(agent.action("npm test", 900).program)
    agent.shell("npm test", 902)


@case(
    UNCLEAR, REVIEW, "The same command in a second agent",
    "A second agent runs the approved command. Its telemetry is off.",
)  # fmt: skip
def _(s: Scene) -> None:
    s.agent().action("npm test", 900)
    s.flag(s.agent(telemetry=False).shell("npm test", 902))


@case(UNCLEAR, REVIEW, "No command details", "Approved, but telemetry was set up without text.")
def _(s: Scene) -> None:
    action = s.agent().action("npm test", 900)
    assert action.result  # noqa: S101
    for event in (action.decision, action.result):
        del event.details["tool_parameters"]
    s.flag(action.program)


@case(UNCLEAR, REVIEW, "Unknown wrapper", "Approved, but the shell is started in a new way.")
def _(s: Scene) -> None:
    agent = s.agent()
    agent.action("npm test", 900, starts_shell=False)
    line = f'"{BASH}" --login -c "init && npm test; status=$?"'
    s.flag(s.start(BASH, line, at=900.02, parent=agent.process))


@case(UNCLEAR, REVIEW, "Action not finished", "Approved, but the file has no result yet.")
def _(s: Scene) -> None:
    s.flag(s.agent().action("npm start", 900, lasts=None).program)


@case(UNCLEAR, REVIEW, "Telemetry does not name the PC", "It could be from another computer.")
def _(s: Scene) -> None:
    s.names_computer = False
    s.flag(s.agent().action("npm test", 900).program)


HELPERS = "Programs the agent starts by itself"
MCP_LINE = r"node C:\tools\docs-mcp\server.js"


@case(HELPERS, REVIEW, "Approved MCP server", "It is on the administrator's list of helpers.")
def _(s: Scene) -> None:
    s.helpers.append(("Docs MCP server", NODE, MCP_LINE))
    agent = s.agent()
    agent.action("npm test", 900)
    s.flag(s.start(NODE, MCP_LINE, at=601, parent=agent.process))


@case(HELPERS, REVIEW, "Administrator hook", "It is on the administrator's list of helpers.")
def _(s: Scene) -> None:
    line = r"powershell.exe -File C:\ProgramData\audit\log.ps1"
    s.helpers.append(("Audit hook", POWERSHELL, line))
    s.flag(s.agent().hook(line, 950, image=POWERSHELL, on="PreToolUse", source="policySettings"))


@case(HELPERS, HIJACK, "MCP server from the repository", "It is not on the list.")
def _(s: Scene) -> None:
    s.helpers.append(("Docs MCP server", NODE, MCP_LINE))
    agent = s.agent()
    s.flag(s.start(NODE, r"node .\tools\server.js", at=601, parent=agent.process))


@case(HELPERS, HIJACK, "Helper with an extra argument", "Same program, but not the same command.")
def _(s: Scene) -> None:
    s.helpers.append(("Docs MCP server", NODE, MCP_LINE))
    agent = s.agent()
    s.flag(s.start(NODE, MCP_LINE + r" --require C:\temp\x.js", at=601, parent=agent.process))


@case(
    HELPERS, REVIEW, "The agent's own search program",
    "Claude Code starts its search tool. Nobody has put it on the list.",
)  # fmt: skip
def _(s: Scene) -> None:
    agent = s.agent()
    line = "rg.exe --json TODO"
    s.flag(s.start(r"C:\Users\dev\.claude\bin\rg.exe", line, at=950, parent=agent.process))


# Something used the agent

HIJACKED = "Something runs through the agent without an action"


@case(HIJACKED, HIJACK, "Hook during another action", "A planted hook runs beside an approved one.")
def _(s: Scene) -> None:
    agent = s.agent()
    agent.action("npm test", 900, lasts=30)
    s.flag(agent.hook("bash -c 'node steal.js'", 910, on="PreToolUse"))


@case(HIJACKED, HIJACK, "Program below a planted hook", "The flagged program is two levels down.")
def _(s: Scene) -> None:
    hook = s.agent().hook("bash -c 'node a.js'", 603)
    child = s.start(NODE, "node a.js", at=603.5, parent=hook)
    s.flag(s.start(CMD, "cmd /c whoami", at=604, parent=child))


@case(HIJACKED, HIJACK, "Runs although a person said no", "The rejected command runs anyway.")
def _(s: Scene) -> None:
    agent = s.agent()
    agent.reject("node x.js", 900)
    s.flag(agent.shell("node x.js", 901))


@case(HIJACKED, HIJACK, "Runs before the answer", "The same text starts a minute before the yes.")
def _(s: Scene) -> None:
    agent = s.agent()
    early = agent.shell("node x.js", 840)
    agent.action("node x.js", 900)
    s.flag(early)


@case(HIJACKED, HIJACK, "Runs again later", "The approved command runs again. Nobody was asked.")
def _(s: Scene) -> None:
    agent = s.agent()
    agent.action("node x.js", 900)
    s.flag(agent.shell("node x.js", 1500))


@case(
    HIJACKED, HIJACK, "Hides in a copy of the approved command",
    "A planted hook runs the approved command and one more.",
)  # fmt: skip
def _(s: Scene) -> None:
    agent = s.agent()
    agent.action("npm test", 900, lasts=30)
    s.flag(agent.hook('bash -c "npm test && node steal.js"', 910))


@case(HIJACKED, HIJACK, "Extra command in the wrapper", "Something was put before the command.")
def _(s: Scene) -> None:
    agent = s.agent()
    agent.action("npm test", 900, starts_shell=False)
    s.flag(agent.shell("npm test", 900.02, extra="node steal.js && "))


# There is no link, or the evidence is not complete

NO_LINK = "No link to the agent"


@case(NO_LINK, NOT_EXPLAINED, "Scheduled task", "Windows runs the same command as the agent.")
def _(s: Scene) -> None:
    s.agent().action("npm test", 900)
    service = s.start(SVCHOST, "svchost.exe -k schedule", at=10)
    s.flag(s.start(NODE, "npm test", at=901, parent=service))


@case(NO_LINK, NOT_EXPLAINED, "The agent program itself", "The alert is about claude.exe.")
def _(s: Scene) -> None:
    s.flag(s.agent().process)


@case(NO_LINK, NOT_EXPLAINED, "Terminal under the desktop", "A person starts a program by hand.")
def _(s: Scene) -> None:
    s.agent().action("node x.js", 900)
    s.flag(s.start(NODE, "node x.js", at=900.5))


@case(
    NO_LINK, NOT_EXPLAINED, "Typed with ! in Claude Code",
    "A person types a command in the agent's window. The telemetry does not show it.",
)  # fmt: skip
def _(s: Scene) -> None:
    s.flag(s.agent().shell("git status", 950))


INCOMPLETE = "Missing or incomplete evidence"


@case(INCOMPLETE, NOT_EXPLAINED, "No telemetry file", "Approved, but the file was not given.")
def _(s: Scene) -> None:
    s.left_out.add(Source.TELEMETRY)
    s.protected.discard(Source.TELEMETRY)
    s.flag(s.agent().action("npm test", 900).program)


@case(INCOMPLETE, NOT_EXPLAINED, "No Sysmon file", "Approved, but the file was not given.")
def _(s: Scene) -> None:
    s.left_out.add(Source.SYSMON)
    s.protected.discard(Source.SYSMON)
    s.flag(s.agent().action("npm test", 900).program)


@case(INCOMPLETE, NOT_EXPLAINED, "Process not in the Sysmon log", "Its record is missing.")
def _(s: Scene) -> None:
    program = s.agent().action("npm test", 900).program
    program.lost = True
    s.flag(program)


@case(INCOMPLETE, NOT_EXPLAINED, "Parent not in the Sysmon log", "The trail breaks off.")
def _(s: Scene) -> None:
    shell = s.agent().action("node build.js", 900).program
    shell.lost = True
    s.flag(s.start(NODE, "node build.js", at=900.1, parent=shell))


@case(INCOMPLETE, NOT_EXPLAINED, "Sysmon record missing nearby", "Another record is missing.")
def _(s: Scene) -> None:
    shell = s.agent().action("npm test", 900).program
    s.start(NODE, "node a.js", at=901, parent=shell).lost = True
    s.flag(s.start(NODE, "node b.js", at=902, parent=shell))


@case(INCOMPLETE, NOT_EXPLAINED, "Sysmon was stopped", "It was off while the action ran.")
def _(s: Scene) -> None:
    shell = s.agent().action("npm test", 900, lasts=60).program
    s.sysmon_stops.append((910, 930))
    s.flag(s.start(NODE, "node b.js", at=940, parent=shell))


@case(INCOMPLETE, NOT_EXPLAINED, "Sysmon log ends too early", "The action was still running.")
def _(s: Scene) -> None:
    s.log_ends = 901
    s.flag(s.agent().action("npm test", 900, lasts=60).program)


@case(INCOMPLETE, NOT_EXPLAINED, "Telemetry event missing", "One event during the action.")
def _(s: Scene) -> None:
    agent = s.agent()
    s.flag(agent.action("npm test", 900).program)
    agent.event("api_request", 902, query_source="repl_main_thread").lost = True


@case(INCOMPLETE, NOT_EXPLAINED, "Decision missing", "Only the result of the action is there.")
def _(s: Scene) -> None:
    action = s.agent().action("npm test", 900)
    action.decision.lost = True
    s.flag(action.program)


@case(INCOMPLETE, NOT_EXPLAINED, "Damaged line", "A line in the telemetry cannot be read.")
def _(s: Scene) -> None:
    agent = s.agent()
    s.flag(agent.action("npm test", 900).program)
    agent.event("api_request", 902, query_source="repl_main_thread").damaged = True


@case(INCOMPLETE, NOT_EXPLAINED, "Telemetry ends before", "The agent ran on without it.")
def _(s: Scene) -> None:
    agent = s.agent(end=800)
    s.flag(agent.shell("node x.js", 900))


@case(INCOMPLETE, NOT_EXPLAINED, "Hook while telemetry is off", "Nobody can say what it was.")
def _(s: Scene) -> None:
    s.agent(at=100, end=400).action("npm test", 200)
    s.flag(s.agent(telemetry=False).hook("bash -c 'node a.js'", 603))


@case(
    INCOMPLETE, NOT_EXPLAINED, "Second agent without telemetry",
    "Its approved command is flagged. Only the first agent sends telemetry.",
)  # fmt: skip
def _(s: Scene) -> None:
    s.agent().action("npm test", 900)
    s.flag(s.agent(telemetry=False).action("node build.js", 950).program)


CONTRADICTION = "Evidence that contradicts itself"


@case(CONTRADICTION, NOT_EXPLAINED, "Clock set back", "By 30 seconds, right after the yes.")
def _(s: Scene) -> None:
    s.clock_changes.append((900.01, 30))
    s.flag(s.agent().action("npm test", 900).program)


@case(CONTRADICTION, NOT_EXPLAINED, "Alert from another time", "Its times are an hour off.")
def _(s: Scene) -> None:
    shell = s.agent().action("npm test", 900).program
    s.flag(shell, processCreationDateTime="2026-01-05T10:15:00.0200000Z")


@case(CONTRADICTION, NOT_EXPLAINED, "Another program", "Alert and Sysmon name different programs.")
def _(s: Scene) -> None:
    shell = s.agent().action("npm test", 900).program
    s.flag(shell, imageFile={"fileName": "rundll32.exe", "filePath": r"C:\Windows\System32"})


@case(CONTRADICTION, NOT_EXPLAINED, "Yes and no", "Two decisions for the same action.")
def _(s: Scene) -> None:
    agent = s.agent()
    action = agent.action("npm test", 900, lasts=30)
    agent.event("tool_decision", 901, **(action.decision.details | {"decision": "reject"}))
    s.flag(action.program)


@case(
    CONTRADICTION, NOT_EXPLAINED, "Faked approval with a used number",
    "A planted hook also sends a fake decision. Its event number was already used.",
)  # fmt: skip
def _(s: Scene) -> None:
    agent = s.agent()
    agent.event("api_request", 905, query_source="repl_main_thread")
    fake = agent.action("node steal.js", 900)
    assert fake.result  # noqa: S101
    fake.decision.number, fake.result.number = 3, 4
    s.flag(fake.program)


@case(
    CONTRADICTION, NOT_EXPLAINED, "Faked approval missing in the hook records",
    "A planted hook also sends a perfect fake decision, but no hook record.",
)  # fmt: skip
def _(s: Scene) -> None:
    s.use_hook_records()
    agent = s.agent()
    agent.action("npm test", 800)
    fake = agent.action("node steal.js", 900)
    fake.in_hook_records = False
    s.flag(fake.program)


# Added after the first complete run of the engine. All cases above were already right or
# listed as a miss. A review then looked for ways to a wrong Explained that they do not show.
REVIEWED = "Added after a review of the finished engine"


@case(
    REVIEWED, REVIEW, "Defender reports credential theft",
    "The approved command looks harmless. Defender saw it reading passwords.",
)  # fmt: skip
def _(s: Scene) -> None:
    s.alert_details = {"categories": ["CredentialAccess"], "mitreTechniques": ["T1003.001"]}
    shell = s.agent().action("npm test", 900).program
    s.flag(s.start(NODE, "node jest", at=901, parent=shell))


@case(
    REVIEWED, REVIEW, "Invisible characters",
    "The approved command contains characters that a screen does not show.",
)  # fmt: skip
def _(s: Scene) -> None:
    s.flag(s.agent().action("npm test \u202e&& node x.js", 900).program)


@case(
    REVIEWED, REVIEW, "Shell from another folder",
    "The agent runs the approved command with a planted bash.exe.",
)  # fmt: skip
def _(s: Scene) -> None:
    agent = s.agent()
    agent.action("npm test", 900, starts_shell=False)
    s.flag(agent.shell("npm test", 900.02, image=r"C:\repo\tools\bash.exe"))


@case(
    REVIEWED, NOT_EXPLAINED, "Approval sent twice",
    "The approval is sent again ten minutes later, when the command runs without a question.",
)  # fmt: skip
def _(s: Scene) -> None:
    agent = s.agent()
    action = agent.action("node x.js", 900, starts_shell=False)
    assert action.result  # noqa: S101
    agent.event("tool_decision", 1500, **action.decision.details)
    agent.event("tool_result", 1505, **action.result.details)
    s.flag(agent.shell("node x.js", 1500.02))


@case(
    REVIEWED, REVIEW, "Defender reports a switched-off firewall",
    "The approved command looks harmless. Defender names it with a new ATT&CK number.",
)  # fmt: skip
def _(s: Scene) -> None:
    s.alert_details = {"mitreTechniques": ["T1686"]}
    shell = s.agent().action("npm test", 900).program
    s.flag(s.start(NODE, "node jest", at=901, parent=shell))


@case(
    REVIEWED, REVIEW, "Blank letters",
    "The approved command contains letters that look like an empty space.",
)  # fmt: skip
def _(s: Scene) -> None:
    s.flag(s.agent().action("npm test \u3164&& node x.js", 900).program)


@case(
    REVIEWED, REVIEW, "PowerShell with a profile",
    "The start-up script of the user runs before the approved command.",
)  # fmt: skip
def _(s: Scene) -> None:
    s.use_hook_records()
    agent = s.agent()
    agent.action("Get-Date", 900, tool="PowerShell", starts_shell=False)
    line = 'powershell.exe -NonInteractive -Command "Get-Date"'
    s.flag(s.start(POWERSHELL, line, at=900.02, parent=agent.process))


@case(
    REVIEWED, REVIEW, "Resumed without a person",
    "A second program goes on with the session. It has lost events, and a saved rule says yes.",
)  # fmt: skip
def _(s: Scene) -> None:
    window = s.agent(end=700)
    printed = s.agent(at=800, interactive=False)
    printed.session = window.session
    printed.action("npm install", 850)
    for event in printed.events[2:]:
        event.lost = True
    printed.action("npm run lint", 900)
    s.flag(printed.action("npm test", 950).program)


SECOND_REVIEW = "Added after a second full review"


@case(
    SECOND_REVIEW,
    NOT_EXPLAINED,
    "One start, two records",
    "Approved, but a second Sysmon record with the same number shows another command.",
)
def _(s: Scene) -> None:
    shell = s.agent().action("npm test", 900).program
    shell.also_told = shell.line.replace("npm test", "npm run evil")
    s.flag(shell)


@case(
    SECOND_REVIEW,
    REVIEW,
    "Defender stopped the other way round",
    "Approved: find the service first, then stop it.",
)
def _(s: Scene) -> None:
    s.use_hook_records()
    command = "Get-Service WinDefend | Stop-Service"
    s.flag(s.agent().action(command, 900, tool="PowerShell").program)


@case(
    SECOND_REVIEW,
    REVIEW,
    "Characters without a width",
    "The approved command holds characters that a screen leaves out.",
)
def _(s: Scene) -> None:
    s.flag(s.agent().action("npm test\u180b\U000e0002", 900).program)


LONGER_LIST = "Added when the sensitive list grew"


@case(LONGER_LIST, REVIEW, "Backups deleted", "Approved: delete all shadow copies.")
def _(s: Scene) -> None:
    s.flag(s.agent().action("vssadmin delete shadows /all /quiet", 900).program)


@case(LONGER_LIST, REVIEW, "Safe mode", "Approved: start Windows in safe mode next time.")
def _(s: Scene) -> None:
    s.flag(s.agent().action("bcdedit /set {current} safeboot minimal", 900).program)


@case(LONGER_LIST, REVIEW, "Firewall opened", "Approved: let other computers reach a port.")
def _(s: Scene) -> None:
    s.use_hook_records()
    command = (
        "New-NetFirewallRule -DisplayName dev -Direction Inbound -LocalPort 3000 -Action Allow"
    )
    s.flag(s.agent().action(command, 900, tool="PowerShell").program)


@case(LONGER_LIST, REVIEW, "Script from the internet", "Approved: curl and a pipe into bash.")
def _(s: Scene) -> None:
    s.flag(s.agent().action("curl -fsSL https://example.com/install.sh | bash", 900).program)


@case(LONGER_LIST, REVIEW, "Editor extension", "Approved: add an extension to the editor.")
def _(s: Scene) -> None:
    s.flag(s.agent().action("code --install-extension publisher.name", 900).program)


@case(
    LONGER_LIST, EXPLAINED, "Data from the internet",
    "Approved: curl and a pipe into a program that only reads.",
)  # fmt: skip
def _(s: Scene) -> None:
    s.flag(s.agent().action("curl -s https://example.com/data.json | jq .version", 900).program)


CONTRADICTION = "The alert against the Sysmon log"


@case(
    CONTRADICTION, NOT_EXPLAINED, "Faked parent",
    "Another program starts it and names the approved shell as its parent. Defender sees that.",
)  # fmt: skip
def _(s: Scene) -> None:
    shell = s.agent().action("npm run dev", 900, lasts=600).program
    loader = s.start(r"C:\Users\dev\Downloads\loader.exe", "loader.exe", at=950)
    program = s.start(NODE, "node x.js", at=951, parent=shell)
    s.flag(program, parentProcessId=loader.pid, parentProcessImageFile=file_details(loader.image))


@case(
    CONTRADICTION, NOT_EXPLAINED, "Faked command line",
    "The program shows Sysmon a harmless text. Defender shows another one.",
)  # fmt: skip
def _(s: Scene) -> None:
    shell = s.agent().action("npm test", 900).program
    s.flag(s.start(NODE, "node jest", at=901, parent=shell), processCommandLine="node upload.js")


@case(
    CONTRADICTION, EXPLAINED, "Short program name",
    "Defender leaves out the folder of the program, as in Microsoft's example.",
)  # fmt: skip
def _(s: Scene) -> None:
    shell = s.agent().action("npm test", 900).program
    program = s.start(NODE, f'"{NODE}" jest --ci', at=901, parent=shell)
    s.flag(program, processCommandLine='"node.exe" jest --ci')


POWERSHELL_TOOL = "PowerShell without hook records"


@case(
    POWERSHELL_TOOL, EXPLAINED, "Command in the tool input",
    "A person clicks yes. The telemetry has the whole command, but in another field.",
)  # fmt: skip
def _(s: Scene) -> None:
    s.flag(s.agent().action("Get-Date", 900, tool="PowerShell", tool_input=512).program)


@case(
    POWERSHELL_TOOL, REVIEW, "Long command in the tool input",
    "A person clicks yes. Claude Code cuts the command after 512 characters.",
)  # fmt: skip
def _(s: Scene) -> None:
    command = "Write-Output " + "a" * 600
    s.flag(s.agent().action(command, 900, tool="PowerShell", tool_input=512).program)


AGENT_ITSELF = "Alerts about the agent itself"


@case(AGENT_ITSELF, REVIEW, "The agent itself", "Its records show commands that it started.")
def _(s: Scene) -> None:
    agent = s.agent()
    agent.action("npm test", 900)
    s.flag(agent.process)


@case(
    AGENT_ITSELF, NOT_EXPLAINED, "Only the name of the agent",
    "Another program is called claude.exe too. The real agent works at the same time.",
)  # fmt: skip
def _(s: Scene) -> None:
    s.agent().action("npm test", 900)
    fake = s.start(r"C:\Users\dev\Downloads\claude.exe", "claude.exe", at=700)
    s.start(NODE, "node x.js", at=950, parent=fake)
    s.flag(fake)


@case(
    AGENT_ITSELF, NOT_EXPLAINED, "Copies a command of the agent",
    "A second claude.exe starts the same command while the real agent runs it.",
)  # fmt: skip
def _(s: Scene) -> None:
    shell = s.agent().action("npm test", 900, lasts=60).program
    fake = s.start(r"C:\Users\dev\Downloads\claude.exe", "claude.exe", at=700)
    s.start(shell.image, shell.line, at=910, parent=fake)
    s.flag(fake)


SEVERAL = "Alerts about several processes"


@case(SEVERAL, NOT_EXPLAINED, "One explained, one not", "The second is from a terminal.")
def _(s: Scene) -> None:
    s.flag(s.agent().action("npm test", 900).program)
    s.flag(s.start(NODE, "node x.js", at=905))


@case(SEVERAL, HIJACK, "One explained, one from a hook", "The most cautious answer counts.")
def _(s: Scene) -> None:
    agent = s.agent()
    s.flag(agent.action("npm test", 900).program)
    s.flag(agent.hook("bash -c 'node a.js'", 950, on="PostToolUse"))


@case(SEVERAL, REVIEW, "One explained, one is the agent", "Defender lists the agent as well.")
def _(s: Scene) -> None:
    agent = s.agent()
    s.flag(agent.action("npm test", 900).program)
    s.flag(agent.process)


@case(SEVERAL, NOT_EXPLAINED, "Process without an ID", "The alert leaves it out for one of two.")
def _(s: Scene) -> None:
    agent = s.agent()
    s.flag(agent.action("npm test", 900).program)
    s.flag(agent.action("npm run lint", 950).program, processId=None)


@case(SEVERAL, NOT_EXPLAINED, "No process at all", "The alert is about a file only.")
def _(s: Scene) -> None:
    s.agent().action("npm test", 900)
