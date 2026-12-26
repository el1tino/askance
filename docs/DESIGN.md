# Design

This describes what Askance is meant to become. Only the project setup exists today.
Product facts were checked against official documentation on 26 December 2026. Facts
marked **to test** come from documentation or reasoning and have not been seen in our
lab yet.

## The problem

AI coding agents run commands that look like an attacker's, so they set off security
rules written for people. Attackers can also hide behind an agent, for example with a
start-up hook planted in a repository. The analyst sees the same alert in both cases.

Askance compares the alert with its own record of what the agent did and answers two
separate questions:

1. **Who did it?** Did this process come from the agent?
2. **Was it expected?** Did a person approve this exact action?

## The four verdicts

| Verdict | When |
|---|---|
| **Explained** | The process leads back to the agent, it matches a recorded action, a person approved that exact action, it is not on the sensitive list, and the record is complete |
| **Agent action, needs review** | It matches a recorded action, but the action was allowed automatically or is on the sensitive list |
| **Possible hijack** | The process leads back to the agent and the recorder was working, but no recorded action matches and it is not a known helper process |
| **Not explained** | There is no link to the agent, or the evidence is missing or incomplete. The verdict always says which |

Rules:

1. Not explained is the default. Every other verdict has to be proven.
2. If several actions could match, the most cautious verdict wins.
3. If the recorder was silent around the alert, the verdict is never Explained.
4. An approval counts only if a person approved that specific action. Saved rules,
   session-wide permissions and automatic modes count as automatic.
5. The sensitive list starts with credential stores, saved browser data, start-up and
   persistence locations, and switching off security tools.
6. Verdicts come from fixed rules. No AI model decides or changes one.
7. Askance never closes, changes or hides an alert.
8. Every verdict shows its reasons, its evidence and what is missing.

## Matching an alert to an action

1. Take the process ID, start time, command line and parent from the alert.
2. Find that process in the Sysmon records, using process ID and start time together.
3. Walk up the parents by Sysmon's process GUID, because Windows reuses process IDs.
4. If the chain reaches Claude Code, take the agent's **direct child** in the chain.
5. Match that child to a recorded action by time (see below). The command text is
   supporting evidence only, because agents wrap commands in a shell.
6. If nothing matches, check the known helpers: Claude Code's own helper processes,
   approved MCP servers and administrator hooks. A hook from a project folder is not
   a known helper.

### Which time to match on

The "before" hook runs before the permission prompt, not when the command starts. If a
person thinks for two minutes before clicking yes, that hook is two minutes early.

Askance therefore uses a window for each action:

- **Opens** at the permission decision in the telemetry.
- **Closes** at the result event. A background or unfinished action stays open.

The direct child must start inside that window. If two actions have overlapping
windows and the command text cannot separate them, rule 2 applies.

## Where the evidence comes from

| Source | What it gives | Weakness |
|---|---|---|
| Hooks before and after each action | The action, its ID and its result | Sent from the user's account, so it can be faked |
| Claude Code telemetry | Who or what decided, joined on the same action ID | Same account. Sent in batches, every 5 seconds by default |
| Sysmon | Every process start and end, with parents | Does not know about agents or approvals |
| Defender alert | What was flagged | Shows the process and its direct parent only |

### Reading the approval

Telemetry gives each decision a source:

| Source | Meaning | Askance treats it as |
|---|---|---|
| `user_temporary` | A person clicked yes, once or for the session | A person approved this action |
| `user_permanent` | A person clicked "yes, and don't ask again" | A person approved this action |
| `config` | A rule, mode or earlier session-wide yes decided | Automatic |
| `hook` | A hook decided | Automatic |
| missing | No decision was received | Evidence incomplete |

The click counts only for the action it was made on. Later actions covered by the same
saved rule or session-wide yes should arrive as `config`. **To test.**

### Recognising a planted hook

At session start, telemetry lists each hook and where it was set: administrator
settings, user settings or project. A project hook in that list is direct evidence for
Possible hijack, next to the missing action.

Claude Code holds back hooks until a person trusts the folder. In the demo, the person
opens the test repository and accepts that prompt, as many people would. In
non-interactive mode (`claude -p`) there is no prompt and the hook simply runs.

## Keeping data sources separate

The first versions read made-up data from files. Real alerts and live collection may
come later, so where data comes from is kept apart from what is decided about it:

```text
file import  ─┐
Graph import ─┼─>  common records  ─>  matching  ─>  verdict
live recorder ┘
```

- An **importer** reads one source and turns it into common records: alert, process
  event, agent action, approval decision and recorder status.
- **Matching and verdict code** sees only common records. It never opens a file, calls
  a network or checks which source a record came from.
- Each record keeps its source name, original ID and original time, so a verdict can
  show its evidence.
- An importer never guesses. If a source lacks a field, the field stays empty and the
  verdict treats it as missing evidence.

A new source then needs one new importer and no change to matching or verdicts. When
this code exists, a test will fail if matching or verdict code imports an importer.

The risk: matching that works on made-up data may still fail on real events. If it
does, matching and verdict code may need changes, however clean the separation is.

## Parts

**Recorder** (developer's PC, only if live collection is added)

- A Windows service under its own account.
- Receives hooks and telemetry over the local network interface and reads Sysmon.
- Removes secrets before anything leaves the PC. Sends the cleaned command and a keyed
  fingerprint for matching.
- Numbers its events and sends a regular "still alive" signal, so gaps are visible.
- Never blocks the agent. Web hooks wait up to 600 seconds by default, so ours set a
  timeout of a second or two.

**Evidence server** (another machine)

- An append-only, hash-chained log for each device, with a command that checks it.
- A separate credential for each device.
- Deletes data after 30 days by default, without breaking the chain check.
- Imports from files first. Microsoft Graph may follow, with the read-only
  `SecurityAlert.Read.All` permission.
- Runs the verdict engine and serves the web page.

**Web page**

- An alert list, and one page per alert with the verdict, reasons, timeline, process
  chain, approval and evidence quality. All recorded text is treated as hostile.

Everything is Python. The server uses FastAPI, SQLite and server-rendered pages, and
runs in Docker.

### Living next to Defender's own hooks

Hooks and telemetry settings go in administrator-managed settings. By default, Claude
Code reads only the highest-ranked managed source and ignores the rest, so two products
that use different sources can switch each other off. Merging has to be turned on with
`managedSourcesBehavior: "merge"` (Claude Code 2.1.242 or later).

Defender's AI agent protection needs a Plan 2 or E5-level licence, so a Defender for
Business lab cannot confirm that both work side by side.

## Limits

- Someone who controls the user's account could try to send fake events. Checking which
  process sent them, and comparing hooks, telemetry and Sysmon, makes this harder. It
  does not solve it.
- An administrator-level attacker can stop the recorder. Askance can show the gap, not
  prevent it.
- A person can approve something harmful. Explained means the origin is known, not that
  it is safe.
- It is being built on made-up data. Until it has been tested with real alerts, nobody
  can say it works on them. Later tests would be in a lab, not in a real company.

## To test on a real machine

1. Does a saved or session-wide yes really show up as `config` on later actions?
2. A person can type `! command` inside Claude Code. The documentation read does not
   say whether hooks or telemetry record it. If they do not, Askance would wrongly call it
   a possible hijack.
3. Hooks in a user's own settings are neither administrator nor project hooks. They
   should count as unknown until we have seen how they look.
4. Microsoft's test command keeps its PowerShell window open. The agent may wait for it
   until a timeout, which would leave the action's window open for a long time.
5. Defender may not raise a new alert for every repeat of the same test.
6. How closely do the start times from Defender, Sysmon and Claude Code agree?

## Sources

- Claude Code: [hooks](https://code.claude.com/docs/en/hooks),
  [telemetry](https://code.claude.com/docs/en/monitoring-usage),
  [managed settings](https://code.claude.com/docs/en/managed-settings)
- Microsoft:
  [built-in Sysmon](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/overview),
  [process evidence in Graph](https://learn.microsoft.com/en-us/graph/api/resources/security-processevidence),
  [Defender for Business](https://learn.microsoft.com/en-us/defender-business/mdb-overview),
  [AI agent runtime protection](https://learn.microsoft.com/en-us/defender-endpoint/configure-ai-agent-runtime-protection)
