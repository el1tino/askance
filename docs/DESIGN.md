# Design

This describes what Askance is meant to become. The README says what works today.
Product facts were checked against official documentation on 26 December 2026. Facts
marked **to test** have not been seen on a real developer machine.

## The problem

AI coding agents run commands that look like an attacker's, so they set off security
rules written for people. Attackers can also hide behind an agent, for example with a
start-up hook planted in a repository. The analyst sees the same alert in both cases.

Askance compares the alert with records of what the agent did and answers two separate
questions:

1. **Who did it?** Did this process come from the agent?
2. **Was it expected?** Did a person approve this exact action?

## Version one

Version one reads exported files and gives a verdict. It installs nothing on the
developer's PC, collects nothing live and connects to no other service.

| File | Needed for Explained | What it gives | Weakness |
|---|---|---|---|
| Defender alert | Yes | What was flagged | Shows the process and its direct parent only |
| Claude Code telemetry | Yes | Each action, and who or what decided | Sent from the user's account, so it can be faked |
| Sysmon process events | Yes | Every process start and end, with parents | Knows nothing about agents or approvals |
| Claude Code hook records | No | The full command of each action | Sent from the user's account, so they can be faked |

### Protected and changeable files

Every file is marked when it is handed to Askance:

- **Protected:** exported from a separate log system, out of reach of the developer's PC.
- **Changeable:** copied from the developer's PC. This is the default.

Someone who controls the PC could edit a changeable file to make an attack look
approved. So if a needed file is changeable or missing, the verdict is never Explained:

- Needed file **missing**: Not explained.
- Needed file **changeable**, and everything else fits: Agent action, needs review.

The mark is a statement by the person who exported the file. Askance cannot check it.
It also only says that the file was not changed afterwards, not that every event in it
was true when it was sent.

## The four verdicts

| Verdict | When |
|---|---|
| **Explained** | The process leads back to the agent, it matches a recorded action, a person approved that exact action, it is not on the sensitive list, the record is complete, and every needed file is protected |
| **Agent action, needs review** | It matches a recorded action, but the action was allowed automatically, is on the sensitive list, or rests on a changeable file |
| **Possible hijack** | The process leads back to the agent and telemetry covers that time, but no recorded action matches and it is not a known helper process |
| **Not explained** | There is no link to the agent, or the evidence is missing or incomplete. The verdict always says which |

Rules:

1. Not explained is the default. Every other verdict has to be proven.
2. If several actions could match, the most cautious verdict wins.
3. If a file has a gap around the alert, or does not cover that time, the verdict is
   never Explained.
4. An approval counts only if a person approved that specific action. Saved rules,
   session-wide permissions and automatic modes count as automatic.
5. If a needed file is changeable or missing, the verdict is never Explained.
6. The sensitive list starts with credential stores, saved browser data, start-up and
   persistence locations, and switching off security tools.
7. Verdicts come from fixed rules. No AI model decides or changes one.
8. Askance never closes, changes or hides an alert.
9. Every verdict shows its reasons, its evidence and what is missing.

### How the rules are applied

Askance checks these in order, and the first one that fits decides:

| Check | Verdict |
|---|---|
| A needed file is missing | Not explained |
| The flagged process is not clearly in the Sysmon log, or the alert names another program | Not explained |
| The flagged program is the agent itself, and a recorded action clearly fits a program it started | Agent action, needs review |
| The trail does not reach the agent, or the flagged program only has the agent's name | Not explained |
| No recorded action fits, but the program is a known helper | Agent action, needs review |
| No recorded action fits, and the telemetry has a gap or does not cover that time | Not explained |
| No recorded action fits, and the telemetry covers that time | Possible hijack |
| An action fits, but a file has a gap or does not cover the whole time from the decision to the flagged process, or the records contradict each other | Not explained |
| An action fits, but there is any doubt (below) | Agent action, needs review |
| One action fits by time and text, and a person approved it | Explained |

If thousands of recorded actions fit, or the agent ran thousands of hooks, the page shows the
first five and the first of each kind, and says how many more there are. All of them count.

A doubt is any of these: the link is not confirmed, no person clicked yes, something matches
the sensitive list, a needed file is changeable, the action has no result yet, a file does not
name the computer, or the shell is not in one of the usual folders.

If an alert is about several processes, the most cautious verdict counts: Possible hijack,
then Not explained, then needs review, then Explained.

The results: [Verdict test](VERDICTS.md).

### The sensitive list

The list is in [sensitive.py](../src/askance/sensitive.py). It covers the four kinds from rule
6 and four more:

- **Text a person cannot read**, such as Base64 commands or invisible characters. Nobody can
  approve what they cannot read.
- **Code run straight from the internet**, such as `curl ... | bash` or `irm ... | iex`. Nobody has
  seen what it does. `curl ... | jq` only reads data and is not on the list.
- **The firewall changed**, for example with `New-NetFirewallRule`.
- **A Windows backup or boot setting changed**, for example with `vssadmin delete shadows` or
  `bcdedit /set`.

An extension for the code editor counts as a start-up location, because it starts with the editor.

Askance checks the recorded command and every program the action started, not only the
flagged one. It also uses what Defender says: an alert about credential access or persistence
is never Explained, however harmless the command looks.

The list knows the usual names and spellings, such as both names of a Windows service. It cannot
be complete. For example, a script that is first saved and then started in a second step is not
seen as code from the internet. An approved action that harms in a way the list does not know is Explained.

### Known helpers

The administrator gives Askance a list of programs the agent may start by itself, such as
approved MCP servers. The program's full path and its exact command line must match. The list
starts empty, and it must not come from the developer's PC. A known helper gives Agent action,
needs review, because nobody approved that single start.

## Matching an alert to an action

1. Take the process ID, start time, command line and parent from the alert.
2. Find that process in the Sysmon records, using process ID and start time together. If
   Windows used the same ID twice within a second, the program's name decides.
3. Compare what the alert says about it with the Sysmon record. See
   [The alert against Sysmon](#the-alert-against-sysmon).
4. Walk up the parents by Sysmon's process GUID, because Windows reuses process IDs.
5. If the chain reaches Claude Code, take the agent's **direct child** in the chain.
6. Match that child to a recorded action by time **and** command text.
7. If nothing matches, check the known helpers: Claude Code's own helper processes,
   approved MCP servers and administrator hooks. A hook from a project folder is not
   a known helper.

### The alert against Sysmon

A program can fake its parent and its command line. Defender and Sysmon watch in different ways,
so one of them may see what the other does not. If they disagree about the program, its parent or
its command line, the verdict is never Explained, and the page shows both.

- Only the text after the program's name is compared. Microsoft's own example shows that Defender
  can leave out the folder there.
- If the alert says nothing about one of these, nothing is compared. A file with fewer details is
  not suspicious.

On a real Windows machine, 17 test programs reported their own parent and command line. All 17
agreed with Sysmon, so ordinary programs do not look suspicious there. Nobody here has tested what
Defender reports, or which faked parents it really notices. **To test.**

### Time

The "before" hook runs before the permission prompt, not when the command starts. If a
person thinks for two minutes before clicking yes, that hook is two minutes early. So
each action gets a window:

- **Opens** at the permission decision in the telemetry.
- **Closes** at the result event. An unfinished action stays open.

The direct child must start inside that window.

### Command text

Time alone is not enough. A planted hook can start a process while an approved action is
running, and it would fall inside that action's window. Text alone is not enough either,
because the same command can run twice.

Claude Code wraps each command in a shell. Askance unwraps it and compares it with the
recorded command:

- **Same text:** the link is confirmed.
- **Different text:** not this action.
- **Cannot be confirmed:** the record has no command, the command sits in a wrapper Askance
  does not know completely, or Sysmon changed or cut the text. A PowerShell without
  `-NoProfile` also counts as unknown, because the user's start-up script runs first. The link
  is unconfirmed. It can support Agent action, needs review, but never Explained.

- **No decision in the telemetry:** nobody can say when the action was allowed to start, so
  the link is unconfirmed as well.

One action starts one shell. If two shells have the same text, at least one of them is not
explained by the action, so neither link is confirmed. If one shell has exactly the recorded
text, another shell with that text **and more** is not from this action at all.

The shell must be in a folder that only an administrator can change, such as
`C:\Program Files\Git`. The agent looks for a shell by name, and a planted `bash.exe` could do
anything with an approved command.

This was tested on real Sysmon records: see [Matching test](MATCHING.md).

Telemetry contains commands only when `OTEL_LOG_TOOL_DETAILS=1` is set. For Bash there is a field
with the full command. For the PowerShell tool there is only `tool_input`, which is cut after 512
characters. Askance uses it if the recorded size shows that it is complete. Longer PowerShell
commands need hook records. **To test.**

### Approval

Telemetry gives each decision a source:

| Source | Meaning | Askance treats it as |
|---|---|---|
| `user_temporary` | A person clicked yes, once or for the session | A person approved this action, but only in an interactive session |
| `user_permanent` | A person clicked "yes, and don't ask again" | A person approved this action, but only in an interactive session |
| `config` | A rule, mode or earlier session-wide yes decided | Automatic |
| `hook` | A hook decided | Automatic |
| missing | No decision in the file | Evidence incomplete |

The click counts only for the action it was made on. In an interactive session, later actions
covered by the same saved rule or session-wide yes arrive as `config`. **To test.**

Without a person at the prompt (`claude -p` and the Agent SDK), the documentation says that
Claude Code reports later actions under the same rule as if they had been clicked too. So a
click counts only if the telemetry shows an interactive session: other events of the same
program have a `query_source` that starts with `repl_main_thread`. Otherwise it is not clear
whether a person approved, and the action needs review. The same applies if two programs used
one session and the events do not show which of them sent the click.

### Recognising a planted hook

At session start, telemetry lists each hook and where it was set: administrator
settings, user settings or project. A project hook in that list is direct evidence for
Possible hijack, next to the missing action.

Claude Code holds back hooks until a person trusts the folder. In the demo, the person
opens the test repository and accepts that prompt, as many people would. In
non-interactive mode (`claude -p`) there is no prompt and the hook simply runs.

## Keeping data sources separate

Other sources may be added later, so where data comes from is kept apart from what is
decided about it:

```text
file import  ──>  common records  ──>  matching  ──>  verdict  ──>  web page
```

- An **importer** reads one source and turns it into common records.
- **Matching and verdict code** sees only common records. It never opens a file, calls a
  network or checks which source a record came from.
- Records keep their original ID and time, so a verdict can show its evidence. The mark,
  the time covered and the gaps are kept for each file.
- An importer never guesses. If a source lacks a field, or two records disagree about it,
  the field stays empty and counts as missing evidence.
- Secrets are removed during import, before anything is kept or shown. The same secret
  gets the same placeholder, so command texts can still be compared.
- The sensitive list must be checked during import, **before** secrets are removed, because
  a placeholder could hide the path that makes an action sensitive. The verdict code then
  sees only the result.

How each file is read, and how gaps are found: [File import](IMPORT.md).

A test fails if matching or verdict code imports an importer.

Everything is Python.

## Web page

`askance serve` shows an alert list and one page per alert, with the verdict, the reasons, a
timeline, who approved it, the process chain and the evidence quality. `askance demo` does the same with
made-up files. The page only shows what the verdict code decided.

**Two accounts.** The main part of an alert page puts what the agent recorded next to what
Windows recorded, in the order of time. One row decides, and its shape shows whether both
accounts meet. The alert list shows the same shape in small. The Windows side is always full. The
agent's side is:

| Shape | Meaning |
|---|---|
| Full, and joined to the other side | Both accounts fit, and the verdict is Explained |
| A frame, joined to the other side | An action fits, but something is open |
| A dashed hole | The agent started the program, but no action is recorded for it |
| Empty | There is no link to the agent, or the Sysmon log has no clear record of the program |

The shape follows from the verdict and the match. It decides nothing. Words always say the same,
so nobody needs the shape or the color. The page follows the light or dark setting of the PC, and
a test checks that all text has enough contrast in both. The shapes also stay visible in the high
contrast mode of Windows. The page can be printed for a ticket.

**Recorded text is hostile.** Whoever controls the developer's PC can choose what a command, a
program name or an alert title says. So:

- Every recorded text is escaped, and the browser is told to run no scripts at all. The pages
  need none.
- Copied text always has its own look: a blue background and another font. Nothing that
  Askance says itself looks like that.
- The verdict stays at the top of the page, however long a copied title is.
- Recorded names inside a sentence of Askance get quotes if they are unusual. Recorded commands
  never stand inside a sentence.
- Characters that nobody can see are shown as codes, such as `\u202e`.
- A long text is cut, and the page says so and offers all of it.

**Login and network.**

- The page runs on `127.0.0.1` only, so no other computer can reach it. There is no option to
  change that.
- Every start makes a new random password of 80 bits and prints it. It is not saved.
- The session ends with "Sign out" or when Askance stops.
- Requests under another host name are refused. Otherwise a website could point its own name at
  this PC and read the pages.
- Nothing is loaded from the internet. The two fonts (Atkinson Hyperlegible, SIL Open Font
  License) are part of Askance. They were made to keep similar letters apart, such as l, I and 1.

**What this does not protect against.** Anyone who can run programs as the same user can read the
exported files directly. Browsers also send the session cookie to other web servers on the same
PC, whatever port they use. So do not open an unknown local website in the same browser while
Askance runs.

## Test data

- **Made-up files** for alerts, telemetry and hook records, in the documented formats.
- **Real Sysmon records** from a throwaway GitHub Actions Windows runner. A program
  clearly labelled as a stand-in plays the part of the agent and starts harmless commands
  through the same shells Claude Code uses.

Only processes started by the test are kept from those logs, with computer and user names
replaced. No API keys or logins are used.

What this can show: that matching works on real Windows process chains and real Sysmon
timing. What it cannot show: that Claude Code or Defender behaves exactly like the
made-up parts. Only a test with a real alert can show that.

## Phases

1. Prove the matching: 10 correct links out of 10
2. File import and secret removal
3. Verdict engine: at least 40 labelled cases, zero wrong Explained, at least 90% correct
4. Web page and one-command demo
5. Sigma rules, README, threat model, security review and release check

## Limits

- Someone who controls the user's account could have sent fake events before they reached
  a protected log. Comparing telemetry, hook records and Sysmon makes this harder. It does
  not solve it.
- An administrator-level attacker can stop the logging. Askance can show the gap, not
  prevent it.
- Askance trusts the protected or changeable mark it is given.
- A person can approve something harmful. Explained means the origin is known, not that
  it is safe.
- Approving a command covers everything it starts. If a person approves `npm test` and a
  package runs something harmful, that is still Explained, unless it matches the sensitive
  list. The verdict says when nobody was asked about the flagged program itself.
- The sensitive list knows usual names. A path written in an unusual way can get past it.
- Askance cannot see code injected into an approved process. It notices a program that lies about
  its parent only if Defender and Sysmon name different ones.
- One agent without telemetry, next to one with telemetry, looks like a possible hijack.
- Secret removal knows common shapes and places only. Treat imported data as confidential.
- It is built on made-up data and a stand-in agent. Until it has been tested with real
  alerts, nobody can say it works on them.

## To test on a real machine

1. Does a saved or session-wide yes really show up as `config` on later actions? And does an
   interactive session on Windows really have `repl_main_thread` in its `query_source`?
2. A person can type `! command` inside Claude Code. The documentation read does not say
   whether hooks or telemetry record it. If they do not, Askance would wrongly call it a
   possible hijack.
3. Hooks in a user's own settings are neither administrator nor project hooks. They count
   as unknown until we have seen how they look.
4. Microsoft's test command keeps its PowerShell window open. The agent may wait for it
   until a timeout, which would leave the action's window open for a long time.
5. Defender may not raise a new alert for every repeat of the same test.
6. How closely do Defender's start times agree with Sysmon's? Windows' own start times
   differed from Sysmon's by 1 ms at most.
7. How exactly does Claude Code wrap commands on Windows? The wrapper has only been seen
   on Linux, where it was longer than the one Askance knows. Until the Windows one is known
   too, real links would come out unconfirmed, so nothing could be Explained. Public bug
   reports ([one](https://github.com/anthropics/claude-code/issues/88311),
   [two](https://github.com/anthropics/claude-code/issues/92543)) describe the Bash wrapper on
   Windows much like the one Askance knows. For PowerShell, a temporary file for the current
   folder was reported in the command line, which Askance would not recognise.
   By default, PowerShell commands also start through `cmd.exe`, and PowerShell can start before the
   permission prompt. [Two settings](IMPORT.md#how-claude-code-starts-commands) switch that off.
8. Which programs does Claude Code start by itself on Windows? Until they are on the list of
   known helpers, they look like a possible hijack. According to public bug reports
   ([one](https://github.com/anthropics/claude-code/issues/62348),
   [two](https://github.com/anthropics/claude-code/issues/98146)), it starts PowerShell with an
   encoded command to check commands before it asks, and Defender has raised alerts about that.
   If its command line differs each time, the list of exact command lines cannot hold it.
9. On Windows, Claude Code can answer some read-only Bash commands itself, without starting
   a program. Such an action has no process, which is not suspicious. A
   [setting](IMPORT.md#how-claude-code-starts-commands) switches it off.
10. Does a real alert also list the agent itself, or the programs that started it, as processes?
    Askance judges every listed process, and the most cautious verdict counts. With the agent in
    the list, an alert can be needs review at best. With the terminal in the list, it is Not
    explained, even if a person approved the action.
11. Do Defender and Sysmon agree about the parent and the command line of ordinary programs? If
    not, harmless alerts would come out as Not explained. Defender may also cut long command lines.

## Later

Not part of version one, and not being built now. Each would be a new source of common
records, or a safer place to keep them.

**Recorder on the developer's PC**

- A Windows service under its own account that receives hooks and telemetry and reads
  Sysmon.
- Removes secrets before anything leaves the PC.
- Numbers its events and sends a regular "still alive" signal, so gaps are visible.
- Never blocks the agent. Web hooks wait up to 600 seconds by default, so ours would set
  a timeout of a second or two.
- Hooks and telemetry settings would go in administrator-managed settings. By default
  Claude Code reads only the highest-ranked managed source, so ours and Defender's own
  hooks could switch each other off unless `managedSourcesBehavior` is `"merge"`.

**Evidence server on another machine**

- An append-only, hash-chained log for each device, with a command that checks it.
- A separate credential for each device.
- Deletes data after 30 days by default, without breaking the chain check.

**Microsoft Graph**

- Reads alerts directly, with the read-only `SecurityAlert.Read.All` permission.

## Sources

- Claude Code: [hooks](https://code.claude.com/docs/en/hooks),
  [telemetry](https://code.claude.com/docs/en/monitoring-usage),
  [tools](https://code.claude.com/docs/en/tools-reference),
  [managed settings](https://code.claude.com/docs/en/managed-settings)
- Microsoft:
  [built-in Sysmon](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/overview),
  [process evidence in Graph](https://learn.microsoft.com/en-us/graph/api/resources/security-processevidence),
  [Defender for Business](https://learn.microsoft.com/en-us/defender-business/mdb-overview),
  [AI agent runtime protection](https://learn.microsoft.com/en-us/defender-endpoint/configure-ai-agent-runtime-protection)
