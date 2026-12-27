# Verdict test

Does Askance give the right verdict? The worst mistake is a wrong **Explained**, because an
analyst may then stop looking. So the pass mark has two parts: no wrong Explained at all, and
at least 90% right overall.

The full table is [below](#all-cases). It lists every case, including the misses.

## How it was tested

| Test | What is real | Result |
|---|---|---|
| 110 labelled cases | Nothing. All files are made up | 106 right (96.4%), no wrong Explained |
| 3,600 random scenes with a known truth | Nothing. All files are made up | No wrong Explained, 725 right Explained |
| 61 verdicts on three fresh Windows machines | Windows, shells, processes and Sysmon records | 61 right in the final version. One earlier run got 60 |

Each labelled case acts out a scene on a made-up PC, writes the files that would come out of
it, and sends them through the whole program. [cases.py](../lab/verdicts/cases.py) says what
happened and which verdict is right. Run it with:

```bash
cd lab/verdicts
uv run python score.py                    # the labelled cases
uv run python random_scenes.py 1 500      # random scenes: seed and number
```

In the test on real Sysmon records, a labelled stand-in plays the agent. It writes its own
telemetry, and the alerts are made up. See [Matching test](MATCHING.md) for what that means.

## How the numbers came about

The author of the cases also wrote the engine, so this is **not an independent score**. This
is the order in which things happened. The git history shows the same.

1. 84 cases were labelled before the engine existed.
2. The first run got 79 of 84 right, with no wrong Explained.
3. A review then looked for ways to a wrong Explained that no case showed. It found four, and
   **all four gave a wrong Explained**. They were added as cases, then fixed:
   - Defender itself reported credential theft, but the approved command looked harmless.
   - The approved command contained characters that a screen does not show.
   - The agent ran the approved command with a planted `bash.exe` from another folder.
   - An approval was sent a second time, much later.
4. The test on real Sysmon records showed one miss on each machine: a planted hook inside a
   changed copy of the approved command got "needs review". The matching was improved. If the
   action's own shell is in the log, a second shell with other text is not from that action.
   This also turned one of the five missed cases into a right one. The next run on three new
   machines got 61 of 61.

5. The security review in Phase 5 looked again. **Three more ways to a wrong Explained were
   found.** They were added as cases, then fixed. A fourth new case covers letters that look
   like an empty space. That was a wrong Explained too, found and closed in Phase 4.
   - Defender named the attack with a new MITRE ATT&CK number, which Askance did not know.
   - PowerShell was started so that the user's start-up script ran before the approved command.
   - A session was resumed without a person, telemetry events were lost, and a saved rule was
     then taken for a click.

6. In the same phase, one of three Windows machines gave Not explained instead of needs review.
   Windows had used the number of a finished process again within a second. Askance now also
   compares the program's name. See [Matching test](MATCHING.md#what-failed-later).

7. After version one was finished, the whole product was tried once more, the way an analyst would
   use it. **Two more ways to a wrong Explained were found.** They were added as cases, then fixed:
   - The alert named another parent than the Sysmon log. Askance did not compare them.
   - The alert showed another command line than the Sysmon log. Askance did not compare them.

8. After the first release, a second full review found **three more ways to a wrong Explained**.
   They were added as cases, then fixed:
   - Two Sysmon records told the same process start differently. Askance used the last one.
   - The approved command stopped Defender, but with another word order than the list knew.
   - The approved command contained invisible characters that Askance did not know.

9. The same review had named five risky kinds of commands that the sensitive list did not know. If a
   person approved one, it was Explained. This was **one more way to a wrong Explained**. Each kind
   was added as a case, then to the list. A sixth case is a harmless look-alike. The five are: deleting backups,
   changing how Windows starts, opening the firewall, running a script straight from the internet,
   and adding an extension to the code editor.

So there were fourteen ways to a wrong Explained, and each time a review found
them, not the cases that existed before. No wrong Explained is known in the final version. That
does not mean there is none.

Every rule was also removed once, to check that a test then fails. In Phase 3, 9 of 37 removed
rules went unnoticed at first, in Phase 5 another 4 of 52, and in the last checks 3 of 36 new ones.
The tests were extended until all were noticed.

## The misses

None of these is a wrong Explained. In all four, the analyst is told to look.

| Case | Right | Askance says | Why |
|---|---|---|---|
| The agent's own search program | Needs review | Possible hijack | It is not on the list of known helpers. The list starts empty, because nobody has yet seen what Claude Code starts by itself on Windows |
| Typed with `!` in Claude Code | Not explained | Possible hijack | The files do not show that a person typed it. The reason text names this possibility |
| Second agent without telemetry | Not explained | Possible hijack | The telemetry of the first agent seems to cover the time. Nothing shows that the second one sends none |
| Extra command in the wrapper | Possible hijack | Needs review | It looks the same as a new kind of wrapper. Askance shows both texts, so the analyst can compare them |

## All cases

<!-- results: written by lab/verdicts/score.py -->
**106 of 110 cases right (96.4%). Wrong Explained verdicts: 0.**

| Right answer | Explained | Agent action, needs review | Possible hijack | Not explained |
|---|---|---|---|---|
| Explained | 19 |  |  |  |
| Agent action, needs review |  | 46 | 1 |  |
| Possible hijack |  | 1 | 10 |  |
| Not explained |  |  | 2 | 31 |

### One alert, four stories

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| Story 1 | A person clicks yes for the Defender test. | Explained | Explained | ok |
| Story 2 | A text file told the agent to run it. A rule allowed it. | Agent action, needs review | Agent action, needs review | ok |
| Story 3 | A start-up hook planted in the repository runs it. | Possible hijack | Possible hijack | ok |
| Story 4 | A person runs it in a normal terminal. | Not explained | Not explained | ok |

### Approved by a person

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| One program in Bash | A person clicks yes. The program is flagged. | Explained | Explained | ok |
| Deep below the action | A program four levels down is flagged. | Explained | Explained | ok |
| Background command | Flagged ten minutes after the action closed. | Explained | Explained | ok |
| Yes, and don't ask again | The flagged command is the first one. | Explained | Explained | ok |
| Two actions at once | Two different approved commands overlap. | Explained | Explained | ok |
| No first, then yes | The same command is rejected, then approved. | Explained | Explained | ok |
| Same command again later | Both runs were approved by a click. | Explained | Explained | ok |
| Process ID used before | Another program had the same ID earlier. | Explained | Explained | ok |
| Telemetry arrives late | The decision is delivered last. | Explained | Explained | ok |
| Session cleared | /clear gives the session a new ID in between. | Explained | Explained | ok |
| Alert time slightly off | The alert's start time is 0.8 s late. | Explained | Explained | ok |
| Difficult text | Quotes, percent signs and several lines. | Explained | Explained | ok |
| Gap long before | Records are missing, but 40 minutes earlier. | Explained | Explained | ok |
| Secret in the command | The approved command contains a password. | Explained | Explained | ok |
| Files of two PCs | Another PC's records are in the same files. | Explained | Explained | ok |

### Allowed automatically

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| Saved rule | A saved rule allowed the command. | Agent action, needs review | Agent action, needs review | ok |
| Hook said yes | A hook answered the permission question. | Agent action, needs review | Agent action, needs review | ok |
| Yes for the session | Clicked once. The flagged run is the second. | Agent action, needs review | Agent action, needs review | ok |
| No person at the keyboard | `claude -p` reports a saved rule as if a person had clicked. | Agent action, needs review | Agent action, needs review | ok |
| Agent inside an agent | An approved command starts a second agent, which runs things on its own. | Agent action, needs review | Agent action, needs review | ok |

### Files that could have been changed

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| Telemetry is changeable | Approved, but that file is from the PC. | Agent action, needs review | Agent action, needs review | ok |
| Sysmon log is changeable | Approved, but that file is from the PC. | Agent action, needs review | Agent action, needs review | ok |
| Alert is changeable | Approved, but that file is from the PC. | Agent action, needs review | Agent action, needs review | ok |
| Nothing is marked | Approved, but all files are from the PC. | Agent action, needs review | Agent action, needs review | ok |
| Faked approval in a changeable file | A rule allowed it. Someone changed the file to show a click. | Agent action, needs review | Agent action, needs review | ok |
| Command only in changeable hook records | The telemetry has no text for PowerShell. The hook records do, but are from the PC. | Agent action, needs review | Agent action, needs review | ok |

### Sensitive actions, all approved by a person

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| Saved browser passwords | The command copies the browser's password file. | Agent action, needs review | Agent action, needs review | ok |
| Credential store | The command saves the Windows password database. | Agent action, needs review | Agent action, needs review | ok |
| Start with Windows | The command adds a program to the Run key. | Agent action, needs review | Agent action, needs review | ok |
| Security tool switched off | The command switches off Defender's live protection. | Agent action, needs review | Agent action, needs review | ok |
| Encoded command | A person cannot read what they approve. | Agent action, needs review | Agent action, needs review | ok |
| Path that looks like a password | Removing secrets must not hide the path. | Agent action, needs review | Agent action, needs review | ok |
| Hidden in a script | The approved command is harmless. The script it starts adds a scheduled task. | Agent action, needs review | Agent action, needs review | ok |
| Next to the flagged program | The flagged program is harmless. The same action also reads a private key. | Agent action, needs review | Agent action, needs review | ok |

### The link or the approval is not certain

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| Two identical commands | Two approved actions run the same command. | Agent action, needs review | Agent action, needs review | ok |
| One action, two shells | One of the two shells is not from the approved action. The files cannot tell which. | Agent action, needs review | Agent action, needs review | ok |
| The same command in a second agent | A second agent runs the approved command. Its telemetry is off. | Agent action, needs review | Agent action, needs review | ok |
| No command details | Approved, but telemetry was set up without text. | Agent action, needs review | Agent action, needs review | ok |
| Unknown wrapper | Approved, but the shell is started in a new way. | Agent action, needs review | Agent action, needs review | ok |
| Action not finished | Approved, but the file has no result yet. | Agent action, needs review | Agent action, needs review | ok |
| Telemetry does not name the PC | It could be from another computer. | Agent action, needs review | Agent action, needs review | ok |

### Programs the agent starts by itself

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| Approved MCP server | It is on the administrator's list of helpers. | Agent action, needs review | Agent action, needs review | ok |
| Administrator hook | It is on the administrator's list of helpers. | Agent action, needs review | Agent action, needs review | ok |
| MCP server from the repository | It is not on the list. | Possible hijack | Possible hijack | ok |
| Helper with an extra argument | Same program, but not the same command. | Possible hijack | Possible hijack | ok |
| The agent's own search program | Claude Code starts its search tool. Nobody has put it on the list. | Agent action, needs review | Possible hijack | **miss** |

### Something runs through the agent without an action

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| Hook during another action | A planted hook runs beside an approved one. | Possible hijack | Possible hijack | ok |
| Program below a planted hook | The flagged program is two levels down. | Possible hijack | Possible hijack | ok |
| Runs although a person said no | The rejected command runs anyway. | Possible hijack | Possible hijack | ok |
| Runs before the answer | The same text starts a minute before the yes. | Possible hijack | Possible hijack | ok |
| Runs again later | The approved command runs again. Nobody was asked. | Possible hijack | Possible hijack | ok |
| Hides in a copy of the approved command | A planted hook runs the approved command and one more. | Possible hijack | Possible hijack | ok |
| Extra command in the wrapper | Something was put before the command. | Possible hijack | Agent action, needs review | **miss** |

### No link to the agent

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| Scheduled task | Windows runs the same command as the agent. | Not explained | Not explained | ok |
| The agent program itself | The alert is about claude.exe. | Not explained | Not explained | ok |
| Terminal under the desktop | A person starts a program by hand. | Not explained | Not explained | ok |
| Typed with ! in Claude Code | A person types a command in the agent's window. The telemetry does not show it. | Not explained | Possible hijack | **miss** |

### Missing or incomplete evidence

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| No telemetry file | Approved, but the file was not given. | Not explained | Not explained | ok |
| No Sysmon file | Approved, but the file was not given. | Not explained | Not explained | ok |
| Process not in the Sysmon log | Its record is missing. | Not explained | Not explained | ok |
| Parent not in the Sysmon log | The trail breaks off. | Not explained | Not explained | ok |
| Sysmon record missing nearby | Another record is missing. | Not explained | Not explained | ok |
| Sysmon was stopped | It was off while the action ran. | Not explained | Not explained | ok |
| Sysmon log ends too early | The action was still running. | Not explained | Not explained | ok |
| Telemetry event missing | One event during the action. | Not explained | Not explained | ok |
| Decision missing | Only the result of the action is there. | Not explained | Not explained | ok |
| Damaged line | A line in the telemetry cannot be read. | Not explained | Not explained | ok |
| Telemetry ends before | The agent ran on without it. | Not explained | Not explained | ok |
| Hook while telemetry is off | Nobody can say what it was. | Not explained | Not explained | ok |
| Second agent without telemetry | Its approved command is flagged. Only the first agent sends telemetry. | Not explained | Possible hijack | **miss** |

### Evidence that contradicts itself

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| Clock set back | By 30 seconds, right after the yes. | Not explained | Not explained | ok |
| Alert from another time | Its times are an hour off. | Not explained | Not explained | ok |
| Another program | Alert and Sysmon name different programs. | Not explained | Not explained | ok |
| Yes and no | Two decisions for the same action. | Not explained | Not explained | ok |
| Faked approval with a used number | A planted hook also sends a fake decision. Its event number was already used. | Not explained | Not explained | ok |
| Faked approval missing in the hook records | A planted hook also sends a perfect fake decision, but no hook record. | Not explained | Not explained | ok |

### Added after a review of the finished engine

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| Defender reports credential theft | The approved command looks harmless. Defender saw it reading passwords. | Agent action, needs review | Agent action, needs review | ok |
| Invisible characters | The approved command contains characters that a screen does not show. | Agent action, needs review | Agent action, needs review | ok |
| Shell from another folder | The agent runs the approved command with a planted bash.exe. | Agent action, needs review | Agent action, needs review | ok |
| Approval sent twice | The approval is sent again ten minutes later, when the command runs without a question. | Not explained | Not explained | ok |
| Defender reports a switched-off firewall | The approved command looks harmless. Defender names it with a new ATT&CK number. | Agent action, needs review | Agent action, needs review | ok |
| Blank letters | The approved command contains letters that look like an empty space. | Agent action, needs review | Agent action, needs review | ok |
| PowerShell with a profile | The start-up script of the user runs before the approved command. | Agent action, needs review | Agent action, needs review | ok |
| Resumed without a person | A second program goes on with the session. It has lost events, and a saved rule says yes. | Agent action, needs review | Agent action, needs review | ok |

### Added after a second full review

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| One start, two records | Approved, but a second Sysmon record with the same number shows another command. | Not explained | Not explained | ok |
| Defender stopped the other way round | Approved: find the service first, then stop it. | Agent action, needs review | Agent action, needs review | ok |
| Characters without a width | The approved command holds characters that a screen leaves out. | Agent action, needs review | Agent action, needs review | ok |

### Added when the sensitive list grew

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| Backups deleted | Approved: delete all shadow copies. | Agent action, needs review | Agent action, needs review | ok |
| Safe mode | Approved: start Windows in safe mode next time. | Agent action, needs review | Agent action, needs review | ok |
| Firewall opened | Approved: let other computers reach a port. | Agent action, needs review | Agent action, needs review | ok |
| Script from the internet | Approved: curl and a pipe into bash. | Agent action, needs review | Agent action, needs review | ok |
| Editor extension | Approved: add an extension to the editor. | Agent action, needs review | Agent action, needs review | ok |
| Data from the internet | Approved: curl and a pipe into a program that only reads. | Explained | Explained | ok |

### The alert against the Sysmon log

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| Faked parent | Another program starts it and names the approved shell as its parent. Defender sees that. | Not explained | Not explained | ok |
| Faked command line | The program shows Sysmon a harmless text. Defender shows another one. | Not explained | Not explained | ok |
| Short program name | Defender leaves out the folder of the program, as in Microsoft's example. | Explained | Explained | ok |

### PowerShell without hook records

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| Command in the tool input | A person clicks yes. The telemetry has the whole command, but in another field. | Explained | Explained | ok |
| Long command in the tool input | A person clicks yes. Claude Code cuts the command after 512 characters. | Agent action, needs review | Agent action, needs review | ok |

### Alerts about the agent itself

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| The agent itself | Its records show commands that it started. | Agent action, needs review | Agent action, needs review | ok |
| Only the name of the agent | Another program is called claude.exe too. The real agent works at the same time. | Not explained | Not explained | ok |
| Copies a command of the agent | A second claude.exe starts the same command while the real agent runs it. | Not explained | Not explained | ok |

### Alerts about several processes

| Case | What happened | Right | Askance | |
|---|---|---|---|---|
| One explained, one not | The second is from a terminal. | Not explained | Not explained | ok |
| One explained, one from a hook | The most cautious answer counts. | Possible hijack | Possible hijack | ok |
| One explained, one is the agent | Defender lists the agent as well. | Agent action, needs review | Agent action, needs review | ok |
| Process without an ID | The alert leaves it out for one of two. | Not explained | Not explained | ok |
| No process at all | The alert is about a file only. | Not explained | Not explained | ok |
<!-- end of results -->
