# Threat model

Who could trick Askance, what stops them, and what does not. The second part matters more: an
analyst must know when a verdict cannot be trusted.

**Read this first:**

- **Someone who controls the developer's account can fake an approval, and Askance can then say
  Explained.** Askance makes this harder. It does not solve it.
- **Explained means the origin is known. It does not mean safe.** A person can approve something
  harmful, or something that was changed before it ran.
- **Askance has never seen a real alert or the real Claude Code.** It was tested with made-up data
  and a stand-in agent.

## What is worth protecting

| What | Why |
|---|---|
| The verdict | A wrong Explained can make an analyst stop looking at a real attack |
| The exported files | They contain commands, names of people and computers, and perhaps passwords |
| The analyst's PC | Askance opens files that an attacker may have written |

## Where trust changes

```text
developer's PC                        log system                analyst's PC
┌───────────────────────────────┐     ┌──────────────────┐     ┌─────────────────────┐
│ Claude Code ── telemetry ─────┼──>  │ protected copies │ ──> │ exported files      │
│   (user's rights)    hooks    │     │                  │     │   └─> Askance       │
│ Windows ────── Sysmon ────────┼──>  │                  │     │        └─> browser  │
│   (administrator's rights)    │     │                  │     │                     │
└───────────────────────────────┘     └──────────────────┘     └─────────────────────┘
        an attacker may be here         assumed to be safe        assumed to be safe
```

- **Telemetry and hook records** are sent with the user's rights. So a program with the user's
  rights can send the same kind of event.
- **Sysmon** runs with higher rights. The user's programs cannot change its records, but an
  administrator can stop it.
- **The export** is done by a person. Askance believes what that person says about a file.

## Who could attack

### 1. A text tells the agent to do something harmful

For example a web page or a file in the project, also called prompt injection.

| Way | What Askance does | What is left |
|---|---|---|
| A rule or mode allows the command without asking | Never Explained. Only a click on this one action counts | The analyst has to look |
| A person clicks yes without understanding | Never Explained if it touches a known sensitive place, or if it has text a person cannot read | **Otherwise Explained.** The person did approve it |

### 2. A repository contains a trap

A start-up hook, a changed script or a harmful package.

| Way | What Askance does | What is left |
|---|---|---|
| A hook starts a program | Possible hijack, because no recorded action fits. It names the hooks that ran | If the telemetry is missing or has a gap: Not explained |
| A hook copies the text of an approved command, or adds something to it | Two shells for one action are never confirmed | |
| A planted `bash.exe` or `powershell.exe` | Never Explained unless the shell is in its usual folder | |
| The user's PowerShell start-up script | Never Explained if PowerShell was started so that it runs | |
| The project's guide says to run a script straight from the internet | Never Explained if it is written in one of the usual ways, even if a person approved it | A script that is first saved and then started is **Explained**, if nothing on the list is touched |
| `npm test` was approved, and the project's test script does harm | Checks every program it started against the sensitive list. Says that nobody was asked about the flagged program | **Explained**, if nothing on the list is touched |

### 3. Someone controls the developer's account

This is the biggest hole. Such a person can do everything the developer can.

| Way | What Askance does | What is left |
|---|---|---|
| Edits a file on the PC before it is exported | Files from the PC are changeable, which is the default. Never Explained | |
| **Sends fake telemetry** to the protected log | Compares telemetry, Sysmon and hook records. Time, text, event numbers, computer and session must fit | **A complete fake that fits gives Explained.** We tried it, and the files then look the same as after a real click |
| Names another program `claude.exe` | Shows its full path in the process chain. If the alert is about that program itself, it needs a recorded action that clearly fits, or it is Not explained | For everything it starts, the name is the only check. Claude Code is installed in a folder the user can change |
| Changes what an approved command does, for example through `PATH`, `BASH_ENV` or the shell file that Claude Code loads | Nothing. The command line stays the same | **Explained** |
| Sends thousands of false events to bury the reasons | Shows the first few and one of each kind, and counts the rest. All of them count for the verdict | |
| Deletes or holds back events | Event numbers skip, so there is a gap. Never Explained | If nothing is sent at all: Not explained, or possible hijack |

**What would help:** checking which process really sent an event. The files do not say that, so
version one cannot check it. It needs a recorder on the PC, which is planned for later. Even then
an attacker could use the real Claude Code to send events, so it would still not be solved.

### 4. An administrator-level attacker

| Way | What Askance does | What is left |
|---|---|---|
| Stops or removes Sysmon | Shows the gap. Never Explained if it touches the time of the alert | Askance shows the gap. It cannot prevent it |
| Clears the log | The log then starts later and does not cover the time before. Never Explained | The same |
| **Tells Sysmon to ignore some programs** | Nothing. The record numbers have no hole then | A process that is not in the log gives Not explained. A hidden program below an approved command is not noticed |
| Adds a changed copy of a Sysmon record | Uses none of the records that contradict each other, and shows a gap. Never Explained | An invented process start that contradicts nothing is not noticed |
| Changes the clock | Shows it. Never Explained during that time | |
| Injects code into an approved program | Nothing | **Explained** |
| Fakes the parent or the command line of a program. This often needs no administrator | Compares the alert with Sysmon. Never Explained if they differ | **Explained** if both logs are fooled. We have not tested what Defender notices |

### 5. The person who exports the files

| Way | What Askance does | What is left |
|---|---|---|
| Marks a file as protected that is not | Shows the mark on every page | **Askance cannot check it** |
| Filters the export | Missing numbers show as a gap | A cut at the start or the end shows only as "does not cover this time" |

### 6. A hostile file or website attacks Askance itself

| Way | What Askance does | What is left |
|---|---|---|
| A command contains HTML or control characters | Everything is escaped, scripts are forbidden, invisible characters are shown as codes. In the terminal and in error messages too | |
| A file is made to use up memory or time | XML definitions are refused. Deep nesting, huge numbers and impossible dates do not stop it. Work that grew with the square of the file size was replaced | A file can have up to 500 MB. Reading that takes minutes and several GB of memory. You can stop Askance at any time |
| A website in the same browser wants to read the pages | Password, only `127.0.0.1`, other host names refused, cookie only for the same site | Another local web server on the same PC gets the cookie from the browser |
| Another program of the same user | Nothing | It can read the exported files directly |
| Secrets in the files | Known kinds are removed before anything is shown. Askance's own warnings cannot be blanked out this way | **Unknown kinds stay.** Treat all files as confidential |

### 7. A harmful library or build step

Askance uses few libraries, all with fixed versions and checksums in this repository. The install
command in the README does not read that list. Its date keeps the tested versions, but the checksums
are not compared, and a later security update of a library needs a new release of Askance or a newer
date. The tool that builds the package,
`uv_build`, has a fixed version but no checksum here. The build steps on GitHub are
fixed to exact versions, can only read, and hold no secrets. On 26 December 2026, no known
vulnerability was listed for any of the libraries. That can change every day.

GitHub's Dependabot is set to suggest updates once a month. A new version must be a week old first,
because a harmful one is often found in its first days. A person decides about each update.

## What Askance does not look at

- Only processes. If an alert names a file, an address or an account, that part is not checked.
- Only the processes the alert names. What they did afterwards is not judged.
- Whether something is harmful. It says where a process came from and who allowed it.

## How this was checked

- **110 labelled cases** act out most of the ways above. [The results](VERDICTS.md) include the
  misses.
- **Every rule was removed once**, 122 for the verdicts and the import, and 51 for the web page. A
  test had to fail each time.
- **Damaged and hostile files:** 1,600 broken versions of the files, with impossible dates and
  numbers. Askance either read them or refused them with a message.
- **Our own review** of the whole code. It is not an independent one.

### What the reviews found

All of these are fixed, each with a test that failed before.

| Finding | What could happen |
|---|---|
| The alert's parent and command line were never compared with Sysmon | A wrong Explained |
| An alert without evidence was left out without a word | An analyst would not know that it exists |
| MITRE renumbered the techniques for switching off protection | A wrong Explained |
| PowerShell could run the user's start-up script first | A wrong Explained |
| After lost events, a saved rule could be taken for a click if two programs used one session | A wrong Explained |
| Sysmon's own error events were ignored | Lost records would not show as a gap |
| Windows can use a process number twice within a second | Not explained instead of the right verdict, as probably happened on one test machine |
| The page did not always show the folder of the agent's program | Another program called `claude.exe` would be harder to notice |
| An impossible date or a huge number in a file | Askance stopped with a crash |
| A log that was filtered when it was saved gave thousands of lines about gaps | The reasons for a verdict could be overlooked |
| In the high contrast mode of Windows, the page had the same picture for Explained and Not explained | A quick look could mislead. The words were right |
| A damaged telemetry line between events of two programs gave a gap that ended before it started | The gap would not count for the verdict |
| Error messages printed control characters from the file | Text in the terminal could be hidden or faked |
| Two Sysmon records told one process start differently, and Askance used the last one | A wrong Explained |
| Protection could be switched off with another name or word order, and common places of passwords were missing from the sensitive list | A wrong Explained |
| Some invisible characters were not known | A wrong Explained |
| Deleting backups, boot settings, firewall rules, scripts straight from the internet and editor extensions were not on the sensitive list | A wrong Explained |
| A planted command could turn words in Askance's own warnings into placeholders | A warning could not be read |
| An alert with several computers took the last one for every process | The wrong computer was searched |
| A wrong name for the agent gave Not explained for everything, without a word | An analyst would trust a useless result |
| Thousands of false events filled the page with reasons | The important ones could be overlooked |
| Passwords after the short options of common programs were not removed | They could be read on the page |
| The install command took the newest libraries, not the tested ones | A harmful new version could run on the analyst's PC |
| Five Sigma rules could be slowed down with a long command line, and two missed common spellings | A late or missing alert |
| Time grew with the square of the file size in seven places | One hostile file could block Askance for a long time |

The last ones only affect the analyst's PC. Those with a wrong Explained are the reason to stay careful: they
were found by looking for them, after all tests had passed.
