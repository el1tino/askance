# Askance

[![CI](https://github.com/el1tino/askance/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/el1tino/askance/actions/workflows/ci.yml)

Askance tells a security analyst whether a Microsoft Defender alert on a developer's Windows PC
was caused by an AI coding agent (Claude Code), and whether that action was expected.

Those are two separate questions. "The agent did it" never means "it is safe".

![Four alerts that look the same, with four different verdicts](docs/images/alerts.png)

> **Early version (0.2.0).** It was tested with made-up files, and with real Sysmon records of a stand-in
> program that plays the agent. **It was never tested with a real alert, with the real Claude Code
> or in a real company.** Do not rely on it alone.

## The problem

AI coding agents run commands all day. Many look like the work of an attacker: PowerShell that
downloads something, scripts that read settings, programs that start other programs. So security
tools raise alerts.

Attackers can use this. A text in a project can tell the agent to do something harmful, or a
planted start-up hook can run a program under the agent's name.

The analyst sees **the same alert** in all of these cases:

| What really happened | Verdict |
|---|---|
| A person asked the agent for it and clicked yes | Explained |
| A text file told the agent to do it, and a rule allowed it without asking | Agent action, needs review |
| A planted start-up hook ran it, and the agent recorded nothing | Possible hijack |
| A person ran it in a normal terminal, without the agent | Not explained |

## Try the demo

You need [uv](https://docs.astral.sh/uv/) and Git. You do not need Windows, Defender or Claude
Code. This runs the demo without installing it:

```bash
uvx --exclude-newer 2026-12-26 --from "git+https://github.com/el1tino/askance@v0.2.0" askance demo
```

The date keeps the libraries that Askance needs at the versions it was tested with.

Open the address it prints, and sign in with the password it prints. You see the four alerts from
the table above. All of them are about the same harmless test command from Microsoft, and all files
are made up.

Every verdict shows its reasons. Askance puts what the agent recorded next to what Windows
recorded. Here a planted hook ran the command, so the agent's side is empty:

![What the agent recorded next to what Windows recorded](docs/images/possible-hijack.png)

## How it works

```text
Defender alert ─────────┐
Claude Code telemetry ──┤   read, find gaps,       find the action     fixed rules
Sysmon log ─────────────┼─> remove secrets    ──>  that started it ──> give a verdict ──> web page
Hook records (optional) ┘
```

1. **Read.** Askance reads exported files. It installs nothing on the developer's PC and sends
   nothing anywhere. Missing records show as gaps, and known kinds of secrets are removed.
2. **Match.** It finds the flagged process in the Sysmon log and follows its parents up to the
   agent. Then it looks for the recorded action that fits, by time **and** by command text.
3. **Decide.** Fixed rules give the verdict. No AI is involved. If something is missing, or two
   answers are possible, the more cautious verdict wins.

| Verdict | Meaning |
|---|---|
| Explained | A person approved this exact action, and protected records fit |
| Agent action, needs review | The agent did it, but a person should look |
| Possible hijack | It ran through the agent, but the agent recorded no such action |
| Not explained | There is no link to the agent, or evidence is missing. This is the default |

Askance never closes, changes or hides an alert.

## Test results

The worst mistake is a wrong **Explained**, because an analyst may then stop looking.

| Test | Result | What is real in it |
|---|---|---|
| [110 labelled cases](docs/VERDICTS.md) | 106 right (96.4%), no wrong Explained | Nothing. All files are made up |
| 3,600 random scenes | No wrong Explained | Nothing. All files are made up |
| [Ten runs on Windows](docs/MATCHING.md), on three machines | All linked to the right action | Windows, the shells and the Sysmon records |
| [Ten Sigma rules](docs/RULES.md) | Each finds its risky events and leaves the harmless ones alone | Nothing. All events are made up |

The cases and the program have the same author, so this is not an independent score. So far,
reviews found fourteen ways to a wrong Explained that no case had shown. All are fixed,
and [each one is described](docs/VERDICTS.md#how-the-numbers-came-about). There may be more.

## Limits

- **Someone who controls the developer's account can fake an approval.** Askance compares the
  telemetry, the hook records and Sysmon, which makes a fake harder. It does not solve the problem.
- **An administrator-level attacker can stop the logging.** Askance can show the gap, not prevent
  it.
- **Askance cannot check whether a file is really protected.** The person who exports it says so.
- **Explained does not mean safe.** A person can approve something harmful. An approved `npm test`
  covers everything that it starts.
- **Real use will show problems that tests could not.** For example, nobody here has seen how
  Claude Code wraps its commands on Windows. If the wrapper is unknown, nothing can be Explained.
- Secret removal knows common kinds only. Treat all exported files as confidential.
- Only Windows and Claude Code. No other agents, no macOS, no Linux PCs.

The [threat model](docs/THREAT-MODEL.md) says who could trick Askance, and what is left open.

## Use your own files

Install Askance on your own PC:

```bash
uv tool install --exclude-newer 2026-12-26 "git+https://github.com/el1tino/askance@v0.2.0"
```

**On the developer's PC** you need [Sysmon](docs/IMPORT.md) and Claude Code's telemetry. Telemetry
is off by default. These settings are needed in addition to the address of your collector:

| Setting | Why |
|---|---|
| `CLAUDE_CODE_ENABLE_TELEMETRY=1` and `OTEL_LOGS_EXPORTER=otlp` | Sends the events |
| `OTEL_LOG_TOOL_DETAILS=1` | Includes the commands. They can contain secrets |
| `OTEL_RESOURCE_INCLUDE_HOST=1` | Includes the name of the computer |

[Claude Code's documentation](https://code.claude.com/docs/en/monitoring-usage) explains them.
On Windows, Claude Code also needs
[three settings for how it starts commands](docs/IMPORT.md#how-claude-code-starts-commands).
Without them, a PowerShell command gets needs review at best, even if a person approved it.
[File import](docs/IMPORT.md) says how to export each file.

**On your own PC**, give the files to Askance. This example uses the saved test records in this
repository:

```bash
cd tests/data/sysmon-runner
askance serve --alert alerts.json --telemetry telemetry.jsonl --sysmon sysmon.xml --hooks hooks.jsonl --protected alert telemetry sysmon hooks --agent standin-agent.exe
```

With your own files, leave out `--agent`. After `--protected`, name only files that come from a
separate log system. A file that was copied from the developer's PC could have been changed.

`askance verdict` takes the same files and prints the verdicts as text. The web page runs on your
own PC only, and no other computer can reach it. Nothing is saved.

## Sigma rules

[rules/](rules) has ten rules in the common Sigma format. They find risky things an agent can do,
such as reading saved passwords or switching off protection, and name the MITRE ATT&CK technique.
They were not tested on real data. [More about the rules](docs/RULES.md).

## Read more

- [Threat model](docs/THREAT-MODEL.md)
- [Design](docs/DESIGN.md)
- [File import](docs/IMPORT.md): which files to export, and what is checked
- [Verdict test](docs/VERDICTS.md): every case, including the misses
- [Matching test](docs/MATCHING.md): results, and what they do not show
- [Sigma rules](docs/RULES.md)
- [Release notes](CHANGELOG.md)
- [Report a security problem](SECURITY.md)
- [Existing tools and what they do not cover](docs/PRIOR-ART.md)
- [Lab guide](docs/LAB.md) (optional): a test with the real Claude Code and one real alert

## Development

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```

## Licence

Copyright (C) 2026 el1tino

Askance and its Sigma rules are free software under the
[GNU Affero General Public License, version 3](LICENSE). You may use, change and share them. If
you share them, or let others use a changed version over a network, you must offer those people
the source code under the same licence. There is no warranty.

The two fonts of the web page have their own licence, the
[SIL Open Font License](src/askance/web/static/fonts/LICENSE.txt).
