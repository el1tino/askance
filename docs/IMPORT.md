# File import

Askance reads exported files, removes secrets, looks for gaps and turns everything into
common records.

```bash
uv run askance inspect \
  --alert alert.json --telemetry telemetry.jsonl --sysmon sysmon.xml --hooks hooks.jsonl \
  --protected telemetry sysmon
```

This shows what was read, what is missing and which action each flagged process fits. It
gives no verdict. Files that are not named after `--protected` count as changeable.

`askance verdict` takes the same options and gives a [verdict](VERDICTS.md) on every alert.
`askance serve` shows the same verdicts on a [web page](DESIGN.md#web-page). Both can also take a
list of known helpers, with `--helpers helpers.toml`:

```toml
[[helper]]
name = "Docs server"
image = 'C:\Program Files\nodejs\node.exe'
command_line = 'node C:\tools\docs-mcp\server.js'
```

Program and command line must be exactly as Sysmon shows them. Do not use a list from the
developer's PC.

## Files

| File | Needed | Format |
|---|---|---|
| Defender alert | Yes | JSON, as Microsoft Graph returns it from `/security/alerts_v2` |
| Claude Code telemetry | Yes | OTLP JSON, one batch per line, as the OpenTelemetry Collector's `file` exporter writes it without compression |
| Sysmon log | Yes | XML. `.evtx` files are not read |
| Claude Code hook records | No | One hook input per line, exactly as Claude Code sends it |

You can give several files of one kind, for example
`--telemetry telemetry-2026-01-05.jsonl telemetry.jsonl`. Askance puts them together, so a file
that you forgot shows as a gap, and records that are in two files count once. This helps if the
collector starts a new file when one is full. The mark after `--protected` is for all files of that
kind. If one of them could have been changed, leave the kind out.

Export **everything** for the time you are interested in. Records you filter out look the
same as records someone deleted.

- **Alert:** open the alert in Defender and copy its ID. It is the part of the address after
  `/alerts/` and before the question mark. Then, in PowerShell with the
  [Microsoft.Graph.Authentication](https://learn.microsoft.com/en-us/powershell/microsoftgraph/installation)
  module:

  ```powershell
  Connect-MgGraph -Scopes SecurityAlert.Read.All
  Invoke-MgGraphRequest -Uri "https://graph.microsoft.com/v1.0/security/alerts_v2/ALERT-ID" -OutputFilePath alert.json
  ```

  This only reads. It needs the role Security Reader or a higher one, and an administrator may
  have to allow it first. These steps come from Microsoft's documentation. **We have not run
  them.** Several alerts in one file work too. If you save them with `ConvertTo-Json`, add
  `-Depth 20`, or PowerShell cuts off the evidence.

- **Sysmon:** all event types, not only process starts. In Windows PowerShell, as
  administrator:

  ```powershell
  Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -Oldest |
    ForEach-Object { $_.ToXml() } | Set-Content sysmon.xml -Encoding utf8
  ```

- **Telemetry:** all events, not only tool events. Commands are included only if
  `OTEL_LOG_TOOL_DETAILS=1` was set, and the computer's name only with
  `OTEL_RESOURCE_INCLUDE_HOST=1`. Bash commands are in one field, and PowerShell commands in
  another, which Claude Code cuts after 512 characters. Askance uses that field only if its size
  shows that nothing is missing.

  [lab/collector.yaml](../lab/collector.yaml) is a small collector config that writes such a file.
  Keep its line `append: true`. Without it, the collector **empties the file at every restart**.

## Sending telemetry to another computer

The config above is for one PC, without encryption or a sign-in. If the collector runs on another
computer, commands go over the network, perhaps with passwords in them. Then it needs both:

- **Encryption:** give the collector a
  [certificate](https://github.com/open-telemetry/opentelemetry-collector/blob/main/config/configtls/README.md#server-configuration),
  and use an `https://` address in `OTEL_EXPORTER_OTLP_ENDPOINT`.
- **An access token:** let the collector ask for a
  [token](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/extension/bearertokenauthextension/README.md),
  and give it to Claude Code in `OTEL_EXPORTER_OTLP_HEADERS`. Without one, anyone on the network can
  send fake events.

The token does not stop fake events from the developer's own PC, because the user's account can read
it. This comes from the documentation. We have not tried it.

## How Claude Code starts commands

On Windows, Claude Code has three habits that hide which command a program belongs to. Each one has
a setting that switches it off:

| Setting | What happens without it | What Askance then says |
|---|---|---|
| `CLAUDE_CODE_DISABLE_WINDOWS_SHELL_LAUNCHER=1` | PowerShell commands start through `cmd.exe` | Needs review at best |
| `CLAUDE_CODE_DISABLE_SHELL_HEAD_START=1` | PowerShell can start before a person was asked | It can look like a possible hijack |
| `CLAUDE_CODE_DISABLE_IN_PROCESS_SHELL_READS=1` | Some commands that only read start no program | Nothing. The action is there, but no process |

They need Claude Code 2.1.333 or newer, and are explained in its
[list of settings](https://code.claude.com/docs/en/env-vars). **This comes from the documentation.
Nobody here has tried it on Windows.** The right column was tested with made-up files.

## Gaps

| Sign | Shown as |
|---|---|
| Sysmon's record numbers skip | "3 Sysmon records are missing", with the times around the hole |
| Sysmon was stopped or removed | "Sysmon was stopped", until it starts again |
| Sysmon started, but nothing says when it had stopped, as after a crash | "Sysmon was not running, and no record says since when" |
| Sysmon wrote an error event (255), for example under heavy load | "Sysmon reported an error, so records may be missing" |
| Two Sysmon records have the same number, or tell one process start differently | "2 different Sysmon records have the number 7, so Askance uses none of them" |
| Claude Code's event numbers skip | "2 telemetry events are missing", with the times around the hole |
| Records go up in number but back in time | "the clock was set back", with the times that cannot be trusted |
| Telemetry has no event numbers | "cannot be checked for gaps" |
| A line is damaged | "line 7 cannot be read", with the file's name if there are several |
| Defender returned only the first page of a list | "this is only a part of a longer list of alerts" |
| An entry in the alert file is not an alert | "1 entry is not an alert and was left out" |
| An alert came without its evidence | The alert is shown, with a note, and is Not explained |
| An alert names several computers, and not which one a process ran on | The same |
| A needed file was not given | "not given: the verdict can never be Explained" |

Askance also keeps which time each file covers, for each computer and each run of the agent.

A log that was filtered when it was saved has a gap after almost every record. The page and the
terminal then show the first five gaps and the first of each kind, and say how many more there are.
All gaps count for the verdict.

If two sources disagree about a command or an approval, the field stays empty and a note
says why. Askance does not pick a side.

A damaged Sysmon or alert file is refused, with a message that says what is wrong. So is a file
that was given as hook records but has none in it.

## What is decided before secrets are removed

A placeholder could hide a path or change a command line. So two things are decided first, on
the full text, and only the result is kept: what matches the
[sensitive list](DESIGN.md#the-sensitive-list), and which programs are known helpers.

## Secrets

Askance first searches all files for secrets, then replaces each one everywhere with a
placeholder such as `[secret-1]`. The same secret always gets the same placeholder, so
commands from two files can still be compared.

It looks for known key formats, passwords in web addresses, `Authorization` headers, and
values after names such as `--password`, `API_KEY=` or `$env:CLIENT_SECRET =`. It also knows the
short options of common programs, such as `docker login -p`, `az login -p`, `sqlcmd -P`,
`net use`, `schtasks /rp` and `7z -p`, and looks inside Base64 PowerShell commands.

Program names, computer names, record IDs and Askance's own messages are never replaced. Otherwise
a planted command such as `x --token claude` could make the agent disappear from the process
chain, and `x --token missing` could make a warning unreadable.

## Test results

On throwaway Windows Server 2025 machines, with real Sysmon records and the
[stand-in agent](../lab/matching/standin_agent.py):

| Check | Result |
|---|---|
| Fake secrets left after import | 0 of 8, on each of two machines |
| Commands with a fake secret still linked to their process | 5 of 5, on each of two machines |
| Gaps reported in complete files | none, on three machines |
| Sysmon removed and installed again | noticed, on three machines |
| One Sysmon record left out | noticed, on three machines |

On Linux, with the made-up telemetry of the demo and a real OpenTelemetry Collector (0.167.0):

| Check | Result |
|---|---|
| The collector is restarted in between, with `append: true` | Askance reads the same as before |
| The same without `append: true` | 10 of 23 batches are lost. Askance shows a gap |

Telemetry gaps and a Sysmon crash were tested with made-up files only.

Windows refuses to stop or kill its built-in Sysmon, even for an administrator. Removing it
works. The log and its record numbers continue after that, so the gap stays visible.

One bug was found this way. A secret with a quote in it (`it's-...`) damaged another
command that also contained `it'`, so that command no longer matched. Secrets are now
split at quotes, and a test with 3,000 random commands covers it.

## Large files

Files over 500 MB are refused. For smaller ones, this was measured with a made-up Sysmon log on a
small Linux machine:

| Process starts | File | Time | Memory |
|---|---|---|---|
| 40,000, every command different | 29 MB | 8 s | 0.2 GB |
| 40,000, the same few commands | 29 MB | 3 s | 0.2 GB |

## Limits

- Only common shapes and places of secrets are known. A password in an unusual place is
  missed, so treat imported data as confidential.
- A log cannot show that Sysmon was told to ignore some programs.
- Records missing before the first or after the last record of a file are not reported as
  a gap. Askance keeps the time each file covers instead, and the verdict uses it.
- A gap counts for every computer in the file. With files of several PCs, a gap on one can
  keep an alert on another from being Explained.
- Hook records carry no time and no number, so gaps in them cannot be found.
- The alert and telemetry files in the tests are made up from the documentation. No real alert and
  no telemetry of the real Claude Code has been read yet.

## Sources

- [OpenTelemetry file exporter](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/exporter/fileexporter/README.md)
- [Claude Code telemetry](https://code.claude.com/docs/en/monitoring-usage) and
  [hooks](https://code.claude.com/docs/en/hooks)
- [One alert](https://learn.microsoft.com/en-us/graph/api/security-alert-get),
  [a list of alerts](https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2) and
  [process evidence](https://learn.microsoft.com/en-us/graph/api/resources/security-processevidence)
  in Microsoft Graph
