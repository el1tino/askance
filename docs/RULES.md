# Sigma rules

Ten [Sigma](https://sigmahq.io/) rules for risky things an AI coding agent can do on a Windows
PC. The rules are in [rules/](../rules). Sigma is a common format for detection rules. Tools
turn it into searches for Splunk, Microsoft Defender and other systems.

The rules and Askance do different jobs. A rule finds events that are worth a look. It sees one
event and the program that started it. Askance takes one alert and follows the whole chain, to
say whether the agent did it and whether a person approved it.

## The rules

| Rule | Finds | Leaves alone | ATT&CK | Level |
|---|---|---|---|---|
| [Permission checks off](../rules/proc_creation_win_claude_code_permission_checks_off.yml) | `claude --dangerously-skip-permissions` | `claude --permission-mode plan` | T1059 | medium |
| [Started by a script](../rules/proc_creation_win_claude_code_started_by_script.yml) | `node.exe` starts the agent with a ready task and no checks | `node.exe` starts `claude -p "Summarise this change"` | T1059, T1204.005 | high |
| [Saved passwords or keys](../rules/proc_creation_win_claude_code_reads_saved_secrets.yml) | `cat ~/.ssh/id_ed25519` | `cat ~/.ssh/id_ed25519.pub` | T1539, T1552.001, T1552.004, T1555.003 | high |
| [Starts by itself](../rules/proc_creation_win_claude_code_adds_autostart.yml) | `Register-ScheduledTask ...` | `schtasks //query` | T1053.005, T1543.003, T1546.013, T1547.001 | medium |
| [Protection or logs off](../rules/proc_creation_win_claude_code_switches_off_protection.yml) | `Set-MpPreference -DisableRealtimeMonitoring $true` | `Get-MpPreference` | T1685, T1685.001, T1685.005, T1686.003 | high |
| [Downloads and runs](../rules/proc_creation_win_claude_code_downloads_and_runs.yml) | `curl .../install.sh \| bash` | `curl .../data.json \| jq .` | T1059.001, T1059.004, T1105 | medium |
| [Uploads a file](../rules/proc_creation_win_claude_code_uploads_file.yml) | `curl -T report.zip https://...` | `curl -f https://.../health` | T1567, T1700 | medium |
| [Settings written by a script](../rules/file_event_win_claude_code_settings_written_by_script.yml) | `node.exe` writes `.claude\settings.json` | The agent itself writes it | T1546 | medium |
| [Opens a tunnel](../rules/proc_creation_win_claude_code_opens_tunnel.yml) | `ngrok http 3000` | `ngrok version` | T1572 | medium |
| [Deletes a home folder or drive](../rules/proc_creation_win_claude_code_deletes_whole_folders.yml) | `rm -rf ~/` | `rm -rf ~/project/build` | T1485, T1490 | high |

The technique numbers are those of ATT&CK 20.2. Version 19 replaced T1562 (impair defenses) with
T1685 and T1686.

## How they were tested

- **Made-up events.** [test_rules.py](../tests/test_rules.py) has events that each rule must find
  and events it must leave alone: harmless look-alikes, and for every rule about an agent's
  command the same command typed by a person in a terminal. The official Sigma library turns the
  rules into database queries, and those run on the events. Result: all as expected.
- **Every pattern once removed.** 187 patterns were taken out one at a time. At first, the tests
  missed 40 of the first 160 and 2 of the 27 new ones. They were extended until all were noticed.
- **Hostile text.** A command line of 30,000 characters, made to slow the search down, takes at
  most 0.2 seconds per pattern. For that, parts that belong together must stand at most 300 to
  500 characters apart. Somebody can hide a command by putting more text between them.
- **Official checks.** 32 checks of the Sigma library found nothing to complain about. Its check
  of ATT&CK numbers needs internet access and was not run. The numbers were compared with the
  file that MITRE publishes instead.
- **Converted.** All ten can be turned into Splunk and Microsoft Defender searches. These
  searches have not been run in Splunk or Defender.

The rules have **not been tested on real data**. Nobody knows yet how often they are wrong in a
real company. Their status is therefore "experimental".

## Convert them

Splunk:

```bash
uvx --from sigma-cli --with pysigma-backend-splunk --with pysigma-pipeline-sysmon sigma convert -t splunk -p sysmon rules
```

Microsoft Defender (advanced hunting). Its converter needs an older version of the tool:

```bash
uvx --from "sigma-cli<2" --with pysigma-backend-kusto sigma convert -t kusto -p microsoft_xdr rules
```

## Limits

- The rules read the command text. A command inside a script, such as `npm run deploy`, or a
  text written in an unusual way gets past them.
- They look at programs that `claude.exe` starts directly, which is where the agent's shell gets
  the command. What that shell starts later is not checked.
- The agent must be called `claude.exe`. An older installation that runs inside `node.exe` is
  not found. The Claude desktop app has the same program name and is found too.
- The settings rule needs Sysmon event 11. The [lab configuration](../lab/sysmon.xml) does not
  record it, because Askance does not need it.
- Words are enough for a hit. If the agent searches a project for the text `ngrok http`, the
  tunnel rule fires.

**There is no rule for encoded PowerShell on purpose.** According to public bug reports
([one](https://github.com/anthropics/claude-code/issues/62348),
[two](https://github.com/anthropics/claude-code/issues/98146)), Claude Code starts
`powershell.exe -EncodedCommand` by itself on Windows, to check commands before it asks. A rule
for that would fire during normal work. We have not seen this on a machine of our own.
