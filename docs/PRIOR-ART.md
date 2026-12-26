# Existing tools and what they do not cover

Checked on 26 December 2026 by reading each project's public README and docs. The
tools were not installed or tested, and not every page was read.

**Question asked of each tool:** does it take an alert from another security product,
such as Microsoft Defender, and say whether an AI agent caused it and whether that
was expected?

**Answer: none of them does, in the pages read.**

| | Agentmetry | RawTrail | AgentEDR | Askance |
|---|---|---|---|---|
| Platform | Windows and Linux tested, macOS partly | macOS 26+, Apple silicon | Linux | Windows 11 |
| Source of evidence | Agent hooks, Claude Code telemetry | macOS system events, Claude Code transcripts | Linux kernel events | Hooks, telemetry and Sysmon |
| Sees processes the agent did not report | No | Yes | Yes | Yes, through Sysmon |
| Records who approved each action | Partly | No, only the session's permission mode | No | Yes, from telemetry |
| Takes in Defender alerts | No | No | No | Yes |
| Verdict on such an alert | No | No | No | Yes |
| State | Public alpha | Pre-1.0 | Early, no detection yet | Early, not tested on real alerts |
| Licence | Apache-2.0 | MIT | Apache-2.0, kernel part GPL-2.0 | Not chosen |

## Agentmetry

[Agentmetry](https://github.com/blitzcrieg1/agentmetry) records the tool calls that
nine coding agents report through their hooks, runs its own detection rules on
them, and exports to common log platforms. It is the closest relative.

What we can learn:

- It says openly that most approvals are inferred, and that only Claude Code's
  telemetry gives a real record of a person saying yes. That supports our design.
- It says a hash chain does not prove who wrote a line. We should say the same.
- "No event is not evidence that nothing happened." This is why Askance treats
  silence as a gap and not as a clean result.

What it leaves open: it describes itself as "not a process or file monitor", so code
that runs outside a reported tool call leaves no trace. That is exactly the planted
start-up hook case.

## RawTrail

[RawTrail](https://github.com/RawTrail/RawTrail) watches processes, files and network
traffic on a Mac and groups them under the Claude Code session and prompt that caused
them. It also has its own detection rules and response actions.

What we can learn:

- System-level evidence next to the agent's own account is the right combination.
- It warns that secret removal only catches known shapes. The same will be true of
  ours, and the README must say so.

What it leaves open: no Windows, no alerts from other products, and no record of who
approved a single action.

## AgentEDR

[AgentEDR](https://github.com/asmitdesai/AgentEDR) aims to detect hijacked coding
agents on Linux from kernel events. Its README says it is early and should not be
relied on yet.

What we can learn:

- Tagging every descendant of the agent process works well, but its own security
  review found ways to drop out of the tag. Askance needs test cases for broken and
  missing links in the chain.

What it leaves open: no Windows, no alerts from other products, no approvals.

## Microsoft Defender itself

Defender has a preview feature,
[AI agent runtime protection](https://learn.microsoft.com/en-us/defender-endpoint/ai-agent-runtime-protection-overview),
that also uses Claude Code hooks. It looks for prompt injection and raises its own
alert with a process tree. The pages read do not describe any verdict on *other*
alerts, or any record of who approved an action.

This is the most likely source of future overlap, so it is worth checking again before
each release. It needs a Defender for Endpoint Plan 2, Microsoft 365 E5 or similar
licence. Defender for Business is not on that list, which leaves smaller companies and
their IT providers without it.

## Other tools seen

A search for tools that link an endpoint alert to a coding agent found general alert
triage assistants, but none that answers this question. A search cannot prove that no
such tool exists.
