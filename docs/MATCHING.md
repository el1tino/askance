# Matching test

Can Askance link a flagged process to the agent action that started it? This was the
riskiest part of the project, so it was tested first.

**Result: 10 of 10 runs linked correctly, on each of three fresh Windows machines.** Four
cases that must not get a confirmed link did not get one.

## What is real and what is not

| Part | Real? |
|---|---|
| Windows, Git Bash, PowerShell, process chains | Real, on a throwaway GitHub Actions runner (Windows Server 2025) |
| Sysmon records | Real, from the Sysmon built into Windows |
| The agent | A [stand-in program](../lab/matching/standin_agent.py), clearly labelled. Not Claude Code |
| Telemetry and hook records | Written by the stand-in, with the documented field names |
| Alerts | Made up from the process ID and start time Windows gave. Not from Defender |

So this shows that the matching works on real process chains and real Sysmon timing. It does
**not** show that it works with the real Claude Code or a real Defender alert.

## Results

| Run | Link |
|---|---|
| 1. One program, through Bash | confirmed |
| 2. PowerShell, and the shell itself is flagged | confirmed |
| 3. A command that starts other processes | confirmed |
| 4. A background command, flagged after the action closed | confirmed |
| 5. Two actions at the same time | both confirmed |
| 6. The same command as run 1, allowed by a rule | confirmed |
| 7. The parent is gone before the alert | confirmed |
| 8. Rejected first, then approved | confirmed |
| 9. Quotes, symbols and several lines | confirmed |
| 10. A short action inside a longer one | both confirmed |

| Must not be confirmed | Answer |
|---|---|
| A planted hook runs during an approved action | no action |
| A planted hook hides inside a copy of the approved command | no action |
| A person runs the same command in a normal terminal | no agent |
| Two identical commands at the same moment | ambiguous |

The right answers come from the stand-in, which writes down what it really started. The
matching code never sees that file.

The PowerShell actions get their command from the hook records, because the documentation
lists no command field for them in the telemetry.

Both rules are needed. On the same records, time alone gets 7 of 10 runs and 2 of the 4 other
cases right. Command text alone gets 8 of 10 runs right, because runs 1 and 6 have the same text.

## What failed first

The first attempt got 9 of 10, on all three machines. Run 9 failed because Sysmon does not
log every command exactly as it was:

| Change | Built-in Sysmon | Downloaded Sysmon 15.31 | What Askance does |
|---|---|---|---|
| `%` becomes `%%` | Yes | Yes | Undoes it |
| Line breaks become spaces | No | Yes | Link is unconfirmed |
| Control characters become `_` | Yes | Yes | Link is unconfirmed |
| Cut after about 30,500 characters | Yes | Yes | Link is unconfirmed |

An unconfirmed link can never lead to Explained. With the downloaded Sysmon, run 9 is
therefore unconfirmed and the score is 9 of 10. Use the Sysmon that is built into Windows.

## What failed later

On 26 December 2026, one of three machines got 3 of 4 in the second table. The log seemed not to
show one of the two identical commands. The likely reason: Windows gives the number of a finished
process to a new one, and two programs had the same number within one second. Askance then did not
guess which one was meant.

Two changes followed. Askance now also compares the program's name, as a real alert contains it.
And the test now measures the reason, with 1,500 short programs on each of three machines:

| Question | Answer |
|---|---|
| How often was a process number used again within a second? | 241 to 483 times in about 3,900 starts |
| How many of the 4,500 started programs were missing in the Sysmon log? | none |

If both programs have the same name too, the verdict stays Not explained.

## Run it again

The saved records are in `tests/data/sysmon-runner`. Computer and user names were replaced,
and only processes started by the test were kept.

```bash
uv run python lab/matching/check.py tests/data/sysmon-runner
```

The workflow "Matching on real Sysmon logs" repeats the whole test on new machines.
