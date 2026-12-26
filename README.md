# Askance

Askance tells a security analyst whether a Microsoft Defender alert on a
developer's Windows PC was caused by an AI coding agent (Claude Code), and
whether that action was expected.

Those are two separate questions. "The agent did it" never means "it is safe".

It reads exported files: the alert, Claude Code's telemetry and Sysmon process events. It
installs nothing on the developer's PC.

**Status: early development. Askance reads the exported files, removes secrets, finds gaps and
gives a verdict with its reasons. This works on made-up files, and on real Sysmon records of a
stand-in agent. Nothing was tested with a real alert or the real Claude Code yet.**

| Verdict | Meaning |
|---|---|
| Explained | A person approved this exact action, and protected records fit |
| Agent action, needs review | The agent did it, but a person should look |
| Possible hijack | It ran through the agent, but the agent recorded no such action |
| Not explained | There is no link to the agent, or evidence is missing |

In 88 labelled test cases, 84 verdicts were right and none was wrongly Explained. The
[full table](docs/VERDICTS.md) shows the misses and what the test cannot show.

- [Design](docs/DESIGN.md)
- [File import](docs/IMPORT.md): which files to export, and what is checked
- [Verdict test](docs/VERDICTS.md): every case, including the misses
- [Matching test](docs/MATCHING.md): results, and what they do not show
- [Existing tools and what they do not cover](docs/PRIOR-ART.md)
- [Lab setup](docs/LAB.md) (optional, only for a later test with a real alert)

## Try it

Needs [uv](https://docs.astral.sh/uv/). This gives a verdict on each made-up alert in the saved
test records:

```bash
cd tests/data/sysmon-runner
uv run askance verdict --alert alerts.json --telemetry telemetry.jsonl --sysmon sysmon.xml --hooks hooks.jsonl --protected alert telemetry sysmon hooks --agent standin-agent.exe
```

## Development

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```
