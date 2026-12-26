# Askance

Askance tells a security analyst whether a Microsoft Defender alert on a
developer's Windows PC was caused by an AI coding agent (Claude Code), and
whether that action was expected.

Those are two separate questions. "The agent did it" never means "it is safe".

It reads exported files: the alert, Claude Code's telemetry and Sysmon process events. It
installs nothing on the developer's PC.

**Status: early development. Askance can read the exported files, remove secrets, find gaps
and link a flagged process to an agent action. This works on test data from a stand-in
agent. There is no verdict yet, and nothing was tested with real alerts.**

- [Design](docs/DESIGN.md)
- [File import](docs/IMPORT.md): which files to export, and what is checked
- [Matching test](docs/MATCHING.md): results, and what they do not show
- [Existing tools and what they do not cover](docs/PRIOR-ART.md)
- [Lab setup](docs/LAB.md) (optional, only for a later test with a real alert)

## Try it

Needs [uv](https://docs.astral.sh/uv/). This shows what is in the saved test records:

```bash
cd tests/data/sysmon-runner
uv run askance inspect --alert alerts.json --telemetry telemetry.jsonl --sysmon sysmon.xml --hooks hooks.jsonl --agent standin-agent.exe
```

## Development

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```
