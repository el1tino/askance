# Askance

Askance tells a security analyst whether a Microsoft Defender alert on a
developer's Windows PC was caused by an AI coding agent (Claude Code), and
whether that action was expected.

Those are two separate questions. "The agent did it" never means "it is safe".

It reads exported files: the alert, Claude Code's telemetry and Sysmon process events. It
installs nothing on the developer's PC.

![Four alerts that look the same, with four different verdicts](docs/images/alerts.png)

**Status: early development. Askance reads the exported files, removes secrets, finds gaps, gives
a verdict and shows it on a web page. This works on made-up files, and on real Sysmon records of
a stand-in agent. Nothing was tested with a real alert or the real Claude Code yet.**

## Try the demo

You need [uv](https://docs.astral.sh/uv/), and a copy of this repository. You do not need Windows
or Defender. In the folder of the repository, run:

```bash
uv run askance demo
```

Open the address it prints, and sign in with the password it prints. You see four alerts about
the same harmless Microsoft test. They look the same, but the story behind each one is different.
All files of the demo are made up.

## The four verdicts

| Verdict | Meaning |
|---|---|
| Explained | A person approved this exact action, and protected records fit |
| Agent action, needs review | The agent did it, but a person should look |
| Possible hijack | It ran through the agent, but the agent recorded no such action |
| Not explained | There is no link to the agent, or evidence is missing |

In 88 labelled test cases, 84 verdicts were right and none was wrongly Explained. The
[full table](docs/VERDICTS.md) shows the misses and what the test cannot show.

Every verdict shows its reasons. Askance puts what the agent recorded next to what Windows
recorded. Here a planted start-up hook ran the test, so the agent's side is empty:

![What the agent recorded next to what Windows recorded](docs/images/possible-hijack.png)

## Read more

- [Design](docs/DESIGN.md)
- [File import](docs/IMPORT.md): which files to export, and what is checked
- [Verdict test](docs/VERDICTS.md): every case, including the misses
- [Matching test](docs/MATCHING.md): results, and what they do not show
- [Existing tools and what they do not cover](docs/PRIOR-ART.md)
- [Lab setup](docs/LAB.md) (optional, only for a later test with a real alert)

## Use your own files

`askance serve` shows a web page, and `askance verdict` prints the same verdicts as text. Both
take the same files. This uses the saved test records:

```bash
cd tests/data/sysmon-runner
uv run askance serve --alert alerts.json --telemetry telemetry.jsonl --sysmon sysmon.xml --hooks hooks.jsonl --protected alert telemetry sysmon hooks --agent standin-agent.exe
```

The web page runs on your own PC only, and no other computer can reach it. The files are read
once, at the start. Nothing is saved or sent anywhere.

## Development

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```
