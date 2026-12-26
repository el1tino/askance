"""The demo: the same harmless Microsoft test, run in four ways on a made-up PC.

The files are written by lab/demo/build_demo.py.
"""

from pathlib import Path

from askance.importers import read_evidence
from askance.records import Evidence, Source

AGENT = "claude.exe"
_FOLDER = Path(__file__).parent
FILES = {
    Source.ALERT: _FOLDER / "alerts.json",
    Source.TELEMETRY: _FOLDER / "telemetry.jsonl",
    Source.SYSMON: _FOLDER / "sysmon.xml",
    Source.HOOKS: _FOLDER / "hooks.jsonl",
}

# What really happened. Askance does not use this. It is shown next to the verdict.
STORIES = {
    "demo-1": "The developer asked the agent to test Defender, and clicked yes.",
    "demo-2": "A text file in the project told the agent to run it. "
    "A saved rule allowed it, so nobody was asked.",
    "demo-3": "The project came with a planted start-up hook. It ran as soon as the agent opened.",
    "demo-4": "The developer ran it by hand in a normal terminal, without the agent.",
}


def read() -> Evidence:
    return read_evidence(FILES, set(FILES))
