"""Run the stand-in agent on a throwaway Windows machine and save a cleaned capture.

Usage: python capture.py WORK_FOLDER RESULT_FOLDER [--secrets]

With --secrets the stand-in also runs commands with fake secrets in them.
"""

import json
import os
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable
from itertools import pairwise
from pathlib import Path
from typing import Any

from clean import NS, clean
from standin_agent import BASH, LEAF

from askance.importers.sysmon import read_sysmon
from askance.matching import START_TOLERANCE
from askance.records import ProcessStart

HERE = Path(__file__).parent
AGENT_NAME = "standin-agent.exe"
# The same command as in docs/IMPORT.md, so that it is tested.
EXPORT = """
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -Oldest |
  ForEach-Object { $_.ToXml() } | Set-Content sysmon.xml -Encoding utf8
"""


def main(work: Path, result: Path) -> None:
    leaves = work / "leaves"
    leaves.mkdir(parents=True)
    result.mkdir(parents=True, exist_ok=True)

    # Give the stand-in its own program name, so it is easy to tell apart in the log.
    python = Path(getattr(sys, "_base_executable", sys.executable))
    agent = python.with_name(AGENT_NAME)
    shutil.copyfile(python, agent)
    os.environ["PATH"] = f"{python.parent}{os.pathsep}{os.environ['PATH']}"
    os.environ["ASKANCE_OUT"] = str(leaves)
    running = subprocess.Popen([agent, HERE / "standin_agent.py", work, *sys.argv[3:]])

    wait_for(lambda: (work / "person-now").exists() or running.poll() is not None)
    terminal = os.environ | {"ASKANCE_LABEL": "person"}
    subprocess.run([BASH, "-c", f"{LEAF} && sleep 4"], env=terminal, check=True)
    if running.wait(timeout=120) != 0:
        raise SystemExit("the stand-in agent failed")

    truth = json.loads((work / "truth.json").read_text(encoding="utf-8"))
    labels = [label for item in truth for label in item["alerts"]]
    wait_for(lambda: all((leaves / f"{label}.json").exists() for label in labels))
    time.sleep(3)  # Let Sysmon finish writing.

    raw = export(work)
    reading = read_sysmon(raw)
    print(f"The whole Sysmon log: {len(reading.records)} process starts, gaps: {reading.gaps}")
    print(f"Process IDs used again within a second: {used_twice(reading.records)}")
    text = f"<Events>{raw.read_text(encoding='utf-8-sig')}</Events>"
    cleaned = clean(
        text,
        root=own_guid(text),
        computer=os.environ["COMPUTERNAME"],
        user=os.environ["USERNAME"],
    )
    save(result / "sysmon.xml", cleaned)
    for name in ("telemetry.jsonl", "hooks.jsonl", "truth.json"):
        save(result / name, (work / name).read_text(encoding="utf-8"))
    if (work / "planted.json").exists():
        save(result / "planted.json", (work / "planted.json").read_text(encoding="utf-8"))
    records = [json.loads((leaves / f"{label}.json").read_text("utf-8-sig")) for label in labels]
    alerts = [made_up_alert(record) for record in records]
    save(result / "alerts.json", json.dumps({"value": alerts}, indent=2) + "\n")


def export(work: Path) -> Path:
    """Save the whole Sysmon log."""
    subprocess.run(["powershell.exe", "-NoProfile", "-Command", EXPORT], cwd=work, check=True)
    return work / "sysmon.xml"


def used_twice(starts: Iterable[ProcessStart]) -> int:
    """How often did Windows give a process ID to another program within a second?"""
    ordered = sorted(starts, key=lambda start: (start.pid, start.started))
    return sum(
        a.pid == b.pid and b.started - a.started <= START_TOLERANCE for a, b in pairwise(ordered)
    )


def made_up_alert(record: dict[str, Any]) -> dict[str, Any]:
    """In the form Microsoft Graph returns, for a process Defender never complained about.

    The process itself said who it is. So what Askance compares comes from two sources.
    """
    folder, _, name = record["image"].rpartition("\\")
    return {
        "id": record["label"],
        "title": "Made-up alert",
        "evidence": [
            {
                "@odata.type": "#microsoft.graph.security.deviceEvidence",
                "deviceDnsName": "dev-pc.example.com",
            },
            {
                "@odata.type": "#microsoft.graph.security.processEvidence",
                "processId": record["pid"],
                "processCreationDateTime": record["started"],
                "processCommandLine": record["line"],
                "parentProcessId": record["parent"],
                "imageFile": {"fileName": name, "filePath": folder},
            },
        ],
    }


def own_guid(text: str) -> str:
    """Find this very process in the log."""
    guid = ""
    for event in ET.fromstring(text):  # noqa: S314 (our own runner's log)
        data = {field.get("Name"): field.text or "" for field in event.iter(f"{NS}Data")}
        if data.get("ProcessId") == str(os.getpid()) and "capture.py" in data.get(
            "CommandLine", ""
        ):
            guid = data["ProcessGuid"]
    return guid


def wait_for(done: Callable[[], bool]) -> None:
    for _ in range(600):
        if done():
            return
        time.sleep(0.1)
    raise SystemExit("gave up waiting after 60 seconds")


def save(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
