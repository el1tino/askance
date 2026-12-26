"""Run the stand-in agent on a throwaway Windows machine and save a cleaned capture.

Usage: python capture.py WORK_FOLDER RESULT_FOLDER
"""

import json
import os
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from pathlib import Path

from clean import NS, clean
from standin_agent import BASH, LEAF

HERE = Path(__file__).parent
AGENT_NAME = "standin-agent.exe"
EXPORT = """
$filter = @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,5}
$events = Get-WinEvent -FilterHashtable $filter -Oldest | ForEach-Object { $_.ToXml() }
[IO.File]::WriteAllText($env:ASKANCE_RAW, '<Events>' + ($events -join '') + '</Events>')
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
    running = subprocess.Popen([agent, HERE / "standin_agent.py", work])

    wait_for(lambda: (work / "person-now").exists() or running.poll() is not None)
    terminal = os.environ | {"ASKANCE_LABEL": "person"}
    subprocess.run([BASH, "-c", f"{LEAF} && sleep 4"], env=terminal, check=True)
    if running.wait(timeout=120) != 0:
        raise SystemExit("the stand-in agent failed")

    truth = json.loads((work / "truth.json").read_text(encoding="utf-8"))
    labels = [label for item in truth for label in item["alerts"]]
    wait_for(lambda: all((leaves / f"{label}.json").exists() for label in labels))
    time.sleep(3)  # Let Sysmon finish writing.

    raw = work / "raw.xml"
    subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", EXPORT],
        env=os.environ | {"ASKANCE_RAW": str(raw)},
        check=True,
    )
    text = raw.read_text(encoding="utf-8")
    cleaned = clean(
        text,
        root=own_guid(text),
        computer=os.environ["COMPUTERNAME"],
        user=os.environ["USERNAME"],
    )
    save(result / "sysmon.xml", cleaned)
    save(result / "telemetry.jsonl", (work / "telemetry.jsonl").read_text(encoding="utf-8"))
    save(result / "truth.json", (work / "truth.json").read_text(encoding="utf-8"))
    records = [json.loads((leaves / f"{label}.json").read_text("utf-8-sig")) for label in labels]
    alerts = [
        {
            "label": record["label"],
            "processId": record["pid"],
            "processCreationDateTime": record["started"],
        }
        for record in records
    ]
    save(result / "alerts.json", json.dumps(alerts, indent=2) + "\n")


def own_guid(text: str) -> str:
    """Find this very process in the log."""
    guid = ""
    for event in ET.fromstring(text):  # noqa: S314 (our own runner's log)
        data = {field.get("Name"): field.text or "" for field in event.iter(f"{NS}Data")}
        if data["ProcessId"] == str(os.getpid()) and "capture.py" in data.get("CommandLine", ""):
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
