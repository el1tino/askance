"""Temporary: what does Sysmon change in a command line?"""

import json
import os
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

CASES = {
    "one percent": "100% x", "two percents": "100%% x", "three": "a%%%b", "digit": "%1 %2 %10",
    "variable": "%PATH% %d %s", "bang": "%1!s! %n %t", "at end": "x%", "url": "a%20b%2Fc",
    "tab": "a\tb", "two lines": "a\nb", "windows lines": "a\r\nb", "escape char": "a\x1b[31mb",
    "bell": "a\x07b", "emoji": "a 😀 b", "accents": "é ü ß", "spaces": "a   b  ", "xml": "<a>&amp;]]>",
    "nbsp": "a\u00a0b", "zero width": "a\u200bb", "braces": "{0} ${x}",
    **{f"length {n}": "x" * n for n in (1000, 4000, 8000, 16000, 30000, 32000)},
}  # fmt: skip
EXPORT = """
$f = @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1}
$e = Get-WinEvent -FilterHashtable $f -Oldest | ForEach-Object { $_.ToXml() }
[IO.File]::WriteAllText($env:RAW, '<Events>' + ($e -join '') + '</Events>')
"""
started = {}
for name, payload in CASES.items():
    line = subprocess.list2cmdline([sys.executable, "-S", "-c", "0", payload])
    process = subprocess.Popen(line)
    process.wait()
    started[process.pid] = (name, line)
time.sleep(3)
raw = Path(os.environ["RUNNER_TEMP"]) / "raw.xml"
subprocess.run(["powershell", "-NoProfile", "-Command", EXPORT], env=os.environ | {"RAW": str(raw)}, check=True)
text = raw.read_text("utf-8")
try:
    events = list(ET.fromstring(text))
except ET.ParseError as error:
    print("RESULT the export is not valid XML:", error)
    import re

    text = re.sub("[\x00-\x08\x0b\x0c\x0e-\x1f]|&#x?(?:[0-8bcef]|1[0-9a-f]);", "?", text, flags=re.I)
    events = list(ET.fromstring(text))
seen = {}
for event in events:
    data = {f.get("Name"): f.text or "" for f in event.iter() if f.tag.endswith("}Data")}
    seen[int(data["ProcessId"])] = data["CommandLine"]
for pid, (name, line) in started.items():
    got = seen.get(pid)
    if got is None:
        print("RESULT", name, "| not logged")
        continue
    same = "same" if got == line else "only % doubled" if got == line.replace("%", "%%") else "CHANGED"
    tail = "" if same != "CHANGED" else f" sent {len(line)} got {len(got)} {json.dumps(line[-40:])} -> {json.dumps(got[-40:])}"
    print("RESULT", name, "|", same, tail)
