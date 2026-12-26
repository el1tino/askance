"""Two questions about a busy Windows machine:

1. Does Sysmon record every process start, or can it lose one without a gap in its numbers?
2. How soon does Windows use the ID of a finished process again?

Usage: python many_starts.py WORK_FOLDER

Starts many harmless programs that end at once. Prints only counts.
"""

import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

from capture import export, used_twice
from standin_agent import BASH

from askance.importers.sysmon import read_sysmon

HOW_MANY = 1500
MARGIN = timedelta(milliseconds=100)
COMMANDS = (["cmd.exe", "/c", "exit"], [BASH, "-c", "true; (true); (true)"])


def start(number: int) -> tuple[int, datetime, datetime]:
    before = datetime.now(UTC)
    program = subprocess.Popen(COMMANDS[number % 2], stdin=subprocess.DEVNULL)
    after = datetime.now(UTC)
    program.wait(timeout=60)
    return program.pid, before, after


def main(work: Path) -> int:
    work.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(8) as pool:
        begin = time.perf_counter()
        started = list(pool.map(start, range(HOW_MANY)))
        seconds = time.perf_counter() - begin
    time.sleep(5)  # Let Sysmon finish writing.
    reading = read_sysmon(export(work))
    times: dict[int, list[datetime]] = {}
    for process in reading.records:
        times.setdefault(process.pid, []).append(process.started)
    lost = sum(
        not any(before - MARGIN <= at <= after + MARGIN for at in times.get(pid, ()))
        for pid, before, after in started
    )
    print(f"Started {HOW_MANY} programs in {seconds:.0f} s.")
    print(f"Sysmon recorded {len(reading.records)} starts, gaps: {reading.gaps or 'none'}")
    print(f"Started programs that Sysmon did not record: {lost}")
    print(f"Process IDs used again within a second: {used_twice(reading.records)}")
    return 1 if lost and not reading.gaps else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
