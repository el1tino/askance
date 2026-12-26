"""Compare what the matching says with what the stand-in agent really did.

Usage: python check.py RESULT_FOLDER
"""

import json
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from askance.importers.sysmon import read_process_starts
from askance.importers.telemetry import read_actions
from askance.matching import Link, Match, match
from askance.records import FlaggedProcess

AGENT_NAMES = {"standin-agent.exe"}


@dataclass(frozen=True)
class Outcome:
    kind: str  # "run" must link; "control" must not give a confirmed link.
    number: int
    title: str
    expected: Link
    right: bool
    links: tuple[Link, ...]
    steps: tuple[int, ...]  # Processes between the alert and the agent.


def evaluate(folder: Path) -> list[Outcome]:
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    found = find_all(folder)
    outcomes = []
    for item in truth:
        expected = Link(item["link"])
        results = [(found[label], actions) for label, actions in item["alerts"].items()]
        outcomes.append(
            Outcome(
                kind=item["kind"],
                number=item["number"],
                title=item["title"],
                expected=expected,
                right=all(is_right(result, expected, actions) for result, actions in results),
                links=tuple(result.link for result, _ in results),
                steps=tuple(len(result.chain) for result, _ in results),
            )
        )
    return outcomes


def is_right(result: Match, expected: Link, actions: list[str]) -> bool:
    """The kind of link must be right, and so must the action it points to."""
    candidates = {action.action_id for action in result.candidates}
    if expected is Link.AMBIGUOUS:
        return result.link is expected and candidates >= set(actions)
    return result.link is expected and candidates == set(actions)


def find_all(folder: Path) -> dict[str, Match]:
    processes = read_process_starts(folder / "sysmon.xml")
    actions = read_actions(folder / "telemetry.jsonl")
    return {
        label: match(flagged, processes, actions, AGENT_NAMES)
        for label, flagged in read_alerts(folder).items()
    }


def read_alerts(folder: Path) -> dict[str, FlaggedProcess]:
    alerts = json.loads((folder / "alerts.json").read_text(encoding="utf-8"))
    return {
        alert["label"]: FlaggedProcess(
            pid=alert["processId"],
            started=datetime.fromisoformat(alert["processCreationDateTime"]),
        )
        for alert in alerts
    }


def clocks(folder: Path) -> str:
    """How far apart are the clocks really? The limits in matching.py depend on it."""
    alerts = read_alerts(folder)
    found = find_all(folder)
    start = [
        abs(result.chain[0].started - alerts[label].started)
        for label, result in found.items()
        if result.chain
    ]
    delay = [
        result.agent_child.started - result.candidates[0].opened
        for result in found.values()
        if result.agent_child and result.link is Link.CONFIRMED
    ]
    ms = timedelta(milliseconds=1)
    return (
        f"Alert and Sysmon start times differ by {max(start) / ms:.1f} ms at most.\n"
        f"From decision to process start: {min(delay) / ms:.0f} to {max(delay) / ms:.0f} ms."
    )


def main(folder: Path) -> int:
    outcomes = evaluate(folder)
    for kind, heading in (("run", "Runs that must link"), ("control", "Must not be confirmed")):
        print(f"\n{heading}")
        for item in (item for item in outcomes if item.kind == kind):
            links = ", ".join(link.value for link in item.links)
            steps = "+".join(map(str, item.steps))
            mark = "ok   " if item.right else "WRONG"
            print(f"  {mark} {item.number:>2}. {item.title:<57} {links} ({steps} in chain)")
    runs = [item.right for item in outcomes if item.kind == "run"]
    others = [item.right for item in outcomes if item.kind == "control"]
    print(f"\n{sum(runs)} of {len(runs)} runs linked correctly.")
    print(f"{sum(others)} of {len(others)} controls answered correctly.")
    print(clocks(folder))
    return 0 if len(runs) == 10 and all(runs) and all(others) else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
