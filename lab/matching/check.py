"""Compare links and verdicts with what the stand-in agent really did.

Usage: python check.py RESULT_FOLDER
"""

import json
import sys
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from askance.importers import read_evidence
from askance.matching import Link, Match, match
from askance.records import Evidence, Source
from askance.verdict import Verdict, judge

AGENT_NAMES = {"standin-agent.exe"}
FILES = {
    Source.ALERT: "alerts.json",
    Source.TELEMETRY: "telemetry.jsonl",
    Source.SYSMON: "sysmon.xml",
    Source.HOOKS: "hooks.jsonl",
}


@dataclass(frozen=True)
class Outcome:
    kind: str  # "run" and "secret" must link; "control" must not give a confirmed link.
    number: int
    title: str
    expected: Link
    right: bool
    links: tuple[Link, ...]
    steps: tuple[int, ...]  # Processes between the alert and the agent.
    verdict: Verdict  # The right one.
    verdicts: tuple[Verdict, ...]


def evaluate(folder: Path) -> list[Outcome]:
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    evidence = read(folder)
    found = find_all(evidence)
    verdicts = {
        alert.alert_id: judge(alert, evidence, AGENT_NAMES).verdict for alert in evidence.alerts
    }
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
                verdict=Verdict(item["verdict"]),
                verdicts=tuple(verdicts[label] for label in item["alerts"]),
            )
        )
    return outcomes


def is_right(result: Match, expected: Link, actions: list[str]) -> bool:
    """The kind of link must be right, and so must the action it points to."""
    candidates = {action.action_id for action in result.candidates}
    if expected is Link.AMBIGUOUS:
        return result.link is expected and candidates >= set(actions)
    return result.link is expected and candidates == set(actions)


def read(folder: Path) -> Evidence:
    return read_evidence({source: folder / name for source, name in FILES.items()}, set(FILES))


def find_all(evidence: Evidence) -> dict[str, Match]:
    return {
        alert.alert_id or "": match(
            alert.processes[0], evidence.processes, evidence.actions, AGENT_NAMES
        )
        for alert in evidence.alerts
    }


def clocks(evidence: Evidence) -> str:
    """How far apart are the clocks really? The limits in matching.py depend on it."""
    alerts = {alert.alert_id: alert.processes[0] for alert in evidence.alerts}
    found = find_all(evidence)
    start = [
        abs(result.chain[0].started - alerts[label].started)
        for label, result in found.items()
        if result.chain
    ]
    delay = [
        result.agent_child.started - result.candidates[0].opened
        for result in found.values()
        if result.agent_child and result.link is Link.CONFIRMED and result.candidates[0].opened
    ]
    ms = timedelta(milliseconds=1)
    return (
        f"Alert and Sysmon start times differ by {max(start) / ms:.1f} ms at most.\n"
        f"From decision to process start: {min(delay) / ms:.0f} to {max(delay) / ms:.0f} ms."
    )


def planted_secrets(folder: Path, evidence: Evidence) -> tuple[int, int, int]:
    """How many secrets were planted, were in the files before, and are left after import."""
    values = json.loads((folder / "planted.json").read_text(encoding="utf-8"))
    before = "".join((folder / name).read_text(encoding="utf-8") for name in FILES.values())
    after = repr(evidence)
    return len(values), sum(v in before for v in values), sum(v in after for v in values)


def verdicts_are_fine(outcomes: list[Outcome]) -> bool:
    """The pass mark of the project: no wrong Explained, and at least 90% right."""
    print("\nVerdicts, with every file marked as protected")
    right = []
    wrong_explained = 0
    for item in outcomes:
        for verdict in item.verdicts:
            right.append(verdict is item.verdict)
            wrong_explained += verdict is Verdict.EXPLAINED and not right[-1]
            mark = "ok   " if right[-1] else f"MISS (right: {item.verdict.value})"
            print(f"  {mark} {item.kind} {item.number:>2}: {verdict.value}")
    print(f"{sum(right)} of {len(right)} verdicts right. Wrong Explained: {wrong_explained}.\n")
    return wrong_explained == 0 and sum(right) / len(right) >= 0.9


def explain(folder: Path, item: Outcome) -> None:
    """Every record with the process ID of a wrong answer. Prints no command lines."""
    evidence = read(folder)
    truth = json.loads((folder / "truth.json").read_text(encoding="utf-8"))
    labels = {(entry["kind"], entry["number"]): entry["alerts"] for entry in truth}
    for alert in evidence.alerts:
        if alert.alert_id in labels[item.kind, item.number]:
            [flagged] = alert.processes
            print(f"          flagged: {flagged.pid} {flagged.image} {flagged.started}")
            for start in evidence.processes:
                if start.pid == flagged.pid:
                    print(f"          in the log: {start.pid} {start.image} {start.started}")


def main(folder: Path) -> int:
    outcomes = evaluate(folder)
    for kind, heading in (("run", "Runs that must link"), ("control", "Must not be confirmed")):
        print(f"\n{heading}")
        for item in (item for item in outcomes if item.kind == kind):
            links = ", ".join(link.value for link in item.links)
            steps = "+".join(map(str, item.steps))
            mark = "ok   " if item.right else "WRONG"
            print(f"  {mark} {item.number:>2}. {item.title:<57} {links} ({steps} in chain)")
            if not item.right:
                explain(folder, item)
    runs = [item.right for item in outcomes if item.kind == "run"]
    others = [item.right for item in outcomes if item.kind == "control"]
    print(f"\n{sum(runs)} of {len(runs)} runs linked correctly.")
    print(f"{sum(others)} of {len(others)} controls answered correctly.")
    fine = verdicts_are_fine(outcomes)
    evidence = read(folder)
    print(clocks(evidence))
    for file in evidence.files:
        print(f"{', '.join(file.names)}: {file.records} records, gaps: {file.gaps or 'none'}")
    fine = fine and len(runs) == 10 and all(runs) and all(others)
    if (folder / "planted.json").exists():
        planted, before, left = planted_secrets(folder, evidence)
        linked = [item.right for item in outcomes if item.kind == "secret"]
        print(f"\n{planted} fake secrets planted, {before} of them readable in the files.")
        print(f"{left} left after import. {sum(linked)} of {len(linked)} of their commands linked.")
        fine = fine and before == planted and left == 0 and all(linked)
    return 0 if fine else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
