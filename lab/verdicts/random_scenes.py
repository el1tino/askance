"""Build random scenes in which the truth is known, and look for a wrong Explained.

Usage: python random_scenes.py SEED NUMBER

A scene mixes approved, automatic, rejected and planted commands from several agents, with
overlapping times and repeated texts. Then something may be lost, late, stopped or
changed. Only a program that really comes from a command a person approved may be Explained.
"""

import sys
from collections import Counter
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from scene import CMD, NODE, Program, Scene
from score import give_verdict

from askance.records import Source
from askance.verdict import Verdict

COMMANDS = ["npm test", "npm run build", "node a.js", "git status", "node 'a b.js'"]
SENSITIVE = ["cat ~/.ssh/id_rsa", "schtasks /create /tn x", "cmdkey /list"]


def build(random: Random) -> tuple[Scene, bool]:
    """Return a scene, and whether its flagged program may be Explained."""
    scene = Scene()
    fine: list[Program] = []  # Really started by a command that a person approved.
    other: list[Program] = []
    for _ in range(random.randint(1, 3)):
        begins = random.uniform(500, 900)
        agent = scene.agent(
            at=begins,
            end=begins + random.uniform(400, 1500),
            interactive=random.random() < 0.8,
            telemetry=not scene.agents or random.random() < 0.8,
        )
        other.append(agent.process)
        for _ in range(random.randint(1, 5)):
            at = random.uniform(begins + 10, begins + 1200)
            command = random.choice(COMMANDS + SENSITIVE * (random.random() < 0.2))
            kind = random.choice(["clicked", "clicked", "rule", "rejected", "planted", "hook"])
            if kind == "rejected":
                agent.reject(command, at)
            if kind in ("rejected", "planted"):
                program = agent.shell(command, at + random.uniform(0.05, 30))
            elif kind == "hook":
                program = agent.hook(f"bash -c '{command}'", at)
            else:
                source = (
                    "user_temporary" if kind == "clicked" else random.choice(["config", "hook"])
                )
                lasts = random.choice([None, 0.5, 5, 60])
                program = agent.action(command, at, source=source, lasts=lasts).program
            harmless = command not in SENSITIVE
            good = kind == "clicked" and harmless and agent.interactive and agent.telemetry
            family = [program]
            for _ in range(random.randint(0, 3)):
                parent = random.choice(family)
                started = parent.at + random.uniform(0.01, 200)
                family.append(scene.start(NODE, "node x.js", at=started, parent=parent))
            (fine if good else other).extend(family)
    terminal = scene.start(CMD, "cmd.exe", at=random.uniform(0, 900))
    other.append(scene.start(NODE, random.choice(COMMANDS), at=terminal.at + 5, parent=terminal))

    flagged = random.choice(fine if fine and random.random() < 0.6 else other)
    scene.flag(flagged)
    return scene, disturb(scene, random) and any(flagged is program for program in fine)


def disturb(scene: Scene, random: Random) -> bool:
    """Return False if nothing may be Explained any more."""
    events = [event for agent in scene.agents for event in agent.events]
    if random.random() < 0.15:
        random.choice(scene.programs).lost = True
    if random.random() < 0.15:
        random.choice(events).lost = True
    if random.random() < 0.1:
        random.choice(events).damaged = True
    if random.random() < 0.2:
        random.choice(events).late = True
    if random.random() < 0.1:
        start = random.uniform(400, 2000)
        scene.sysmon_stops.append((start, start + random.uniform(1, 200)))
    if random.random() < 0.1:
        scene.clock_changes.append((random.uniform(400, 2000), random.uniform(2, 300)))
    if random.random() < 0.15:
        scene.use_hook_records(protected=random.random() < 0.5)
    if random.random() < 0.15:
        source = random.choice([Source.ALERT, Source.TELEMETRY, Source.SYSMON])
        scene.protected.discard(source)
        return False
    return True


def main(seed: int, number: int) -> int:
    seen: Counter[tuple[str, bool]] = Counter()
    wrong = []
    with TemporaryDirectory() as folder:
        for step in range(number):
            scene, may_be_explained = build(Random(f"{seed}-{step}"))  # noqa: S311
            verdict = give_verdict(scene, Path(folder)).verdict
            seen[verdict.value, may_be_explained] += 1
            if verdict is Verdict.EXPLAINED and not may_be_explained:
                wrong.append(step)
    for (name, fine), count in sorted(seen.items()):
        print(f"{'approved' if fine else 'other':<9} {name:<27} {count}")
    print(f"Seed {seed}: {len(wrong)} wrong Explained in {number} scenes. {wrong[:5]}")
    return len(wrong)


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]), int(sys.argv[2])) > 0)
