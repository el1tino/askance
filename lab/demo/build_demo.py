"""Write the made-up files for ``askance demo``: one PC, one hour, four alerts.

Usage: python build_demo.py
"""

import json
from pathlib import Path

from cases import TEST_LINE
from scene import CMD, DEFENDER_TEST, POWERSHELL, Program, Scene

FOLDER = Path(__file__).parents[2] / "src" / "askance" / "demo"
MINUTE = 60.0


def act(scene: Scene) -> list[Program]:
    """Run the same harmless Defender test in four ways."""
    scene.use_hook_records()

    first = scene.agent(at=5 * MINUTE, end=18 * MINUTE)
    first.action("npm test", 8 * MINUTE)
    approved = first.action(DEFENDER_TEST, 12 * MINUTE, tool="PowerShell").program

    second = scene.agent(at=20 * MINUTE, end=30 * MINUTE)
    second.action("cat SETUP.txt", 22 * MINUTE, source="config")
    told = second.action(DEFENDER_TEST, 23 * MINUTE, tool="PowerShell", source="config").program

    third = scene.agent(at=35 * MINUTE, end=40 * MINUTE)
    planted = third.hook(TEST_LINE, 35 * MINUTE + 3, image=POWERSHELL)

    terminal = scene.start(CMD, "cmd.exe", at=48 * MINUTE)
    by_hand = scene.start(POWERSHELL, TEST_LINE, at=49 * MINUTE, parent=terminal)
    return [approved, told, planted, by_hand]


def write(folder: Path) -> None:
    scene = Scene()
    flagged = act(scene)
    alerts = []
    for number, program in enumerate(flagged, 1):
        scene.flagged = [(program, {})]
        # Microsoft says that the alert appears after about 10 minutes.
        scene.alert_details = {
            "id": f"demo-{number}",
            "createdDateTime": scene.stamp(program.at + 9 * MINUTE + 7 * number),
        }
        alerts.append(json.loads(scene.alert()))
    for path in scene.save(folder).values():
        if path.name == "alert.json":
            path.unlink()
    text = json.dumps({"value": alerts}, indent=2)
    (folder / "alerts.json").write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    write(FOLDER)
