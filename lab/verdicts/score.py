"""Give a verdict on every labelled case and write the results table.

Usage: python score.py            prints the table
       python score.py --write    also puts it into docs/VERDICTS.md
"""

import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from cases import CASES, EXPLAINED, HIJACK, NOT_EXPLAINED, REVIEW
from scene import Scene

from askance.importers import read_evidence
from askance.importers.helpers import Helper
from askance.verdict import Judgement, judge

DOCUMENT = Path(__file__).parents[2] / "docs" / "VERDICTS.md"
BEGIN, END = "<!-- results: written by lab/verdicts/score.py -->\n", "<!-- end of results -->"


def give_verdict(scene: Scene, folder: Path) -> Judgement:
    """The whole way: write the files, read them and judge the alert."""
    helpers = [Helper(*helper) for helper in scene.helpers]
    evidence = read_evidence(scene.save(folder), scene.protected, helpers)
    [alert] = evidence.alerts
    return judge(alert, evidence, {"claude.exe"})


def table() -> str:
    lines, groups = [], dict.fromkeys(case.group for case in CASES)
    right = wrong_explained = 0
    confusion = {(a, b): 0 for a in KINDS for b in KINDS}
    with TemporaryDirectory() as folder:
        for group in groups:
            lines += [f"\n### {group}\n", "| Case | What happened | Right | Askance | |"]
            lines.append("|---|---|---|---|---|")
            for case in (case for case in CASES if case.group == group):
                given = give_verdict(case.scene(), Path(folder)).verdict.value
                good = given == case.right
                right += good
                wrong_explained += given == EXPLAINED and not good
                confusion[case.right, given] += 1
                mark = "ok" if good else "**miss**"
                lines.append(f"| {case.name} | {case.happened} | {case.right} | {given} | {mark} |")
    share = right / len(CASES)
    head = [
        f"**{right} of {len(CASES)} cases right ({share:.1%}). "
        f"Wrong Explained verdicts: {wrong_explained}.**\n",
        "| Right answer | " + " | ".join(KINDS) + " |",
        "|---" * (len(KINDS) + 1) + "|",
        *(
            f"| {a} | " + " | ".join(str(confusion[a, b] or "") for b in KINDS) + " |"
            for a in KINDS
        ),
    ]
    return "\n".join(head + lines) + "\n"


KINDS = [EXPLAINED, REVIEW, HIJACK, NOT_EXPLAINED]

if __name__ == "__main__":
    results = table()
    print(results)
    if "--write" in sys.argv:
        before, rest = DOCUMENT.read_text(encoding="utf-8").split(BEGIN)
        after = rest.split(END)[1]
        DOCUMENT.write_text(before + BEGIN + results + END + after, encoding="utf-8", newline="\n")
