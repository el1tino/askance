"""The matching on real Sysmon records.

The records come from the labelled stand-in agent in lab/matching, on a GitHub Actions
Windows runner. They are the ones that first showed that Sysmon doubles percent signs.
"""

import json
import shutil
from collections import Counter
from pathlib import Path

import pytest
from check import Outcome, evaluate

CAPTURE = Path(__file__).parent / "data" / "sysmon-runner"
OUTCOMES = evaluate(CAPTURE)


@pytest.mark.parametrize("outcome", OUTCOMES, ids=lambda item: f"{item.kind}-{item.number}")
def test_the_answer_is_right(outcome: Outcome) -> None:
    assert outcome.right, f"{outcome.title}: {outcome.links}"


def test_there_are_ten_runs_and_four_controls() -> None:
    assert Counter(outcome.kind for outcome in OUTCOMES) == {"run": 10, "control": 4}


def test_the_check_notices_a_link_to_the_wrong_action(tmp_path: Path) -> None:
    shutil.copytree(CAPTURE, tmp_path, dirs_exist_ok=True)
    truth = json.loads((tmp_path / "truth.json").read_text(encoding="utf-8"))
    for label in truth[0]["alerts"]:
        truth[0]["alerts"][label] = ["toolu_standin_02"]
    (tmp_path / "truth.json").write_text(json.dumps(truth), encoding="utf-8")
    assert not evaluate(tmp_path)[0].right
