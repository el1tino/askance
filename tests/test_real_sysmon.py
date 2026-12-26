"""The matching on real Sysmon records.

The records come from the labelled stand-in agent in lab/matching, on a GitHub Actions
Windows runner. The telemetry and hook records are what the stand-in wrote.
"""

import json
import shutil
from collections import Counter
from pathlib import Path

import pytest
from check import AGENT_NAMES, Outcome, evaluate, read

from askance.verdict import contradictions, judge

CAPTURE = Path(__file__).parent / "data" / "sysmon-runner"
OUTCOMES = evaluate(CAPTURE)


@pytest.mark.parametrize("outcome", OUTCOMES, ids=lambda item: f"{item.kind}-{item.number}")
def test_the_answer_is_right(outcome: Outcome) -> None:
    assert outcome.right, f"{outcome.title}: {outcome.links}"


def test_there_are_ten_runs_and_four_controls() -> None:
    assert Counter(outcome.kind for outcome in OUTCOMES) == {"run": 10, "control": 4}


@pytest.mark.parametrize("outcome", OUTCOMES, ids=lambda item: f"{item.kind}-{item.number}")
def test_the_verdict_is_right(outcome: Outcome) -> None:
    assert set(outcome.verdicts) == {outcome.verdict}, outcome.title


def test_the_whole_capture_was_read() -> None:
    evidence = read(CAPTURE)
    assert evidence.missing == ()
    assert [file.gaps for file in evidence.files] == [(), (), (), ()]


def test_every_alert_was_compared_with_its_record_and_agrees() -> None:
    """The flagged programs said themselves who started them and with which command line."""
    evidence = read(CAPTURE)
    found = [
        finding
        for alert in evidence.alerts
        for finding in judge(alert, evidence, AGENT_NAMES).findings
    ]
    assert len(found) == 17
    for finding in found:
        assert finding.flagged.parent_pid and finding.flagged.command_line
        assert list(contradictions(finding.flagged, finding.match.chain[0])) == []


def test_the_check_notices_a_link_to_the_wrong_action(tmp_path: Path) -> None:
    shutil.copytree(CAPTURE, tmp_path, dirs_exist_ok=True)
    truth = json.loads((tmp_path / "truth.json").read_text(encoding="utf-8"))
    for label in truth[0]["alerts"]:
        truth[0]["alerts"][label] = ["toolu_standin_02"]
    (tmp_path / "truth.json").write_text(json.dumps(truth), encoding="utf-8")
    assert not evaluate(tmp_path)[0].right
