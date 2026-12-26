"""The demo: one harmless test, four stories, four verdicts."""

from pathlib import Path

import build_demo
import pytest

from askance import demo
from askance.records import Evidence, Source
from askance.verdict import Verdict, judge

RIGHT = {
    "demo-1": Verdict.EXPLAINED,
    "demo-2": Verdict.REVIEW,
    "demo-3": Verdict.HIJACK,
    "demo-4": Verdict.NOT_EXPLAINED,
}


@pytest.fixture(scope="module")
def evidence() -> Evidence:
    return demo.read()


def test_the_four_stories_get_four_verdicts(evidence: Evidence) -> None:
    given = {
        alert.alert_id: judge(alert, evidence, {demo.AGENT}).verdict for alert in evidence.alerts
    }
    assert given == RIGHT


def test_the_four_alerts_look_the_same(evidence: Evidence) -> None:
    looks = {
        (alert.title, alert.severity, *((p.image, p.computer) for p in alert.processes))
        for alert in evidence.alerts
    }
    assert len(looks) == 1


def test_every_story_says_what_really_happened(evidence: Evidence) -> None:
    assert set(demo.STORIES) == {alert.alert_id for alert in evidence.alerts}


def test_the_files_have_no_gap_and_are_marked_as_protected(evidence: Evidence) -> None:
    assert {file.source for file in evidence.files} == set(Source)
    assert all(file.protected and not file.gaps for file in evidence.files)


def test_the_published_files_are_up_to_date(tmp_path: Path) -> None:
    build_demo.write(tmp_path)
    for path in demo.FILES.values():
        assert path.read_bytes() == (tmp_path / path.name).read_bytes()
