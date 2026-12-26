"""The labelled cases must be real files that the importers can read."""

from collections import Counter
from pathlib import Path

import pytest
from cases import CASES, EXPLAINED, HIJACK, NOT_EXPLAINED, REVIEW, Case

from askance.importers import read_evidence


def test_there_are_enough_cases_of_every_kind() -> None:
    labels = Counter(case.right for case in CASES)
    assert sum(labels.values()) >= 40
    assert set(labels) == {EXPLAINED, REVIEW, HIJACK, NOT_EXPLAINED}
    assert min(labels.values()) >= 10


def test_every_case_has_its_own_name() -> None:
    assert len({case.name for case in CASES}) == len(CASES)


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_the_files_of_every_case_can_be_read(case: Case, tmp_path: Path) -> None:
    scene = case.scene()
    evidence = read_evidence(scene.save(tmp_path), scene.protected)
    assert len(evidence.alerts) == 1
