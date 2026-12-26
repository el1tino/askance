"""The version number and the release notes must belong together."""

import re
from importlib.metadata import version
from pathlib import Path

NOTES = Path(__file__).parents[1] / "CHANGELOG.md"


def test_the_newest_release_notes_are_about_this_version() -> None:
    headings = re.findall(r"^## (.+)$", NOTES.read_text(encoding="utf-8"), re.MULTILINE)
    assert headings[0] == version("askance")
