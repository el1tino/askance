"""The version number and the release notes must belong together."""

import re
import tomllib
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).parents[1]
NOTES = ROOT / "CHANGELOG.md"


def test_the_newest_release_notes_are_about_this_version() -> None:
    headings = re.findall(r"^## (.+)$", NOTES.read_text(encoding="utf-8"), re.MULTILINE)
    assert headings[0] == version("askance")
    assert f"({version('askance')})" in (ROOT / "README.md").read_text(encoding="utf-8")


def test_every_install_command_gets_the_released_version() -> None:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    found = re.findall(r'git\+https://github\.com/el1tino/askance([^"\s]*)', text)
    assert set(found) == {f"@v{version('askance')}"}


def test_the_build_tool_has_one_exact_version() -> None:
    """uv.lock does not hold build tools, so a range would take whatever is newest."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    [tool] = project["build-system"]["requires"]
    assert re.fullmatch(r"uv_build==\d+\.\d+\.\d+", tool)
