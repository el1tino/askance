"""The process chain is only as complete as this config. Guard it against filters."""

from pathlib import Path
from xml.etree import ElementTree

import pytest

CONFIG = Path(__file__).parents[1] / "lab" / "sysmon.xml"


def event_filters() -> dict[str, ElementTree.Element]:
    # The file is our own, checked into this repo, so plain ElementTree is fine.
    root = ElementTree.parse(CONFIG).getroot()  # noqa: S314
    filtering = root.find("EventFiltering")
    assert filtering is not None
    return {element.tag: element for element in filtering}


@pytest.mark.parametrize("event", ["ProcessCreate", "ProcessTerminate"])
def test_every_process_event_is_logged(event: str) -> None:
    element = event_filters()[event]

    # "exclude" with no rules under it means: leave nothing out.
    assert element.get("onmatch") == "exclude"
    assert len(element) == 0


def test_all_other_listed_events_are_off() -> None:
    others = {
        tag: element
        for tag, element in event_filters().items()
        if tag not in {"ProcessCreate", "ProcessTerminate"}
    }

    assert others
    for tag, element in others.items():
        # "include" with no rules under it means: log nothing.
        assert element.get("onmatch") == "include", tag
        assert len(element) == 0, tag
