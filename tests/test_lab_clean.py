"""Real runner logs are cleaned before they are kept."""

import pytest
from clean import clean

NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"


def event(name: str, parent: str, event_id: int = 1, extra: str = "") -> str:
    return (
        f"<Event xmlns='{NAMESPACE}'><System><EventID>{event_id}</EventID>"
        "<EventRecordID>77</EventRecordID><Computer>RunnerVM1</Computer></System><EventData>"
        f"<Data Name='ProcessGuid'>{{8ceab305-{name}}}</Data>"
        f"<Data Name='ParentProcessGuid'>{{8ceab305-{parent}}}</Data>"
        f"<Data Name='User'>RUNNERVM1\\someone</Data><Data Name='CommandLine'>{extra}</Data>"
        "</EventData></Event>"
    )


LOG = "<Events>{}</Events>".format(
    "".join(
        [
            event("root", "boot"),
            event("child", "root", extra=r"C:\Users\someone\x C:\Users\SOMEON~1\y"),
            event("grandchild", "child"),
            event("grandchild", "child", event_id=5),
            event("stranger", "boot", extra="private"),
        ]
    )
)


def test_keeps_only_what_the_test_started() -> None:
    cleaned = clean(LOG, root="{8ceab305-root}", computer="runnervm1", user="someone")
    assert cleaned.count("<Event ") == 3
    assert "private" not in cleaned


def test_replaces_computer_user_and_machine_id() -> None:
    cleaned = clean(LOG, root="{8ceab305-root}", computer="runnervm1", user="someone")
    for word in ("runnervm1", "someone", "someon~1", "8ceab305"):
        assert word not in cleaned.lower()
    assert r"C:\Users\dev\x" in cleaned
    assert "{00000000-child}" in cleaned


def test_numbers_the_kept_records_again() -> None:
    cleaned = clean(LOG, root="{8ceab305-root}", computer="runnervm1", user="someone")
    numbers = [f"<EventRecordID>{number}</EventRecordID>" for number in (1, 2, 3)]
    assert [number in cleaned for number in numbers] == [True, True, True]


def test_an_unknown_root_is_an_error() -> None:
    with pytest.raises(ValueError, match="root"):
        clean(LOG, root="{8ceab305-other}", computer="runnervm1", user="someone")
