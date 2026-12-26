"""What all importers share."""

import codecs
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from askance.records import Gap, Period

MAX_BYTES = 500_000_000
SHELL_TOOLS = {"Bash", "PowerShell", "Monitor"}  # The tools that run a command.
CLOCK_JITTER = timedelta(seconds=1)  # Records may be written slightly out of order.

CLOCK_SET_BACK = "the clock was set back"

# What reading damaged or hostile content can raise.
UNREADABLE = (
    ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError,
)  # fmt: skip


class ImportProblem(ValueError):
    """A file cannot be used. The message is written for the person who gave it."""


@dataclass(frozen=True, slots=True)
class Reading[Record]:
    """What the files of one kind contained."""

    records: tuple[Record, ...]
    periods: tuple[Period, ...] = ()
    gaps: tuple[Gap, ...] = ()

    @property
    def first(self) -> datetime | None:
        return min((period.start for period in self.periods), default=None)

    @property
    def last(self) -> datetime | None:
        return max((period.end for period in self.periods), default=None)


def read_text(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_BYTES:
            raise ImportProblem(f"{path.name}: too large, export a shorter time range")
        data = path.read_bytes()
    except OSError as error:
        raise ImportProblem(f"{path.name}: cannot be opened ({error.strerror})") from error
    if data.startswith(b"ElfFile"):
        raise ImportProblem(f"{path.name}: this is an .evtx file, save it as XML instead")
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encoding = "utf-16"
    elif data[1:2] == b"\x00":
        encoding = "utf-16-le"
    else:
        encoding = "utf-8-sig"
    try:
        return data.decode(encoding)
    except UnicodeDecodeError as error:
        raise ImportProblem(f"{path.name}: this is not a text file") from error


def lines(text: str) -> Iterator[tuple[int, str]]:
    """Numbered lines that are not empty. JSON text may contain other line separators."""
    for number, line in enumerate(text.split("\n"), start=1):
        if line.strip():
            yield number, line


def unreadable(line_number: int, path: Path, paths: Sequence[Path]) -> str:
    where = f" of {path.name}" if len(paths) > 1 else ""
    return f"line {line_number}{where} cannot be read"


def text(value: Any) -> str:
    """JSON can hold any type where text is expected."""
    if not isinstance(value, str):
        raise TypeError(f"expected text, found {type(value).__name__}")
    return value


def optional_text(value: Any) -> str | None:
    return None if value is None else text(value)


def read_time(text: Any) -> datetime:
    time = datetime.fromisoformat(text)
    if time.tzinfo is None:
        raise ValueError("a time without a time zone")
    try:
        return time.astimezone(UTC)  # The pages show UTC only.
    except OverflowError as error:
        raise ValueError("a time outside the calendar") from error


def clock_changes(times: Iterable[datetime]) -> Iterator[Gap]:
    """``times`` are in the order things happened. If one is earlier than the one before,
    somebody or something set the clock back, and no time in between can be trusted."""
    latest: datetime | None = None
    earliest: datetime | None = None
    for time in times:
        if latest is not None and latest - time > CLOCK_JITTER:
            earliest = time if earliest is None else min(earliest, time)
        elif latest is None or time > latest:
            if latest is not None and earliest is not None:
                yield Gap(earliest, latest, CLOCK_SET_BACK, wrong_times=True)
            latest, earliest = time, None
    if latest is not None and earliest is not None:
        yield Gap(earliest, latest, CLOCK_SET_BACK, wrong_times=True)


def count(number: int, thing: str) -> str:
    return f"{number:,} {thing}" + ("" if number == 1 else "s")
