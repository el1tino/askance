"""What all importers share."""

import codecs
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from askance.records import Gap

MAX_BYTES = 500_000_000
SHELL_TOOLS = {"Bash", "PowerShell"}

# What reading damaged or hostile content can raise.
UNREADABLE = (
    ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError,
)  # fmt: skip


class ImportProblem(ValueError):
    """A file cannot be used. The message is written for the person who gave it."""


@dataclass(frozen=True, slots=True)
class Reading[Record]:
    """What one file contained."""

    records: tuple[Record, ...]
    first: datetime | None = None
    last: datetime | None = None
    gaps: tuple[Gap, ...] = ()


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
    return time


def count(number: int, thing: str) -> str:
    return f"{number:,} {thing}" + ("" if number == 1 else "s")
