"""Show recorded text safely.

Whoever controls the developer's PC can choose this text. It must not hide anything, and it
must not look like something Askance says.
"""

import re
import unicodedata
from collections.abc import Iterator
from itertools import groupby

LONGEST = 500  # Characters of a recorded text that are shown at first.
_LONGEST_NAME = 100
_ORDINARY_NAME = re.compile(rf"[\w.+-]{{1,{_LONGEST_NAME}}}")
# Characters that are drawn as nothing at all, but do not belong to a category of their own.
_BLANK = re.compile(
    # "Default_Ignorable_Code_Point" of Unicode 17.0, as far as is_hidden does not know it.
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2065\u3164\ufe00-\ufe0f\uffa0"
    "\ufff0-\ufff8\U000e0000-\U000e0fff"
    # Blank signs that Unicode does not count there.
    "\u2800\ufffc\U00013441\U00013442\U00016fe4\U0001d159]"
)


def is_hidden(character: str) -> bool:
    """Nobody can see this character, or it looks like an ordinary space."""
    if character == " ":
        return False
    kind = unicodedata.category(character)
    return kind in {"Cc", "Cf", "Cs", "Zl", "Zp", "Zs"} or bool(_BLANK.match(character))


def pieces(text: str) -> Iterator[tuple[str, bool]]:
    """Split ``text``. Hidden characters are written as codes and marked with True."""
    for hidden, characters in groupby(text, is_hidden):
        if hidden:
            yield from ((_code(character), True) for character in characters)
        else:
            yield "".join(characters), False


def safe(text: str | None) -> str:
    """One line of text without hidden characters, cut if it is long."""
    text = "?" if text is None else text
    if len(text) > LONGEST:
        text = f"{text[:LONGEST]} ({len(text) - LONGEST} more characters)"
    return "".join(piece for piece, _ in pieces(text))


def quote(name: str) -> str:
    """A recorded name inside a sentence of Askance. Unusual names get quotes."""
    if _ORDINARY_NAME.fullmatch(name):
        return name
    cut = f"{name[:_LONGEST_NAME]}..." if len(name) > _LONGEST_NAME else name
    return '"' + cut.replace('"', "'") + '"'


def _code(character: str) -> str:
    number = ord(character)
    if number < 0x100:
        return f"\\x{number:02x}"
    return f"\\u{number:04x}" if number < 0x10000 else f"\\U{number:08x}"
