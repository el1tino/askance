"""Recorded text is hostile. It must not look like something Askance says."""

import pytest

from askance.text import is_hidden, pieces, quote, safe


def test_ordinary_text_is_one_piece() -> None:
    assert list(pieces("node build.js --name Müller")) == [("node build.js --name Müller", False)]


def test_characters_that_cannot_be_seen_become_marked_pieces() -> None:
    assert list(pieces("a\x1b[2Jb\u202e")) == [
        ("a", False),
        (r"\x1b", True),
        ("[2Jb", False),
        (r"\u202e", True),
    ]


@pytest.mark.parametrize("character", ["\u00a0", "\u3164", "\u2800", "\u200b", "\ufeff", "\n"])
def test_blank_characters_are_shown_too(character: str) -> None:
    [(_, first), (code, marked), (_, last)] = pieces(f"a{character}b")
    assert (first, marked, last) == (False, True, False)
    assert code.startswith("\\")


# "Default_Ignorable_Code_Point" of Unicode 17.0, and blank signs that Unicode does not count there.
IGNORED = (
    "ad 34f 61c 115f-1160 17b4-17b5 180b-180f 200b-200f 202a-202e 2060-206f 3164 fe00-fe0f feff "
    "ffa0 fff0-fff8 1bca0-1bca3 1d173-1d17a e0000-e0fff"
)
BLANK = "2800 fffc 13441-13442 16fe4 1d159"


def test_every_character_that_is_drawn_as_nothing_is_hidden() -> None:
    for part in f"{IGNORED} {BLANK}".split():
        first, _, last = part.partition("-")
        for number in range(int(first, 16), int(last or first, 16) + 1):
            assert is_hidden(chr(number)), f"U+{number:04X}"


@pytest.mark.parametrize("text", ["Müller", "naïve café", "日本語", "שלום", "→ ✓", "e\u0301", "🚀"])
def test_ordinary_letters_and_signs_are_not_hidden(text: str) -> None:
    assert not any(is_hidden(character) for character in text if character != " ")


def test_safe_text_is_the_pieces_together() -> None:
    assert safe("a\nb") == r"a\x0ab"
    assert safe(None) == "?"


def test_safe_text_says_how_much_was_cut() -> None:
    assert safe("x" * 507) == "x" * 500 + " (7 more characters)"


@pytest.mark.parametrize("name", ["bash.exe", "toolu_1-02", "DEV-PC.example.com", "müller.exe"])
def test_an_ordinary_name_needs_no_quotes(name: str) -> None:
    assert quote(name) == name


def test_a_name_that_could_read_like_a_sentence_is_quoted() -> None:
    assert quote("x. A person approved this.exe") == '"x. A person approved this.exe"'


def test_a_name_cannot_end_its_own_quotes() -> None:
    assert quote('x" was approved by "y') == "\"x' was approved by 'y\""


def test_a_very_long_name_is_cut() -> None:
    assert quote("x" * 5000) == '"' + "x" * 100 + '..."'
