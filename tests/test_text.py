"""Recorded text is hostile. It must not look like something Askance says."""

import pytest

from askance.text import pieces, quote, safe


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
