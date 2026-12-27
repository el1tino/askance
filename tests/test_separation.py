"""Matching must not know where its records came from (docs/DESIGN.md)."""

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).parents[1] / "src" / "askance"
CORE = {"records", "commands", "matching", "sensitive", "text", "verdict"}
ALLOWED = set(
    "base64 binascii bisect collections collections.abc dataclasses datetime enum "
    "functools itertools ntpath re unicodedata".split()
)


def imports(source: str) -> set[str]:
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            found.add("." * node.level + (node.module or ""))
    return found


@pytest.mark.parametrize("name", sorted(CORE))
def test_core_code_imports_nothing_that_reads_files_or_networks(name: str) -> None:
    source = (SRC / f"{name}.py").read_text(encoding="utf-8")
    assert imports(source) - ALLOWED - {f"askance.{core}" for core in CORE} == set()
    assert "open(" not in source
