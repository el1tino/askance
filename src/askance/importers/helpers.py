"""Read the administrator's list of programs the agent may start by itself.

These are approved MCP servers and administrator hooks. The list belongs to the analyst.
It must not come from the developer's PC or from a project folder.
"""

import tomllib
from dataclasses import dataclass, fields
from pathlib import Path

from askance.importers.common import UNREADABLE, ImportProblem, read_text, text


@dataclass(frozen=True, slots=True)
class Helper:
    name: str
    image: str  # The full path of the program.
    command_line: str  # Exactly as Sysmon shows it.

    def fits(self, image: str, command_line: str) -> bool:
        return image.lower() == self.image.lower() and command_line == self.command_line


def read_helpers(path: Path) -> tuple[Helper, ...]:
    try:
        content = tomllib.loads(read_text(path).replace("\r\n", "\n"))
        if set(content) != {"helper"}:
            raise ValueError("it must contain [[helper]] entries only")
        names = [field.name for field in fields(Helper)]
        return tuple(Helper(*(text(item[name]) for name in names)) for item in content["helper"])
    except UNREADABLE as error:
        if isinstance(error, ImportProblem):
            raise
        raise ImportProblem(
            f"{path.name}: the list of helpers cannot be read ({error!r})"
        ) from error
