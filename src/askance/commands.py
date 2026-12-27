"""Compare the command an agent recorded with the command line Windows saw.

The agent does not start a command directly. It wraps it in a shell call, so the two
texts are never equal as they stand. This module takes the wrapper off, but only if it
is one it knows completely. An extra command hidden in the wrapper would otherwise
look like the approved one.
"""

import base64
import binascii
import ntpath
import re
from enum import Enum
from functools import lru_cache


class Text(Enum):
    SAME = "same"
    DIFFERENT = "different"
    UNKNOWN = "unknown"  # The command may be in there, but this cannot be confirmed.


_PATH = r"[\w./:~+@%-]+"
# Seen in Claude Code 2.1 on Linux. Not yet seen on Windows (docs/DESIGN.md).
_BASH_SCRIPT = re.compile(
    rf"source {_PATH}/shell-snapshots/snapshot-bash-[\w.-]+\.sh 2>/dev/null \|\| true && "
    r"(?:(?:\\builtin )?shopt -u extglob(?: failglob)? 2>/dev/null \|\| true && )?"
    r"""eval '(?P<command>(?:[^']|'"'"')*)' && """
    rf"pwd -P >\| {_PATH}"
)
_USUAL_SHELL = re.compile(
    r"C:\\(?:Program Files(?: \(x86\))?\\(?:Git|PowerShell|WindowsApps)"
    r"|Windows\\(?:System32|SysWOW64)\\WindowsPowerShell)"
    r"\\(?!.*\.\.)(?:[^/:\\]+\\)*(?:bash|powershell|pwsh)\.exe",
    re.IGNORECASE,
)
_QUOTE_IN_BASH = "'\"'\"'"
# The program name is special: quotes only group, backslashes are ordinary.
_PROGRAM = re.compile(r'(?:"[^"]*"?|[^ \t"])*')
_POWERSHELL_SWITCHES = {"-noprofile", "-noninteractive", "-nologo"}


def inner_command(image: str, command_line: str) -> str | None:
    """The command inside a wrapper this module knows completely, or None."""
    return _unwrap(image, split_command_line(command_line))


def compare(recorded: str | None, image: str, command_line: str) -> Text:
    """Is ``recorded`` the command that this shell process was started to run?"""
    if recorded is None or not recorded.strip():
        return Text.UNKNOWN
    recorded = normalize(recorded)
    command, shown = _taken_apart(image, command_line)
    if command == recorded:
        return Text.SAME
    wanted = _loose(recorded)
    if command is not None:
        return Text.UNKNOWN if shown == wanted else Text.DIFFERENT
    # The first check is much faster, and mostly enough.
    if wanted in shown and re.search(rf"(?<!\w){re.escape(wanted)}(?!\w)", shown):
        return Text.UNKNOWN
    return Text.DIFFERENT


@lru_cache(maxsize=16)  # One line is compared with every action of its time.
def _taken_apart(image: str, command_line: str) -> tuple[str | None, str]:
    """The command inside a known wrapper, and every text that the command could be in."""
    command = inner_command(image, command_line)
    if command is not None:
        return command, _loose(command)
    texts = [_loose(text) for text in (command_line, *split_command_line(command_line))]
    texts += [text.replace(_QUOTE_IN_BASH, "'") for text in texts if _QUOTE_IN_BASH in text]
    return None, "\0".join(texts)  # A command cannot reach over this: _loose replaces it.


def is_usual_shell(image: str) -> bool:
    """Is this shell in a folder that only an administrator can change?

    The agent looks for a shell by name. One planted elsewhere could do anything with an
    approved command.
    """
    return _USUAL_SHELL.fullmatch(image) is not None


def same_arguments(one: str, other: str, image: str) -> bool:
    """Do two logs show the same command line for the program ``image``?

    Its own name does not count, because Defender leaves out the folder there.
    """
    return _after_program(one, image) == _after_program(other, image)


def _after_program(line: str, image: str) -> str:
    line = line.strip(" \t")
    for name in (image, f'"{image}"'):  # Its path can have spaces, and quotes may be missing.
        if line.lower().startswith(name.lower()):
            return _loose(line[len(name) :])
    found = _PROGRAM.match(line)
    return _loose(line[found.end() :] if found else line)


def split_command_line(line: str) -> list[str]:
    """Split a command line into arguments by the rules Windows C programs use."""
    line = line.strip(" \t")
    name = _PROGRAM.match(line)
    end = name.end() if name else 0
    arguments = [line[:end].replace('"', "")]
    current: list[str] = []
    started = quoted = False
    i = end
    while i < len(line):
        char = line[i]
        if char == "\\":
            count = len(line) - i - len(line[i:].lstrip("\\"))
            i += count
            started = True
            if line[i : i + 1] == '"':
                current.append("\\" * (count // 2))
                if count % 2:
                    current.append('"')
                    i += 1
            else:
                current.append("\\" * count)
            continue
        if char == '"':
            started = True
            if quoted and line[i + 1 : i + 2] == '"':
                current.append('"')
                i += 1
            else:
                quoted = not quoted
        elif char in " \t" and not quoted:
            if started:
                arguments.append("".join(current))
                current, started = [], False
        else:
            started = True
            current.append(char)
        i += 1
    if started:
        arguments.append("".join(current))
    return arguments


def _unwrap(image: str, arguments: list[str]) -> str | None:
    """Return the command inside a wrapper we know, or None."""
    program = ntpath.basename(image).lower()
    if program == "bash.exe" and len(arguments) == 3 and arguments[1] == "-c":
        found = _BASH_SCRIPT.fullmatch(normalize(arguments[2]))
        return found["command"].replace(_QUOTE_IN_BASH, "'") if found else None
    if program in {"powershell.exe", "pwsh.exe"}:
        return _unwrap_powershell(arguments[1:])
    return None


def _unwrap_powershell(options: list[str]) -> str | None:
    no_profile = False
    while options:
        option = options[0].lower()
        if option in _POWERSHELL_SWITCHES:
            no_profile = no_profile or option == "-noprofile"
            options = options[1:]
        elif option == "-executionpolicy" and len(options) > 1:
            options = options[2:]
        elif not no_profile:
            return None  # The user's profile would run first, and it can hold anything.
        elif option == "-command" and len(options) == 2:
            return normalize(options[1])
        elif option == "-encodedcommand" and len(options) == 2:
            try:
                decoded = base64.b64decode(options[1], validate=True).decode("utf-16-le")
            except (binascii.Error, UnicodeDecodeError):
                return None
            return normalize(decoded)
        else:
            return None
    return None


def _loose(text: str) -> str:
    """Hide what some logs change: line breaks become spaces, control characters ``_``."""
    return re.sub(r"[\x00-\x1f]", "_", re.sub(r"[ \t\r\n]+", " ", text)).strip()


def normalize(text: str) -> str:
    """Windows and Linux end a line differently. That does not make another command."""
    return text.replace("\r\n", "\n")
