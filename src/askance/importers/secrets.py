"""Replace secrets with placeholders before anything is kept or shown.

This works in two steps. First every text from every file is searched for secrets. Then
each secret is replaced everywhere. The same secret always gets the same placeholder, so
commands from two files can still be compared.

The same command is quoted differently in different files. A secret that contains quotes
or backslashes is therefore split at them, and only the parts between are replaced. Those
parts look the same in every quoting.

It knows common shapes and common places. It cannot know every secret.
"""

import base64
import binascii
import re
from collections.abc import Iterator
from functools import lru_cache

from askance.commands import split_command_line

_QUOTE_IN_BASH = "'\"'\"'"
_SHORTEST = 3  # Characters. Anything shorter would be replaced all over the place.
_WHOLE_WORD_BELOW = 8  # Shorter secrets are only replaced as whole words.

# A value in quotes, or up to the next space or shell symbol.
_VALUE = r"""(?:"([^"\n]+)"|'([^'\n]+)'|([^\s"'`;&|<>()]+))"""
_NAME = (
    r"(?:pass(?:word|wd|phrase)|pwd|secret|token|(?:api|access|secret|account|auth)[_-]?key"
    r"|client[_-]?secret)"
)
_LATER = r"\b[^\n|;&]{0,300}?\s"  # Further on in the same command.
_SHARE = r"[\"']?\\\\[^\s\"']+[\"']?"
_PLACES = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        rf"{_NAME}[\"']?\s*[=:]\s*{_VALUE}",
        rf"(?:^|\s)--?[\w-]*{_NAME}\s+{_VALUE}",
        rf"\s[/-]pass(?:word)?[:\s]\s*{_VALUE}",
        rf"ConvertTo-SecureString\s+(?:-String\s+)?{_VALUE}",
        r"authorization[\"']?\s*[:=]\s*[\"']?(?:(?:bearer|basic|token|digest)\s+)?([\w.~+/=-]{6,})",
        r"\bbearer\s+([\w.~+/=-]{12,})",
        r"://[^\s/:@\"']*:([^\s/@\"']+)@",
        r"\bcurl\b[^\n|;]{0,300}?\s(?:-u|--user)[\s=]*[\"']?[^\s:\"']+:([^\s\"']+)",
        r"[?&](?:sig|key|code)=([^\s&\"'#]{6,})",
        rf"\bsshpass\s+-p\s*{_VALUE}",
        rf"\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^\n|;]{{0,300}}?\s-p{_VALUE}",
        rf"\bnet1?(?:\.exe)?\s+user\s+[^\s/]+\s+{_VALUE}",
        rf"\s-pw\s+{_VALUE}",
        # Programs with a short option of their own. "-p" alone means a port or a folder.
        rf"\b(?:docker|podman|az|az\s+acr)\s+login{_LATER}-p[\s=]*{_VALUE}",
        rf"\btwine\s+upload{_LATER}-p[\s=]*{_VALUE}",
        rf"\b(?:sqlcmd|psexec(?:64)?){_LATER}-p\s*{_VALUE}",
        rf"\b7z[ar]?{_LATER}-p{_VALUE}",
        rf"\bredis-cli{_LATER}-a\s+{_VALUE}",
        rf"\bschtasks{_LATER}/{{1,2}}r?p\s+{_VALUE}",
        rf"\b(?:smbclient|rpcclient){_LATER}-U\s*[\"']?[^\s%\"']+%([^\s\"']+)",
        rf"\bnet1?(?:\.exe)?\s+use{_LATER}/{{1,2}}user:\S+\s+(?!/){_VALUE}",
        rf"\bnet1?(?:\.exe)?\s+use\s+(?:[a-z*]:?\s+)?{_SHARE}\s+(?!/){_VALUE}",
        rf"\s-pass(?:in|out)?\s+[\"']?pass:{_VALUE}",
        rf"--from-literal[\s=]+[\"']?[^\s=\"']+={_VALUE}",
        # A key in place of a name. A name rarely has 12 characters and a digit.
        r"://(?=[^\s/:@\"']*\d)([^\s/:@\"']{12,})@",
    )
]
_SHAPES = re.compile(
    r"\b(gh[pousr]_\w{30,}|github_pat_\w{20,}|glpat-[\w-]{20,}|sk-[\w-]{20,}"
    r"|[srp]k_(?:live|test)_\w{10,}|xox[abeoprs]-[\w-]{10,}|(?:AKIA|ASIA)[A-Z0-9]{16}"
    r"|AIza[\w-]{30,}|ya29\.[\w-]{20,}|npm_\w{30,}|pypi-[\w-]{20,}|hf_\w{20,}"
    r"|SG\.[\w-]{10,}\.[\w-]{10,}|eyJ[\w-]{10,2000}\.[\w-]{10,}\.[\w-]*)"
)
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(.*?)(?:-----END|\Z)", re.DOTALL)
_ENCODED = re.compile(r"(\s-e[a-z]*\s+)([A-Za-z0-9+/]{8,}=*)", re.IGNORECASE)

_QUOTING = re.compile(r"[\"'\\]+")

# Variables and file paths are evidence, not secrets.
_NOT_A_SECRET = re.compile(
    r"\$|%\w+%|\[secret-|-|[a-z]:[\\/]|~|\.{1,2}[\\/]|\\\\"
    r"|/(?:[a-z]|etc|home|mnt|opt|proc|root|tmp|users|usr|var)/"
    r"|(?:true|false|null|none|\*+)$",
    re.IGNORECASE,
)


class SecretRemover:
    def __init__(self) -> None:
        self._placeholders: dict[str, str] = {}
        # Every secret under one of its three-letter parts, so that a text is only searched
        # for the secrets that could be in it.
        self._by_part: dict[str, list[str]] = {}

    @property
    def count(self) -> int:
        """How many different secrets were found."""
        return len(self._placeholders)

    def learn(self, text: str) -> None:
        """Remember every secret in ``text``."""
        for value in _find(text):
            if value not in self._placeholders:
                self._placeholders[value] = f"[secret-{len(self._placeholders) + 1}]"
                rarest = min(_parts(value), key=lambda part: len(self._by_part.get(part, ())))
                self._by_part.setdefault(rarest, []).append(value)

    def learn_command_line(self, line: str) -> None:
        """The same for a Windows command line, where quotes inside quotes are escaped."""
        self.learn(line)
        for argument in split_command_line(line):
            for text in {argument, argument.replace(_QUOTE_IN_BASH, "'")}:
                if text not in line:  # Otherwise it was searched as part of the line.
                    self.learn(text)

    def clean(self, text: str) -> str:
        """Replace every remembered secret."""
        text = text.replace("[secret-", "[ secret-")  # Ours must stand out.
        text = _ENCODED.sub(self._clean_encoded, text)
        possible = self._by_part.keys() & _parts(text)
        present = tuple(
            sorted(secret for part in possible for secret in self._by_part[part] if secret in text)
        )
        if not present:
            return text
        return _any_of(present).sub(lambda found: self._placeholders[found[0]], text)

    def _clean_encoded(self, found: re.Match[str]) -> str:
        script = _decode(found[2])
        cleaned = script and self.clean(script)
        if not cleaned or cleaned == script:
            return found[0]
        return found[1] + base64.b64encode(cleaned.encode("utf-16-le")).decode()


def _parts(text: str) -> set[str]:
    return {text[i : i + _SHORTEST] for i in range(len(text) - _SHORTEST + 1)}


@lru_cache(maxsize=256)
def _any_of(secrets: tuple[str, ...]) -> re.Pattern[str]:
    longest_first = sorted(secrets, key=len, reverse=True)
    return re.compile(
        "|".join(
            rf"(?<!\w){re.escape(text)}(?!\w)" if len(text) < _WHOLE_WORD_BELOW else re.escape(text)
            for text in longest_first
        )
    )


def _find(text: str) -> Iterator[str]:
    for place in _PLACES:
        for found in place.finditer(text):
            value = next(group for group in found.groups() if group).rstrip(",;}])")
            if not _NOT_A_SECRET.match(value):
                yield from (part for part in _QUOTING.split(value) if len(part) >= _SHORTEST)
    yield from _SHAPES.findall(text)
    for body in _PRIVATE_KEY.findall(text):
        yield from (line for line in body.split() if len(line) >= 16)
    for found in _ENCODED.finditer(text):
        yield from _find(_decode(found[2]) or "")


def _decode(encoded: str) -> str | None:
    """PowerShell scripts can be passed as Base64 of UTF-16 text."""
    try:
        return base64.b64decode(encoded, validate=True).decode("utf-16-le")
    except (binascii.Error, UnicodeDecodeError):
        return None
