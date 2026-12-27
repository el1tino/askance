"""The sensitive list: places and commands that always need a person to look.

An approved action that touches one of these is never Explained. The list knows the usual
names only. Someone who writes a path in an unusual way can get past it.

The import runs this before secrets are removed, because a placeholder could hide a path.
"""

import base64
import binascii
import re
from collections.abc import Iterable

from askance.text import is_hidden

CREDENTIALS = "credential store"
BROWSER = "saved browser data"
PERSISTENCE = "start-up or persistence location"
PROTECTION = "security tool or log switched off"
FIREWALL = "firewall changed"
RECOVERY = "Windows backup or boot setting changed"
DOWNLOADED = "code run straight from the internet"
UNREADABLE = "text a person cannot read"

_S = r"[\\/]+"  # Between two folders. Quoting can double backslashes.
_SERVICES = (
    r"(?:WinDefend|Sense|MdCoreSvc|WdNisSvc|WdNisDrv|WdFilter|WdBoot|mpssvc|EventLog|wscsvc"
    r"|SecurityHealthService|Sysmon\w*"
    # The names that Windows shows to people work too.
    r"|(?:Microsoft|Windows) Defender|Windows (?:Event Log|Firewall|Security)|Security Center)\b"
)
_STOPS_SERVICE = r"\b(?:Stop|Suspend|Set|Remove)-Service\b|\bspsv\b|\.(?:Stop|Pause|Delete)\("
_PROTECTORS = r"\b(?:MsMpEng|MsSense|Sysmon\w*)\b"
_STOPS_PROCESS = r"\b(?:taskkill|Stop-Process|spps|kill)\b|\.Kill\("
_NETSH = r"\bnetsh(?:\.exe)?\s+(?:advfirewall|firewall)\b"
_DOWNLOAD = (
    r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadData)\b"
)
_AS_CODE = r"\b(?:iex|Invoke-Expression)\b|\[scriptblock\]::Create\b"
# A shell runs whatever it is given. The others do that only without a script or a text of their
# own: "| python -m json.tool" just reads.
_PIPED = (
    r"(?<!\|)\|&?\s*(?:sudo\s+(?:-\w+\s+){0,9})?(?:[^\s|]*[\\/])?"
    r"(?:(?:bash|sh|zsh|dash|ksh|cmd|powershell|pwsh)\b(?!-)"
    r"|(?:node|python[\d.]*|ruby|perl|php)(?:\.exe)?"
    r"(?:[ \t]+-(?![\w-])|[ \t]*(?:[;&|)\r\n]|$|[\"'](?![\w./\\~$%-]))))"
)
_SUBSTITUTED = (
    r"(?:\b(?:bash|sh|zsh|dash|ksh|eval|source)|(?<!\S)\.)\s+(?:-\w+\s+){0,9}"
    r"[\"'\\]*(?:[<$]\(|`)\s*(?:curl|wget)\b"
)
# A pair means: the first, and anywhere after it the second. One pattern with ".*" in the
# middle would take minutes on a hostile text.
_PLACES: dict[str, tuple[str | tuple[str, str], ...]] = {
    BROWSER: (
        r"\bLogin Data\b",
        (rf"\bUser Data{_S}", r"(?:Cookies|Web Data|Local State)\b"),
        rf"\bNetwork{_S}Cookies\b",
        r"\bkey[34]\.db\b",
        r"\blogins\.json\b",
        r"\bcookies\.sqlite\b",
    ),
    CREDENTIALS: (
        r"\blsass\b",
        r"\bcomsvcs\b",
        rf"\b(?:HKLM|HKEY_LOCAL_MACHINE):?{_S}(?:SAM|SECURITY|SYSTEM)(?![\\/\w])",
        rf"\bconfig{_S}(?:RegBack{_S})?(?:SAM|SECURITY|SYSTEM)\b(?![\\/.])",
        r"\bntds\.dit\b",
        rf"\bMicrosoft{_S}(?:Credentials|Protect|Vault)\b",
        r"\b(?:vaultcmd|cmdkey|mimikatz|sekurlsa)\b",
        r"\bid_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?\b(?!\.pub)",
        rf"\.aws{_S}credentials\b",
        rf"\.azure{_S}",
        rf"\bgcloud{_S}(?:credentials|access_tokens|application_default)",
        rf"\.kube{_S}config\b",
        rf"\.docker{_S}config\.json\b",
        r"\.git-credentials\b",
        r"\bgit(?:\.exe)?\s+credential\b",
        r"[._]netrc\b",
        r"\.pypirc\b",
        rf"\.claude{_S}\.credentials\.json\b",
        # Every other name in this folder can be a key.
        rf"(?<!\w)\.ssh\b(?!{_S}(?:(?:config|known_hosts|authorized_keys)\b|[\w.-]+\.pub\b))",
        r"(?<![\w)\]}])\.env(?:\.(?!example|sample|template|dist)\w+)*\b(?!\.?[\w-]|[\\/])",
        r"\.npmrc\b",
        rf"\b(?:gh|GitHub CLI){_S}hosts\.yml\b",
        # What was typed before, often with passwords.
        r"\bConsoleHost_history\b",
        r"\bHistorySavePath\b",
        r"\.(?:bash|zsh|python)_history\b",
        (r"\bnetsh(?:\.exe)?\s+wlan\b", r"\bkey\s*=\s*clear\b"),
        r"\bgh(?:\.exe)?\s+auth\s+token\b",
        r"\.kdbx\b",
    ),
    PERSISTENCE: (
        rf"\bCurrentVersion{_S}(?:Policies{_S}Explorer{_S})?Run(?:Once|OnceEx|Services)?\b",
        rf"\bStart Menu{_S}Programs{_S}Startup\b",
        r"\bshell:(?:common )?startup\b",
        (r"\bschtasks\b", r"/(?:create|change)\b"),
        r"\b(?:Register|Set)-ScheduledTask\b",
        r"\bsc(?:\.exe)?\s+(?:\\\\\S+\s+)?(?:create|config)\b",
        r"\bNew-Service\b",
        r"\b(?:__EventFilter|\w*EventConsumer|Register-WmiEvent|Set-WmiInstance)\b",
        rf"\bCurrentVersion{_S}Winlogon\b",
        r"\bImage File Execution Options\b",
        r"\bAppInit_DLLs\b",
        r"\bUserInitMprLogonScript\b",
        r"\bprofile\.ps1\b|\$PROFILE\b",
        r"\.bash(?:rc|_profile)\b",
        rf"\.claude{_S}settings(?:\.local)?\.json\b",
        rf"\.git{_S}hooks\b",
        r"\bcore\.hooksPath\b",
        rf"\.ssh{_S}authorized_keys\b",
        r"--install-extension\b",  # Starts with the code editor.
    ),
    PROTECTION: (
        r"\b(?:Set|Add|Remove)-MpPreference\b",
        r"\bDisable(?:RealtimeMonitoring|AntiSpyware|AntiVirus)\b",
        (r"\bMpCmdRun\b", r"-RemoveDefinitions\b"),
        (r"\bUninstall-WindowsFeature\b", r"Defender"),
        r"\b(?:net1?|sc)(?:\.exe)?\s+(?:\\\\\S+\s+)?(?:stop|pause|delete|config)\s+" + _SERVICES,
        (_STOPS_SERVICE, rf"\b{_SERVICES}"),
        (rf"\b{_SERVICES}", _STOPS_SERVICE),
        (_STOPS_PROCESS, _PROTECTORS),
        (_PROTECTORS, _STOPS_PROCESS),
        rf"ControlSet\d*{_S}Services{_S}{_SERVICES}",
        rf"\bwinevt{_S}Logs\b",
        r"\bsysmon(?:64)?(?:\.exe)?\s+[-/]u\b",
        (_NETSH, r"\b(?:off|disable)\b"),
        (r"\bSet-NetFirewallProfile\b", r"\bFalse\b"),
        r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log|sl|set-log|um|uninstall-manifest)\b",
        r"\b(?:Clear|Remove|Limit)-EventLog\b",
        (r"\bauditpol\b", r"/(?:clear|remove|set)\b"),
        r"\bfltmc(?:\.exe)?\s+unload\b",
        r"\bamsi(?:Utils|InitFailed|\.dll)\b",
    ),
    FIREWALL: (
        r"\b(?:New|Set|Enable|Disable|Remove|Copy|Rename)-NetFirewall\w+",
        (_NETSH, r"\b(?:add|delete|set|import|reset)\b"),
    ),
    RECOVERY: (
        (r"\bvssadmin\b", r"\b(?:delete|resize)\b"),
        r"\bdelete\s+shadows\b",
        (r"shadowcopy\b", r"\b(?:delete\b|Remove-(?:Cim|Wmi))"),
        (r"\bRemove-(?:Cim|Wmi)", r"shadowcopy\b"),
        (r"\bwbadmin\b", r"\b(?:delete|disable)\b"),
        r"\bRemove-WB\w+",
        r"\bDisable-ComputerRestore\b",
        (r"\bbcdedit\b", r"[-/](?:set|delete\w*|import|create|copy|default|bootsequence)\b"),
        r"\b(?:New|Set|Remove|Copy|Import)-Bcd\w+",
    ),
    DOWNLOADED: (
        (_DOWNLOAD, _PIPED),
        (_DOWNLOAD, _AS_CODE),
        (_AS_CODE, _DOWNLOAD),
        _SUBSTITUTED,
    ),
    UNREADABLE: (
        r"\s-e(?:c|nc|ncodedcommand)?\s+[\"']?[A-Za-z0-9+/]{16,}",
        r"\bFromBase64String\b",
        (r"\bbase64\b", r"\s(?:-d|--decode)\b"),
        (r"\bcertutil\b", r"[-/]decode"),
        r"\bxxd\s+-r\b",
        r"\[char\]",
        r"(?:\\x[0-9a-f]{2}){3}",
        r"\b(?:iex|Invoke-Expression)\b",
        r"[\"']\s*\+\s*[\"']",
        (r"\{0\}", r"[\"']\s*-f\s"),
        r"\$\{?IFS\b",
        r"[ \t]{60}|(?:\r?\n[ \t]*){8}",  # Pushes the rest off the screen.
    ),
}


def _parts(place: str | tuple[str, str]) -> tuple[re.Pattern[str], ...]:
    pair = (place,) if isinstance(place, str) else place
    return tuple(re.compile(part, re.IGNORECASE) for part in pair)


_LIST = {kind: [_parts(place) for place in places] for kind, places in _PLACES.items()}
_ENCODED = re.compile(r"\s-e[a-z]*\s+[\"']?([A-Za-z0-9+/]{8,}=*)", re.IGNORECASE)
# How Defender names the same places: attack categories and MITRE ATT&CK techniques.
# Checked against ATT&CK 20.2. Version 19 gave switching off security tools a new category
# and new numbers, so the old numbers (T1562, T1070.001) stand next to the new ones.
_CATEGORIES = {
    "credentialaccess": CREDENTIALS,
    "persistence": PERSISTENCE,
    "defenseimpairment": PROTECTION,
}
_TECHNIQUES = {
    BROWSER: ("T1539", "T1555.003", "T1185"),
    CREDENTIALS: (
        *("T1003", "T1040", "T1056", "T1110", "T1111", "T1187", "T1212", "T1528", "T1552"),
        *("T1555", "T1556", "T1557", "T1558", "T1606", "T1621", "T1649"),
    ),
    PERSISTENCE: (
        *("T1037", "T1053", "T1098", "T1136", "T1137", "T1176", "T1197", "T1505", "T1542"),
        *("T1543", "T1546", "T1547", "T1554"),
    ),
    RECOVERY: ("T1490",),
    PROTECTION: ("T1562", "T1070.001", "T1685", "T1686", "T1687", "T1688", "T1689", "T1690"),
}
_QUOTING = re.compile(r"[\"'^`]|\\(?= )")


def find(text: str) -> tuple[str, ...]:
    """Name every kind of sensitive place that ``text`` mentions."""
    texts = list(dict.fromkeys([text, _QUOTING.sub("", text)]))  # Quotes in a word would hide it.
    for encoded in _ENCODED.findall(text):
        try:
            texts.append(base64.b64decode(encoded, validate=True).decode("utf-16-le"))
        except (binascii.Error, UnicodeDecodeError):
            continue
    found = {
        kind
        for kind, places in _LIST.items()
        if any(_mentions(text, place) for place in places for text in texts)
    }
    ordinary = text.isascii() and text.isprintable()  # Much faster than looking at each one.
    if not ordinary and any(is_hidden(char) and char not in "\t\r\n" for char in text):
        found.add(UNREADABLE)
    return _in_order(found)


def _mentions(text: str, place: tuple[re.Pattern[str], ...]) -> bool:
    end = 0
    for part in place:
        found = part.search(text, end)
        if found is None:
            return False
        end = found.end()
    return True


def find_in_alert(
    title: str, categories: Iterable[str], techniques: Iterable[str]
) -> tuple[str, ...]:
    """Name every kind of sensitive place that Defender itself reports."""
    found = set(find(title))
    for category in categories:
        name = category.replace(" ", "").lower()
        found |= {_CATEGORIES[name]} if name in _CATEGORIES else set()
    for technique in techniques:
        found |= {
            kind for kind, known in _TECHNIQUES.items() if technique.upper().startswith(known)
        }
    return _in_order(found)


def _in_order(found: set[str]) -> tuple[str, ...]:
    return tuple(kind for kind in _LIST if kind in found)
