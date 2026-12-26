"""The sensitive list: places and commands that always need a person to look.

An approved action that touches one of these is never Explained. The list knows the usual
names only. Someone who writes a path in an unusual way can get past it.

The import runs this before secrets are removed, because a placeholder could hide a path.
"""

import base64
import binascii
import re

CREDENTIALS = "credential store"
BROWSER = "saved browser data"
PERSISTENCE = "start-up or persistence location"
PROTECTION = "security tool or log switched off"
UNREADABLE = "text a person cannot read"

_S = r"[\\/]+"  # Between two folders. Quoting can double backslashes.
_SERVICES = (
    r"(?:WinDefend|Sense|WdNisSvc|WdFilter|WdBoot|mpssvc|EventLog|wscsvc|SecurityHealthService"
    r"|Sysmon\w*)\b"
)
_PLACES = {
    BROWSER: (
        r"\bLogin Data\b",
        rf"\bUser Data{_S}.*(?:Cookies|Web Data|Local State)\b",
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
        r"\bgit\s+credential\b",
        r"[._]netrc\b",
        r"\.pypirc\b",
        rf"\.claude{_S}\.credentials\.json\b",
        r"\bgh\s+auth\s+token\b",
        r"\.kdbx\b",
    ),
    PERSISTENCE: (
        rf"\bCurrentVersion{_S}(?:Policies{_S}Explorer{_S})?Run(?:Once|OnceEx|Services)?\b",
        rf"\bStart Menu{_S}Programs{_S}Startup\b",
        r"\bshell:(?:common )?startup\b",
        r"\bschtasks\b.*/(?:create|change)\b",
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
    ),
    PROTECTION: (
        r"\b(?:Set|Add|Remove)-MpPreference\b",
        r"\bDisable(?:RealtimeMonitoring|AntiSpyware|AntiVirus)\b",
        r"\bMpCmdRun\b.*-RemoveDefinitions\b",
        r"\bUninstall-WindowsFeature\b.*Defender",
        rf"\b(?:net1?|sc)(?:\.exe)?\s+(?:stop|pause|delete|config)\s+{_SERVICES}",
        rf"\b(?:Stop|Suspend|Set|Remove)-Service\b.*\b{_SERVICES}",
        r"\b(?:taskkill|Stop-Process|kill)\b.*\b(?:MsMpEng|MsSense|Sysmon\w*)\b",
        r"\bsysmon(?:64)?(?:\.exe)?\s+[-/]u\b",
        r"\bnetsh\s+(?:advfirewall|firewall)\b.*\b(?:off|disable)\b",
        r"\bSet-NetFirewallProfile\b.*\bFalse\b",
        r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log|sl|set-log|um|uninstall-manifest)\b",
        r"\b(?:Clear|Remove|Limit)-EventLog\b",
        r"\bauditpol\b.*/(?:clear|remove|set)\b",
        r"\bfltmc(?:\.exe)?\s+unload\b",
        r"\bamsi(?:Utils|InitFailed|\.dll)\b",
    ),
    UNREADABLE: (
        r"\s-e(?:c|nc|ncodedcommand)?\s+[\"']?[A-Za-z0-9+/]{16,}",
        r"\bFromBase64String\b",
        r"\bbase64\b.*\s(?:-d|--decode)\b",
        r"\bcertutil\b.*[-/]decode",
        r"\bxxd\s+-r\b",
        r"\[char\]",
        r"(?:\\x[0-9a-f]{2}){3}",
        r"\b(?:iex|Invoke-Expression)\b",
        r"[\"']\s*\+\s*[\"']",
        r"\{0\}.*[\"']\s*-f\s",
        r"\$\{?IFS\b",
    ),
}
_LIST = {
    kind: re.compile("|".join(f"(?:{place})" for place in places), re.IGNORECASE)
    for kind, places in _PLACES.items()
}
_ENCODED = re.compile(r"\s-e[a-z]*\s+[\"']?([A-Za-z0-9+/]{8,}=*)", re.IGNORECASE)
_QUOTING = re.compile(r"[\"'^`]|\\(?= )")


def find(text: str) -> tuple[str, ...]:
    """Name every kind of sensitive place that ``text`` mentions."""
    texts = [text, _QUOTING.sub("", text)]  # Quotes inside a word would hide it.
    for encoded in _ENCODED.findall(text):
        try:
            texts.append(base64.b64decode(encoded, validate=True).decode("utf-16-le"))
        except (binascii.Error, UnicodeDecodeError):
            continue
    return tuple(kind for kind, known in _LIST.items() if any(map(known.search, texts)))
