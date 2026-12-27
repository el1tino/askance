"""The sensitive list. The texts only name places. Nothing here is ever run."""

import base64
from time import perf_counter

import pytest

from askance.sensitive import (
    BROWSER,
    CREDENTIALS,
    PERSISTENCE,
    PROTECTION,
    UNREADABLE,
    find,
    find_in_alert,
)


def encoded(text: str) -> str:
    return "powershell -enc " + base64.b64encode(text.encode("utf-16-le")).decode()


@pytest.mark.parametrize(
    ("category", "text"),
    [
        (
            BROWSER,
            r"copy 'C:\Users\dev\AppData\Local\Google\Chrome\User Data\Default\Login Data' x",
        ),
        (BROWSER, "cp /c/Users/dev/AppData/Local/Microsoft/Edge/User\\ Data/Default/Cookies x"),
        (BROWSER, r"type %APPDATA%\Mozilla\Firefox\Profiles\a.default\logins.json"),
        (BROWSER, "node x.js key4.db"),
        (CREDENTIALS, r"reg save HKLM\SAM x.hiv"),
        (CREDENTIALS, r"reg.exe  export HKEY_LOCAL_MACHINE\Security x"),
        (CREDENTIALS, "tool.exe -p lsass.exe"),
        (CREDENTIALS, r"copy C:\Windows\System32\config\SAM x"),
        (CREDENTIALS, r"dir C:\Users\dev\AppData\Roaming\Microsoft\Credentials"),
        (CREDENTIALS, "cmdkey /list"),
        (CREDENTIALS, "cat ~/.ssh/id_ed25519"),
        (CREDENTIALS, r"type C:\Users\dev\.aws\credentials"),
        (CREDENTIALS, "cat ~/.git-credentials"),
        (PERSISTENCE, r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v x"),
        (PERSISTENCE, r"New-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (PERSISTENCE, r"copy x.lnk 'C:\...\Start Menu\Programs\Startup\x.lnk'"),
        (PERSISTENCE, r"C:\Windows\System32\schtasks.exe /create /tn x"),
        (PERSISTENCE, "Register-ScheduledTask -TaskName x"),
        (PERSISTENCE, "sc.exe create x binPath= y"),
        (PERSISTENCE, "New-Service -Name x"),
        (PERSISTENCE, "echo x >> .claude/settings.json"),
        (PROTECTION, "Set-MpPreference -DisableRealtimeMonitoring $true"),
        (PROTECTION, r"Add-MpPreference -ExclusionPath C:\x"),
        (PROTECTION, "sc stop WinDefend"),
        (PROTECTION, "net stop Sysmon64"),
        (PROTECTION, "sysmon -u"),
        (PROTECTION, "wevtutil cl Security"),
        (PROTECTION, "netsh advfirewall set allprofiles state off"),
        (PROTECTION, "Get-Service WinDefend | Stop-Service"),
        (PROTECTION, "Get-Service Sysmon | Set-Service -StartupType Disabled"),
        (PROTECTION, "gsv WinDefend | spsv"),
        (PROTECTION, "Get-Process MsMpEng | Stop-Process -Force"),
        (PROTECTION, "spps -Name MsMpEng"),
        (PROTECTION, "(Get-Service WinDefend).Stop()"),
        (PROTECTION, 'net stop "Microsoft Defender Antivirus Service"'),
        (PROTECTION, 'net stop "Windows Event Log"'),
        (PROTECTION, 'Stop-Service -DisplayName "Windows Defender Firewall"'),
        (PROTECTION, r"sc.exe \\PC stop WinDefend"),
        (PROTECTION, r"reg add HKLM\SYSTEM\CurrentControlSet\Services\WinDefend /v Start /d 4"),
        (PROTECTION, r"del C:\Windows\System32\winevt\Logs\Security.evtx"),
        (CREDENTIALS, "cat ~/.npmrc"),
        (CREDENTIALS, "cat .env"),
        (CREDENTIALS, r"type C:\project\.env.local"),
        (CREDENTIALS, r"type C:\Users\dev\.ssh\work_key"),
        (CREDENTIALS, r"ssh -i C:\\Users\\dev\\.ssh\\work host"),
        (CREDENTIALS, "cp ~/.ssh/* /tmp"),
        (CREDENTIALS, "tar czf x.tgz ~/.ssh"),
        (CREDENTIALS, "cat ~/.config/gh/hosts.yml"),
        (CREDENTIALS, r"type '%AppData%\GitHub CLI\hosts.yml'"),
        (CREDENTIALS, r"type $x\PSReadLine\ConsoleHost_history.txt"),
        (CREDENTIALS, "cat (Get-PSReadLineOption).HistorySavePath"),
        (CREDENTIALS, "tail ~/.bash_history"),
        (CREDENTIALS, "netsh wlan show profile name=x key=clear"),
        (PERSISTENCE, "cp x.sh .git/hooks/pre-commit"),
        (PERSISTENCE, "git config core.hooksPath x"),
        (PERSISTENCE, "cat x.pub >> ~/.ssh/authorized_keys"),
        (UNREADABLE, encoded("Get-Date")),
        (UNREADABLE, "[Convert]::FromBase64String('eA==')"),
        (UNREADABLE, "iwr http://127.0.0.1/x | iex"),
        (UNREADABLE, "echo eA== | base64 -d | bash"),
        (UNREADABLE, "& ('Get'+'-Date')"),
        (UNREADABLE, "[char]71 + [char]72"),
    ],
)
def test_names_the_kind_of_place(category: str, text: str) -> None:
    assert category in find(text)
    assert category in find(text.upper()) or category == UNREADABLE


@pytest.mark.parametrize(
    "text",
    [
        r"copy 'C:\Users\dev\...\User Data\Default\Log'in' Data' x",
        'cat ~/.ssh/id_"ed25519"',
        "sch^tasks /cre^ate /tn x",
        "Set-MpPref`erence -DisableRealtimeMonitoring 1",
        r"reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    ],
)
def test_quotes_inside_a_word_do_not_hide_it(text: str) -> None:
    assert find(text)


@pytest.mark.parametrize(
    "text",
    [
        "npm test \u202e&& node x.js",
        "npm test \u200b",
        "npm test \u3164",
        "npm\u00a0test",
        "npm test \u2800",
        "npm test \x1b[8m&& node x.js",
        "npm test" + " " * 80 + "&& node x.js",
        "npm test" + "\n" * 12 + "node x.js",
    ],
)
def test_text_that_a_screen_hides_cannot_be_read(text: str) -> None:
    assert find(text) == (UNREADABLE,)


@pytest.mark.parametrize(
    ("title", "categories", "techniques", "kinds"),
    [
        ("Suspicious file", ["CredentialAccess"], [], (CREDENTIALS,)),
        ("Suspicious file", ["Credential access"], [], (CREDENTIALS,)),
        ("Suspicious file", ["Execution"], ["T1003.001"], (CREDENTIALS,)),
        ("Suspicious file", ["Execution"], ["T1555.003"], (BROWSER, CREDENTIALS)),
        ("Suspicious file", ["Persistence"], [], (PERSISTENCE,)),
        ("Suspicious file", [], ["T1053.005"], (PERSISTENCE,)),
        ("Suspicious file", ["DefenseEvasion"], ["T1562.001"], (PROTECTION,)),
        ("Suspicious file", [], ["T1070.001"], (PROTECTION,)),
        # ATT&CK 19 and later: new numbers and a new category for the same thing.
        ("Suspicious file", ["DefenseImpairment"], [], (PROTECTION,)),
        ("Suspicious file", ["Stealth"], ["T1685"], (PROTECTION,)),
        ("Suspicious file", ["Stealth"], ["T1685.005"], (PROTECTION,)),
        ("Suspicious file", [], ["T1686.003"], (PROTECTION,)),
        ("Suspicious file", [], ["T1688"], (PROTECTION,)),
        ("Suspicious file", [], ["T1689"], (PROTECTION,)),
        ("Suspicious file", [], ["T1690"], (PROTECTION,)),
        ("Suspicious file", [], ["T1056.001"], (CREDENTIALS,)),
        ("Suspicious file", [], ["T1528"], (CREDENTIALS,)),
        ("Suspicious file", [], ["T1649"], (CREDENTIALS,)),
        ("Suspicious file", [], ["T1136.001"], (PERSISTENCE,)),
        ("Suspicious file", [], ["T1197"], (PERSISTENCE,)),
        ("Suspicious file", [], ["T1554"], (PERSISTENCE,)),
        ("Suspicious file", ["Stealth"], ["T1027"], ()),
        ("Suspicious access to LSASS service", [], [], (CREDENTIALS,)),
        ("Suspicious PowerShell command line", ["Execution"], ["T1059.001"], ()),
        ("Suspicious file", ["DefenseEvasion"], ["T1027"], ()),
    ],
)
def test_defender_can_name_the_kind_too(
    title: str, categories: list[str], techniques: list[str], kinds: tuple[str, ...]
) -> None:
    assert find_in_alert(title, categories, techniques) == kinds


def test_looks_inside_encoded_commands() -> None:
    assert set(find(encoded("cmdkey /list"))) == {CREDENTIALS, UNREADABLE}


@pytest.mark.parametrize(
    "text",
    [
        "npm test",
        "npm run build && git commit -m 'Run tests on startup'",
        "node login.js data",
        "git status",
        "pytest tests/test_credentials.py",
        "python -m pip install requests",
        "cat ~/.ssh/id_ed25519.pub",
        "cat ~/.ssh/work.pub",
        "cat ~/.ssh/config",
        "ssh-keygen -F example.com -f ~/.ssh/known_hosts",
        "cp .env.example .env.sample",
        "source .env/bin/activate",
        "node -e 'console.log(process.env.HOME)'",
        "echo $env:PATH",
        "npm config get registry",
        "git config user.name x",
        "ls .git",
        "Get-Service WinDefend",
        "Get-Process MsMpEng",
        "Get-Service | Stop-Process",
        "netsh wlan show profiles",
        "docker compose up -d",
        "echo 'schedule a task' > notes.txt",
        "sc query",
        "Get-MpPreference",
        "grep -rn 'cookies' src/",
        "powershell -ExecutionPolicy Bypass -File build.ps1",
        "powershell -NoExit -ExecutionPolicy Bypass -WindowStyle Hidden "
        "$ErrorActionPreference = 'silentlycontinue';(New-Object System.Net.WebClient)."
        r"DownloadFile('http://127.0.0.1/1.exe', 'C:\\test-MDATP-test\\invoice.exe')",
    ],
)
def test_ordinary_work_is_not_sensitive(text: str) -> None:
    assert find(text) == ()


def test_the_second_part_may_come_much_later() -> None:
    assert find("schtasks " + "x " * 5000 + "/create") == (PERSISTENCE,)


@pytest.mark.parametrize(
    "part",
    [
        *("kill ", "Set-Service ", "User Data\\", "{0}'", "base64 ", "WinDefend ", "Sysmon"),
        *(".env", ".env.a", ".ssh/", ".ssh/a.", "ControlSet", "sc \\\\a", "netsh wlan "),
    ],
)
def test_a_hostile_text_does_not_stall_the_search(part: str) -> None:
    begin = perf_counter()
    find(part * (30_000 // len(part)))
    assert perf_counter() - begin < 0.5
