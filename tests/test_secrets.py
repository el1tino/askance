"""Secrets are gone after import, and commands can still be compared.

All secrets here are fakes. They are built while the test runs, so that the secret scan
of this repository has nothing to find.
"""

import base64
import random
import string
from subprocess import list2cmdline
from time import perf_counter

import pytest

from askance.commands import Text, compare
from askance.importers.secrets import SecretRemover

BASH = r"C:\Program Files\Git\bin\bash.exe"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
CHARS = string.ascii_uppercase + string.digits + string.ascii_lowercase


def fake(length: int, start: int = 7) -> str:
    return "".join(CHARS[(start + 11 * i) % len(CHARS)] for i in range(length))


WORD = "Fake-" + fake(8)
SHAPES = {
    "github": "gh" + "p_" + fake(36),
    "github fine-grained": "github" + "_pat_" + fake(40),
    "anthropic": "sk-" + "ant-api03-" + fake(40),
    "openai": "sk-" + "proj-" + fake(40),
    "aws key id": "AK" + "IA" + fake(16).upper(),
    "slack": "xo" + "xb-" + "1234567890-" + fake(24),
    "google": "AI" + "za" + fake(35),
    "stripe": "sk" + "_live_" + fake(24),
    "npm": "np" + "m_" + fake(36),
    "jwt": "ey" + "J" + fake(20) + ".ey" + "J" + fake(30) + "." + fake(40),
}
COMMANDS = [
    "deploy --password {}",
    "deploy --password={}",
    'deploy --password "{}"',
    "deploy --api-key '{}'",
    "API_KEY={} npm start",
    'export GITHUB_TOKEN="{}"; gh repo list',
    "$env:CLIENT_SECRET = '{}'; .\\run.ps1",
    'curl -H "Authorization: Bearer {}" http://127.0.0.1/',
    "curl -H 'Authorization: Basic {}' http://127.0.0.1/",
    "curl -u dev:" + "{} http://127.0.0.1/",  # Split, or our own secret scan reports it.
    "git clone https://dev:{}@example.com/x.git",
    'curl -d \'{{"password": "{}"}}\' http://127.0.0.1/',
    "curl 'http://127.0.0.1/?a=1&sig={}'",
    "sqlcmd -S . -Q x 'Server=db;User=dev;Pwd={};'",
    "ConvertTo-SecureString '{}' -AsPlainText -Force",
    "cmdkey /add:server /user:dev /pass:{}",
    "sshpass -p {} ssh dev@example.com",
    "mysql -u root -p{} shop",
    "net user dev {} /add",
    "plink -pw {} example.com",
    "docker login -u dev -p {} ghcr.io",
    "az login --service-principal -u app -p {} --tenant example.com",
    "az acr login -n x -u dev -p {}",
    "twine upload -u dev -p {} dist/*",
    "sqlcmd -S . -U dev -P {} -Q x",
    "net use Z: '\\\\srv\\share' /user:dev {}",
    "net use '\\\\srv\\share' {} /user:dev",
    "redis-cli -h db -a {} ping",
    "7z x a.zip -p{}",
    "psexec '\\\\pc' -u dev -p {} cmd",
    "schtasks /create /tn x /ru dev /rp {} /tr y",
    "openssl rsa -in a.pem -passin pass:{}",
    "smbclient //srv/share -U dev%{}",
    "git clone https://{}@example.com/x.git",
    "kubectl create secret generic x --from-literal=pw={}",
]


def in_bash(command: str) -> str:
    quoted = command.replace("'", "'\"'\"'")
    script = (
        "source /c/x/shell-snapshots/snapshot-bash-1.sh 2>/dev/null || true && "
        f"eval '{quoted}' && pwd -P >| /tmp/claude-1-cwd"
    )
    return list2cmdline([BASH, "-c", script])


@pytest.mark.parametrize("template", COMMANDS)
def test_removed_from_both_sources_and_still_the_same_command(template: str) -> None:
    command, line = template.format(WORD), in_bash(template.format(WORD))
    remover = SecretRemover()
    remover.learn(command)
    remover.learn_command_line(line)
    command, line = remover.clean(command), remover.clean(line)
    assert WORD not in command + line
    assert "[secret-1]" in command
    assert compare(command, BASH, line) is Text.SAME


@pytest.mark.parametrize("template", COMMANDS)
def test_removed_when_only_sysmon_saw_the_command(template: str) -> None:
    remover = SecretRemover()
    line = in_bash(template.format(WORD))
    remover.learn_command_line(line)
    assert WORD not in remover.clean(line)


@pytest.mark.parametrize("secret", SHAPES.values(), ids=SHAPES.keys())
def test_well_known_shapes_are_found_without_any_hint(secret: str) -> None:
    remover = SecretRemover()
    remover.learn(f"echo {secret} | clip")
    assert remover.clean(f"echo {secret} | clip") == "echo [secret-1] | clip"


def test_a_private_key_is_removed_line_by_line() -> None:
    lines = [fake(64, start) for start in range(3)]
    label = "PRIVATE" + " KEY-----"
    text = "\n".join([f"echo '-----BEGIN {label}", *lines, f"-----END {label}' > key"])
    remover = SecretRemover()
    remover.learn(text)
    for cleaned in (remover.clean(text), remover.clean(text.replace("\n", " "))):
        assert not any(line in cleaned for line in lines)


def test_a_secret_learned_in_one_place_is_removed_everywhere() -> None:
    remover = SecretRemover()
    remover.learn(f"deploy --password {WORD}")
    assert remover.clean(f"echo {WORD}") == "echo [secret-1]"


@pytest.mark.parametrize("secret", ["it's-Fake-1", 'say-"Fake"-2', "back\\slash-Fake-3"])
def test_secrets_with_quotes_are_removed_in_every_quoting(secret: str) -> None:
    quote = '"' if "'" in secret else "'"
    command = f"deploy --password {quote}{secret}{quote}"
    remover = SecretRemover()
    remover.learn(command)
    line = remover.clean(in_bash(command))
    assert "Fake" not in line
    assert compare(remover.clean(command), BASH, line) is Text.SAME


def test_a_secret_with_a_quote_does_not_damage_other_commands() -> None:
    # Found on a real Windows machine: "it'" was taken for a secret.
    remover = SecretRemover()
    remover.learn_command_line(in_bash(f'deploy --token "it\'s-{WORD}"'))
    command = 'echo "it\'s fine"'
    assert compare(remover.clean(command), BASH, remover.clean(in_bash(command))) is Text.SAME


def test_removing_secrets_never_changes_whether_two_commands_are_the_same() -> None:
    parts = [*"\"'\\ $=:;&|-/@\n", "it's", "--password ", "TOKEN=", "Bearer ", "curl -u a:", "x"]
    parts += ["://a:b@", "pass", WORD, WORD[:6], fake(3), fake(9), "'\"'\"'", '\\"', "echo "]
    chance = random.Random(1)  # noqa: S311 (the same commands every time)
    commands = ["x" + "".join(chance.choices(parts, k=12)) for _ in range(3000)]
    lines = [in_bash(command) for command in commands]
    for first in range(0, len(commands), 30):
        some = range(first, first + 30)
        remover = SecretRemover()
        for index in some:
            remover.learn_command_line(lines[index])
            remover.learn(commands[index])
        for index in some:
            command, line = remover.clean(commands[index]), remover.clean(lines[index])
            assert compare(command, BASH, line) is Text.SAME, commands[index]


def test_removed_from_encoded_powershell() -> None:
    command = f"deploy --password {WORD}"
    encoded = base64.b64encode(command.encode("utf-16-le")).decode()
    line = f"powershell.exe -NoProfile -EncodedCommand {encoded}"
    remover = SecretRemover()
    remover.learn_command_line(line)
    cleaned = remover.clean(line)
    assert encoded not in cleaned
    inside = base64.b64decode(cleaned.split()[-1]).decode("utf-16-le")
    assert inside == "deploy --password [secret-1]"
    assert compare(remover.clean(command), POWERSHELL, cleaned) is Text.SAME


def test_different_secrets_stay_different() -> None:
    remover = SecretRemover()
    remover.learn(f"deploy --password {WORD}")
    remover.learn(f"deploy --password {WORD}x")
    assert remover.clean(f"a {WORD}") == "a [secret-1]"
    assert remover.clean(f"a {WORD}x") == "a [secret-2]"
    assert remover.count == 2


def test_nobody_can_write_a_placeholder_by_hand() -> None:
    remover = SecretRemover()
    remover.learn(f"deploy --password {WORD}")
    assert remover.clean("deploy --password [secret-1]") != remover.clean(
        f"deploy --password {WORD}"
    )


def test_a_short_secret_is_removed_only_as_a_whole_word() -> None:
    remover = SecretRemover()
    remover.learn("deploy --password cat")
    assert remover.clean("deploy --password cat; echo concatenate") == (
        "deploy --password [secret-1]; echo concatenate"
    )


@pytest.mark.parametrize(
    "command",
    [
        "npm test",
        "pwd -P",
        'git commit -m "Fix token parsing"',
        "deploy --token $TOKEN",
        "deploy --token $env:TOKEN",
        "deploy --password %PASSWORD%",
        "deploy --token-file C:\\Users\\dev\\token.txt",
        "deploy --password C:\\Users\\dev\\.aws\\credentials",
        "deploy --password ~/.ssh/id_rsa",
        "deploy --password /c/Users/dev/.aws/credentials",
        "TOKEN=$(gh auth token) npm publish",
        "deploy --use-token --dry-run",
        "ssh -p 2222 dev@example.com",
        "mkdir -p src/deep",
        "docker run -p 8080:8080 nginx",
        "docker login ghcr.io && docker run -p 8080:8080 nginx",
        "docker login -u dev --password-stdin",
        "net use",
        "net use Z: /delete",
        r"net use Z: \\srv\share /persistent:yes",
        r"net use Z: \\srv\share /user:dev /persistent:yes",
        r"net use \\srv\share && dir",
        "7z x a.zip -oout",
        "schtasks /query /tn build",
        "git clone https://github.com/dev/project.git",
        "git clone https://dev@dev.azure.com/dev/project",
        "git clone ssh://git@example.com/dev/project.git",
        "kubectl create secret generic x --from-file=settings.txt",
    ],
)
def test_what_is_not_a_secret_stays_readable(command: str) -> None:
    remover = SecretRemover()
    remover.learn(command)
    assert remover.clean(command) == command
    assert remover.count == 0


@pytest.mark.parametrize(
    "part",
    [
        *("docker login ", "az login ", "sqlcmd ", "net use ", "net use a \\\\a ", "redis-cli "),
        *("7z ", "psexec ", "schtasks ", "smbclient ", "://a", "://", "--from-literal=", " -U a%"),
    ],
)
def test_a_hostile_text_does_not_stall_the_search(part: str) -> None:
    text = part * (30_000 // len(part))
    begin = perf_counter()
    SecretRemover().learn(text)
    assert perf_counter() - begin < 1


def test_many_different_secrets_do_not_stall_the_search() -> None:
    texts = [f"x --token abcdefgh{number:06}" for number in range(15_000)]
    remover = SecretRemover()
    begin = perf_counter()
    for text in texts:
        remover.learn(text)
    cleaned = {remover.clean(text) for text in texts}
    assert len(cleaned) == remover.count == len(texts)
    assert perf_counter() - begin < 4  # Trying every secret on every text takes longer.
