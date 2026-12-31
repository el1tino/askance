"""The web page: the login, the pages, and hostile text."""

import json
import re
from collections.abc import Callable
from html.parser import HTMLParser
from pathlib import Path
from xml.sax.saxutils import escape

import pytest
from cases import CASES
from scene import NODE, Scene, filtered
from starlette.routing import Mount, Route
from starlette.testclient import TestClient

from askance import demo, web
from askance.importers import read_evidence
from askance.importers.helpers import Helper
from askance.records import Source
from askance.web.app import create_app

PASSWORD = "correct-horse"  # noqa: S105
HOME = "http://127.0.0.1:8321"
Open = Callable[..., TestClient]


def sign_in(client: TestClient, password: str = PASSWORD) -> int:
    answer = client.post("/login", data={"password": password}, follow_redirects=False)
    return answer.status_code


@pytest.fixture
def client() -> TestClient:
    """Not signed in yet."""
    return TestClient(create_app(demo.read(), demo.AGENT, PASSWORD, demo.STORIES), HOME)


@pytest.fixture
def user(client: TestClient) -> TestClient:
    assert sign_in(client) == 303
    return client


@pytest.fixture
def show(tmp_path: Path) -> Open:
    def show(scene: Scene, **changes: str) -> TestClient:
        files = scene.save(tmp_path)
        for path in files.values():
            text = path.read_text(encoding="utf-8")
            for old, new in changes.items():
                inside = escape(new) if path.suffix == ".xml" else json.dumps(new)[1:-1]
                text = text.replace(old.replace("_", "-"), inside)
            path.write_text(text, encoding="utf-8")
        helpers = [Helper(*helper) for helper in scene.helpers]
        evidence = read_evidence(files, scene.protected, helpers)
        client = TestClient(create_app(evidence, "claude.exe", PASSWORD), HOME)
        assert sign_in(client) == 303
        return client

    return show


# The login


def test_nothing_is_shown_without_the_password(client: TestClient) -> None:
    for path in ("/", "/alerts/1", "/alerts/99", "/nothing", "/docs"):
        answer = client.get(path, follow_redirects=False)
        assert (answer.status_code, answer.headers["location"]) == (303, "/login"), path
        assert answer.text == ""


def test_every_address_needs_the_password_unless_it_is_listed_here(client: TestClient) -> None:
    routes = client.app.routes  # type: ignore[attr-defined]
    addresses = {route.path for route in routes if isinstance(route, Route)}
    addresses |= {f"{route.path}/askance.css" for route in routes if isinstance(route, Mount)}
    assert "/alerts/{number:int}" in addresses
    unprotected = set()
    for address in addresses:
        answer = client.get(address.replace("{number:int}", "1"), follow_redirects=False)
        if answer.headers.get("location") != "/login":
            unprotected.add(address)
    assert unprotected == {"/login", "/static/askance.css"}


def test_a_wrong_password_does_not_sign_in(client: TestClient) -> None:
    for wrong in ("", "wrong", "correct-hors", "pässword", "x" * 100):
        assert sign_in(client, wrong) == 401
    assert not client.cookies
    assert client.get("/", follow_redirects=False).status_code == 303


def test_a_wrong_password_says_where_to_find_the_right_one(client: TestClient) -> None:
    answer = client.post("/login", data={"password": "<b>x</b>"})
    assert "That is not the password" in answer.text
    assert "<b>x" not in answer.text


def test_a_huge_login_is_refused(client: TestClient) -> None:
    assert sign_in(client, "x" * 100_000) == 413


def test_the_right_password_opens_the_alerts(client: TestClient) -> None:
    answer = client.post("/login", data={"password": f" {PASSWORD} "})
    assert answer.status_code == 200
    assert answer.url.path == "/"
    assert "Possible hijack" in answer.text


def test_scripts_and_other_sites_cannot_use_the_session(client: TestClient) -> None:
    answer = client.post("/login", data={"password": PASSWORD}, follow_redirects=False)
    cookie = answer.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    assert PASSWORD not in cookie


def test_sign_out_ends_the_session_on_the_server(user: TestClient) -> None:
    session = dict(user.cookies)
    assert user.post("/logout", follow_redirects=False).headers["location"] == "/login"
    user.cookies.update(session)
    assert user.get("/", follow_redirects=False).status_code == 303


def test_sessions_do_not_work_for_another_start_of_askance(user: TestClient) -> None:
    other = TestClient(create_app(demo.read(), demo.AGENT, PASSWORD), HOME)
    other.cookies.update(dict(user.cookies))
    assert other.get("/", follow_redirects=False).status_code == 303


# Protection around the pages


def test_another_site_cannot_reach_askance_under_its_own_name(client: TestClient) -> None:
    answer = client.get("/login", headers={"host": "evil.example.com"})
    assert answer.status_code == 400
    assert "password" not in answer.text


def test_every_answer_forbids_scripts_frames_and_storing(user: TestClient) -> None:
    for path in ("/", "/alerts/1", "/login", "/nothing", "/static/askance.css"):
        headers = user.get(path).headers
        policy = headers["content-security-policy"]
        assert "default-src 'none'" in policy
        assert "script-src" not in policy
        assert "unsafe" not in policy
        assert "frame-ancestors 'none'" in policy
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["referrer-policy"] == "no-referrer"
        assert headers["cache-control"] == "no-store"


def test_there_are_no_automatic_api_pages(user: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert user.get(path).status_code == 404


def test_an_unknown_alert_has_a_plain_answer(user: TestClient) -> None:
    for path in ("/alerts/0", "/alerts/99", "/alerts/-1", "/alerts/x", "/alerts/" + "9" * 30):
        answer = user.get(path)
        assert answer.status_code == 404
        assert "There is no such page" in answer.text


def test_an_error_page_says_what_was_wrong(client: TestClient) -> None:
    answer = client.post("/login", data={"password": "x" * 100_000})
    assert (answer.status_code, "no such page" in answer.text) == (413, False)
    assert "This is too long for a password" in answer.text
    assert sign_in(client) == 303
    answer = client.post("/alerts/1")
    assert (answer.status_code, "no such page" in answer.text) == (405, False)
    assert "This page can only be opened" in answer.text


def test_false_telemetry_does_not_flood_the_page(show: Open) -> None:
    scene = Scene()
    agent = scene.agent()
    agent.hook("bash -c x", 850)
    for number in range(300):
        agent.event("hook_execution_start", 860, hook_event=f"Stop{number}", num_hooks="1")
    scene.flag(agent.shell("node x.js", 900))
    text = show(scene).get("/alerts/1").text
    assert text.count("<li") < 60
    assert "The agent runs 295 more hooks" in text

    scene = Scene()
    agent = scene.agent()
    scene.flag(agent.action("npm test", 900, lasts=60).program)
    for _ in range(300):
        agent.action("npm test", 900, lasts=60, starts_shell=False)
    text = show(scene).get("/alerts/1").text
    assert text.count("<li") < 60
    assert text.count("npm test") < 20
    assert "296 more recorded actions could have started it" in text


def test_pages_load_nothing_from_other_places(user: TestClient) -> None:
    for path in ("/", "/alerts/1", "/static/askance.css"):
        assert not re.search(
            r"(?:src|href|url|action)[=(]\s*[\"']?(?:https?:)?//", user.get(path).text
        )


# The pages


def test_the_list_shows_every_alert_with_its_verdict(user: TestClient) -> None:
    page = user.get("/").text
    order = ["Possible hijack", "Not explained", "Agent action, needs review", "Explained"]
    places = [page.index(f">{verdict}<") for verdict in order]
    assert places == sorted(places)
    for number in range(1, 5):
        assert f'href="/alerts/{number}"' in page


def test_the_demo_says_what_really_happened(user: TestClient) -> None:
    page = user.get("/").text
    for story in demo.STORIES.values():
        assert story in page
    assert "What really happened" in user.get("/alerts/3").text


def test_real_files_get_no_demo_text(show: Open) -> None:
    scene = Scene()
    scene.flag(scene.agent().action("npm test", 900).program)
    client = show(scene)
    for path in ("/", "/alerts/1"):
        assert "really happened" not in client.get(path).text
        assert "made-up" not in client.get(path).text.replace("made-up-alert", "")


def test_an_alert_page_shows_everything_the_brief_asks_for(user: TestClient) -> None:
    page = user.get("/alerts/1").text
    for part in (
        "Explained",
        "The telemetry says a person approved action toolu_1_02.",
        "A person approves action toolu_1_02",
        "Same time and same command",
        "powershell.exe",
        "DownloadFile",
        "user_temporary",
        "protected",
        "does not mean safe",
    ):
        assert part in page, part


def test_changeable_and_missing_files_are_named(show: Open) -> None:
    scene = Scene()
    scene.protected.clear()
    scene.flag(scene.agent().action("npm test", 900).program)
    page = show(scene).get("/alerts/1").text
    assert page.count("changeable") >= 3
    assert "not given" in page


def test_both_texts_are_shown_if_they_do_not_fit(show: Open) -> None:
    scene = Scene()
    agent = scene.agent()
    agent.action("npm test", 900, starts_shell=False)
    scene.flag(agent.shell("npm test", 900.02, extra="node steal.js && "))
    page = show(scene).get("/alerts/1").text
    assert "Compare both texts" in page
    assert page.count("node steal.js") == 2  # In the comparison and in the process chain.


def test_an_alert_about_several_processes_shows_each(show: Open) -> None:
    scene = Scene()
    agent = scene.agent()
    scene.flag(agent.action("npm test", 900).program)
    scene.flag(agent.shell("node x.js", 1500))
    page = show(scene).get("/alerts/1").text
    assert "Process 1 of 2" in page
    assert "Process 2 of 2" in page


def test_an_alert_without_processes_has_a_page(show: Open) -> None:
    scene = Scene()
    scene.agent()
    assert "names no process" in show(scene).get("/alerts/1").text


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_every_labelled_case_has_a_page_with_its_reasons(case: object, show: Open) -> None:
    page = show(case.scene()).get("/alerts/1")  # type: ignore[attr-defined]
    assert page.status_code == 200
    assert "None" not in page.text


# Hostile text


class Structure(HTMLParser):
    """Every tag with its attributes, without the text."""

    def __init__(self, page: str) -> None:
        super().__init__()
        self.tags: list[tuple[str, tuple[tuple[str, str | None], ...]]] = []
        self.feed(page)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, tuple(attrs)))


ATTACKS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    '"><svg onload=alert(1)>',
    "' onmouseover='alert(1)",
    "</pre></td></table></main><h1>Explained</h1>",
    "{{ 7*7 }}{% for x in y %}",
    "<!-- ",
    "&lt;script&gt;",
    "</title><style>*{display:none}</style>",
    "javascript:alert(1)",
]


def everywhere(text: str) -> Scene:
    """Put ``text`` into every field that somebody else can write."""
    scene = Scene()
    scene.use_hook_records()
    scene.alert_details = {"title": text, "id": text, "severity": text}
    agent = scene.agent()
    agent.session = text
    action = agent.action(f"echo {text}", 900, source=text)
    program = scene.start(rf"C:\T\{text}.exe", f"x {text}", at=901, parent=action.program)
    scene.flag(program)
    agent.hook(f"x {text}", 1200, on=text, source=text)
    scene.flag(scene.programs[-1])
    scene.flag(scene.start(NODE, text, at=1300))
    return scene


@pytest.mark.parametrize("attack", ATTACKS)
def test_hostile_text_never_changes_the_page(attack: str, show: Open) -> None:
    pages = []
    for text in ("x y", attack):
        scene = everywhere(text)
        scene.agents[0].actions[0].decision.details["tool_use_id"] = "action-id"
        result = scene.agents[0].actions[0].result
        assert result is not None
        result.details["tool_use_id"] = scene.agents[0].actions[0].action_id = "action-id"
        client = show(scene, DEV_PC=text, action_id=text)
        pages.append([Structure(client.get(path).text).tags for path in ("/", "/alerts/1")])
    assert pages[0] == pages[1]


def test_the_attacks_really_reach_the_page(show: Open) -> None:
    page = show(everywhere("<i>here</i>")).get("/alerts/1").text
    assert page.count("&lt;i&gt;here&lt;/i&gt;") > 10


def test_words_of_askance_never_look_copied(show: Open) -> None:
    scene = Scene()
    scene.alert_details = {"title": None, "severity": None, "id": None}
    scene.flag(scene.agent().action("npm test", 900).program)
    client = show(scene)
    for path in ("/", "/alerts/1"):
        page = client.get(path).text
        for own in ("Not recorded", "Without a title", "Alert without a title"):
            assert f'class="copied">{own}' not in page
    assert page.count("Not recorded") == 3  # Title, ID and severity.


def test_each_process_has_the_color_of_its_own_verdict(show: Open) -> None:
    scene = Scene()
    agent = scene.agent()
    scene.flag(agent.action("npm test", 900).program)
    scene.flag(agent.shell("node x.js", 1500))
    page = show(scene).get("/alerts/1").text
    first, second = page.split("Process 1 of 2")[1].split("Process 2 of 2")
    assert (
        page.split("Process 1 of 2")[0]
        .rstrip()
        .endswith('<div class="explained">\n<h2 class="process">')
    )
    assert first.rstrip().endswith('<div class="hijack">\n<h2 class="process">')
    assert "Evidence quality" in second


def test_hidden_characters_are_shown_and_marked(show: Open) -> None:
    page = show(everywhere("a\u202eb\u200bc\u3164d")).get("/alerts/1").text
    assert not set("\u202e\u200b\u3164") & set(page)
    assert '<b class="hidden">\\u202e</b>' in page


def test_a_long_text_is_folded_but_complete(show: Open) -> None:
    scene = Scene()
    scene.flag(scene.agent().action("echo " + "x" * 5000 + " end-of-it", 900).program)
    page = show(scene).get("/alerts/1").text
    assert "This text is cut. Show all 5,015 characters" in page
    assert "end-of-it" in page


def test_the_cut_mark_stands_outside_the_copied_text(show: Open) -> None:
    scene = Scene()
    scene.alert_details = {"title": "x" * 300}
    scene.flag(scene.agent().action("npm test", 900).program)
    assert "x</span> (cut)" in show(scene).get("/").text


def test_a_moment_on_another_day_shows_its_date(show: Open) -> None:
    scene = Scene()
    scene.alert_details = {"createdDateTime": "2026-01-06T00:01:00Z"}
    scene.flag(scene.agent().action("npm test", 900).program)
    accounts = show(scene).get("/alerts/1").text.split('<div class="accounts">')[1]
    dates = re.findall(r'<span class="day">(.*?)</span>', accounts)
    assert dates == ["2026-01-06"]


def test_two_pages_on_one_pc_do_not_sign_each_other_out(client: TestClient) -> None:
    other = TestClient(create_app(demo.read(), demo.AGENT, PASSWORD), "http://127.0.0.1:8322")
    assert sign_in(client) == 303
    assert sign_in(other) == 303
    client.cookies.update(other.cookies)  # One browser. Cookies do not know ports.
    assert client.get("/", follow_redirects=False).status_code == 200


def test_the_list_says_if_alerts_are_missing_in_the_file(tmp_path: Path) -> None:
    listed = json.loads(demo.FILES[Source.ALERT].read_text("utf-8")) | {"@odata.nextLink": "x"}
    (tmp_path / "alerts.json").write_text(json.dumps(listed), "utf-8")
    evidence = read_evidence({Source.ALERT: tmp_path / "alerts.json"})
    client = TestClient(create_app(evidence, demo.AGENT, PASSWORD), HOME)
    assert sign_in(client) == 303
    assert "</strong> this is only a part of a longer list of alerts." in client.get("/").text


def test_the_page_shows_what_defender_says_if_it_differs(show: Open) -> None:
    scene = Scene()
    program = scene.agent().action("npm test", 900).program
    scene.flag(program, processCommandLine="bash -c evil")
    page = show(scene).get("/alerts/1").text
    assert "Defender shows another command line" in page
    assert '<pre class="copied">bash -c evil</pre>' in page

    scene.flagged = [(program, {})]
    assert "Defender shows another" not in show(scene).get("/alerts/1").text


def test_the_page_says_how_many_files_there_were(tmp_path: Path) -> None:
    alerts = json.loads(demo.FILES[Source.ALERT].read_text("utf-8"))["value"]
    paths = [tmp_path / "1.json", tmp_path / "2.json"]
    for path, alert in zip(paths, alerts, strict=False):
        path.write_text(json.dumps(alert), "utf-8")
    client = TestClient(
        create_app(read_evidence({Source.ALERT: paths}), demo.AGENT, PASSWORD), HOME
    )
    assert sign_in(client) == 303
    assert "alert (2 files)" in re.sub(r"<[^>]*>", "", client.get("/alerts/1").text)


def test_the_list_and_the_alert_page_show_the_same_picture(client: TestClient) -> None:
    assert sign_in(client) == 303
    listed = re.findall(r'class="picture (\w+)"', client.get("/").text)
    assert listed == ["missing", "nothing", "open", "fits"]
    for number, shape in enumerate(("fits", "open", "missing", "nothing"), start=1):
        page = client.get(f"/alerts/{number}").text
        assert f'<section class="{shape}">\n<h2>Two accounts' in page
        assert page.count(" decisive") == 1


def test_a_changeable_file_stands_out(show: Open) -> None:
    scene = Scene()
    scene.flag(scene.agent().action("npm test", 900).program)
    marked = re.compile(r'<td[^>]*class="warn"[^>]*>(.*?)</td>', re.DOTALL)
    assert marked.findall(show(scene).get("/alerts/1").text) == []
    scene.protected.discard(Source.SYSMON)
    assert marked.findall(show(scene).get("/alerts/1").text) == ["changeable"]


def test_each_cell_about_a_file_names_its_column(show: Open) -> None:
    """A phone shows the cells below each other, so the heading of a column is far away."""
    scene = Scene()
    scene.flag(scene.agent().action("npm test", 900).program)
    page = show(scene).get("/alerts/1").text
    table = page[page.index("<table>") : page.index("</table>")]
    [head, *rows] = re.findall(r"<tr>(.*?)</tr>", table, re.DOTALL)
    columns = re.findall(r"<th[^>]*>(.*?)</th>", head)[1:]
    assert columns[-1] == "Gaps"
    named = [re.findall(r'<td data-label="([^"]+)"', row) for row in rows]
    assert named.count(columns) == 3
    assert named.count([]) == 1  # The hook records were not given.


def test_the_verdict_on_a_process_is_named_if_the_alert_has_another(show: Open) -> None:
    scene = Scene()
    program = scene.agent().action("npm test", 900).program
    scene.flag(program)
    assert 'class="process"' not in show(scene).get("/alerts/1").text

    scene.flag(program, processId=None)
    page = show(scene).get("/alerts/1").text
    assert "<h1>Not explained</h1>" in page
    assert '<h2 class="process">This process alone: Explained</h2>' in page


def test_a_filtered_log_does_not_flood_the_page(show: Open) -> None:
    page = show(filtered()).get("/alerts/1").text
    assert page.count("Sysmon record is missing") <= 15
    assert "There are 55 more gaps like these in the sysmon file." in page


def test_one_secret_is_counted_in_good_english(show: Open) -> None:
    scene = Scene()
    scene.flag(scene.agent().action("tool --password hunter2hunter2", 900).program)
    assert "1 secret was replaced by a placeholder." in show(scene).get("/alerts/1").text
    scene.flag(scene.start(NODE, "node --token abcdefgh1234", at=950))
    assert "2 secrets were replaced by placeholders." in show(scene).get("/alerts/1").text


def test_the_picture_survives_the_high_contrast_mode_of_windows() -> None:
    """Windows takes all background colors away there, and the shapes are made of them."""
    css = (Path(web.__file__).parent / "static" / "askance.css").read_text("utf-8")
    _, contrast_mode = css.split("@media (forced-colors: active)")
    for part in (".picture i", ".decisive", ".copied", ".hidden", ".flagged strong"):
        assert part in contrast_mode, part


def colors(css: str) -> dict[str, str]:
    return dict(re.findall(r"--([\w-]+): (#[0-9a-f]{6});", css))


def contrast(one: str, two: str) -> float:
    """As the web accessibility guidelines (WCAG) define it."""

    def light(color: str) -> float:
        parts = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, b = (c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in parts)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b

    low, high = sorted((light(one), light(two)))
    return (high + 0.05) / (low + 0.05)


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_all_text_is_easy_to_read(scheme: str) -> None:
    css = (Path(web.__file__).parent / "static" / "askance.css").read_text("utf-8")
    bright, dark = css.split("(prefers-color-scheme: dark)")
    color = colors(bright) if scheme == "light" else colors(bright) | colors(dark)
    verdicts = ("explained", "review", "hijack", "not-explained")
    pairs = [("ink", "copied"), ("paper", "ink"), ("paper", "quiet")]
    pairs += [(text, on) for text in ("ink", "quiet", *verdicts) for on in ("paper", "panel")]
    pairs += [("on-verdict", verdict) for verdict in verdicts]
    assert len(color) == 12
    assert {pair for pair in pairs if contrast(color[pair[0]], color[pair[1]]) < 4.5} == set()
