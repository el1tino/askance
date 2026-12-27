"""The web page: a login, the list of alerts and one page per alert.

It runs on the analyst's own PC. Recorded text is hostile, so the pages escape all of it,
and the browser is told to run no scripts at all.
"""

import secrets
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from urllib.parse import parse_qs

import jinja2
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as AnyHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from askance.records import NEEDED, Evidence, Source, few_gaps, show_time
from askance.text import LONGEST, pieces
from askance.verdict import defender_shows, few_actions, judge
from askance.web import view

_HERE = Path(__file__).parent
_LONGEST_LOGIN = 1000  # Bytes.
_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; font-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
_PROBLEMS = {
    404: "There is no such page",
    405: "This page can only be opened, not used in another way",
    413: "This is too long for a password",
}
_Next = Callable[[Request], Awaitable[Response]]


def _cookie(request: Request) -> str:
    """Browsers send a cookie to every port, so two pages on one PC need two names."""
    return f"askance_session_{request.url.port}"


def create_app(
    evidence: Evidence, agent: str, password: str, stories: Mapping[str, str] | None = None
) -> FastAPI:
    """``stories`` says for each alert ID what really happened. Only the demo knows that."""
    judgements = [judge(alert, evidence, {agent}) for alert in evidence.alerts]
    alert_gaps = [
        gap for file in evidence.files if file.source is Source.ALERT for gap in file.gaps
    ]
    sessions: set[str] = set()  # Forgotten when Askance stops.
    templates = _templates(evidence, stories or {})

    app = FastAPI(
        openapi_url=None,  # No automatic API pages.
        telemetry={"tracing": False, "metrics": False, "logs": False, "auto_configure": False},
    )
    app.mount("/static", StaticFiles(directory=_HERE / "static"), name="static")

    def page(request: Request, name: str, status: int = 200, **content: object) -> Response:
        return templates.TemplateResponse(request, name, content, status_code=status)

    @app.get("/")
    async def alerts(request: Request) -> Response:
        listed = sorted(enumerate(judgements, 1), key=lambda item: view.urgency(item[1]))
        return page(request, "alerts.html", listed=listed, gaps=alert_gaps)

    @app.get("/alerts/{number:int}")
    async def alert(request: Request, number: int) -> Response:
        if not 1 <= number <= len(judgements):
            raise HTTPException(404)
        return page(request, "alert.html", judgement=judgements[number - 1])

    @app.get("/login")
    async def login(request: Request) -> Response:
        return page(request, "login.html", wrong=False)

    @app.post("/login")
    async def sign_in(request: Request) -> Response:
        given = await _password(request)
        # The password is random and long, so nobody can guess it by trying.
        if not secrets.compare_digest(given.strip().encode(), password.encode()):
            return page(request, "login.html", 401, wrong=True)
        session = secrets.token_urlsafe(32)
        sessions.add(session)
        answer = RedirectResponse("/", 303)
        answer.set_cookie(_cookie(request), session, httponly=True, samesite="strict")
        return answer

    @app.post("/logout")
    async def sign_out(request: Request) -> Response:
        sessions.discard(request.cookies.get(_cookie(request), ""))
        answer = RedirectResponse("/login", 303)
        answer.delete_cookie(_cookie(request), httponly=True, samesite="strict")
        return answer

    @app.exception_handler(AnyHTTPException)
    async def problem(request: Request, error: AnyHTTPException) -> Response:
        what = _PROBLEMS.get(error.status_code, "This did not work")
        return page(request, "problem.html", error.status_code, what=what)

    # The last one added runs first.

    @app.middleware("http")
    async def need_login(request: Request, call_next: _Next) -> Response:
        path = request.url.path
        is_open = path == "/login" or path.startswith("/static/")
        if is_open or request.cookies.get(_cookie(request)) in sessions:
            return await call_next(request)
        return RedirectResponse("/login", 303)

    # Another site could point its own name at this PC and read the pages through that.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.middleware("http")
    async def add_headers(request: Request, call_next: _Next) -> Response:
        answer = await call_next(request)
        answer.headers.update(_HEADERS)
        return answer

    return app


async def _password(request: Request) -> str:
    body = b""
    async for part in request.stream():
        body += part
        if len(body) > _LONGEST_LOGIN:
            raise HTTPException(413)
    return parse_qs(body.decode(errors="replace")).get("password", [""])[0]


def _templates(evidence: Evidence, stories: Mapping[str, str]) -> Jinja2Templates:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(_HERE / "templates"),
        autoescape=True,
        undefined=jinja2.StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters |= {"pieces": pieces, "show_time": show_time, "clock": view.clock}
    env.globals |= {
        "view": view,
        "evidence": evidence,
        "stories": stories,
        "files": {file.source: file for file in evidence.files},
        "sources": tuple(Source),
        "needed": NEEDED,
        "longest": LONGEST,
        "defender_shows": defender_shows,
        "few_gaps": few_gaps,
        "few_actions": few_actions,
    }
    return Jinja2Templates(env=env)
