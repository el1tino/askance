"""Start the web page on this PC. No other computer can reach it."""

import secrets
import socket
import sys
from collections.abc import Mapping

import uvicorn

from askance.records import Evidence
from askance.web.app import create_app

_LETTERS = "abcdefghijkmnpqrstuvwxyz23456789"  # Without l, o, 0 and 1.


def serve(
    evidence: Evidence, agent: str, port: int, stories: Mapping[str, str] | None = None
) -> None:
    """Show the page until somebody stops it. Raises OSError if the port cannot be used."""
    with _listen(port) as listener:
        password = _new_password()
        app = create_app(evidence, agent, password, stories)
        print(f"Askance runs on this PC only: http://127.0.0.1:{listener.getsockname()[1]}")
        print(f"Password: {password}")
        print("Press Ctrl+C to stop.", flush=True)
        server = uvicorn.Server(
            uvicorn.Config(
                app, log_level="warning", access_log=False, server_header=False, proxy_headers=False
            )
        )
        try:
            server.run(sockets=[listener])
        except KeyboardInterrupt:
            print("Stopped.")


def _listen(port: int) -> socket.socket:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if sys.platform == "win32":  # Otherwise another program could take over the port.
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:  # A port stays blocked for a minute after the last start without this.
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
        listener.listen()
    except OSError:
        listener.close()
        raise
    return listener


def _new_password() -> str:
    """80 random bits, in groups that are easy to type."""
    return "-".join("".join(secrets.choice(_LETTERS) for _ in range(4)) for _ in range(4))
