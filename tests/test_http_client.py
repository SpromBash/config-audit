"""The read-only HTTP client: every safeguard, checked from the network side.

respx replaces the transport and fails the test on any request that was not
mocked, so "nothing was sent" is asserted, not assumed.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace

import httpx
import pytest
import respx

from config_audit.config import HttpSettings, load_config
from config_audit.errors import CheckError, ConfigError
from config_audit.http.client import (
    BudgetExceededError,
    HttpResponse,
    ReadOnlyHttpClient,
    RequestFailedError,
    parse_header,
)
from config_audit.target import Authorization, authorize

AUTH = Authorization("example.com", "in scope (example.com)")


@pytest.fixture()
def settings() -> HttpSettings:
    return load_config(search_user_config=False).http


@pytest.fixture()
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as router:
        yield router


def client(settings: HttpSettings, *, max_requests: int | None = None,
           max_body_kb: int | None = None) -> ReadOnlyHttpClient:
    return ReadOnlyHttpClient(AUTH, replace(
        settings, max_requests=max_requests or settings.max_requests,
        max_body_kb=max_body_kb or settings.max_body_kb))


def test_client_requires_an_authorization(settings: HttpSettings) -> None:
    with pytest.raises(TypeError, match="needs an Authorization from authorize"):
        ReadOnlyHttpClient("example.com", settings)  # type: ignore[arg-type]  # on purpose


def test_get_returns_headers_and_identifies_itself(mock: respx.MockRouter,
                                                   settings: HttpSettings) -> None:
    route = mock.get("https://example.com/").respond(
        200, headers=[("Server", "nginx/1.18.0"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")],
        text="<html>")
    with ReadOnlyHttpClient(AUTH, settings, extra_headers={"Cookie": "session=abc"}) as c:
        resp = c.fetch("https://example.com/")
    assert (resp.status, resp.header("SERVER"), resp.body) == (200, "nginx/1.18.0", b"<html>")
    assert resp.header_all("set-cookie") == ["a=1", "b=2"]  # repeated headers kept
    assert resp.header("x-missing") is None
    sent = route.calls.last.request
    assert sent.headers["user-agent"].startswith("config-audit/0.1.0")
    assert sent.headers["cookie"] == "session=abc"  # --header values are sent


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"])
def test_only_get_and_head_are_allowed(mock: respx.MockRouter, settings: HttpSettings,
                                       method: str) -> None:
    route = mock.route(host="example.com")
    c = client(settings)
    with pytest.raises(ValueError, match=f"{method} is not allowed"):
        c.fetch("https://example.com/", method=method)
    assert not route.called and c.requests_made == 0  # refused before any socket


def test_other_hosts_are_refused(mock: respx.MockRouter, settings: HttpSettings) -> None:
    route = mock.route()
    for url in ("https://evil.example.net/", "https://example.com.evil.net/", "not a url"):
        with pytest.raises(ValueError, match="is not on the authorised host example.com"):
            client(settings).fetch(url)
    assert not route.called


def test_redirects_are_followed_on_the_same_host(mock: respx.MockRouter,
                                                 settings: HttpSettings) -> None:
    mock.get("http://example.com/").respond(301, headers={"Location": "https://example.com/"})
    mock.get("https://example.com/").respond(302, headers={"Location": "/home"})
    mock.get("https://example.com/home").respond(200)
    c = client(settings)
    resp = c.fetch("http://example.com/")
    assert (resp.url, resp.status) == ("https://example.com/home", 200)
    assert resp.redirects == ("http://example.com/", "https://example.com/")
    assert c.requests_made == 3  # every hop counts against the budget


def test_redirect_off_host_is_reported_not_followed(mock: respx.MockRouter,
                                                    settings: HttpSettings) -> None:
    mock.get("http://example.com/").respond(301, headers={"Location": "https://login.evil.net/"})
    offsite = mock.get("https://login.evil.net/")
    resp = client(settings).fetch("http://example.com/")
    assert (resp.status, resp.blocked_redirect) == (301, "https://login.evil.net/")
    assert not offsite.called


def test_redirect_without_following(mock: respx.MockRouter, settings: HttpSettings) -> None:
    mock.get("http://example.com/").respond(301, headers={"Location": "https://example.com/"})
    resp = client(settings).fetch("http://example.com/", follow_redirects=False)
    assert (resp.status, resp.location, resp.redirects) == (301, "https://example.com/", ())


def test_redirect_loop_is_a_check_error(mock: respx.MockRouter, settings: HttpSettings) -> None:
    mock.get("https://example.com/a").respond(302, headers={"Location": "/b"})
    mock.get("https://example.com/b").respond(302, headers={"Location": "/a"})
    with pytest.raises(RequestFailedError, match="Redirect loop"):
        client(settings).fetch("https://example.com/a")


def test_budget_is_enforced(mock: respx.MockRouter, settings: HttpSettings) -> None:
    route = mock.get("https://example.com/").respond(200)
    c = client(settings, max_requests=2)
    c.fetch("https://example.com/")
    c.fetch("https://example.com/")
    assert c.remaining == 0
    with pytest.raises(BudgetExceededError, match=r"budget used up \(2, http.max_requests\)"):
        c.fetch("https://example.com/")
    assert route.call_count == 2
    assert issubclass(BudgetExceededError, CheckError)  # "not checked", never a crash


def test_body_is_cut_and_head_reads_none(mock: respx.MockRouter, settings: HttpSettings) -> None:
    mock.get("https://example.com/big").respond(200, content=b"x" * 40_000)
    mock.head("https://example.com/big").respond(200, headers={"Content-Length": "40000"})
    c = client(settings, max_body_kb=16)
    resp = c.fetch("https://example.com/big")
    assert (len(resp.body), resp.truncated) == (16 * 1024, True)
    head = c.fetch("https://example.com/big", method="head")
    assert (head.body, head.truncated, head.header("content-length")) == (b"", False, "40000")


def test_network_errors_become_check_errors(mock: respx.MockRouter,
                                            settings: HttpSettings) -> None:
    mock.get("https://example.com/").mock(side_effect=httpx.ConnectError("refused"))
    mock.get("https://example.com/slow").mock(side_effect=httpx.ReadTimeout(""))
    with pytest.raises(RequestFailedError, match="GET https://example.com/ failed: ConnectError"):
        client(settings).fetch("https://example.com/")
    with pytest.raises(RequestFailedError, match="ReadTimeout: no details"):
        client(settings).fetch("https://example.com/slow")


def test_only_the_gate_produces_authorizations(mock: respx.MockRouter,
                                               settings: HttpSettings) -> None:
    """End to end: authorize() -> client -> request, on the authorised host only."""
    route = mock.get("https://app.example.com/").respond(200)
    auth = authorize("app.example.com", ("example.com",), authorized_flag=False)
    with ReadOnlyHttpClient(auth, settings) as c:
        assert c.fetch("https://app.example.com/").status == 200
        with pytest.raises(ValueError):
            c.fetch("https://example.com/")  # the parent domain is a different host
    assert route.call_count == 1


def test_response_location_is_absolute() -> None:
    resp = HttpResponse("https://example.com/a/b", 302, (("location", "../c"),))
    assert resp.location == "https://example.com/c" and resp.is_redirect
    assert HttpResponse("https://example.com/", 302, (("location", "  "),)).location is None


@pytest.mark.parametrize(("text", "expected"), [
    ("Cookie: session=abc", ("Cookie", "session=abc")),
    ("Authorization:Bearer x:y", ("Authorization", "Bearer x:y")),
])
def test_parse_header(text: str, expected: tuple[str, str]) -> None:
    assert parse_header(text) == expected


@pytest.mark.parametrize("text", ["no colon", ": value", "Name:", "Bad Name: v",
                                  "X-A: v\r\nX-Injected: 1"])
def test_parse_header_rejects(text: str) -> None:
    with pytest.raises(ConfigError, match="Invalid header"):
        parse_header(text)


def test_against_a_real_local_server(settings: HttpSettings) -> None:
    """respx replaces httpx's transport; this one goes through real sockets."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802  # http.server naming
            if self.path == "/old":
                self.send_response(301)
                self.send_header("Location", "/new")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Set-Cookie", "a=1")
            self.send_header("Set-Cookie", "b=2")
            self.end_headers()
            self.wfile.write(b"y" * 40_000)

        def log_message(self, *args: object) -> None:  # keep test output clean
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        auth = Authorization("127.0.0.1", "test")
        url = f"http://127.0.0.1:{server.server_port}"
        with ReadOnlyHttpClient(auth, replace(settings, max_body_kb=16)) as c:
            resp = c.fetch(url + "/old")
        assert (resp.status, resp.url, resp.redirects) == (200, url + "/new", (url + "/old",))
        assert resp.header_all("set-cookie") == ["a=1", "b=2"]
        assert (len(resp.body), resp.truncated) == (16 * 1024, True)
    finally:
        server.shutdown()
        server.server_close()
