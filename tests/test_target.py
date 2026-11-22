"""Targets, scope matching and the authorisation gate."""

from __future__ import annotations

import pytest

from config_audit.config import load_config
from config_audit.errors import ConfigError, InvalidTargetError, ScopeError
from config_audit.target import (
    Authorization,
    Endpoint,
    WebTarget,
    authorize,
    normalize_scope_entry,
    parse_endpoint,
    parse_url,
    scope_match,
)


@pytest.mark.parametrize(("text", "expected"), [
    ("example.com", WebTarget("https", "example.com", 443, "/")),  # bare host -> https
    ("http://Example.COM.", WebTarget("http", "example.com", 80, "/")),
    ("https://app.example.com:8443/login?next=/", WebTarget("https", "app.example.com", 8443,
                                                            "/login?next=/")),
    ("http://[2001:DB8::1]:8080/", WebTarget("http", "2001:db8::1", 8080, "/")),
    ("box_01.htb", WebTarget("https", "box_01.htb", 443, "/")),  # "_" seen in lab names
])
def test_parse_url(text: str, expected: WebTarget) -> None:
    assert parse_url(text) == expected


def test_web_target_origin_url_and_scheme_switch() -> None:
    target = parse_url("http://example.com:8080/app")
    assert target.origin == "http://example.com:8080" and target.url == \
        "http://example.com:8080/app"
    assert target.with_scheme("https").url == "https://example.com/app"  # default port
    assert target.with_scheme("http") == target
    assert parse_url("https://[2001:db8::1]/").origin == "https://[2001:db8::1]"


@pytest.mark.parametrize(("text", "message"), [
    ("", "Empty target"),
    ("ftp://example.com", "Unsupported scheme 'ftp'"),
    ("https://admin:secret@example.com", "Credentials in the URL are not accepted"),
    ("https://", "No host"),
    ("https://exa mple.com", "Invalid hostname"),
    ("https://example.com:99999", "Invalid URL"),
    ("https://-bad-.example.com", "Invalid hostname"),
    ("https://" + "a" * 64 + ".example.com", "Invalid hostname"),  # label > 63: IDNA error
])
def test_parse_url_rejects(text: str, message: str) -> None:
    with pytest.raises(InvalidTargetError, match=message):
        parse_url(text)


@pytest.mark.parametrize(("text", "expected"), [
    ("example.com", Endpoint("example.com", 443)),
    ("example.com:8443", Endpoint("example.com", 8443)),
    ("192.0.2.10:993", Endpoint("192.0.2.10", 993)),
    ("[2001:db8::1]:8443", Endpoint("2001:db8::1", 8443)),
    ("[2001:db8::1]", Endpoint("2001:db8::1", 443)),
    ("2001:db8::1", Endpoint("2001:db8::1", 443)),  # bare IPv6: colons are not a port
    ("https://example.com:9443/path", Endpoint("example.com", 9443)),
])
def test_parse_endpoint(text: str, expected: Endpoint) -> None:
    assert parse_endpoint(text) == expected


def test_endpoint_str() -> None:
    assert str(Endpoint("example.com", 443)) == "example.com:443"
    assert str(Endpoint("2001:db8::1", 8443)) == "[2001:db8::1]:8443"


@pytest.mark.parametrize("text", ["", "example.com:0", "example.com:http", "[2001:db8::1",
                                  "[2001:db8::1]8443", "example.com:70000"])
def test_parse_endpoint_rejects(text: str) -> None:
    with pytest.raises(InvalidTargetError):
        parse_endpoint(text)


@pytest.mark.parametrize(("entry", "expected"), [
    ("Example.COM", "example.com"),
    ("*.example.com", "example.com"),
    ("https://app.example.com:8443/x", "app.example.com"),
    ("example.com:8443", "example.com"),
    ("10.10.11.5/24", "10.10.11.0/24"),  # host bits dropped
    ("2001:db8::/32", "2001:db8::/32"),
    ("192.0.2.7", "192.0.2.7"),
])
def test_normalize_scope_entry(entry: str, expected: str) -> None:
    assert normalize_scope_entry(entry) == expected


@pytest.mark.parametrize("entry", ["10.10.11.0/33", "*.", "not a host"])
def test_invalid_scope_entries(entry: str) -> None:
    with pytest.raises(InvalidTargetError):
        normalize_scope_entry(entry)


def test_invalid_scope_in_config_names_the_key() -> None:
    with pytest.raises(ConfigError, match="'scope': Invalid scope entry '10.0.0.0/99'"):
        load_config(search_user_config=False, overrides={"scope": ["10.0.0.0/99"]})


SCOPE = ("example.com", "10.10.11.0/24", "192.0.2.7")


@pytest.mark.parametrize(("host", "entry"), [
    ("example.com", "example.com"),
    ("app.EXAMPLE.com", "example.com"),  # subdomains included
    ("10.10.11.42", "10.10.11.0/24"),
    ("192.0.2.7", "192.0.2.7"),
    ("evilexample.com", None),  # a suffix is not a subdomain
    ("example.com.evil.net", None),
    ("192.0.2.8", None),
    ("box.htb", None),  # names are never resolved to match an IP entry
])
def test_scope_match(host: str, entry: str | None) -> None:
    assert scope_match(host, SCOPE) == entry


def test_authorize_gives_a_reason_or_refuses() -> None:
    assert authorize("App.Example.com", SCOPE, authorized_flag=False) == \
        Authorization("app.example.com", "in scope (example.com)")
    assert authorize("203.0.113.5", SCOPE, authorized_flag=True) == \
        Authorization("203.0.113.5", "--authorized given by the user")
    with pytest.raises(ScopeError, match="'203.0.113.5' is not in your authorised scope") as e:
        authorize("203.0.113.5", SCOPE, authorized_flag=False)
    assert e.value.exit_code == 4
    with pytest.raises(ScopeError):
        authorize("anything.example.org", (), authorized_flag=False)  # empty scope: nothing
