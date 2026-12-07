"""Unit tests for the pure config helpers in _config.py."""

from __future__ import annotations

import sys
import uuid
from pathlib import Path

import pytest

PLUGIN_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN_DIR))

import _config  # noqa: E402

SERVER = "https://vaultwarden.example.test"
CLIENT_ID = "user.6a1bd36e-77a2-42ba-8505-6f7c3a562d6b"


def test_namespace_literal_matches_its_documented_derivation():
    expected = uuid.uuid5(
        uuid.NAMESPACE_URL,
        "https://github.com/cdalvaro/hermes-vaultwarden-secret-source",
    )
    assert _config.DEVICE_ID_NAMESPACE == expected


def test_derived_device_id_is_stable_and_canonical():
    first = _config.device_id({}, SERVER, CLIENT_ID)
    again = _config.device_id({}, SERVER + "/", CLIENT_ID)  # trailing slash ignored

    assert first == again
    assert first == str(uuid.UUID(first))


@pytest.mark.parametrize(
    ("server", "client_id"),
    [("https://other.example.test", CLIENT_ID), (SERVER, "user.another-account")],
)
def test_derived_device_id_depends_on_server_and_account(server, client_id):
    assert _config.device_id({}, server, client_id) != _config.device_id(
        {}, SERVER, CLIENT_ID
    )


def test_configured_device_id_wins_in_canonical_form():
    configured = "{0B5E3F2A-6C1D-5E8F-9A7B-3C2D1E0F4A5B}"

    assert _config.device_id({"device_id": configured}, SERVER, CLIENT_ID) == (
        "0b5e3f2a-6c1d-5e8f-9a7b-3c2d1e0f4a5b"
    )


@pytest.mark.parametrize(
    ("value", "valid"),
    [
        (None, True),
        ("", True),
        ("0b5e3f2a-6c1d-5e8f-9a7b-3c2d1e0f4a5b", True),
        ("not-a-uuid", False),
        (42, False),
    ],
)
def test_device_id_validation(value, valid):
    cfg = {} if value is None else {"device_id": value}
    assert _config.device_id_is_valid(cfg) is valid


# bw ignores no_proxy, so the plugin decides with this matcher whether bw must
# reach the Vaultwarden server directly.
NO_PROXY_SERVER = "https://vw.example.com"


@pytest.mark.parametrize(
    ("no_proxy", "url"),
    [
        pytest.param("vw.example.com", NO_PROXY_SERVER, id="exact-host"),
        pytest.param(
            " localhost , VW.Example.COM ",
            NO_PROXY_SERVER,
            id="trimmed-case-insensitive",
        ),
        pytest.param("example.com", NO_PROXY_SERVER, id="domain-suffix"),
        pytest.param(".example.com", NO_PROXY_SERVER, id="suffix-with-leading-dot"),
        pytest.param(
            ".example.com", "https://example.com", id="leading-dot-covers-the-domain"
        ),
        pytest.param(
            "*.example.com", NO_PROXY_SERVER, id="suffix-with-leading-wildcard"
        ),
        pytest.param("*", NO_PROXY_SERVER, id="wildcard"),
        pytest.param("localhost,*", NO_PROXY_SERVER, id="wildcard-entry-in-a-list"),
        pytest.param(
            "vw.example.com:443", NO_PROXY_SERVER, id="port-defaults-to-https-443"
        ),
        pytest.param(
            "example.com:8443", "https://vw.example.com:8443/", id="explicit-port"
        ),
        pytest.param("10.0.0.5", "https://10.0.0.5:8443", id="ipv4-literal-any-port"),
        pytest.param("fd00::5", "https://[fd00::5]/", id="bare-ipv6-literal"),
        pytest.param(
            "[FD00:0::5]:443", "https://[fd00::5]/", id="bracketed-ipv6-with-port"
        ),
        pytest.param(
            "vw.example.com.", "https://vw.example.com./", id="fqdn-trailing-dot"
        ),
    ],
)
def test_no_proxy_excludes_the_server(no_proxy: str, url: str) -> None:
    assert _config.excluded_by_no_proxy(url, no_proxy)


@pytest.mark.parametrize(
    ("no_proxy", "url"),
    [
        pytest.param("", NO_PROXY_SERVER, id="empty"),
        pytest.param(" , ", NO_PROXY_SERVER, id="only-separators"),
        pytest.param("localhost,other.example.com", NO_PROXY_SERVER, id="other-hosts"),
        pytest.param("ample.com", NO_PROXY_SERVER, id="suffix-must-end-at-a-label"),
        pytest.param(
            "sub.vw.example.com", NO_PROXY_SERVER, id="subdomain-does-not-cover-parent"
        ),
        pytest.param("*.example.com", "https://vw.example.org", id="other-domain"),
        pytest.param("vw.example.com:8443", NO_PROXY_SERVER, id="different-port"),
        pytest.param(
            "vw.example.com:443", "https://vw.example.com:8443", id="explicit-url-port"
        ),
        pytest.param(
            "vw.example.com:https", NO_PROXY_SERVER, id="non-numeric-port-ignored"
        ),
        pytest.param("10.0.0.50", "https://10.0.0.5", id="other-ip"),
        pytest.param("0.0.5", "https://10.0.0.5", id="ip-is-not-a-domain-suffix"),
        pytest.param("10.0.0.0/8", "https://10.0.0.5", id="cidr-not-supported"),
        pytest.param("[fd00::5", "https://[fd00::5]/", id="unclosed-bracket-ignored"),
        pytest.param("*", "not a url", id="url-without-host"),
    ],
)
def test_no_proxy_keeps_the_proxy_for_the_server(no_proxy: str, url: str) -> None:
    assert not _config.excluded_by_no_proxy(url, no_proxy)
