"""Unit tests for the no_proxy matcher that decides whether bw, which ignores
no_proxy itself, must connect to the Vaultwarden server directly."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PLUGIN_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN_DIR))

from _config import excluded_by_no_proxy  # noqa: E402

SERVER = "https://vw.example.com"


@pytest.mark.parametrize(
    ("no_proxy", "url"),
    [
        pytest.param("vw.example.com", SERVER, id="exact-host"),
        pytest.param(" localhost , VW.Example.COM ", SERVER, id="trimmed-case-insensitive"),
        pytest.param("example.com", SERVER, id="domain-suffix"),
        pytest.param(".example.com", SERVER, id="suffix-with-leading-dot"),
        pytest.param(".example.com", "https://example.com", id="leading-dot-covers-the-domain"),
        pytest.param("*.example.com", SERVER, id="suffix-with-leading-wildcard"),
        pytest.param("*", SERVER, id="wildcard"),
        pytest.param("localhost,*", SERVER, id="wildcard-entry-in-a-list"),
        pytest.param("vw.example.com:443", SERVER, id="port-defaults-to-https-443"),
        pytest.param("example.com:8443", "https://vw.example.com:8443/", id="explicit-port"),
        pytest.param("10.0.0.5", "https://10.0.0.5:8443", id="ipv4-literal-any-port"),
        pytest.param("fd00::5", "https://[fd00::5]/", id="bare-ipv6-literal"),
        pytest.param("[FD00:0::5]:443", "https://[fd00::5]/", id="bracketed-ipv6-with-port"),
        pytest.param("vw.example.com.", "https://vw.example.com./", id="fqdn-trailing-dot"),
    ],
)
def test_excluded(no_proxy: str, url: str) -> None:
    assert excluded_by_no_proxy(url, no_proxy)


@pytest.mark.parametrize(
    ("no_proxy", "url"),
    [
        pytest.param("", SERVER, id="empty"),
        pytest.param(" , ", SERVER, id="only-separators"),
        pytest.param("localhost,other.example.com", SERVER, id="other-hosts"),
        pytest.param("ample.com", SERVER, id="suffix-must-end-at-a-label"),
        pytest.param("sub.vw.example.com", SERVER, id="subdomain-does-not-cover-parent"),
        pytest.param("*.example.com", "https://vw.example.org", id="other-domain"),
        pytest.param("vw.example.com:8443", SERVER, id="different-port"),
        pytest.param("vw.example.com:443", "https://vw.example.com:8443", id="explicit-url-port"),
        pytest.param("vw.example.com:https", SERVER, id="non-numeric-port-ignored"),
        pytest.param("10.0.0.50", "https://10.0.0.5", id="other-ip"),
        pytest.param("0.0.5", "https://10.0.0.5", id="ip-is-not-a-domain-suffix"),
        pytest.param("10.0.0.0/8", "https://10.0.0.5", id="cidr-not-supported"),
        pytest.param("[fd00::5", "https://[fd00::5]/", id="unclosed-bracket-ignored"),
        pytest.param("*", "not a url", id="url-without-host"),
    ],
)
def test_not_excluded(no_proxy: str, url: str) -> None:
    assert not excluded_by_no_proxy(url, no_proxy)
