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
