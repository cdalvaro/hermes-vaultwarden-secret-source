"""Tests for the filesystem helpers in _runtime.py, run for real against
temporary directories (nothing here is mocked)."""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN_DIR))

import _runtime  # noqa: E402

DEVICE_ID = "0b5e3f2a-6c1d-5e8f-9a7b-3c2d1e0f4a5b"


def bw_state(runtime_dir: Path, content: str) -> Path:
    """Write bw's data.json the way `bw config server` leaves it."""
    path = _runtime.bw_state_dir(runtime_dir) / "data.json"
    path.parent.mkdir(mode=0o700)
    path.write_text(content, encoding="utf-8")
    return path


def test_pins_the_device_id_and_keeps_the_rest_of_bw_state(tmp_path):
    path = bw_state(
        tmp_path,
        json.dumps(
            {
                "stateVersion": 87,
                "global_applicationId_appId": "47cd4520-0782-4869-9bca-d370d2d0f165",
                "global_environment_environment": {"region": "Self-hosted"},
            }
        ),
    )

    assert _runtime.pin_device_id(tmp_path, DEVICE_ID)

    state = json.loads(path.read_text(encoding="utf-8"))
    assert state["global_applicationId_appId"] == DEVICE_ID
    assert state["stateVersion"] == 87
    assert state["global_environment_environment"] == {"region": "Self-hosted"}
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert sorted(p.name for p in path.parent.iterdir()) == ["data.json"]


def test_leaves_an_unknown_bw_state_layout_untouched(tmp_path):
    original = json.dumps({"stateVersion": 99, "somethingElse": "x"})
    path = bw_state(tmp_path, original)

    assert not _runtime.pin_device_id(tmp_path, DEVICE_ID)
    assert path.read_text(encoding="utf-8") == original


def test_leaves_corrupt_bw_state_untouched(tmp_path):
    path = bw_state(tmp_path, "{not json")

    assert not _runtime.pin_device_id(tmp_path, DEVICE_ID)
    assert path.read_text(encoding="utf-8") == "{not json"


def test_does_nothing_when_bw_has_no_state_yet(tmp_path):
    assert not _runtime.pin_device_id(tmp_path, DEVICE_ID)
    assert not _runtime.bw_state_dir(tmp_path).exists()


def test_seeds_the_app_id_when_bw_has_not_minted_it_yet(tmp_path):
    path = bw_state(
        tmp_path,
        json.dumps({"stateVersion": 79, "global_environment_environment": {}}),
    )

    assert _runtime.pin_device_id(tmp_path, DEVICE_ID)
    assert json.loads(path.read_text())["global_applicationId_appId"] == DEVICE_ID


def test_prepare_runtime_dir_refuses_a_directory_someone_else_owns(
    tmp_path, monkeypatch
):
    """In a sticky shared dir anyone can create the path first; root's chmod
    would succeed, but the other owner would keep control of the directory."""
    planted = tmp_path / "planted"
    planted.mkdir()
    monkeypatch.setattr(_runtime.os, "geteuid", lambda: os.stat(planted).st_uid + 1)
    assert _runtime.prepare_runtime_dir(planted) is False
