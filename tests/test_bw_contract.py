"""Contract checks against the REAL Bitwarden CLI.

The plugin relies on two undocumented details of bw: where it keeps the id it
presents to Vaultwarden as its device, and that it keeps using an id written
there. If a bw release changes either, these tests fail in CI instead of the
plugin quietly going back to one new Vaultwarden device (and one email) per
bootstrap.

They only run when BW_CONTRACT_BINARY points at a bw executable. bw's state goes
to a temporary directory, so they never touch a real bw login, and they need no
Vaultwarden server: `config server` works offline.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import pytest

BW = os.environ.get("BW_CONTRACT_BINARY", "")
if not BW:
    pytest.skip("set BW_CONTRACT_BINARY to a bw executable", allow_module_level=True)

PLUGIN_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN_DIR))

import _runtime  # noqa: E402
import vaultwarden_source as vw  # noqa: E402

SERVER = "https://vaultwarden.example.invalid"  # .invalid never resolves
DEVICE_ID = "0b5e3f2a-6c1d-5e8f-9a7b-3c2d1e0f4a5b"


def bw(runtime: Path, *args: str):
    """Run bw exactly as the plugin does: same helper, same environment."""
    deadline = time.monotonic() + 60
    result = vw._run_cli(Path(BW), list(args), vw._runtime_env_for(runtime), deadline)
    assert result is not None, f"bw {' '.join(args)} timed out or could not start"

    return result


def app_id(runtime: Path):
    state_file = _runtime.bw_state_dir(runtime) / "data.json"
    return json.loads(state_file.read_text(encoding="utf-8")).get(
        _runtime._BW_APP_ID_KEY
    )


def test_config_server_creates_the_app_id_the_plugin_pins(tmp_path):
    configured = bw(tmp_path, "config", "server", SERVER)
    assert configured.returncode == 0, configured.stderr

    created = app_id(tmp_path)
    assert isinstance(created, str) and created, (
        f"bw no longer stores its device id under {_runtime._BW_APP_ID_KEY!r}"
    )
    assert _runtime.pin_device_id(tmp_path, DEVICE_ID)


def test_bw_keeps_and_accepts_a_pinned_app_id(tmp_path):
    assert bw(tmp_path, "config", "server", SERVER).returncode == 0
    assert _runtime.pin_device_id(tmp_path, DEVICE_ID)

    # A later bw run must read the rewritten state as is: same server, same id.
    observed = bw(tmp_path, "config", "server")
    assert observed.returncode == 0, observed.stderr
    assert vw._same_server_url(observed.stdout, SERVER)
    assert app_id(tmp_path) == DEVICE_ID
