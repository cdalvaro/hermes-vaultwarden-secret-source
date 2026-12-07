"""Recovery tests against a stateful fake ``bw`` (tests/fake_bw.py).

Nothing here mocks ``run_secret_cli``: the plugin spawns the fake exactly as
it would spawn the real CLI, so the fake's state rules (no ``config server``
while logged in, a new session key per unlock) catch recovery paths that a
list of canned responses cannot. Each ``VaultwardenSource()`` stands for one
Hermes process in the same container task (same runtime_dir).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

PLUGIN_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN_DIR))

from agent.secret_sources.base import (  # noqa: E402
    ErrorKind,
    reset_source_environment,
    set_source_environment,
)

import vaultwarden_source as vw  # noqa: E402

FAKE_BW = Path(__file__).with_name("fake_bw.py")
ITEM_ID = "6a1bd36e-77a2-42ba-8505-6f7c3a562d6b"
SERVER = "https://vaultwarden.example.test"
CREDENTIALS = {
    "client_id": "client-id",
    "client_secret": "client-secret",
    "master_password": "master-password",
}
PROXY = "http://proxy.example.test:3128"
PROXY_ENV = (
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
)


@pytest.fixture(autouse=True)
def _no_retry_delay():
    with patch.object(vw.time, "sleep"):
        yield


@pytest.fixture
def task(tmp_path: Path):
    """One container task: a runtime dir with the fake's spec and log."""
    if not os.access(FAKE_BW, os.X_OK):
        FAKE_BW.chmod(0o755)
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    (runtime / "fake.json").write_text(
        json.dumps(
            {
                "credentials": CREDENTIALS,
                "item_id": ITEM_ID,
                "fields": [{"name": "OPENAI_API_KEY", "value": "sk-vault", "type": 1}],
            }
        )
    )

    class Task:
        dir = runtime

        def cfg(self, **overrides) -> dict:
            return {
                "enabled": True,
                "binary": str(FAKE_BW),
                "server_url": SERVER,
                "runtime_dir": str(runtime),
                "item_ids": [ITEM_ID],
                **CREDENTIALS,
                **overrides,
            }

        def log(self) -> list[dict]:
            """One entry per bw process: its args and what it saw (fake_bw.py)."""
            path = runtime / "bw.log"
            if not path.exists():
                return []
            return [json.loads(line) for line in path.read_text().splitlines()]

        def calls(self) -> list[list[str]]:
            return [entry["args"] for entry in self.log()]

        def login_devices(self) -> list[str]:
            """The device id each ``bw login`` presented, in order."""
            return [e["device"] for e in self.log() if e["args"][:1] == ["login"]]

        def logins(self) -> int:
            return sum(args[:1] == ["login"] for args in self.calls())

        def spec(self, **changes) -> None:
            path = runtime / "fake.json"
            path.write_text(json.dumps({**json.loads(path.read_text()), **changes}))

    return Task()


@pytest.fixture
def proxied(monkeypatch):
    """An outbound proxy in the Hermes environment and no ambient exclusions;
    each test sets its own no_proxy."""
    for name in PROXY_ENV:
        monkeypatch.delenv(name, raising=False)
    for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        monkeypatch.setenv(name, PROXY)
    return monkeypatch


def fetch(cfg: dict, home: Path):
    source = vw.VaultwardenSource()
    try:
        return source.fetch(cfg, home)
    finally:
        source._clear_bootstrap()


def expected_device() -> str:
    """The device id derived from this suite's server and API client id. The
    derivation itself is covered in test_config.py; here it pins the inputs,
    so wiring the wrong value into bw (say, the client secret) would fail."""
    return vw._device_id({}, SERVER, CREDENTIALS["client_id"])


def test_recovers_after_a_failed_unlock_once_the_password_is_fixed(task, tmp_path):
    failed = fetch(task.cfg(master_password="wrong"), tmp_path)
    assert failed.secrets == {}
    assert failed.error_kind == ErrorKind.AUTH_FAILED
    assert task.logins() == 1  # rejected credentials are not retried

    fixed = fetch(task.cfg(), tmp_path)

    assert fixed.error is None
    assert fixed.secrets == {"OPENAI_API_KEY": "sk-vault"}


def test_adopts_a_session_another_process_already_replaced(task, tmp_path):
    source = vw.VaultwardenSource()
    assert source.fetch(task.cfg(), tmp_path).secrets  # holds session #1
    # Another process re-unlocks: bw mints session #2 and shares it.
    env = {
        **vw._runtime_env_for(task.dir),
        "PATH": os.environ.get("PATH", ""),
        "BW_PASSWORD": CREDENTIALS["master_password"],
    }
    rotated = subprocess.run(
        [str(FAKE_BW), "unlock", "--passwordenv", "BW_PASSWORD", "--raw"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    (task.dir / "session").write_text(rotated)

    again = source.fetch(task.cfg(), tmp_path)
    source._clear_bootstrap()

    assert again.secrets == {"OPENAI_API_KEY": "sk-vault"}
    assert task.logins() == 1
    assert (task.dir / "session").read_text() == rotated


def test_reauthenticates_from_scratch_when_the_shared_session_is_dead(task, tmp_path):
    assert fetch(task.cfg(), tmp_path).secrets
    state = task.dir / ".bitwarden" / "data.json"
    state.write_text(json.dumps({**json.loads(state.read_text()), "session": "gone"}))

    result = fetch(task.cfg(), tmp_path)

    assert result.secrets == {"OPENAI_API_KEY": "sk-vault"}
    assert task.logins() == 2
    assert task.login_devices() == [expected_device()] * 2


def test_a_retried_bootstrap_presents_the_same_device(task, tmp_path):
    fetch(task.cfg(master_password="wrong"), tmp_path)  # logs in, then fails

    fixed = fetch(task.cfg(), tmp_path)  # wipes bw state and logs in again

    assert fixed.secrets == {"OPENAI_API_KEY": "sk-vault"}
    assert task.login_devices() == [expected_device()] * 2


def test_a_fresh_task_presents_the_same_device(task, tmp_path):
    assert fetch(task.cfg(), tmp_path).secrets

    # A rescheduled container starts with an empty /tmp: no session, no bw state.
    (task.dir / "session").unlink()
    shutil.rmtree(task.dir / ".bitwarden")

    again = fetch(task.cfg(), tmp_path)

    assert again.secrets == {"OPENAI_API_KEY": "sk-vault"}
    assert task.login_devices() == [expected_device()] * 2


def test_a_configured_device_id_is_presented_in_canonical_form(task, tmp_path):
    configured = "{0B5E3F2A-6C1D-5E8F-9A7B-3C2D1E0F4A5B}"

    result = fetch(task.cfg(device_id=configured), tmp_path)

    assert result.secrets == {"OPENAI_API_KEY": "sk-vault"}
    assert task.login_devices() == ["0b5e3f2a-6c1d-5e8f-9a7b-3c2d1e0f4a5b"]


def test_an_unknown_bw_state_layout_keeps_bw_own_device_id(task, tmp_path):
    task.spec(app_id_key="appIdSomewhereElse")  # a future bw renamed the key

    result = fetch(task.cfg(), tmp_path)

    assert result.secrets == {"OPENAI_API_KEY": "sk-vault"}  # still works
    # bw's own random id; the key we seeded is an orphan bw never reads.
    assert task.login_devices() != [expected_device()]


def test_unexpanded_placeholder_is_rejected_before_running_bw(task, tmp_path):
    result = fetch(task.cfg(master_password="${HERMES_VW_PASSWORD}"), tmp_path)

    assert result.error_kind == ErrorKind.NOT_CONFIGURED
    assert "master_password" in (result.error or "")
    assert "env:NAME" in (result.error or "")
    assert task.calls() == []


def test_env_reference_reads_the_fetch_environment_and_is_protected(
    task, tmp_path, monkeypatch
):
    monkeypatch.delenv("HERMES_VW_PASSWORD", raising=False)
    cfg = task.cfg(master_password="env:HERMES_VW_PASSWORD")
    token = set_source_environment({"HERMES_VW_PASSWORD": "master-password"})
    try:
        result = fetch(cfg, tmp_path)
    finally:
        reset_source_environment(token)

    assert result.secrets == {"OPENAI_API_KEY": "sk-vault"}
    assert "HERMES_VW_PASSWORD" in vw.VaultwardenSource().protected_env_vars(cfg)


def test_a_literal_password_containing_dollar_brace_is_accepted(task, tmp_path):
    password = "Tr0ub4dor&${x9"
    task.spec(credentials={**CREDENTIALS, "master_password": password})

    result = fetch(task.cfg(master_password=password), tmp_path)

    assert result.secrets == {"OPENAI_API_KEY": "sk-vault"}


def test_unexpanded_server_url_placeholder_is_named_in_the_error(task, tmp_path):
    result = fetch(task.cfg(server_url="${VW_URL}"), tmp_path)

    assert result.error_kind == ErrorKind.NOT_CONFIGURED
    assert "server_url" in (result.error or "")
    assert task.calls() == []


def test_an_invalid_device_id_is_rejected_before_running_bw(task, tmp_path):
    result = fetch(task.cfg(device_id="not-a-uuid"), tmp_path)

    assert result.error_kind == ErrorKind.NOT_CONFIGURED
    assert "device_id" in (result.error or "")
    assert task.calls() == []  # the error is reported before any bw call


@pytest.mark.parametrize(
    "message",
    [
        "Incorrect client_secret",
        "Invalid client_id",
        "Malformed client_id",
        "This user has been disabled (API key login)",
    ],
)
def test_a_rejected_api_key_is_auth_failed_and_not_retried(task, tmp_path, message):
    task.spec(login_error=message)

    result = fetch(task.cfg(), tmp_path)

    assert result.error_kind == ErrorKind.AUTH_FAILED
    assert task.logins() == 1


def test_custom_session_env_still_reaches_bw_as_bw_session(task, tmp_path):
    result = fetch(task.cfg(session_env="HERMES_BW_SESSION"), tmp_path)

    assert result.secrets == {"OPENAI_API_KEY": "sk-vault"}
    assert task.logins() == 1


def test_an_unreachable_server_is_a_retried_network_error(task, tmp_path):
    task.spec(
        login_error="request to https://vaultwarden.example.test failed, reason: connect ECONNREFUSED 10.0.0.1:4013"
    )

    result = fetch(task.cfg(), tmp_path)

    assert result.error_kind == ErrorKind.NETWORK
    assert task.logins() == vw._MAX_ATTEMPTS


def test_non_canonical_item_ids_reach_bw_canonically(task, tmp_path):
    spelled = "{" + ITEM_ID.upper() + "}"

    result = fetch(task.cfg(item_ids=[spelled]), tmp_path)

    assert result.secrets == {"OPENAI_API_KEY": "sk-vault"}
    assert ["get", "item", ITEM_ID] in task.calls()


def test_private_ca_bundle_is_forwarded_to_bw(task, tmp_path):
    with patch.dict(os.environ, {"NODE_EXTRA_CA_CERTS": "/etc/ssl/private-ca.pem"}):
        fetch(task.cfg(), tmp_path)

    log = (task.dir / "bw.log").read_text().splitlines()
    assert log and all(json.loads(line)["ca"] for line in log)


def test_an_unpinnable_state_is_logged_as_a_warning(task, tmp_path, caplog):
    with patch.object(vw, "_pin_device_id", return_value=False):
        result = fetch(task.cfg(), tmp_path)

    assert result.secrets == {"OPENAI_API_KEY": "sk-vault"}  # still works
    assert "unknown bw state layout" in caplog.text


def test_a_bw_that_mints_its_app_id_lazily_presents_the_derived_device(task, tmp_path):
    task.spec(lazy_app_id=True)  # bw < 2026.10: no app id after `config server`

    result = fetch(task.cfg(), tmp_path)

    assert result.secrets == {"OPENAI_API_KEY": "sk-vault"}
    assert task.login_devices() == [expected_device()]


def proxies_seen(log: list[dict]) -> set[tuple]:
    """The distinct (https_proxy, http_proxy) pairs the bw processes saw.
    Real bw proxies through `http_proxy || https_proxy` and never reads
    no_proxy, so ("", "") is a direct connection."""
    return {(entry["https_proxy"], entry["http_proxy"]) for entry in log}


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("no_proxy", "localhost,vaultwarden.example.test"),
        ("NO_PROXY", " localhost , .Example.TEST "),
    ],
)
def test_bw_connects_directly_to_a_server_no_proxy_excludes(
    task, tmp_path, proxied, name, value
):
    proxied.setenv(name, value)

    result = fetch(task.cfg(), tmp_path)

    assert result.secrets == {"OPENAI_API_KEY": "sk-vault"}
    log = task.log()
    assert [entry["args"][0] for entry in log] == [
        "config",
        "config",
        "login",
        "unlock",
        "sync",
        "get",
    ]
    assert proxies_seen(log) == {("", "")}


def test_a_reauthentication_also_connects_directly(task, tmp_path, proxied):
    proxied.setenv("no_proxy", "vaultwarden.example.test")
    assert fetch(task.cfg(), tmp_path).secrets
    state = task.dir / ".bitwarden" / "data.json"
    state.write_text(json.dumps({**json.loads(state.read_text()), "session": "gone"}))

    result = fetch(task.cfg(), tmp_path)

    assert result.secrets == {"OPENAI_API_KEY": "sk-vault"}
    assert task.logins() == 2  # the stale-session sync and the re-bootstrap ran
    assert proxies_seen(task.log()) == {("", "")}


def test_bw_keeps_the_proxy_for_a_server_no_proxy_does_not_exclude(
    task, tmp_path, proxied
):
    proxied.setenv("no_proxy", "localhost,other.example.test,example.test:8443")

    result = fetch(task.cfg(), tmp_path)

    assert result.secrets == {"OPENAI_API_KEY": "sk-vault"}
    assert proxies_seen(task.log()) == {(PROXY, PROXY)}
