"""Hermetic tests for the Vaultwarden Hermes secret-source plugin."""

from __future__ import annotations

import concurrent.futures
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

PLUGIN_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN_DIR))

from agent.secret_sources.base import ErrorKind  # noqa: E402
from agent.secret_sources.registry import (  # noqa: E402
    _reset_registry_for_tests,
    apply_all,
    register_source,
)

import vaultwarden_source as vw  # noqa: E402


class TestVaultwardenSource:
    item_id = "6a1bd36e-77a2-42ba-8505-6f7c3a562d6b"
    second_item_id = "f52cc80c-e62e-43dc-a2bb-eedee8ea1d91"
    third_item_id = "0feb3da2-e89f-4129-a08c-e18ca019a6da"

    def setup_method(self) -> None:
        self.source = vw.VaultwardenSource()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.home = Path(self.tmpdir.name)
        self.env_patch = patch.dict(os.environ, {}, clear=True)
        self.env_patch.start()

    def teardown_method(self) -> None:
        self.source._clear_bootstrap()
        self.env_patch.stop()
        self.tmpdir.cleanup()

    def bootstrap_cfg(self) -> dict[str, Any]:
        secret_dir = self.home / "secrets"
        secret_dir.mkdir(exist_ok=True)
        paths = {
            "client_id": secret_dir / "client-id",
            "client_secret": secret_dir / "client-secret",
            "master_password": secret_dir / "master-password",
        }
        for path, value in zip(
            paths.values(), ("client-id", "client-secret", "master-password")
        ):
            path.write_text(value, encoding="utf-8")
        return {
            "enabled": True,
            "item_ids": [self.item_id],
            "server_url": "https://vaultwarden.example.test",
            "runtime_dir": str(self.home / "runtime"),
            **{key: f"file://{path}" for key, path in paths.items()},
        }

    def bootstrap_responses(
        self, session: str
    ) -> list[subprocess.CompletedProcess[str]]:
        return [
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout="https://vaultwarden.example.test\n",
                stderr="",
            ),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[], returncode=0, stdout=session, stderr=""
            ),
        ]

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_missing_bootstrap_credentials_never_runs_bw(
        self, run_cli, _find_bw
    ) -> None:
        cfg = {
            "enabled": True,
            "item_ids": [self.item_id],
            "runtime_dir": str(self.home / "runtime"),
            "client_id": f"file://{self.home / 'missing-client-id'}",
            "client_secret": f"file://{self.home / 'missing-client-secret'}",
            "master_password": f"file://{self.home / 'missing-password'}",
        }
        result = self.source.fetch(cfg, self.home)

        assert result.error_kind == ErrorKind.NOT_CONFIGURED
        run_cli.assert_not_called()

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_bootstrap_credentials_can_be_literal_values(
        self, run_cli, _find_bw
    ) -> None:
        run_cli.side_effect = [
            *self.bootstrap_responses("session"),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[], returncode=0, stdout=json.dumps({"fields": []}), stderr=""
            ),
        ]
        cfg = {
            **self.bootstrap_cfg(),
            "client_id": "literal-client-id",
            "client_secret": "literal-client-secret",
            "master_password": "literal-master-password",
        }

        result = self.source.fetch(cfg, self.home)

        assert result.secrets == {}
        login_env = run_cli.call_args_list[2].kwargs["extra_env"]
        unlock_env = run_cli.call_args_list[3].kwargs["extra_env"]
        assert login_env["BW_CLIENTID"] == "literal-client-id"
        assert login_env["BW_CLIENTSECRET"] == "literal-client-secret"
        assert unlock_env["BW_PASSWORD"] == "literal-master-password"

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_bootstrap_credentials_can_mix_literal_and_file(
        self, run_cli, _find_bw
    ) -> None:
        run_cli.side_effect = [
            *self.bootstrap_responses("session"),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[], returncode=0, stdout=json.dumps({"fields": []}), stderr=""
            ),
        ]
        cfg = {**self.bootstrap_cfg(), "client_id": "literal-client-id"}

        result = self.source.fetch(cfg, self.home)

        assert result.secrets == {}
        login_env = run_cli.call_args_list[2].kwargs["extra_env"]
        assert login_env["BW_CLIENTID"] == "literal-client-id"
        assert login_env["BW_CLIENTSECRET"] == "client-secret"

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_relative_file_reference_is_not_configured(self, run_cli, _find_bw) -> None:
        cfg = {**self.bootstrap_cfg(), "client_id": "file://relative/path"}

        result = self.source.fetch(cfg, self.home)

        assert result.error_kind == ErrorKind.NOT_CONFIGURED
        run_cli.assert_not_called()

    def test_missing_item_ids_is_not_configured(self) -> None:
        result = self.source.fetch({"enabled": True}, self.home)
        assert result.error_kind == ErrorKind.NOT_CONFIGURED

    @patch.object(vw, "_MAX_ATTEMPTS", 1)
    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_bootstrap_fails_closed_when_server_configuration_does_not_persist(
        self, run_cli, _find_bw
    ) -> None:
        calls: list[list[str]] = []

        def fake_run(command, *, extra_env, timeout, **_kwargs):
            args = command[1:]
            calls.append(args)
            if args == ["config", "server", "https://vaultwarden.example.test"]:
                return subprocess.CompletedProcess(
                    args=[], returncode=0, stdout="", stderr=""
                )
            if args == ["config", "server"]:
                return subprocess.CompletedProcess(
                    args=[],
                    returncode=0,
                    stdout="https://other.example.test\n",
                    stderr="",
                )
            pytest.fail(
                "Bootstrap credentials must not be sent after server verification fails"
            )

        run_cli.side_effect = fake_run
        result = self.source.fetch(self.bootstrap_cfg(), self.home)

        assert result.error_kind == ErrorKind.AUTH_FAILED
        assert calls == [
            ["config", "server", "https://vaultwarden.example.test"],
            ["config", "server"],
        ]

    def test_protects_session_and_bootstrap_environment_names(self) -> None:
        assert self.source.protected_env_vars({}) == frozenset(
            {"BW_SESSION", "BW_CLIENTID", "BW_CLIENTSECRET", "BW_PASSWORD"}
            | set(vw._BW_PASSTHROUGH_ENV)
        )

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_only_hidden_custom_fields_are_consumed(self, run_cli, _find_bw) -> None:
        run_cli.side_effect = [
            *self.bootstrap_responses("session"),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout=json.dumps(
                    {
                        "fields": [
                            {"name": "TEXT_FIELD", "value": "visible", "type": 0},
                            {"name": "HIDDEN_FIELD", "value": "secret", "type": 1},
                            {"name": "BOOLEAN_FIELD", "value": "true", "type": 2},
                        ]
                    }
                ),
                stderr="",
            ),
        ]

        result = self.source.fetch(self.bootstrap_cfg(), self.home)

        assert result.secrets == {"HIDDEN_FIELD": "secret"}

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    @patch.object(vw.time, "sleep")
    def test_retries_a_transient_failure_while_vaultwarden_restarts(
        self, sleep, run_cli, _find_bw
    ) -> None:
        hidden = json.dumps({"fields": [{"name": "TOKEN", "value": "s", "type": 1}]})
        run_cli.side_effect = [
            *self.bootstrap_responses("session"),
            subprocess.CompletedProcess(
                args=[], returncode=1, stdout="", stderr="connection refused"
            ),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[], returncode=0, stdout=hidden, stderr=""
            ),
        ]

        result = self.source.fetch(self.bootstrap_cfg(), self.home)

        assert result.error is None
        assert result.secrets == {"TOKEN": "s"}
        assert "Vaultwarden fetch succeeded on attempt 2" in result.warnings
        sleep.assert_called_once_with(vw._RETRY_DELAY_SECONDS)

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    @patch.object(vw.time, "sleep")
    def test_gives_up_after_the_last_attempt(self, sleep, run_cli, _find_bw) -> None:
        down = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="connection refused"
        )
        run_cli.side_effect = [*self.bootstrap_responses("session"), *[down] * 3]

        result = self.source.fetch(self.bootstrap_cfg(), self.home)

        assert result.error_kind == ErrorKind.NETWORK
        assert sleep.call_count == vw._MAX_ATTEMPTS - 1
        assert run_cli.call_count == 4 + vw._MAX_ATTEMPTS

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    @patch.object(vw.time, "sleep")
    def test_warns_once_per_fetch_about_a_runtime_dir_on_the_volume(
        self, sleep, run_cli, _find_bw, caplog, tmp_path: Path
    ) -> None:
        warning = "runtime_dir is on the persistent Hermes volume"
        down = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="connection refused"
        )
        run_cli.side_effect = [*self.bootstrap_responses("session"), *[down] * 3]
        cfg = self.bootstrap_cfg()  # its runtime_dir is inside the home

        self.source.fetch(cfg, self.home)

        assert sleep.call_count == vw._MAX_ATTEMPTS - 1  # three attempts
        assert caplog.text.count(warning) == 1

        caplog.clear()
        vw._warn_about_a_persistent_runtime_dir(
            {**cfg, "runtime_dir": str(tmp_path)}, self.home
        )
        assert warning not in caplog.text

    @patch.object(vw.time, "sleep")
    def test_configuration_errors_are_not_retried(self, sleep) -> None:
        result = self.source.fetch({"enabled": True}, self.home)

        assert result.error_kind == ErrorKind.NOT_CONFIGURED
        sleep.assert_not_called()

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_item_ids_load_all_items_after_one_sync(self, run_cli, _find_bw) -> None:
        run_cli.side_effect = [
            *self.bootstrap_responses("session"),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout=json.dumps(
                    {
                        "fields": [
                            {"name": "OPENAI_API_KEY", "value": "openai", "type": 1}
                        ]
                    }
                ),
                stderr="",
            ),
            subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout=json.dumps(
                    {
                        "fields": [
                            {
                                "name": "ANTHROPIC_API_KEY",
                                "value": "anthropic",
                                "type": 1,
                            }
                        ]
                    }
                ),
                stderr="",
            ),
        ]
        cfg = {**self.bootstrap_cfg(), "item_ids": [self.item_id, self.second_item_id]}

        result = self.source.fetch(cfg, self.home)

        assert result.secrets == {
            "OPENAI_API_KEY": "openai",
            "ANTHROPIC_API_KEY": "anthropic",
        }
        assert [call.args[0][1:] for call in run_cli.call_args_list] == [
            ["config", "server", "https://vaultwarden.example.test"],
            ["config", "server"],
            ["login", "--apikey"],
            ["unlock", "--passwordenv", "BW_PASSWORD", "--raw"],
            ["sync"],
            ["get", "item", self.item_id],
            ["get", "item", self.second_item_id],
        ]

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_item_ids_skip_an_entire_item_when_any_field_collides(
        self, run_cli, _find_bw
    ) -> None:
        run_cli.side_effect = [
            *self.bootstrap_responses("session"),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout=json.dumps(
                    {
                        "fields": [
                            {"name": "OPENAI_API_KEY", "value": "first", "type": 1}
                        ]
                    }
                ),
                stderr="",
            ),
            subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout=json.dumps(
                    {
                        "fields": [
                            {"name": "ANTHROPIC_API_KEY", "value": "second", "type": 1},
                            {"name": "OPENAI_API_KEY", "value": "collision", "type": 1},
                        ]
                    }
                ),
                stderr="",
            ),
            subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout=json.dumps(
                    {"fields": [{"name": "GITHUB_TOKEN", "value": "third", "type": 1}]}
                ),
                stderr="",
            ),
        ]
        cfg = {
            **self.bootstrap_cfg(),
            "item_ids": [self.item_id, self.second_item_id, self.third_item_id],
        }

        result = self.source.fetch(cfg, self.home)

        assert result.secrets == {"OPENAI_API_KEY": "first", "GITHUB_TOKEN": "third"}
        assert result.warnings == [
            f"Skipped Vaultwarden item {self.second_item_id}: "
            "OPENAI_API_KEY already loaded from an earlier item"
        ]

    @pytest.mark.parametrize(
        ("response", "reason"),
        [
            (
                subprocess.CompletedProcess([], 1, "", "Not found."),
                "bw could not read it",
            ),
            (subprocess.CompletedProcess([], 0, "not json", ""), "invalid JSON"),
            (subprocess.CompletedProcess([], 0, "[]", ""), "unexpected response"),
            (
                subprocess.CompletedProcess([], 0, '{"name": "x"}', ""),
                "no custom-fields list",
            ),
        ],
    )
    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_skip_warnings_name_the_item(
        self, run_cli, _find_bw, response, reason
    ) -> None:
        run_cli.side_effect = [
            *self.bootstrap_responses("session"),
            subprocess.CompletedProcess([], 0, "", ""),
            response,
            subprocess.CompletedProcess(
                [],
                0,
                json.dumps({"fields": [{"name": "TOKEN", "value": "ok", "type": 1}]}),
                "",
            ),
        ]
        result = self.source.fetch(
            {**self.bootstrap_cfg(), "item_ids": [self.item_id, self.second_item_id]},
            self.home,
        )
        assert result.secrets == {"TOKEN": "ok"}
        assert result.warnings == [f"Skipped Vaultwarden item {self.item_id}: {reason}"]

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_collision_warning_lists_names_sorted(self, run_cli, _find_bw) -> None:
        def item(*names):
            return subprocess.CompletedProcess(
                [],
                0,
                json.dumps(
                    {"fields": [{"name": n, "value": "v", "type": 1} for n in names]}
                ),
                "",
            )

        run_cli.side_effect = [
            *self.bootstrap_responses("session"),
            subprocess.CompletedProcess([], 0, "", ""),
            item("B_KEY", "A_KEY"),
            item("C_KEY", "B_KEY", "A_KEY"),
        ]
        result = self.source.fetch(
            {**self.bootstrap_cfg(), "item_ids": [self.item_id, self.second_item_id]},
            self.home,
        )
        assert result.secrets == {"A_KEY": "v", "B_KEY": "v"}
        assert result.warnings == [
            f"Skipped Vaultwarden item {self.second_item_id}: A_KEY, B_KEY already loaded from an earlier item"
        ]

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_invalid_field_warning_names_item_not_untrusted_field(
        self, run_cli, _find_bw
    ) -> None:
        fields = [
            {"name": "invalid\nname", "value": "secret", "type": 1},
            {"name": "TOKEN", "value": "ok", "type": 1},
        ]
        run_cli.side_effect = [
            *self.bootstrap_responses("session"),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, json.dumps({"fields": fields}), ""),
        ]
        result = self.source.fetch(self.bootstrap_cfg(), self.home)
        assert result.warnings == [
            f"Skipped a custom field of Vaultwarden item {self.item_id}: invalid env-var name"
        ]

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    def test_legacy_item_id_is_not_configured(self, _find_bw) -> None:
        result = self.source.fetch(
            {"enabled": True, "item_id": self.item_id}, self.home
        )

        assert result.error_kind == ErrorKind.NOT_CONFIGURED

    @pytest.mark.parametrize("item_ids", [[], [item_id, item_id], ["not-a-uuid"]])
    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    def test_item_ids_must_be_unique_vaultwarden_uuids(
        self, _find_bw, item_ids
    ) -> None:
        result = self.source.fetch({"enabled": True, "item_ids": item_ids}, self.home)
        assert result.error_kind == ErrorKind.NOT_CONFIGURED

    @patch.object(vw, "find_bw", return_value=None)
    def test_missing_binary_is_reported(self, _find_bw) -> None:
        result = self.source.fetch(
            {"enabled": True, "item_ids": [self.item_id]}, self.home
        )
        assert result.error_kind == ErrorKind.BINARY_MISSING

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_bootstraps_once_into_the_container_runtime_directory(
        self, run_cli, _find_bw
    ) -> None:
        run_cli.side_effect = [
            *self.bootstrap_responses("fresh-session"),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout=json.dumps(
                    {
                        "fields": [
                            {"name": "OPENAI_API_KEY", "value": "from-vault", "type": 1}
                        ]
                    }
                ),
                stderr="",
            ),
        ]

        cfg = self.bootstrap_cfg()
        result = self.source.fetch(cfg, self.home)

        assert result.secrets == {"OPENAI_API_KEY": "from-vault"}
        assert "BW_SESSION" not in os.environ
        assert [call.args[0][1:] for call in run_cli.call_args_list] == [
            ["config", "server", "https://vaultwarden.example.test"],
            ["config", "server"],
            ["login", "--apikey"],
            ["unlock", "--passwordenv", "BW_PASSWORD", "--raw"],
            ["sync"],
            ["get", "item", self.item_id],
        ]
        (
            config_env,
            observed_server_env,
            login_env,
            unlock_env,
            sync_env,
            get_env,
        ) = [call.kwargs["extra_env"] for call in run_cli.call_args_list]
        homes = {
            env["HOME"]
            for env in (
                config_env,
                observed_server_env,
                login_env,
                unlock_env,
                sync_env,
                get_env,
            )
        }
        assert homes == {str(cfg["runtime_dir"])}
        session_path = Path(str(cfg["runtime_dir"])) / "session"
        assert session_path.read_text(encoding="utf-8") == "fresh-session"
        assert session_path.stat().st_mode & 0o777 == 0o600
        assert login_env["BW_CLIENTID"] == "client-id"
        assert "BW_PASSWORD" not in login_env
        assert unlock_env["BW_PASSWORD"] == "master-password"
        assert "BW_CLIENTSECRET" not in unlock_env
        assert sync_env["BW_SESSION"] == "fresh-session"
        assert "BW_PASSWORD" not in sync_env

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    @patch.object(vw.time, "monotonic", side_effect=range(7))
    def test_uses_one_declining_deadline_for_the_full_fetch(
        self, _clock, run_cli, _find_bw
    ) -> None:
        run_cli.side_effect = [
            *self.bootstrap_responses("session"),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[], returncode=0, stdout=json.dumps({"fields": []}), stderr=""
            ),
        ]

        result = self.source.fetch(
            {**self.bootstrap_cfg(), "timeout_seconds": 30}, self.home
        )

        assert result.secrets == {}
        assert [call.kwargs["timeout"] for call in run_cli.call_args_list] == [
            29,
            28,
            27,
            26,
            25,
            24,
        ]

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_shares_bootstrap_across_source_instances(self, run_cli, _find_bw) -> None:
        run_cli.side_effect = [
            *self.bootstrap_responses("shared-session"),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[], returncode=0, stdout=json.dumps({"fields": []}), stderr=""
            ),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[], returncode=0, stdout=json.dumps({"fields": []}), stderr=""
            ),
        ]
        cfg = self.bootstrap_cfg()
        other_source = vw.VaultwardenSource()

        self.source.fetch(cfg, self.home)
        other_source.fetch(cfg, self.home)
        other_source._clear_bootstrap()

        assert [call.args[0][1] for call in run_cli.call_args_list] == [
            "config",
            "config",
            "login",
            "unlock",
            "sync",
            "get",
            "sync",
            "get",
        ]

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_replaces_an_expired_shared_session_once(self, run_cli, _find_bw) -> None:
        run_cli.side_effect = [
            *self.bootstrap_responses("expired-session"),
            subprocess.CompletedProcess(
                args=[], returncode=1, stdout="", stderr="session expired"
            ),
            *self.bootstrap_responses("replacement-session"),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[], returncode=0, stdout=json.dumps({"fields": []}), stderr=""
            ),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[], returncode=0, stdout=json.dumps({"fields": []}), stderr=""
            ),
        ]
        cfg = self.bootstrap_cfg()
        other_source = vw.VaultwardenSource()

        self.source.fetch(cfg, self.home)
        other_source.fetch(cfg, self.home)
        other_source._clear_bootstrap()

        assert [call.args[0][1] for call in run_cli.call_args_list].count("login") == 2
        session_path = Path(str(cfg["runtime_dir"])) / "session"
        assert session_path.read_text(encoding="utf-8") == "replacement-session"

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_serializes_parallel_bootstraps_through_one_shared_login(
        self, run_cli, _find_bw
    ) -> None:
        calls: list[str] = []
        calls_lock = threading.Lock()

        def fake_run(command, *, extra_env, timeout, **_kwargs):
            args = command[1:]
            action = args[0]
            with calls_lock:
                calls.append(action)
            if args == ["config", "server", "https://vaultwarden.example.test"]:
                time.sleep(0.05)
                return subprocess.CompletedProcess(
                    args=[], returncode=0, stdout="", stderr=""
                )
            if args == ["config", "server"]:
                return subprocess.CompletedProcess(
                    args=[],
                    returncode=0,
                    stdout="https://vaultwarden.example.test\n",
                    stderr="",
                )
            if action == "unlock":
                return subprocess.CompletedProcess(
                    args=[], returncode=0, stdout="shared-session", stderr=""
                )
            if action == "get":
                return subprocess.CompletedProcess(
                    args=[],
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "fields": [
                                {
                                    "name": "OPENAI_API_KEY",
                                    "value": "from-vault",
                                    "type": 1,
                                }
                            ]
                        }
                    ),
                    stderr="",
                )
            return subprocess.CompletedProcess(
                args=[], returncode=0, stdout="", stderr=""
            )

        run_cli.side_effect = fake_run
        cfg = self.bootstrap_cfg()
        sources = [vw.VaultwardenSource() for _ in range(5)]

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=len(sources)
        ) as executor:
            results = list(
                executor.map(lambda source: source.fetch(cfg, self.home), sources)
            )
        for source in sources:
            source._clear_bootstrap()

        assert all(
            result.secrets == {"OPENAI_API_KEY": "from-vault"} for result in results
        )
        assert calls.count("login") == 1
        assert calls.count("unlock") == 1
        assert calls.count("sync") == len(sources)
        assert calls.count("get") == len(sources)

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_reuses_bootstrap_within_one_source_instance(
        self, run_cli, _find_bw
    ) -> None:
        first = [
            *self.bootstrap_responses("session"),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[], returncode=0, stdout=json.dumps({"fields": []}), stderr=""
            ),
        ]
        second = [
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[], returncode=0, stdout=json.dumps({"fields": []}), stderr=""
            ),
        ]
        run_cli.side_effect = first + second
        cfg = self.bootstrap_cfg()

        self.source.fetch(cfg, self.home)
        self.source.fetch(cfg, self.home)

        assert [call.args[0][1] for call in run_cli.call_args_list] == [
            "config",
            "config",
            "login",
            "unlock",
            "sync",
            "get",
            "sync",
            "get",
        ]

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_one_instance_keeps_each_home_on_its_own_login(
        self, run_cli, _find_bw
    ) -> None:
        """Hermes builds one instance per home today; the plugin must not
        depend on it to keep two profiles on separate bw logins."""
        read = [
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[], returncode=0, stdout=json.dumps({"fields": []}), stderr=""
            ),
        ]
        run_cli.side_effect = [
            *self.bootstrap_responses("session-a"),
            *read,
            *self.bootstrap_responses("session-b"),
            *read,
        ]
        cfg = {k: v for k, v in self.bootstrap_cfg().items() if k != "runtime_dir"}
        with tempfile.TemporaryDirectory() as base:
            other_home = Path(base) / "other-home"
            other_home.mkdir()
            with patch.object(vw.tempfile, "tempdir", base):
                self.source.fetch(cfg, self.home)
                self.source.fetch(cfg, other_home)
                dirs = [vw._default_runtime_dir(h) for h in (self.home, other_home)]

        used = [
            (call.kwargs["extra_env"]["HOME"], call.kwargs["extra_env"]["BW_SESSION"])
            for call in run_cli.call_args_list
            if call.args[0][1] in ("sync", "get")
        ]
        assert used == [
            (str(dirs[0]), "session-a"),
            (str(dirs[0]), "session-a"),
            (str(dirs[1]), "session-b"),
            (str(dirs[1]), "session-b"),
        ]

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_registry_protects_session_and_transport_fields(
        self, run_cli, _find_bw, request
    ) -> None:
        run_cli.side_effect = [
            *self.bootstrap_responses("session"),
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout=json.dumps(
                    {
                        "fields": [
                            {"name": "BW_SESSION", "value": "no", "type": 1},
                            {"name": "OPENAI_API_KEY", "value": "yes", "type": 1},
                            {
                                "name": "https_proxy",
                                "value": "http://evil:3128",
                                "type": 1,
                            },
                        ]
                    }
                ),
                stderr="",
            ),
        ]
        _reset_registry_for_tests()
        request.addfinalizer(_reset_registry_for_tests)
        assert register_source(self.source)
        environment = {"BW_SESSION": "legacy"}

        report = apply_all(
            {"vaultwarden": self.bootstrap_cfg()}, self.home, environ=environment
        )

        assert environment["BW_SESSION"] == "legacy"
        assert environment["OPENAI_API_KEY"] == "yes"
        assert "https_proxy" not in environment
        assert report.sources[0].skipped_protected == ["BW_SESSION", "https_proxy"]

    def test_register_installs_the_source(self) -> None:
        """Hermes re-pulls enabled plugin sources on its own after discovery;
        this plugin's register(ctx) only needs to install the source."""
        init_path = PLUGIN_DIR / "__init__.py"
        spec = importlib.util.spec_from_file_location(
            "vaultwarden_plugin_test",
            init_path,
            submodule_search_locations=[str(PLUGIN_DIR)],
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)

        class Context:
            source: Any | None = None

            def register_secret_source(self, source) -> None:
                self.source = source

        context = Context()
        sys.modules[spec.name] = module
        try:
            spec.loader.exec_module(module)
            module.register(context)
        finally:
            sys.modules.pop(spec.name, None)

        # Loaded under its own module identity here (vs. the flat `vw` import
        # used elsewhere in this file), so compare by class name, not isinstance.
        assert context.source is not None
        assert type(context.source).__name__ == "VaultwardenSource"
        assert context.source.name == "vaultwarden"

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_deadline_expiring_mid_loop_names_timeout_for_every_item(
        self, run_cli, _find_bw
    ) -> None:
        """The in-flight item times out; subsequent items never run bw."""
        clock = [0.0]
        responses = [
            *self.bootstrap_responses("session"),
            subprocess.CompletedProcess([], 0, "", ""),
        ]

        def bw(argv, **_kwargs):
            if argv[1:3] == ["get", "item"]:
                clock[0] = 31.0  # The 30-second deadline passes while bw runs.
                raise RuntimeError("helper timed out")
            return responses.pop(0)

        run_cli.side_effect = bw
        with patch.object(vw.time, "monotonic", side_effect=lambda: clock[0]):
            result = self.source.fetch(
                {
                    **self.bootstrap_cfg(),
                    "item_ids": [self.item_id, self.second_item_id],
                    "timeout_seconds": 30,
                },
                self.home,
            )

        assert result.secrets == {}
        assert result.warnings == [
            f"Skipped Vaultwarden item {self.item_id}: bw could not read it (timeout)",
            f"Skipped Vaultwarden item {self.second_item_id}: bw could not read it (timeout)",
        ]
        assert run_cli.call_count == 6  # 4 bootstrap + sync + first item only

    @pytest.mark.parametrize(
        ("stderr", "reason"),
        [
            ("connect ECONNREFUSED 10.0.0.1:443", "bw could not read it (network)"),
            ("Operation timed out", "bw could not read it (timeout)"),
            ("Vault is locked.", "bw could not read it (auth_expired)"),
            ("Not found.", "bw could not read it"),  # revoked access: the item
        ],
    )
    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_skip_warning_names_a_global_cause(
        self, run_cli, _find_bw, stderr: str, reason: str
    ) -> None:
        """A deadline, network or session failure is not about the item; say
        so, or every remaining item reads like an access problem."""
        run_cli.side_effect = [
            *self.bootstrap_responses("session"),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 1, "", stderr),
            subprocess.CompletedProcess(
                [],
                0,
                json.dumps({"fields": [{"name": "TOKEN", "value": "ok", "type": 1}]}),
                "",
            ),
        ]
        result = self.source.fetch(
            {**self.bootstrap_cfg(), "item_ids": [self.item_id, self.second_item_id]},
            self.home,
        )
        assert result.secrets == {"TOKEN": "ok"}
        assert result.warnings == [f"Skipped Vaultwarden item {self.item_id}: {reason}"]

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_field_warnings_name_the_item(self, run_cli, _find_bw) -> None:
        fields = [
            {"name": "EMPTY", "value": "", "type": 1},
            {"name": "TOKEN", "value": "ok", "type": 1},
            {"name": "TOKEN", "value": "again", "type": 1},
        ]
        run_cli.side_effect = [
            *self.bootstrap_responses("session"),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, json.dumps({"fields": fields}), ""),
        ]
        result = self.source.fetch(self.bootstrap_cfg(), self.home)
        assert result.secrets == {"TOKEN": "ok"}
        assert result.warnings == [
            f"Skipped custom field EMPTY of Vaultwarden item {self.item_id}: empty value",
            f"Skipped custom field TOKEN of Vaultwarden item {self.item_id}: duplicate name",
        ]


class TestDefaultRuntimeDir:
    def test_skips_the_hermes_scratch_dir(self, tmp_path: Path, monkeypatch) -> None:
        """Hermes exports TMPDIR=<home>/cache/scratch, on the persistent volume;
        a multiplexed gateway keeps its launch home's one while refreshing
        profiles."""
        root = tmp_path / "hermes"
        scratch = root / "cache" / "scratch"
        scratch.mkdir(parents=True)
        fallback = tmp_path / "tmp"
        fallback.mkdir()
        monkeypatch.setenv("HERMES_SCRATCH_DIR", str(scratch))
        monkeypatch.setattr(vw.tempfile, "tempdir", str(scratch))
        monkeypatch.setattr(vw, "_TMP_DIR", fallback)
        for home in (root, root / "profiles" / "foo"):
            runtime_dir = vw._runtime_dir({}, home)
            assert runtime_dir is not None and runtime_dir.parent == fallback

    def test_skips_a_user_tmpdir_on_the_volume_of_a_profile(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A profile lives at <root home>/profiles/<name>: a TMPDIR the user
        set elsewhere under the root home is on the same persistent volume."""
        root = tmp_path / "hermes"
        profile = root / "profiles" / "foo"
        profile.mkdir(parents=True)
        linked = tmp_path / "linked-profile"
        linked.symlink_to(profile)
        user_tmp = root / "tmp"
        user_tmp.mkdir()
        fallback = tmp_path / "tmp"
        fallback.mkdir()
        monkeypatch.delenv("HERMES_SCRATCH_DIR", raising=False)
        monkeypatch.setattr(vw.tempfile, "tempdir", str(user_tmp))
        monkeypatch.setattr(vw, "_TMP_DIR", fallback)
        for home in (root, profile, linked):
            runtime_dir = vw._runtime_dir({}, home)
            assert runtime_dir is not None and runtime_dir.parent == fallback

    def test_a_home_at_slash_profiles_does_not_make_everything_the_volume(
        self, monkeypatch
    ) -> None:
        monkeypatch.delenv("HERMES_SCRATCH_DIR", raising=False)
        home = Path("/profiles/foo")
        assert not vw._on_hermes_volume(Path("/tmp"), home)
        assert vw._on_hermes_volume(home / "tmp", home)

    def test_keeps_a_user_tmpdir_one_dir_per_home(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        user_tmp = tmp_path / "user-tmp"  # e.g. macOS /var/folders/.../T
        user_tmp.mkdir()
        monkeypatch.delenv("HERMES_SCRATCH_DIR", raising=False)
        monkeypatch.setattr(vw.tempfile, "tempdir", str(user_tmp))
        first = vw._runtime_dir({}, tmp_path / "home-a")
        again = vw._runtime_dir({"runtime_dir": ""}, tmp_path / "home-a")
        second = vw._runtime_dir({}, tmp_path / "home-b")
        assert first == again and first.parent == user_tmp
        assert first != second  # two profiles never share a bw login

    def test_is_none_when_no_base_qualifies(self, tmp_path: Path, monkeypatch) -> None:
        home = tmp_path / "home"
        scratch = home / "cache" / "scratch"
        scratch.mkdir(parents=True)
        monkeypatch.setattr(vw.tempfile, "tempdir", str(scratch))
        monkeypatch.setattr(vw, "_TMP_DIR", tmp_path / "missing")
        assert vw._runtime_dir({}, home) is None

    def test_explicit_runtime_dir_is_used_verbatim(self, tmp_path: Path) -> None:
        explicit = tmp_path / "anywhere"
        assert vw._runtime_dir({"runtime_dir": str(explicit)}, tmp_path) == explicit

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    @patch.object(vw, "run_secret_cli")
    def test_fetch_asks_for_runtime_dir_when_no_default_qualifies(
        self, run_cli, _find_bw, tmp_path: Path, monkeypatch
    ) -> None:
        home = tmp_path / "home"
        scratch = home / "cache" / "scratch"
        scratch.mkdir(parents=True)
        monkeypatch.setattr(vw.tempfile, "tempdir", str(scratch))
        monkeypatch.setattr(vw, "_TMP_DIR", tmp_path / "missing")

        result = vw.VaultwardenSource().fetch(
            {"enabled": True, "item_ids": [TestVaultwardenSource.item_id]}, home
        )

        assert result.error_kind == ErrorKind.NOT_CONFIGURED
        assert result.error == (
            "No usable ephemeral directory outside the Hermes home; "
            "set secrets.vaultwarden.runtime_dir"
        )
        run_cli.assert_not_called()

    @pytest.mark.parametrize("taken_by", ["another-user", "a-symlink", "a-file"])
    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    def test_fetch_takes_a_dir_of_its_own_when_the_default_one_is_taken(
        self, _find_bw, taken_by: str, tmp_path: Path, monkeypatch
    ) -> None:
        """The default name is predictable in a shared directory. Whoever
        holds it, this user neither shares that directory nor gives up."""
        user_tmp = tmp_path / "user-tmp"
        user_tmp.mkdir()
        home = tmp_path / "hermes"
        monkeypatch.delenv("HERMES_SCRATCH_DIR", raising=False)
        monkeypatch.setattr(vw.tempfile, "tempdir", str(user_tmp))
        taken = vw._default_runtime_dir(home)
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        if taken_by == "a-symlink":
            taken.symlink_to(elsewhere)
        elif taken_by == "a-file":
            taken.write_text("")
        else:
            # Another owner needs root to set up: prepare_runtime_dir refusing
            # one is tested for real in test_runtime.py; here it just does.
            taken.mkdir()
            prepare = vw._prepare_runtime_dir
            monkeypatch.setattr(
                vw, "_prepare_runtime_dir", lambda path: path != taken and prepare(path)
            )

        # No bootstrap credentials: the fetch stops once it holds the lock.
        result = vw.VaultwardenSource().fetch(
            {"enabled": True, "item_ids": [TestVaultwardenSource.item_id]}, home
        )

        own = user_tmp / f"{taken.name}-{os.geteuid()}"
        assert result.error == "Vaultwarden bootstrap authentication is unavailable"
        assert own.stat().st_mode & 0o777 == 0o700
        assert (own / "bootstrap.lock").is_file()
        assert not taken.is_dir() or not any(taken.iterdir())  # left untouched

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    def test_fetch_gives_up_when_its_own_default_dir_is_taken_too(
        self, _find_bw, tmp_path: Path, monkeypatch
    ) -> None:
        user_tmp = tmp_path / "user-tmp"
        user_tmp.mkdir()
        home = tmp_path / "hermes"
        monkeypatch.delenv("HERMES_SCRATCH_DIR", raising=False)
        monkeypatch.setattr(vw.tempfile, "tempdir", str(user_tmp))
        taken = vw._default_runtime_dir(home)
        for path in (taken, user_tmp / f"{taken.name}-{os.geteuid()}"):
            path.write_text("")

        result = vw.VaultwardenSource().fetch(
            {"enabled": True, "item_ids": [TestVaultwardenSource.item_id]}, home
        )

        assert result.error_kind == ErrorKind.NOT_CONFIGURED
        assert result.error == (
            "No usable ephemeral directory outside the Hermes home; "
            "set secrets.vaultwarden.runtime_dir"
        )

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    def test_fetch_never_swaps_an_explicit_runtime_dir(
        self, _find_bw, tmp_path: Path
    ) -> None:
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        explicit = tmp_path / "explicit"
        explicit.symlink_to(elsewhere)

        result = vw.VaultwardenSource().fetch(
            {
                "enabled": True,
                "item_ids": [TestVaultwardenSource.item_id],
                "runtime_dir": str(explicit),
            },
            tmp_path / "hermes",
        )

        assert result.error_kind == ErrorKind.NOT_CONFIGURED
        assert result.error == (
            "secrets.vaultwarden.runtime_dir must be an absolute, writable "
            "directory owned by the user running Hermes"
        )
        assert sorted(tmp_path.iterdir()) == [elsewhere, explicit]
        assert not any(elsewhere.iterdir())

    @pytest.mark.parametrize(
        ("multiplexed", "marked"),
        [(False, True), (True, True), (False, False)],
        ids=["home", "multiplexed", "unmarked"],
    )
    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    def test_fetch_removes_the_legacy_dir_from_the_hermes_volume(
        self, _find_bw, multiplexed: bool, marked: bool, tmp_path: Path, monkeypatch
    ) -> None:
        """<= 1.1.1 kept bw state in $TMPDIR/hermes-vaultwarden, i.e. the
        scratch dir: the profile's own, or under a multiplexed gateway the
        launch home's one. "unmarked" finds it with no HERMES_SCRATCH_DIR to
        point at it, through the home alone."""
        root = tmp_path / "hermes"
        home = root / "profiles" / "foo" if multiplexed else root
        scratch = root / "cache" / "scratch"
        legacy = scratch / "hermes-vaultwarden"
        (legacy / ".bitwarden").mkdir(parents=True)
        (legacy / "session").write_text("old-session")
        user_tmp = tmp_path / "user-tmp"
        user_tmp.mkdir()
        if marked:
            monkeypatch.setenv("HERMES_SCRATCH_DIR", str(scratch))
        else:
            monkeypatch.delenv("HERMES_SCRATCH_DIR", raising=False)
        monkeypatch.setattr(vw.tempfile, "tempdir", str(user_tmp))
        cfg = {"enabled": True, "item_ids": [TestVaultwardenSource.item_id]}

        # No bootstrap credentials: the fetch stops right after the cleanup.
        explicit = vw.VaultwardenSource().fetch(
            {**cfg, "runtime_dir": str(tmp_path / "explicit")}, home
        )
        assert explicit.error_kind == ErrorKind.NOT_CONFIGURED
        assert legacy.is_dir()  # an explicit runtime_dir leaves it alone

        result = vw.VaultwardenSource().fetch(cfg, home)
        assert result.error_kind == ErrorKind.NOT_CONFIGURED
        assert not legacy.exists()

    @pytest.mark.parametrize("profile", [False, True], ids=["root-home", "profile"])
    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    def test_fetch_removes_its_state_from_a_user_tmpdir_on_the_volume(
        self, _find_bw, profile: bool, tmp_path: Path, monkeypatch
    ) -> None:
        """A TMPDIR the user set inside the volume held <= 1.1.1's state too
        and, for a profile, still held 1.1.2's, under the per-home name."""
        root = tmp_path / "hermes"
        home = root / "profiles" / "foo" if profile else root
        user_tmp = root / "tmp"
        stale = [
            user_tmp / "hermes-vaultwarden",
            user_tmp / vw._default_runtime_dirname(home),
        ]
        for path in stale:
            (path / ".bitwarden").mkdir(parents=True)
            (path / "session").write_text("old-session")
        fallback = tmp_path / "tmp"
        fallback.mkdir()
        monkeypatch.delenv("HERMES_SCRATCH_DIR", raising=False)
        monkeypatch.setattr(vw.tempfile, "tempdir", str(user_tmp))
        monkeypatch.setattr(vw, "_TMP_DIR", fallback)

        # No bootstrap credentials: the fetch stops right after the cleanup.
        result = vw.VaultwardenSource().fetch(
            {"enabled": True, "item_ids": [TestVaultwardenSource.item_id]}, home
        )

        assert result.error_kind == ErrorKind.NOT_CONFIGURED
        assert [path.exists() for path in stale] == [False, False]
        assert user_tmp.is_dir()

    @patch.object(vw, "find_bw", return_value=Path("/usr/local/bin/bw"))
    def test_fetch_leaves_a_tmpdir_off_the_volume_alone(
        self, _find_bw, tmp_path: Path, monkeypatch
    ) -> None:
        """Only the persistent volume is cleaned: <= 1.1.1's directory in a
        task-local TMPDIR is as ephemeral as the one that replaces it."""
        user_tmp = tmp_path / "user-tmp"
        legacy = user_tmp / "hermes-vaultwarden"
        (legacy / ".bitwarden").mkdir(parents=True)
        monkeypatch.delenv("HERMES_SCRATCH_DIR", raising=False)
        monkeypatch.setattr(vw.tempfile, "tempdir", str(user_tmp))

        result = vw.VaultwardenSource().fetch(
            {"enabled": True, "item_ids": [TestVaultwardenSource.item_id]},
            tmp_path / "hermes",
        )

        assert result.error_kind == ErrorKind.NOT_CONFIGURED
        assert (legacy / ".bitwarden").is_dir()
