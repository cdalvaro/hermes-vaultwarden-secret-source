"""The version is written by hand in three files, and a release bumps all of
them: plugin.yaml is what Hermes reports, pyproject.toml names the project,
and uv.lock records it (CI installs with --locked)."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parents[1]


def test_the_three_version_fields_agree() -> None:
    manifest = (PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8")
    declared = re.search(r'^version:\s*"([^"]+)"\s*$', manifest, re.MULTILINE)
    assert declared is not None, "plugin.yaml has no quoted version"

    project = tomllib.loads((PLUGIN_DIR / "pyproject.toml").read_text("utf-8"))
    lock = tomllib.loads((PLUGIN_DIR / "uv.lock").read_text("utf-8"))
    locked = [
        package["version"]
        for package in lock["package"]
        if package["name"] == project["project"]["name"]
    ]

    assert [project["project"]["version"]] == locked == [declared.group(1)]
