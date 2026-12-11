"""Contract-conformance checks for VaultwardenSource.

Subclasses the official kit shipped with hermes-agent
(``tests.secret_sources.conformance.SecretSourceConformance``), per the
Secret Source Plugin guide -- "the review bar for calling a backend
contract-compliant". Requires PYTHONPATH to include a hermes-agent checkout,
same as the rest of this suite; see the README's Local validation section.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PLUGIN_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN_DIR))

from tests.secret_sources.conformance import SecretSourceConformance  # noqa: E402

import vaultwarden_source as vw  # noqa: E402


class TestVaultwardenConformance(SecretSourceConformance):
    @pytest.fixture
    def source(self) -> vw.VaultwardenSource:
        return vw.VaultwardenSource()


def test_hermes_still_marks_its_scratch_tmpdir() -> None:
    """The plugin keeps its default runtime dir off the scratch dir named by
    HERMES_SCRATCH_DIR, an undocumented Hermes internal: pin it here. Every
    supported Hermes exports it, so a renamed or missing marker must fail
    here, not skip: a skip would leave CI green with the guard switched off."""
    import hermes_constants

    marker = hermes_constants.SCRATCH_DIR_MARKER_ENV
    assert marker == vw._HERMES_SCRATCH_ENV == "HERMES_SCRATCH_DIR"


def test_hermes_still_keeps_profile_homes_under_the_root_home(tmp_path: Path) -> None:
    """The plugin treats <root home>/profiles/<name> as part of the root
    home's volume, which is Hermes' own layout rule: pin it here."""
    import hermes_constants

    root = tmp_path.resolve()
    profile = root / vw._PROFILES_DIRNAME / "work"
    assert hermes_constants.get_default_hermes_root(home=profile).resolve() == root
    assert vw._on_hermes_volume(root / "tmp", profile)
