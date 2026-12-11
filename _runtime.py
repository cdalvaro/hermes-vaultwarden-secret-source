"""Container-local runtime state for one Vaultwarden bootstrap: the shared
lock file, the cached ``bw`` session and the device id written into bw's own
state, all scoped to a task's runtime_dir.

Kept isolated from ``vaultwarden_source.py`` because none of it is mocked in
tests -- it is pure filesystem and locking logic, exercised for real against
temporary directories.
"""

from __future__ import annotations

import fcntl
import json
import os
import shutil
import stat
import time
from pathlib import Path
from typing import Optional

_SESSION_FILENAME = "session"
_LOCK_FILENAME = "bootstrap.lock"
_BW_STATE_DIRNAME = ".bitwarden"
_BW_DATA_FILENAME = "data.json"


# Where bw's AppIdService keeps the id it presents to the server as its device.
# Undocumented bw internals: tests/test_bw_contract.py checks it against the
# real CLI, so a rename shows up in CI instead of as new-device emails.
_BW_APP_ID_KEY = "global_applicationId_appId"


def bw_state_dir(runtime_dir: Path) -> Path:
    """Where bw keeps its account state (``BITWARDENCLI_APPDATA_DIR``).
    Defined once so that invalidation always wipes what bw actually wrote."""
    return runtime_dir / _BW_STATE_DIRNAME


def remaining_seconds(deadline: float) -> Optional[float]:
    remaining = deadline - time.monotonic()
    return remaining if remaining > 0 else None


def prepare_runtime_dir(runtime_dir: Path) -> bool:
    try:
        if runtime_dir.is_symlink():
            return False
        runtime_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Re-check post-creation: mkdir(exist_ok=True) silently accepts a path
        # that already resolves to a directory, even if the last component is
        # a symlink planted between the check above and this call, or a
        # directory someone else created first in a shared sticky dir like
        # /tmp (root's chmod below would succeed, but they would keep control
        # of it). lstat() never follows a symlink, so one is never S_ISDIR.
        metadata = runtime_dir.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid():
            return False
        os.chmod(runtime_dir, 0o700)
    except OSError:
        return False
    return True


def acquire_runtime_lock(runtime_dir: Path, deadline: float) -> Optional[int]:
    try:
        fd = os.open(runtime_dir / _LOCK_FILENAME, os.O_CREAT | os.O_RDWR, 0o600)
    except OSError:
        return None
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            remaining = remaining_seconds(deadline)
            if remaining is None:
                os.close(fd)
                return None
            time.sleep(min(0.05, remaining))
        except OSError:
            os.close(fd)
            return None


def release_runtime_lock(fd: int) -> None:
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def read_runtime_session(runtime_dir: Path) -> Optional[str]:
    path = runtime_dir / _SESSION_FILENAME
    try:
        metadata = path.stat()
        if not stat.S_ISREG(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) & 0o077:
            return None
        session = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return session or None


def write_runtime_session(runtime_dir: Path, session: str) -> bool:
    return _write_private_file(runtime_dir / _SESSION_FILENAME, session)


def pin_device_id(runtime_dir: Path, device_id: str) -> bool:
    """Make bw present ``device_id`` to Vaultwarden as its device. Call it after
    bw has created its state (``bw config server``) and before ``bw login``.

    Returns False without touching anything when bw's state does not look the
    way we know: bw then keeps its own random id, which only costs a "new device"
    entry, exactly as before this existed."""
    path = bw_state_dir(runtime_dir) / _BW_DATA_FILENAME
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    # bw >= 2026.10 mints its app id on `config server`; older releases mint it
    # lazily on the first command that needs it (`login` included) and use an
    # id that is already there. Seed it then too, but only in the layout we know:
    # every `bw config server` writes global_environment_environment.
    if not isinstance(state, dict) or not (
        isinstance(state.get(_BW_APP_ID_KEY), str)
        or "global_environment_environment" in state
    ):
        return False
    state[_BW_APP_ID_KEY] = device_id
    return _write_private_file(path, json.dumps(state))


def invalidate_runtime_bootstrap(runtime_dir: Path) -> None:
    """Return the task to a clean, unauthenticated state: no shared session
    and no bw account state. bw refuses ``config server`` while any account is
    logged in, so leftover state would block every later bootstrap."""
    for path in (runtime_dir / _SESSION_FILENAME, bw_state_dir(runtime_dir)):
        try:
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            else:
                path.unlink(missing_ok=True)
        except OSError:
            pass


def _write_private_file(path: Path, text: str) -> bool:
    """Replace ``path`` atomically with a 0600 file. A reader sees the old
    content or the new one, never half of it, and the content is never
    readable by others, not even for an instant."""
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{time.monotonic_ns()}")
    try:
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(temporary, path)
    except OSError:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        return False
    return True
