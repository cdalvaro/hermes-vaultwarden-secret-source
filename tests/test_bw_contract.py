"""Contract check against the REAL Bitwarden CLI.

The plugin relies on an undocumented detail of bw: the device id that `bw login`
presents to Vaultwarden is the one in bw's data.json, which the plugin writes
before logging in. Some releases mint that id on `config server`, older ones
lazily on `login`, so this checks the behaviour itself: the id a login actually
sends. If a bw release changes it, this fails in CI instead of the plugin
quietly going back to one new Vaultwarden device (and one email) per bootstrap.

It only runs when BW_CONTRACT_BINARY points at a bw executable. bw's state goes
to a temporary directory, so it never touches a real bw login, and the server
is a local stand-in, so it needs no Vaultwarden.
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path

import pytest

BW = os.environ.get("BW_CONTRACT_BINARY", "")
if not BW:
    pytest.skip("set BW_CONTRACT_BINARY to a bw executable", allow_module_level=True)

PLUGIN_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN_DIR))

import _runtime  # noqa: E402
import vaultwarden_source as vw  # noqa: E402

DEVICE_ID = "0b5e3f2a-6c1d-5e8f-9a7b-3c2d1e0f4a5b"


def bw(runtime: Path, *args: str, server_url: str):
    """Run bw exactly as the plugin does: same helper, same environment."""
    deadline = time.monotonic() + 60
    result = vw._run_cli(
        Path(BW),
        list(args),
        vw._runtime_env_for(runtime),
        deadline,
        server_url=server_url,
    )
    assert result is not None, f"bw {' '.join(args)} timed out or could not start"

    return result


@pytest.fixture
def vaultwarden(tmp_path, monkeypatch):
    """A local HTTPS stand-in for Vaultwarden's token endpoint. It records the
    device id each `bw login` presents and rejects the login the way
    Vaultwarden does, so no real server or credentials are needed."""
    if not shutil.which("openssl"):
        pytest.skip("openssl is needed to make the stand-in's certificate")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        capture_output=True,
    )
    devices: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _reply(self, code: int, payload: dict) -> None:
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._reply(404, {})

        def do_POST(self):
            form = urllib.parse.parse_qs(
                self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
            )
            devices.extend(form.get("deviceIdentifier", []))
            message = "Incorrect client_secret"
            self._reply(400, {"message": message, "errorModel": {"message": message}})

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    # bw trusts the stand-in through the CA variable the plugin forwards, and
    # must reach it directly: bw ignores no_proxy.
    monkeypatch.setenv("NODE_EXTRA_CA_CERTS", str(cert))
    for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        monkeypatch.delenv(name, raising=False)
    try:
        yield f"https://localhost:{server.server_address[1]}", devices
    finally:
        server.shutdown()


def test_login_presents_the_pinned_device_id(tmp_path, vaultwarden):
    url, devices = vaultwarden
    assert bw(tmp_path, "config", "server", url, server_url=url).returncode == 0
    assert _runtime.pin_device_id(tmp_path, DEVICE_ID)

    login = vw._run_cli(
        Path(BW),
        ["login", "--apikey"],
        {
            **vw._runtime_env_for(tmp_path),
            "BW_CLIENTID": "user.6a1bd36e-77a2-42ba-8505-6f7c3a562d6b",
            "BW_CLIENTSECRET": "not-a-real-secret",
        },
        time.monotonic() + 60,
        server_url=url,
    )

    assert login is not None and login.returncode != 0  # the stand-in rejects it
    assert devices == [DEVICE_ID]
