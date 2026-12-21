# Vaultwarden secret source for Hermes

A small, **read-only** Hermes plugin that loads credentials from a self-hosted
Vaultwarden vault through the official Bitwarden Password Manager CLI (`bw`).
It does not use the `bws` CLI for Bitwarden Secrets Manager.

## Security model

- The plugin reads an ordered `item_ids` list of immutable Vaultwarden UUIDs,
  never mutable item names.
- It consumes only hidden custom fields whose names are valid environment
  variable names. Values are never printed.
- Each item is atomic: if a valid field conflicts with one loaded from an
  earlier item, the entire later item is skipped.
- Every source load runs one fresh `bw sync`, then reads the configured items
  in order. This observes credential rotations without copying values into
  `.env`.
- Bootstrap state and the generated Bitwarden session remain in a mode-`0700`,
  task-local directory owned by the Hermes user: by default under the system
  temporary directory, or `/tmp` when `$TMPDIR` is on the persistent Hermes
  volume, as it is when Hermes points it at its own scratch dir. Each Hermes
  home (profile) gets its own directory, never shared with another OS user.
  The session file is mode `0600`. Neither is written to the persistent
  Hermes volume, configuration, repository, or logs.
- A file lock serializes concurrent Hermes processes in the same task. One
  process bootstraps or replaces an expired session; the others wait for it
  and adopt the new one.
- Every bootstrap starts from a clean, logged-out CLI state, so a failed
  attempt (wrong password, timeout, a process killed mid-login) never blocks
  the next one. The plugin then gives `bw` the same device id every time
  (see [Device identity](#device-identity)), so Vaultwarden sees one device
  per deployment instead of a new one, with a "new device logged in" email,
  for every fresh task and every re-bootstrap.
- Failures are fail-open for Hermes startup and produce only safe,
  non-interactive diagnostics.
- Hermes reads the vault when a process starts (and again on some later
  re-reads, such as cron runs), so a transient failure (for example,
  Vaultwarden still restarting) is retried up to three times, five seconds
  apart, within the same `timeout_seconds` budget. Configuration errors and
  rejected credentials are not retried.

### Scope the Vaultwarden account

The configured UUIDs determine which secrets Hermes loads, but they do **not**
limit what the bootstrap account can decrypt. Any process that can read the
three bootstrap credentials can authenticate as that account and read every
item available to it.

Create a dedicated non-human Vaultwarden account for Hermes. Keep its personal
vault empty and grant it **read-only** access only to the shared collection(s)
containing the required secrets. Do not use a personal, administrator, or
broadly shared account, and prefer one such account per Hermes deployment, so
each can be scoped and revoked on its own. Use a separate API key and master
password for this account; mount those values only into the Hermes task. When
retiring the deployment, revoke collection access and rotate or revoke the
bootstrap credentials.

### What the security boundary is

The account's scope is the boundary, not file permissions:

- **Whoever can write to those collections controls Hermes' environment.**
  Every valid hidden field becomes an environment variable at the next start,
  so a field named `OPENAI_BASE_URL`, `HTTPS_PROXY` or `LD_PRELOAD` takes
  effect like any other. This is true of every bulk secret source (and of
  `.env`); keep the list of people who can edit those collections short.
- **The mode-`0700` runtime directory protects against other OS users, not
  against Hermes itself.** The agent runs terminal commands as the same user,
  so it can read the session and bw state, the bootstrap secret files and
  `.env`. Assume anything Hermes can run can act as the bootstrap account.

## Configuration

The source is opt-in. Configure it under `secrets.vaultwarden` in the Hermes
configuration. A working configuration requires every parameter below.

| Parameter         | Requirement                    | Purpose                                                |
| ----------------- | ------------------------------ | ------------------------------------------------------ |
| `enabled`         | `true`                         | Enables this secret source.                            |
| `server_url`      | An `https://` URL              | Self-hosted Vaultwarden endpoint.                      |
| `client_id`       | Non-empty value                | Bitwarden API client ID for the dedicated account.     |
| `client_secret`   | Non-empty value                | Bitwarden API client secret for the dedicated account. |
| `master_password` | Non-empty value                | Master password for the dedicated account.             |
| `item_ids`        | Non-empty list of unique UUIDs | Vaultwarden items to load, in order.                   |

Each bootstrap credential can independently be configured in one of three
forms:

- **Secret file** (recommended): an absolute path prefixed with `file://`,
  such as `file:///run/secrets/hermes-vaultwarden-client-id`. The value never
  enters the Hermes configuration or the process environment.
- **Environment reference**: `env:NAME` reads `NAME` from the environment
  Hermes builds for the fetch, including `~/.hermes/.env`. `NAME` is
  protected, so no vault field can overwrite it. Values from `.env` do end up
  in the Hermes process environment.
- **Literal value**: anything else is used as-is. It is appropriate only when
  deployment tooling renders the configuration and keeps it out of version
  control.

Hermes does **not** expand `${VAR}` inside the `secrets:` section; the plugin
rejects such a value with a clear error instead of sending it to Vaultwarden
as the password.

```yaml
secrets:
  vaultwarden:
    enabled: true
    server_url: "https://vaultwarden.example.com"
    client_id: file:///run/secrets/hermes-vaultwarden-client-id
    client_secret: file:///run/secrets/hermes-vaultwarden-client-secret
    master_password: env:HERMES_VW_MASTER_PASSWORD
    item_ids:
      - "<vault-item-uuid-models>"
      - "<vault-item-uuid-integrations>"
```

The credential forms can be mixed. `item_ids` is required even when Hermes
needs credentials from a single Vaultwarden item. Every entry must be a unique
UUID; the plugin always passes the canonical lowercase, hyphenated form to
`bw`, which would otherwise treat a different spelling as an item-name search.

### Optional parameters

| Parameter           | Default                                   | Use it when                                                                                                                                         |
| ------------------- | ----------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `binary`            | `$HERMES_HOME/bin/bw`, then `PATH`        | The trusted `bw` executable is elsewhere. The configured path must be absolute and executable.                                                      |
| `runtime_dir`       | `$TMPDIR/hermes-vaultwarden-<home hash>`  | The task needs a different absolute, writable, task-local ephemeral directory owned by the Hermes user. Do not use a persistent or shared volume.   |
| `timeout_seconds`   | `90`                                      | The full fetch needs a different positive timeout.                                                                                                  |
| `override_existing` | `true`                                    | Existing non-protected environment values should win; set it to `false`.                                                                            |
| `session_env`       | `BW_SESSION`                              | Legacy. An extra variable name protected from Vaultwarden; `bw` always receives the session as `BW_SESSION`.                                        |
| `device_id`         | Derived from `server_url` and `client_id` | Several deployments share one Vaultwarden account, or the device id must not be derivable. Must be a UUID; see [Device identity](#device-identity). |

The default `runtime_dir` follows the `$TMPDIR` you or the OS set (on macOS,
`/var/folders/…`). When `$TMPDIR` is on the persistent Hermes volume, it falls
back to `/tmp`. That covers Hermes' own scratch dir, which Hermes exports as
`$TMPDIR` unless one is set, and any directory inside the Hermes home or, for
a profile, inside the root home it lives under.

The default name is predictable and may sit in a shared directory, so the
plugin only ever uses a directory it owns. If something else already holds
that name (another OS user who ran Hermes on the same home, for example), it
uses its own `hermes-vaultwarden-<home hash>-<uid>` next to it. An explicit
`runtime_dir` is never swapped for another one: when the Hermes user does not
own it, the source reports a configuration error.

The plugin never downloads `bw`. Install the official CLI before enabling the
source; the plugin is tested with `@bitwarden/cli` 2026.6.0 and later.

`bw` is a Node program: to trust a private CA (step-ca, mkcert, an internal
CA) set `NODE_EXTRA_CA_CERTS` in the Hermes environment, since `bw` ignores
`SSL_CERT_FILE`. The plugin forwards it, along with the standard proxy
variables, to `bw`. These variables are protected too: while this source is
enabled, no secret source (this one included) can set them, so no vault field
can change how `bw` reaches the vault. Values from `.env` and the shell still
apply.

`bw` sends every request through `http_proxy` or, when that is unset,
`https_proxy`. It reads only those lowercase names and ignores `no_proxy`, so
it would route traffic to an internal Vaultwarden through the proxy even when
`no_proxy` exempts that host. Depending on the proxy, the requests then fail
or internal traffic leaks to the proxy. The plugin applies `no_proxy` and
`NO_PROXY` itself: when either one excludes the host of `server_url`, every
`bw` command runs with empty proxy variables and connects directly. Entries
are comma-separated and case-insensitive. `*` matches every host;
`example.com`, `.example.com` and `*.example.com` match that domain and its
subdomains; an IP address matches only itself; and `host:port` also requires
the port (443 when `server_url` names none). CIDR ranges such as
`10.0.0.0/8` are not supported, so list the Vaultwarden host or address
itself.

### Device identity

Vaultwarden records every `bw` login under a device id. An unknown id creates
a new device and, with SMTP configured, sends a "new device logged in" email.
`bw` keeps that id in its own state, which every bootstrap wipes, so the plugin
writes a stable id into that state before logging in. `bw` 2026.10 and later
create the id on `config server`; older releases create it on `login`, but use
one that is already there, so the same approach works on both:

- By default the id is derived from `server_url` and the API `client_id`, so
  every task and every re-bootstrap of a deployment is the same device.
  Deployments that share a Vaultwarden account therefore share a device: give
  each its own account, or at least its own `device_id` (for example from
  `uuidgen`).
- Once set, keep `device_id` unchanged: a new value is a new device.
- The id identifies the device; it does not authenticate it, and knowing it
  gives no access. It needs no secret store, but do not publish it: someone
  holding a stolen API key could log in under it and skip the new-device
  email. A derived id cannot prevent that against someone who knows this
  plugin; a random `device_id` can, as long as it does not leak with the key.
  For detection, prefer alerting on API-key logins of this account from
  unexpected IP addresses in Vaultwarden's log: a source address cannot be
  copied the way an id can.
- The device is named after the platform (`linux`); `bw` offers no way to
  change it.

This relies on how `bw` stores its state, which is not a documented interface.
If a `bw` release changes it, the plugin falls back to `bw`'s own random id
(one new device per bootstrap again) instead of failing. When it does not
recognise the state at all, it also logs a warning. Either way, the contract
check described in [Local validation](#local-validation) fails in CI.

## Vault setup and runtime behavior

1. Create one or more Vaultwarden items, grouped by category or stack.
2. Add provider credentials as **hidden custom fields**. Field names must be
   the intended environment variable names, such as `OPENAI_API_KEY` and
   `ANTHROPIC_API_KEY`.
3. Ensure a field name appears in only one configured item. A collision skips
   the complete later item rather than partially applying it.
4. Deploy or restart Hermes. On the first task start, and after each
   reschedule, a lock holder bootstraps the local CLI state with the equivalent
   of:

   ```bash
   # starting from an empty task-local CLI state
   bw config server 'https://vaultwarden.example.com'
   bw config server # verify the HTTPS URL persisted before sending credentials
   # write the deployment's device id into bw's state (see "Device identity")
   bw login --apikey
   bw unlock --passwordenv BW_PASSWORD --raw
   bw sync
   bw get item '<each-configured-vault-item-uuid>'
   ```

`BW_SESSION` is neither an input nor persistent configuration. The generated
session is shared only inside the current task-local runtime directory and is
recreated after a reschedule.

## Installation and validation

Enable the Git-installed plugin after reviewing it:

```bash
hermes plugins enable vaultwarden-secret-source
```

Then verify only safe state:

1. `hermes plugins list --plain --no-bundled` lists
   `vaultwarden-secret-source` as enabled.
2. `hermes status --all` reports the expected providers as configured.
3. Run bounded provider smokes without printing credentials or response
   content.
4. Restart or reschedule one controlled task and repeat the checks. Passing
   both attempts confirms the task can bootstrap independently of prior state.

## Local validation

The plugin supports Python 3.11 through 3.14. CI runs the hermetic suite and
Hermes' secret-source conformance checks on each supported Python minor against
both the pinned Hermes Agent v0.22.7 contract and the latest Hermes Agent
release, including the Python 3.14 runtime used by its Docker image. A weekly
scheduled run catches new Hermes releases even when the plugin does not change.

Dependencies are managed with [uv](https://docs.astral.sh/uv/). `uv run`
creates `.venv/` and installs the `dev` dependency group from `pyproject.toml`
and `uv.lock`.

Run the hermetic test suite against a compatible Hermes source checkout. The
conformance test imports Hermes' own test helpers, so an installed runtime
alone is not enough. A sparse checkout of the pinned release with the folders
CI uses is enough (about 5 MB):

```bash
git clone --depth 1 --filter=blob:none --sparse --branch v0.22.7 \
  https://github.com/NousResearch/hermes-agent.git ../hermes-agent
git -C ../hermes-agent sparse-checkout set --no-cone /agent/secret_sources \
  /agent/provider_registry.py /hermes_constants.py /pm /utils \
  /tests/__init__.py /tests/secret_sources

PYTHONPATH="$PWD/../hermes-agent" \
  PYTHONDONTWRITEBYTECODE=1 \
  uv run --group dev pytest tests/
```

CI also checks the formatting with the `ruff` release pinned in the `dev` group;
`uv run ruff format .` applies it.

`tests/test_bw_contract.py` checks, against the real CLI, the undocumented `bw`
behaviour that device id pinning relies on: it logs in to a local HTTPS
stand-in for Vaultwarden and checks the device id that `bw` presents. It is
skipped unless `BW_CONTRACT_BINARY` points at a `bw` executable, and it needs
`openssl` for the stand-in's certificate. `bw`'s state goes to a temporary
directory, so it never touches a real `bw` login:

```bash
BW_CONTRACT_BINARY="$(command -v bw)" PYTHONPATH="$PWD/../hermes-agent" \
  uv run --group dev pytest tests/test_bw_contract.py
```

CI runs it in one matrix cell against two releases: the latest
`@bitwarden/cli`, so a new release that breaks it shows up within a week
through the weekly run, and the oldest supported one (`BW_OLDEST_SUPPORTED` in
the workflow), so a change never stops working on the releases still in use.

## License

[MIT](LICENSE)
