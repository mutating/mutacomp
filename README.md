<details>
  <summary>ⓘ</summary>

[![Downloads](https://static.pepy.tech/badge/mutacomp/month)](https://pepy.tech/project/mutacomp)
[![Downloads](https://static.pepy.tech/badge/mutacomp)](https://pepy.tech/project/mutacomp)
[![Coverage Status](https://coveralls.io/repos/github/mutating/mutacomp/badge.svg?branch=main)](https://coveralls.io/github/mutating/mutacomp?branch=main)
[![Lines of code](https://sloc.xyz/github/mutating/mutacomp/?category=code)](https://github.com/boyter/scc/)
[![Hits-of-Code](https://hitsofcode.com/github/mutating/mutacomp?branch=main)](https://hitsofcode.com/github/mutating/mutacomp/view?branch=main)
[![Test-Package](https://github.com/mutating/mutacomp/actions/workflows/tests_and_coverage.yml/badge.svg)](https://github.com/mutating/mutacomp/actions/workflows/tests_and_coverage.yml)
[![Python versions](https://img.shields.io/pypi/pyversions/mutacomp.svg)](https://pypi.python.org/pypi/mutacomp)
[![PyPI version](https://badge.fury.io/py/mutacomp.svg)](https://badge.fury.io/py/mutacomp)
[![Checked with mypy](http://www.mypy-lang.org/static/mypy_badge.svg)](http://mypy-lang.org/)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/mutating/mutacomp)

</details>

![logo](https://raw.githubusercontent.com/mutating/mutacomp/develop/docs/assets/logo_1.svg)

# mutacomp

Run [throng](https://github.com/mutating/throng) commands on your Mutating Compute fleet. Personal and organization tokens share the same API; the server selects the available computers.

Requires Python 3.8+ and throng 0.0.17+. The remote platform is fixed to `linux / arm64 / powercell-ubuntu-arm64-v1`.

## Contents

- [Installation](#installation)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [CLI](#cli)
- [Credentials](#credentials)
- [Results and errors](#results-and-errors)
- [Benchmark metadata](#benchmark-metadata)
- [Failure behavior](#failure-behavior)
- [Troubleshooting](#troubleshooting)
- [Development](#development)

## Installation

```sh
pip install mutacomp
mutacomp init
mutacomp status
```

Installing the package registers the `mutacomp` throng plugin automatically. `init` saves and verifies a token; `status` checks the server and the saved token.

## Quick start

```python
from throng import throng

manager = throng['mutacomp']('./project')['mutacomp']
result = manager.run('python3 task.py')
print(result.stdout)

with manager.scope as isolate:
    isolate.run('python3 first.py', exception=True)
    results = isolate.chain('python3 second.py', 'python3 third.py')
    snapshot = isolate.read()  # tar bytes containing the remote working tree
```

Each allocation uploads an independent tar snapshot of the source directory, and local files are never changed. Commands in the same isolate share its working directory. `exclude` accepts gitignore-style patterns; empty directories, file permissions, and internal symlinks are preserved. Use a context manager to release remote capacity promptly.

The standard throng arguments `path`, `exclude`, `prepare`, and `packages` are supported. Preparation and package installation run before the isolate is returned; `packages` installs Python dependencies with `python3 -m pip --break-system-packages` — the Ubuntu runtime marks its interpreter as externally managed (PEP 668), and the executor is not root, so packages land in the user site and are importable by subsequent commands — and follows throng's cleanup and exception behavior.

The manager also declares its remote interpreter for throng 0.0.17+: `get_python()` returns the `python` setting, which defaults to `/usr/bin/python3` — the stable system-Python path of the fixed Ubuntu runtime, independent of any minor version. Scripts built on top of throng can invoke it inside isolates without relying on the runtime `PATH`; override the setting only with an interpreter that exists inside the runtime image.

## Configuration

For explicit settings:

```python
from cantok import TimeoutToken
from mutacomp import MutacompManager, Settings

manager = MutacompManager(
    './project',
    exclude=['.git/', 'venv/', '*.secret'],
    settings=Settings(cpu=2, ram=1, disk=2, command_timeout=7200),
)
with manager.scope as isolate:
    result = isolate.run('python3 task.py', token=TimeoutToken(30))
```

All ordinary settings are read through [skelet](https://github.com/mutating/skelet). Each new settings object reads fresh sources. Explicit `Settings(...)` arguments override loaded values. The environment takes precedence over files; file lookup follows skelet's `for_tool('mutacomp')` order: `mutacomp.toml`, `.mutacomp.toml`, `[tool.mutacomp]` in `pyproject.toml`, then the equivalent YAML and JSON sources in the current working directory.

For example, in `pyproject.toml`:

```toml
[tool.mutacomp]
cpu = 2
ram = 1
disk = 2
command_timeout = 7200
ask_for_token = false
```

Or use environment variables such as `MUTACOMP_CPU=2`, `MUTACOMP_COMMAND_TIMEOUT=7200`, and `MUTACOMP_ASK_FOR_TOKEN=true`. Dictionary values in the environment use JSON, for example `MUTACOMP_ENV='{"LANG":"C.UTF-8"}'`.

### Settings

| Setting | Environment variable | Default | Meaning / allowed values |
| --- | --- | --- | --- |
| `api_url` | `MUTACOMP_API_URL` | `https://api.mutating.tech/v1` | API base URL; HTTP(S), no credentials, query, or fragment. Include `/v1`. |
| `ask_for_token` | `MUTACOMP_ASK_FOR_TOKEN` | `false` | Open `manager.init()` when no credential exists. |
| `image` | `MUTACOMP_IMAGE` | `ubuntu` | Image supported by the fixed runtime; the server validates supported references. |
| `python` | `MUTACOMP_PYTHON` | `/usr/bin/python3` | Absolute POSIX path that `get_python()` declares for throng consumers; a custom value must exist inside the runtime image, and package installation still uses the runtime `python3` from `PATH`. |
| `cpu` | `MUTACOMP_CPU` | `1` | vCPUs, converted to integer millicores; at least 1 millicore, at most 1000 vCPUs. |
| `ram` | `MUTACOMP_RAM` | `0.5` | GiB, converted to integer bytes; 1 byte through 1 EiB. |
| `disk` | `MUTACOMP_DISK` | `1` | GiB, converted to integer bytes; 1 byte through 1 EiB. |
| `command_timeout` | `MUTACOMP_COMMAND_TIMEOUT` | `3600` | Integer seconds, 1–86400 (24 hours); sent for every command. |
| `shell` | `MUTACOMP_SHELL` | `false` | Enable the remote Linux shell; otherwise commands use argument parsing. |
| `cwd` | `MUTACOMP_CWD` | `.` | Command directory relative to the uploaded tree; at most 1024 characters, no traversal. |
| `env` | `MUTACOMP_ENV` | `{}` | Command environment overrides; at most 100 string pairs, names ≤200 characters and values ≤8192. |
| `request_timeout` | `MUTACOMP_REQUEST_TIMEOUT` | `10` | HTTP connect/read/write/pool timeout and per-attempt response read budget, seconds. |
| `poll_interval` | `MUTACOMP_POLL_INTERVAL` | `0.2` | Seconds between result/control polls and cancellation-token checks. |
| `operation_timeout` | `MUTACOMP_OPERATION_TIMEOUT` | `300` | Wait budget for provisioning or snapshot completion, seconds. |
| `cancellation_timeout` | `MUTACOMP_CANCELLATION_TIMEOUT` | `40` | Wait budget for a terminal result after cancellation is requested, seconds. |
| `renew_interval` | `MUTACOMP_RENEW_INTERVAL` | `60` | Maximum interval between lease renewals, seconds; shortened according to the server's lease. |
| `retry_attempts` | `MUTACOMP_RETRY_ATTEMPTS` | `3` | Total attempts per retryable request, 1–10. |
| `retry_backoff` | `MUTACOMP_RETRY_BACKOFF` | `0.1` | Initial exponential retry delay, 0–10 seconds, capped by `request_timeout`. |
| `max_artifact_bytes` | `MUTACOMP_MAX_ARTIFACT_BYTES` | `104857600` | Positive limit for state uploads and artifact downloads, including tar overhead. |
| `max_response_bytes` | `MUTACOMP_MAX_RESPONSE_BYTES` | `16777216` | Positive limit for a JSON/control response. |

### Validation and precedence

All timing settings other than the separately constrained command timeout and retry backoff accept finite positive values up to 86400 seconds. CPU, RAM, disk, and timing values accept integers and fractions. Polling pauses respect provisioning, snapshot, and cancellation budgets even when `poll_interval` is longer. HTTP attempts and retries can extend the time before a control timeout is reported; configure the transport budget alongside control budgets. Configuration is validated on construction/assignment. Avoid mutating settings during active operations.

OS, architecture, and runtime have no settings and cannot be overridden. Keyring service naming and backend selection are separate from ordinary settings; standard keyring configuration selects the backend. `MUTACOMP_TOKEN` is read through a dedicated skelet environment source and is never included in ordinary `Settings`.

## CLI

### `mutacomp init`

Prompts for a token, verifies `read` and `execute` access, and saves it to the OS keyring. It always offers to enter a new token, including when a token already exists. The existing source is reported without revealing its value; Ctrl+C or EOF cancels with exit status **130** and preserves the saved secret. The same dialog is available as `MutacompManager.init()`.

Input is hidden and requires a terminal. Empty or whitespace-only input retries. A token rejected by the server (401/403) retries. A token is saved to keyring only after the API confirms `read` and `execute`. Network or protocol failures leave the previous secret unchanged. A keyring write failure is reported without printing success. Echoed fallback input is disabled; piped stdin is rejected.

If `MUTACOMP_TOKEN` is present, initialization explains that it retains priority. The newly saved keyring token takes effect after that variable is removed.

### `mutacomp status`

Checks server connectivity/readiness and token availability/validity without prompting or creating an isolate. Prints the credential source, never its value. Uses the origin's unauthenticated `/health/ready` endpoint and the configured `/v1/auth/check` endpoint.

Exit status is **0** only when the server is ready and the token is accepted; **1** otherwise. A failed network request, unavailable endpoint, malformed reply, or server error means token validity is **unknown**. A 401/403 means the token is invalid or lacks permissions. A health response can prove connectivity while reporting that the server is not ready. Invalid CLI usage exits **2**.

The corresponding programmatic method `manager.status()` returns a `Status` value with `server_connected`, `server_ready`, `token_available` (`True`, `False`, or `None` when the keyring is unreadable), `token_valid` (`True`, `False`, or `None`), `token_source`, and `error`.

## Credentials

Credentials are resolved and checked through `GET /v1/auth/check` when an isolate is created. Constructing a manager and reading local state do not access the network or keyring.

### Resolution order

1. `MUTACOMP_TOKEN` from the process environment, including an explicitly empty value.
2. The keyring secret with username `MUTACOMP_TOKEN` and service `mutacomp:<api_url without trailing slashes>`.
3. If absent, `MissingTokenError` by default. With `ask_for_token=true`, allocation calls the manager's `init()` method to open the shared dialog.

An empty, malformed, expired, revoked, or insufficiently privileged environment token causes an error. It never falls back to keyring or prompts. A saved but rejected token also causes an error; explicit `mutacomp init` replaces it. Token text is never read from configuration files or passed as a CLI argument.

Both `read` and `execute` permissions are required. The plugin treats the token as opaque and does not select a personal or organization authentication mode. A successful check confirms authorization, not available fleet capacity.

Keyring uses the installed operating-system backend. Backend read/write failures raise `KeyringError`; they do not count as a missing secret or activate a plaintext fallback. Saved credentials are scoped to the API URL, so configuring another server requires its own credential.

## Results and errors

`MutacompResult` extends throng's result with:

- `id`, `status`, `error`, and `killed_by_token`;
- `stdout_bytes` / `stderr_bytes` for binary artifacts, with UTF-8 replacement decoding in the corresponding text fields.

Full log artifacts replace inline previews. A known command failure returns an unsuccessful result unless an exception policy such as `exception=True` is used. Infrastructure, authentication, and protocol failures raise exceptions.

## Benchmark metadata

Sometimes it helps to know how fast the allocated computer is before scheduling work on it. `isolate.meta` exposes the computer's identity and its [benchset](https://github.com/mutating/benchset) results:

```python
with manager.scope as isolate:
    meta = isolate.meta
    print(meta.id)                 # stable namespaced ID
    print(meta.resources.shared)   # True

    single = meta.resources.benchmarks.single_core
    if single is not None:
        print(single.number, single.when, single.benchmarker_version)
        print(single.equivalent)   # None until the API reports it
```

The plugin requests `/v1/computers/{computer_id}/benchmark-results?latest_only=true` for the allocated computer. It maps `single_core` and `multi_core` to throng's benchset results. Scores describe the whole computer and are not rescaled to the isolate's resource reservation. `shared=True`; `shared_with=None` because the API does not report the current sharing count. `internet=True` because the runtime supports package installation and remote commands with network access. The per-benchmark and aggregate `equivalent` fields are `None` because the API does not yet report a Raspberry Pi 5 reference ratio; they will be populated once the backend exposes it.

An empty suite or an absent individual measurement becomes `None`. Only the greatest benchset version is used; within that version, the API returns the latest measurement of each benchmark. An older version is never substituted for a missing measurement. Unknown future benchmark names are ignored. Each access fetches fresh metadata. `when` is the latest result's timezone-aware `created_at`, normalized to UTC with microsecond precision. A new run of the same benchmark/version provides a new date; replaying the same run preserves its date. This requires the API's benchmark run history support. The date records when the server first stored that run, which can differ from when the agent executed it if uploading was delayed.

Permission, network, HTTP, and malformed-data failures raise `MetadataError`, rather than pretending that benchmarks are absent. A metadata failure does not disable subsequent commands. Scores, versions, dates, resource identity, duplicate records, and suite consistency are validated. A closed or failed isolate still raises its lifecycle error.

## Failure behavior

### Credentials and authorization

- Credentials are checked before uploading state or reserving resources. Missing credentials raise `MissingTokenError`, a subclass of `ThrongError` through `MutacompError`. Other plugin errors are also derived from `MutacompError`; HTTP errors include sanitized status information without response bodies or credentials.
- An explicit environment token has unconditional priority, even if empty or invalid. Initialization never overwrites the environment. A locked/unavailable keyring is an error, not an empty vault.
- Token validation can succeed just before revocation or a permissions change. Later API denials are propagated; no automatic credential replacement occurs. The server controls the token's fleet scope.

### Lifecycle and cancellation

- Isolates renew their leases in one background worker throughout provisioning and execution, including while idle or downloading/polling. Renewal deadlines are independent of result polling. An expired lease raises `IsolateLeaseExpiredError`. Other confirmed losses of an isolate raise `IsolateLostError`. Both are `InfrastructureError` subclasses, so manager calls and pooled tasks can retry a command or a whole chain in a fresh isolate.
- When the API explicitly rejects a renewal, command, or snapshot because of the isolate's state, the plugin checks that isolate's current state. A command whose submission was rejected can be retried on confirmed loss, including when the cause first appears in the cleanup response. The same check applies to pooled tasks that reuse an isolate.
- After a confirmed loss, renewal failure, or local cancellation timeout, the plugin makes a final result lookup for the accepted operation. Terminal statuses from command acknowledgements and status lookups prevent replay while the result body is unavailable. If the batch status lookup fails, the plugin checks the original command by ID. A dated, terminal snapshot failure keeps its failure type during isolate loss. An `isolate_failed` result or a server-confirmed cancellation due to isolate loss preserves the diagnostics and ends its chain. An accepted command with an unresolved outcome after host loss raises `IsolateUnavailableError`. The exception preserves completed steps when loss interrupts a chain or when a later result or log cannot be read. This includes completed `packages` and `prepare` steps.
- After lease expiry, an accepted command with an unavailable result raises `IsolateUnavailableError` with the expiry as its cause. The plugin preserves terminal results and prevents replay of a returned chain prefix when the API records a cancellation or isolate deletion, even if the command completed successfully.
- A background command with an unresolved outcome blocks automatic replay when it starts during a callback or its execution overlaps one in the same attempt. This includes errors the callback handles before returning. An additional command executed by a linked background error handler also blocks replay because the handler could run again. A queue timeout allows replay if the API confirms the same command timed out before it was dispatched. Work outside those callbacks can still be linked by an exception that reaches the attempt.
- Cancellation before allocation launches nothing. Cancellation during allocation attempts to release known resources. Cancellation before a command returns an unsuccessful result without submitting it. After submission, cancellation is requested through the API and the plugin waits for an actual terminal result: HTTP 202 alone is not completion. A successful completion can win a cancellation race. Unconfirmed cancellation raises `CancellationTimeoutError`.
- Cancellation monitoring ends when a terminal result arrives, before log artifacts are downloaded. A stale cancellation response cannot fail the isolate after that command has finished; errors canceling a still-active command remain fatal.
- `killed_by_token` records a token that stops submission or triggers a cancellation request followed by a `cancelled` outcome. An earlier cancellation established by the API's timestamps takes precedence. The API uses the same `user` reason for cancellation requests from different clients, so overlapping requests can share the same terminal receipt. Server-confirmed timeouts keep their own cause, including when the token expires during cancellation or log retrieval.
- Once the API confirms a terminal result for the expected command, decoding or log-download errors fail that call without disabling the isolate or canceling the completed command. In particular, corrupt checksums still raise `ProtocolError`; subsequent commands can proceed. Uncertain execution and mismatched command identities remain fatal.
- The server enforces the command timeout. A local watchdog also bounds a missing terminal outcome using the API queue deadline plus the command timeout, followed by the cancellation budget. A stopped client cannot forcibly terminate a disconnected executor; server-side lease and timeout enforcement remain necessary.

### Retries and idempotency

- Retryable connection failures and HTTP 408/425/429/5xx use bounded retries. Isolate creation, command submission, and snapshots retain the same idempotency key across transport retries. The client sends `retry_allowed=false` to the server when allocating an isolate. An uncertain API error exposes `idempotency_key` where available, and the operation may already have happened.
- Every API hostname uses all addresses returned by DNS. An address that fails during connection or TLS establishment is skipped for the current request, and safe idempotent requests continue with the next address; API retries can rotate after an uncertain response. The address that completed the last successful (2xx) HTTP response is cached in `~/.cache/mutacomp/addresses.json` and tried first on later calls. This keeps clients behind partial geoblocks working without waiting for an unavailable address every time.
- An uncertain command submission or a malformed acceptance response disables further execution, snapshots, and metadata requests on that isolate. A known command ID is canceled on a best-effort basis; create a new isolate rather than continuing an uncertain sequence.
- Artifact uploads are not retried after an uncertain response because the current API does not support upload idempotency. Unknown remote IDs cannot be cleaned up by the client; server retention/expiry applies. Known failed allocations are cleaned up on a best-effort basis, preserving the original error.

### Isolate lifecycle and data transfer

- `kill()` is locally idempotent, stops the renewal worker, attempts remote destruction, and closes the HTTP client. After confirmed isolate loss, a `404` or temporary API unavailability during `DELETE` completes local cleanup and preserves the original outcome. Other destruction errors are reported, and server lease expiry provides eventual cleanup. Destructors suppress cleanup errors.
- Commands on a single isolate are serialized. A manager can allocate several independent isolates concurrently. Closing waits for in-flight operations before closing the HTTP client.
- Initial state rejects missing/unreadable directories, dangling or escaping symlinks, and special files such as FIFOs. Links inside the source tree are rewritten to relative targets. Excluded files/directories are not uploaded; exclusions do not read `.gitignore` automatically. Size limits include tar headers and padding.
- Artifact downloads must match `X-Content-SHA256`. Oversized, malformed, mismatched, or contradictory API replies raise `ProtocolError`. Redirects are not followed, and HTTP proxy environment variables are not inherited by the transport.
- The bundled ARM64 runtime and its images must contain the executables used by your commands. `packages` requires working Python/pip and the corresponding remote network access. The runtime's Python follows PEP 668 (`EXTERNALLY-MANAGED`); the plugin therefore installs with `--break-system-packages`, which is a no-op on images without the marker (pip 23.1+). Runtime image availability, resources, and shared isolation policies are decided by the server.

## Troubleshooting

- `MissingTokenError`: no credential was found. Run `mutacomp init` or set `MUTACOMP_TOKEN`.
- `401` / `403`: the token is invalid, expired, revoked, or lacks permissions. Run `mutacomp init` to replace it.
- `mutacomp status` exits with 1: the server is unreachable or not ready, or the token is rejected.
- A command times out or cancellation is slow: check `command_timeout`; the server enforces the final deadline, and the client waits for a terminal result.
- A `pip` call you run yourself inside a command fails with `externally-managed-environment`: the runtime's Python is externally managed (PEP 668). `install()`/`packages` already pass `--break-system-packages` for you; for your own pip invocations set `MUTACOMP_ENV='{"PIP_BREAK_SYSTEM_PACKAGES":"1"}'` or call `python3 -m pip install --break-system-packages`.
- An uncertain command outcome: create a new isolate instead of continuing the sequence.

## Development

```sh
uv venv --python 3.12 venv
uv pip install --python venv/bin/python -r requirements_dev.txt -e .
venv/bin/python -m pytest tests
venv/bin/ruff check mutacomp tests
venv/bin/mypy --strict mutacomp
```

Tests are written before implementation. Unit tests cover credential priority, every dialog outcome, configuration, protocol boundaries, cancellation, lease maintenance, state transfer, metadata, and cleanup. E2E tests use an independent local HTTP server, real subprocess commands, and a test-only keyring. Unix terminal tests verify hidden input and cancellation with a real pseudo-terminal. They are skipped where PTYs are unavailable. Tests never contact a production API or access the operating-system vault.

The CI matrix runs tests across Linux, macOS, and Windows with Python 3.8–3.15, including free-threaded Python, and requires 100% statement and branch coverage. Its subprocess coverage startup is defined in [.github/workflows/tests_and_coverage.yml](.github/workflows/tests_and_coverage.yml).
