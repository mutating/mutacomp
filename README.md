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


Run [throng](https://github.com/mutating/throng) commands on your [Mutating Compute](https://mutating.tech/products/compute/) fleet. Personal and organization tokens share the same API; the server selects the available computers.


## Contents

- [Installation](#installation)
- [Quick start](#quick-start)
- [How data moves](#how-data-moves)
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

## How data moves

The API authenticates you, reserves an isolate, supplies connection details and renews the reservation. Update the API and agent together with the plugin. This version requires support for negotiated transfers on both sides.

For each isolate, mutacomp tries to connect to the agent over QUIC. The plugin checks the agent's temporary certificate against the one supplied by the API. The agent verifies a ticket bound to that isolate. The agent never needs your API token. On a direct connection, the peers can see one another's IP addresses.

The initial tar archive, commands, cancellation requests, results and snapshots travel over this connection. The agent reports command IDs, timing, status, exit code and byte counts to the API asynchronously. If the direct handshake cannot be completed, the plugin and agent use an HTTPS relay on the same API. In that case the server handles the data in bounded chunks. The selected transport stays fixed for the life of the isolate.

When `run`, `chain`, `scope` or `pool` builds an archive, it first checks the server limit to avoid copying oversized files. A pool checks once before packing its shared snapshot. Each allocation checks again. Explicit `manager.read()` and creating a pool with a supplied `state` stay local. Set `max_artifact_bytes` to bound local reads.

Mutacomp checks the authenticated server limit before reserving capacity, including when you supply `state=` explicitly. The current limit is **1,073,741,824 bytes** per archive, including tar headers and padding. If the policy changes after this check, the API returns the limit fixed at reservation in the connection offer. The client checks the archive again and applies that limit to snapshots and output. A smaller local cap also applies if configured. The agent checks the transfer independently. An archive within that size limit can still exceed the allocated disk when extracted. Increase `disk` or exclude more files if the agent reports insufficient space.

Waiting for an agent and restoring the workspace share a provisioning budget. Sending the archive has a separate transfer budget. Both default to ten minutes. Adjust either budget for an individual allocation via `manager.run`, `manager.chain`, `manager.scope` or `manager.get`. The overrides leave other calls on the same manager unchanged.

```python
result = manager.run('python3 task.py', transfer_timeout=1200)
with manager.scope(provisioning_timeout=180, transfer_timeout=900) as isolate:
    result = isolate.run('python3 task.py')
    snapshot = isolate.read()
```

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
| `transfer_timeout` | `MUTACOMP_TRANSFER_TIMEOUT` | `600` | Seconds for an archive transfer or receiving command output, integer 1–86400. |
| `provisioning_timeout` | `MUTACOMP_PROVISIONING_TIMEOUT` | `600` | Seconds for allocation, negotiation and restoration, integer 1–86400. |
| `command_timeout` | `MUTACOMP_COMMAND_TIMEOUT` | `3600` | Integer seconds, 1–86400 (24 hours); sent for every command. |
| `shell` | `MUTACOMP_SHELL` | `false` | Enable the remote Linux shell; otherwise commands use argument parsing. |
| `cwd` | `MUTACOMP_CWD` | `.` | Command directory relative to the uploaded tree; at most 1024 characters, no traversal. |
| `env` | `MUTACOMP_ENV` | `{}` | Command environment overrides; at most 100 string pairs, names ≤200 characters and values ≤8192. |
| `request_timeout` | `MUTACOMP_REQUEST_TIMEOUT` | `10` | HTTP connect/read/write/pool timeout and per-attempt response read budget, seconds. |
| `poll_interval` | `MUTACOMP_POLL_INTERVAL` | `0.2` | Seconds between provisioning polls and cancellation-token checks while waiting for results. |
| `operation_timeout` | `MUTACOMP_OPERATION_TIMEOUT` | `300` | Wait budget for snapshot creation, seconds. |
| `cancellation_timeout` | `MUTACOMP_CANCELLATION_TIMEOUT` | `40` | Wait budget for a terminal result after cancellation is requested, seconds. |
| `renew_interval` | `MUTACOMP_RENEW_INTERVAL` | `60` | Maximum interval between lease renewals, seconds; shortened according to the server's lease. |
| `retry_attempts` | `MUTACOMP_RETRY_ATTEMPTS` | `3` | Total attempts per retryable request, 1–10. |
| `retry_backoff` | `MUTACOMP_RETRY_BACKOFF` | `0.1` | Initial exponential retry delay, 0–10 seconds, capped by `request_timeout`. |
| `max_artifact_bytes` | `MUTACOMP_MAX_ARTIFACT_BYTES` | unset | Optional positive local cap per state archive, snapshot and output stream. Exceeding this cap raises `StateError` without replay. The API limit still applies. |
| `max_response_bytes` | `MUTACOMP_MAX_RESPONSE_BYTES` | `16777216` | Positive limit for a JSON/control response. |

### Validation and precedence

Command, transfer and provisioning timeouts require integer seconds. CPU, RAM, disk, polling and HTTP timeout settings accept fractions. Polling pauses respect provisioning, snapshot, and cancellation budgets even when `poll_interval` is longer. Reservation, offer, transport selection and readiness requests share the remaining provisioning budget, including retries and address changes. A system call already in progress or cleanup of an allocated isolate may delay the timeout exception. Configuration is validated on construction/assignment. Avoid mutating settings during active operations.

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

If the agent refuses to start a process, its return code and both output fields are `None`. An empty text stream from a process that ran is `''`.

The plugin verifies each stream’s length and SHA-256 before returning the result. A known command failure returns an unsuccessful result unless an exception policy such as `exception=True` is used. Infrastructure, authentication, and protocol failures raise exceptions.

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

- A background worker renews the isolate lease during provisioning, execution and idle periods. An established direct connection can keep working during a temporary API outage until the confirmed lease expires. The HTTP relay needs a reachable API. A terminal renewal failure closes the data channel even when a pool still holds the isolate. The next operation reports the failure.
- Cancellation before allocation launches nothing. During allocation the plugin attempts to release any known reservation. Cancellation before command submission returns an unsuccessful result. After submission the plugin sends a cancellation request on the isolate channel and waits for the terminal outcome. The command may already have completed. `killed_by_token` indicates token cancellation.
- The guest enforces `command_timeout`. A missing terminal result also triggers a cancellation request from the plugin after a grace period. An unconfirmed cancellation raises `CancellationTimeoutError`.
- `kill()` is locally idempotent. It stops lease renewal, requests destruction through the API and closes the channel even if the request fails. Use a context manager to release capacity promptly.

### Retries and idempotency

On both QUIC and HTTP the command, working directory, environment and other run fields must fit in 2,176 KiB of UTF-8 JSON after escaping. The client raises `ValueError` before sending a larger frame. The allowance includes 128 KiB for characters removed when splitting the command into arguments. The guest RPC still has a 2 MiB limit after parsing. Binary chunks remain limited to 512 KiB.

A lost isolate or an unknown command outcome raises a subclass of `throng.errors.InfrastructureError`. Throng can retry a command or an entire chain in a new isolate, including pooled work. The replacement starts from the initial state. Changes made in the previous isolate may be lost.

When you omit `state`, each call to `manager.run()` or `manager.chain()` reads your project once and reuses the same bytes for any retries. If cancellation or an allocation error stops a retry before the uncertain command is submitted again, the manager raises the original infrastructure error. Repeating just the earlier steps of a chain cannot resolve the missing result. A command submitted by a token callback has no replay position in the outer chain. If it loses its reply, the manager raises `InfrastructureError` without automatically repeating that chain. This includes a synchronous callback using another isolate before allocation. A nested manager may still complete its own retry.

**A command may already have produced external side effects before a connection failed.** Make repeated jobs idempotent. To avoid automatic replay for a standalone command or chain, pass `infrastructure_retries=0` to `manager.run()` or `manager.chain()`. A call on an existing isolate propagates the loss to its caller. If a chain is interrupted after some steps succeeded, `IsolateChainInterruptedError.results` contains the completed results for that attempt.

When a reply is lost, the error retains the acknowledged steps of that attempt, including package installation, preparation and nested calls on the same isolate. Setup and nested calls do not advance the replay position. In a manual scope only the first operation includes setup.

If access is denied partway through a chain or package installation, the error's `results` contains completed steps from that operation. A failed automatic setup or a subsequent access denial on a managed command retains the acknowledged package and preparation steps together. A denied DELETE after `manager.run()` or `manager.chain()` exposes the acknowledged results of the entire attempt, including preparation and unsuccessful exits. For a known exit, the command exception remains available through `__context__`. A lost command on another isolate takes priority over a cleanup error, including when a token or an exception constructor submitted that command. If a command error escapes a manual scope, its receipts take precedence over later diagnostic calls, including when the original exception is wrapped or grouped.

When you first enter a token interactively, an unavailable or malformed validation response stops setup after HTTP retries. Allocation retries do not repeat the prompt.

The throng pool manages retries separately and reports the last attempt's error. An outage while checking access, fetching the artifact limit or reserving an isolate raises an exception that is both a `ServerUnavailableError` and an `InfrastructureError`. When the API responded, `status_code` contains the HTTP status. An uncertain reservation also exposes `idempotency_key`. An unreadable or oversized reservation receipt raises `UnconfirmedResponseError`, a subclass of both `ProtocolError` and `InfrastructureError`. Once HTTP retries are exhausted, standalone `manager.run()` and `manager.chain()` stop on an uncertain reservation. A pool with retries left may request a fresh allocation with its own key.

Retryable HTTP failures use bounded retries. Allocation retains one idempotency key across HTTP attempts, and the relay uses sequence numbers so a repeated frame can be recognized. If a pending deletion still occupies the last owner slot, the client honors the server's numeric `Retry-After` on reservation requests within the remaining provisioning budget. The API client tries alternate DNS addresses after connection failures. It remembers successful addresses in `~/.cache/mutacomp/addresses.json`.

### Isolate lifecycle and data transfer

- Commands and snapshots on one isolate are serialized. An installation holds the stream from its first package submission through the last acknowledgement. A cancellation callback can wait for a snapshot or a command on another thread before submission. A command that waited for the stream checks its token again before sending. Requests already queued before a token check wait for the current reply. During a pending command, a new exchange requested while evaluating the token raises `IsolateUnavailableError`. Benchmark metadata remains available independently. A manager can allocate several independent isolates concurrently.
- When another operation is already queued, a cancellation check can run on a worker while the command finishes. The plugin releases the stream before joining that worker. If a cancellation check is still pending between packages after `request_timeout`, installation stops with `InterruptedInstallationError` before starting the next package.
- After a POSIX fork, create a new isolate in the child. The child releases inherited QUIC sockets locally. Calling `kill()` in the child closes its copy of the API connections and leaves the parent's reservation intact.
- An explicit guest rejection of the tar format, such as a truncated header or an unsupported entry type, raises `StateError` without uploading the same bytes again.
- Missing or unreadable directories, dangling or escaping symlinks and special files such as FIFOs raise `StateError`. The plugin rewrites internal links to relative targets. Pass exclusion patterns explicitly. The plugin does not read `.gitignore` automatically.
- The client validates frame lengths, operation IDs and checksums. HTTP redirects are disabled and the transport ignores HTTP proxy environment variables.
- The bundled ARM64 runtime and its images must contain the executables used by your commands. `packages` requires Python, pip and network access to the package source.

## Troubleshooting

- `MissingTokenError`: no credential was found. Run `mutacomp init` or set `MUTACOMP_TOKEN`.
- `401` / `403`: the token is invalid, expired, revoked, or lacks permissions. Run `mutacomp init` to replace it.
- `mutacomp status` exits with 1: the server is unreachable or not ready, or the token is rejected.
- For slow cancellations, check `command_timeout` and `cancellation_timeout`. The agent confirms the final result.
- A `pip` call you run yourself inside a command fails with `externally-managed-environment`: the runtime's Python is externally managed (PEP 668). `install()`/`packages` already pass `--break-system-packages` for you; for your own pip invocations set `MUTACOMP_ENV='{"PIP_BREAK_SYSTEM_PACKAGES":"1"}'` or call `python3 -m pip install --break-system-packages`.
- If an operation ended with an uncertain outcome, check for external effects before manually resubmitting the work.

## Development

```sh
uv venv --python 3.12 venv
uv pip install --python venv/bin/python -r requirements_dev.txt -e .
venv/bin/python -m pytest tests
venv/bin/ruff check mutacomp tests
venv/bin/mypy --strict mutacomp
```

Tests are written before implementation. Unit tests cover credential priority, every dialog outcome, configuration, protocol boundaries, cancellation, lease maintenance, state transfer, metadata, and cleanup. E2E tests exercise direct QUIC transfers and the HTTP relay against a local API and a simulated agent that runs real subprocess commands. CLI tests use a test-only keyring. Unix terminal tests verify hidden input and cancellation with a real pseudo-terminal. They are skipped where PTYs are unavailable. Tests never contact a production API or access the operating-system vault.

The CI matrix runs tests across Linux, macOS, and Windows with Python 3.8–3.15, including free-threaded Python, and requires 100% statement and branch coverage. Its subprocess coverage startup is defined in [.github/workflows/tests_and_coverage.yml](.github/workflows/tests_and_coverage.yml).
