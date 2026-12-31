"""Exercise the installed plugin over local HTTP and QUIC connections."""

import asyncio
import gc
import os
import shlex
import shutil
import subprocess
import sys
import sysconfig
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from pathlib import Path
from tarfile import open as open_tar
from types import SimpleNamespace

import pytest
from cantok import TimeoutToken
from throng import throng
from throng.errors import (
    CannotInstallDependencyError,
    InfrastructureError,
    InterruptedInstallationError,
    PreparationCommandFailedError,
)

from mutacomp import MutacompManager, Settings
from mutacomp.errors import MetadataError, ServerUnavailableError, StateError
from tests.e2e.conftest import _exchange


def python_command(source):
    """Quote a Python program with Linux text streams even on a Windows mock host."""
    source = (
        "import sys\n"
        "sys.stdout.reconfigure(newline='\\n')\n"
        "sys.stderr.reconfigure(newline='\\n')\n"
        + source
    )
    return shlex.quote(sys.executable) + ' -c ' + shlex.quote(source)


def test_load_quic_only_on_first_allocation(cli_environment, tmp_path, mock_api):
    """Keep local throng and CLI startup independent of the remote transport.

    Use a fresh interpreter because test collection imports the QUIC peer.
    Test cancellation and both size checks before a successful loopback
    command. A rejected allocation must not load the transport either.
    """
    source = tmp_path / 'source'
    source.mkdir()
    cli_environment['MUTACOMP_TOKEN'] = 'valid-token'
    mock_api.limit = 65536
    code = """
import sys
from throng import throng

assert throng['local']
manager = throng['mutacomp'](sys.argv[1])['mutacomp']
assert 'aioquic' not in sys.modules
from mutacomp.cli import main
try:
    main(['--help'])
except SystemExit as error:
    assert error.code == 0
assert 'aioquic' not in sys.modules
from cantok import TimeoutToken
from mutacomp.errors import OperationCancelledError, StateError

for state, cap, kwargs, expected in [
    (b'x', None, {'token': TimeoutToken(0)}, OperationCancelledError),
    (b'xx', 1, {}, StateError),
    (bytes(65537), None, {}, StateError),
]:
    manager.settings.max_artifact_bytes = cap
    try:
        manager.get(state, **kwargs)
    except expected:
        assert 'mutacomp.channel' not in sys.modules
        assert 'aioquic' not in sys.modules
    else:
        raise AssertionError('expected allocation rejection')
with manager.scope as isolate:
    assert isolate.run(sys.argv[2]).stdout == 'ready\\n'
    assert 'aioquic' in sys.modules
"""
    result = subprocess.run(
        [sys.executable, '-c', code, str(source), python_command("print('ready')")],
        env=cli_environment, capture_output=True, text=True, timeout=30, check=False,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.filterwarnings('error:Consider setting unique=True for slot:SyntaxWarning')
@pytest.mark.parametrize(('credential', 'newline'), [('valid-token', '\n'), ('valid-company', '\r\n')])
def test_installed_plugin_executes_chains_and_round_trips_state(mock_api, monkeypatch, tmp_path, credential, newline):
    """Protect single-plugin selection, state round trips and Linux output on Windows mock hosts."""
    monkeypatch.setenv('MUTACOMP_TOKEN', credential)
    monkeypatch.setenv('MUTACOMP_API_URL', mock_api.url)
    monkeypatch.setenv('MUTACOMP_POLL_INTERVAL', '0.01')
    startup = tmp_path / 'python-startup'
    startup.mkdir()
    (startup / 'sitecustomize.py').write_text(
        'import sys\n'
        f'sys.stdout.reconfigure(newline={newline!r})\n'
        f'sys.stderr.reconfigure(newline={newline!r})\n',
    )
    monkeypatch.setenv('PYTHONPATH', str(startup))
    source = tmp_path / 'source'
    source.mkdir()
    (source / 'input.txt').write_text('original')
    (source / 'secret').write_text('excluded')
    manager = throng['mutacomp'](source, exclude=['secret'])['mutacomp']
    assert isinstance(manager, MutacompManager)
    with manager.scope as isolate:
        output = isolate.run(python_command("import sys; from pathlib import Path; print(Path('input.txt').read_text()); print('diagnostic', file=sys.stderr)"))
        assert output.stdout == 'original\n'
        assert output.stderr == 'diagnostic\n'
        outputs = isolate.chain(
            python_command("from pathlib import Path; Path('output.txt').write_text('remote')"),
            python_command("from pathlib import Path; print(Path('output.txt').read_text())"),
        )
        assert all(output.success for output in outputs)
        assert outputs[-1].stdout == 'remote\n'
        state = isolate.read()
        identity = isolate.get_id()
    assert not (source / 'output.txt').exists()
    with open_tar(fileobj=BytesIO(state)) as archive:
        assert archive.extractfile('output.txt').read() == b'remote'
        assert 'secret' not in archive.getnames()
    second = manager.get(state)
    try:
        assert second.get_id() != identity
        assert second.run(python_command("from pathlib import Path; print(Path('output.txt').read_text())")).stdout == 'remote\n'
    finally:
        second.kill()
    assert all(value['status'] == 'destroyed' for value in mock_api.isolates.values())


def test_cancellation_over_http_and_large_output_artifact(mock_api, monkeypatch, tmp_path):
    """Cancellation reaches the agent over the relay and large output is returned in full."""
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    manager = MutacompManager(tmp_path, settings=Settings(api_url=mock_api.url, poll_interval=0.01))
    with manager.scope as isolate:
        output = isolate.run(python_command('import time; time.sleep(10)'), token=TimeoutToken(0.2))
        assert not output.success
        assert output.status == 'cancelled'
        assert output.killed_by_token
        output = isolate.run(python_command("print('x' * 1_048_576)"))
        assert output.stdout == 'x' * 1_048_576 + '\n'
        assert output.stdout_bytes == output.stdout.encode()


def test_uncertain_command_response_executes_exactly_once(mock_api, monkeypatch, tmp_path):
    """The retry returns the original command instead of repeating its filesystem side effect."""
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    mock_api.drop_command_response = True
    manager = MutacompManager(tmp_path, settings=Settings(api_url=mock_api.url, poll_interval=0.01, retry_backoff=0.0))
    with manager.scope as isolate:
        output = isolate.run(python_command("from pathlib import Path; p=Path('count'); p.write_text((p.read_text() if p.exists() else '')+'x')"))
        assert output.success
        output = isolate.run(python_command("from pathlib import Path; print(Path('count').read_text())"))
        assert output.stdout == 'x\n'
    assert len(mock_api.commands) == 2
    assert mock_api.acknowledgments == list(mock_api.commands)


def test_rejected_command_runs_once_in_a_replacement_isolate_over_http(mock_api, monkeypatch, tmp_path):
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    mock_api.lose_isolate_before_command = True
    source = tmp_path / 'source'
    source.mkdir()
    manager = MutacompManager(source, settings=Settings(api_url=mock_api.url, poll_interval=0.01))

    output = manager.run(python_command("print('started')"), infrastructure_retries=1)

    assert output.stdout == 'started\n'
    first, second = [identifier for identifier, message in mock_api.operations if message['op'] == 'run']
    assert first != second
    assert [command['isolate_id'] for command in mock_api.commands.values()] == [second]
    assert all(isolate['status'] == 'destroyed' for isolate in mock_api.isolates.values())


@pytest.mark.parametrize('timestamp', [
    '2026-10-19T12:30:00.123456Z', '2026-10-19T15:30:00.123456+03:00', '2026-10-19T08:30:00.123456-04:00',
])
def test_benchmark_metadata_follows_current_mock_api_measurements(timestamp, mock_api, monkeypatch, tmp_path):
    """Prevent reruns exposing the first date, stale versions, filled gaps and lost UTC precision."""
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    manager = MutacompManager(tmp_path, settings=Settings(api_url=mock_api.url))
    with manager.scope as isolate:
        assert isolate.meta.resources.benchmarks.single_core is None
        mock_api.benchmarks[:] = [{
            'computer_id': mock_api.computer_id, 'benchmark_name': 'multi_core', 'number': 9000,
            'created_at': timestamp, 'benchmarker_version': '1.0.0',
        }]
        mock_api.benchmark_history[:] = [
            {**mock_api.benchmarks[0], 'benchmark_name': name, 'benchmarker_version': '0.0.1', 'number': score}
            for name, score in [('single_core', 111), ('multi_core', 222)]
        ]
        partial = isolate.meta
        assert partial.resources.benchmarks.single_core is None
        assert partial.resources.benchmarks.equivalent is None
        assert partial.resources.benchmarks.multi_core.number == 9000
        assert partial.resources.benchmarks.multi_core.benchmarker_version == '1.0.0'
        assert partial.resources.benchmarks.multi_core.benchmarker == 'benchset'
        assert partial.resources.benchmarks.multi_core.equivalent is None
        assert partial.resources.benchmarks.multi_core.when.isoformat() == '2026-10-19T12:30:00.123456+00:00'
        mock_api.benchmark_history.append(dict(mock_api.benchmarks[0]))
        mock_api.benchmarks[0].update(number=9100, created_at='2026-10-20T12:30:00.654321Z')
        rerun = isolate.meta.resources.benchmarks.multi_core
        assert rerun.number == 9100
        assert rerun.benchmarker_version == '1.0.0'
        assert rerun.when.isoformat() == '2026-10-20T12:30:00.654321+00:00'
        assert partial.resources.benchmarks.multi_core.when.isoformat() == '2026-10-19T12:30:00.123456+00:00'
        mock_api.benchmarks[0]['benchmarker_version'] = '1.10.0-rc.2+build.7'
        mock_api.benchmarks.append({**mock_api.benchmarks[0], 'benchmark_name': 'single_core', 'number': 1000})
        complete = isolate.meta
        assert complete.resources.shared is True
        assert complete.resources.shared_with is None
        assert complete.resources.internet is True
        assert complete.resources.benchmarks.equivalent is None
        assert complete.resources.benchmarks.single_core.number == 1000
        assert complete.resources.benchmarks.multi_core.number == 9100
        for name in ('single_core', 'multi_core'):
            measurement = getattr(complete.resources.benchmarks, name)
            assert measurement.benchmarker_version == '1.10.0-rc.2+build.7'
            assert measurement.benchmarker == 'benchset'
            assert measurement.equivalent is None
            assert measurement.when.isoformat() == '2026-10-20T12:30:00.654321+00:00'


def test_parallel_isolates_have_independent_state(mock_api, monkeypatch, tmp_path):
    """A shared manager can allocate independent remote working directories concurrently."""
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    manager = MutacompManager(tmp_path, settings=Settings(api_url=mock_api.url, poll_interval=0.01))
    def work(number):
        return manager.run(python_command(f"from pathlib import Path; p=Path('own'); p.write_text('{number}'); print(p.read_text())")).stdout
    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(work, range(3))) == ['0\n', '1\n', '2\n']


@pytest.mark.parametrize(('token', 'expected', 'word'), [(None, 1, 'missing'), ('valid-token', 0, 'valid'), ('bad', 1, 'invalid')])
@pytest.mark.parametrize('entrypoint', ['module', 'console'])
def test_cli_status_subprocess(cli_environment, token, expected, word, entrypoint):
    """Prevent missing console scripts or invalid/disconnected labels from passing CLI checks."""
    if token is not None:
        cli_environment['MUTACOMP_TOKEN'] = token
    if entrypoint == 'module':
        command = [sys.executable, '-m', 'mutacomp']
    else:
        executable = shutil.which('mutacomp', path=sysconfig.get_path('scripts'))
        assert executable is not None
        command = [executable]
    process = subprocess.run([*command, 'status'], env=cli_environment, input='', capture_output=True, text=True, timeout=15, check=False)
    assert process.returncode == expected, process.stderr
    assert any(line.startswith('Token: ' + word) for line in process.stdout.splitlines())
    assert 'Server: connected, ready' in process.stdout.splitlines()
    if token:
        assert token not in process.stdout + process.stderr
    if expected == 0:
        assert (Path(cli_environment['HOME']) / '.cache' / 'mutacomp' / 'addresses.json').exists()


def test_cli_help_survives_a_descriptor_closed_after_startup(cli_environment):
    """Silencing must keep a reused /dev/null descriptor open for interpreter shutdown."""
    code = (
        "import os, sys\n"
        "os.close(1)\n"
        "from mutacomp.cli import main\n"
        "sys.exit(main(['--help']))\n"
    )
    process = subprocess.run(
        [sys.executable, '-c', code], env=cli_environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15, check=False,
    )
    assert process.returncode == 0, process.stderr
    assert 'Exception ignored' not in process.stderr
    assert 'BrokenPipeError' not in process.stderr
    assert 'OSError' not in process.stderr
    assert 'Traceback' not in process.stderr


def test_cli_help_survives_a_closed_output_pipe(cli_environment, tmp_path):
    """A broken stdout pipe must not print shutdown noise or exit with status 120."""
    signal = tmp_path / 'start'
    code = (
        "import sys, time\n"
        "from pathlib import Path\n"
        "while not Path(sys.argv[1]).exists(): time.sleep(0.01)\n"
        "from mutacomp.cli import main\n"
        "sys.exit(main(['--help']))\n"
    )
    process = subprocess.Popen(
        [sys.executable, '-c', code, str(signal)], env=cli_environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert process.stdout is not None
    process.stdout.close()
    signal.write_text('go', encoding='utf-8')
    assert process.stderr is not None
    stderr = process.stderr.read()
    assert process.wait(timeout=15) == 0, stderr
    assert 'Exception ignored' not in stderr
    assert 'BrokenPipeError' not in stderr
    assert 'Traceback' not in stderr


@pytest.mark.skipif(os.name == 'nt', reason='POSIX descriptor closing is required')
def test_cli_status_survives_a_closed_stdout(cli_environment):
    """A detached standard output must not turn diagnostics into a traceback."""
    cli_environment['MUTACOMP_TOKEN'] = 'valid-token'

    def close_stdout():
        os.close(1)

    process = subprocess.run(
        [sys.executable, '-m', 'mutacomp', 'status'], env=cli_environment,
        stdout=None, stderr=subprocess.PIPE, timeout=15, check=False, preexec_fn=close_stdout,
    )
    assert process.returncode == 1, process.stderr
    assert b'Traceback' not in process.stderr
    assert b'Exception ignored' not in process.stderr


def test_cli_init_rejects_piped_secret(cli_environment):
    """A noninteractive subprocess cannot echo a secret or pretend it was securely saved."""
    process = subprocess.run([sys.executable, '-m', 'mutacomp', 'init'], env=cli_environment, input='new-token\n', capture_output=True, text=True, timeout=15, check=False)
    assert process.returncode == 1
    assert 'new-token' not in process.stdout + process.stderr


@pytest.mark.parametrize('failure', ['denied', 'missing', 'unavailable', 'malformed'])
def test_benchmark_http_failures_do_not_disable_commands(failure, mock_api, monkeypatch, tmp_path):
    """An API error or broken measurement differs from an empty suite over real HTTP."""
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    mock_api.benchmark_status = {'denied': 403, 'missing': 404, 'unavailable': 503, 'malformed': 200}[failure]
    mock_api.benchmarks[:] = [{'computer_id': mock_api.computer_id, 'benchmark_name': 'single_core', 'number': -1,
                             'created_at': 'yesterday', 'benchmarker_version': '1.0.0'}]
    manager = MutacompManager(tmp_path, settings=Settings(api_url=mock_api.url, poll_interval=0.01, retry_backoff=0))
    with manager.scope as isolate:
        with pytest.raises(MetadataError):
            isolate.get_benchmarks()
        assert isolate.run(python_command("print('still works')")).stdout == 'still works\n'
        mock_api.benchmark_status = 200
        mock_api.benchmarks.clear()
        assert isolate.meta.resources.benchmarks.single_core is None


def test_failed_remote_prepare_releases_allocation(mock_api, monkeypatch, tmp_path):
    """A real remote process failure during preparation follows throng's cleanup contract."""
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    manager = MutacompManager(tmp_path, prepare=[python_command('raise SystemExit(7)')], settings=Settings(api_url=mock_api.url, poll_interval=0.01))
    with pytest.raises(PreparationCommandFailedError):
        manager.get(manager.read())
    assert all(row['status'] == 'destroyed' for row in mock_api.isolates.values())


@pytest.mark.parametrize('timestamp', ['0001-01-01T00:00:00+01:00', '9999-12-31T23:59:59-01:00'])
def test_benchmark_utc_overflow_is_a_metadata_error(timestamp, mock_api, monkeypatch, tmp_path):
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    mock_api.benchmarks[:] = [{'computer_id': mock_api.computer_id, 'benchmark_name': 'single_core', 'number': 1,
                             'created_at': timestamp, 'benchmarker_version': '1.0.0'}]
    manager = MutacompManager(tmp_path, settings=Settings(api_url=mock_api.url, poll_interval=0.01))
    with manager.scope as isolate:
        with pytest.raises(MetadataError):
            isolate.get_benchmarks()
        assert isolate.run(python_command('print(1)')).success


def test_command_directory_and_environment_cross_http(mock_api, monkeypatch, tmp_path):
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    source = tmp_path / 'source'
    (source / 'nested').mkdir(parents=True)
    settings = Settings(api_url=mock_api.url, poll_interval=0.01, cwd='nested', env={'MUTACOMP_COMMAND_PROBE': 'works'})
    manager = MutacompManager(source, settings=settings)
    with manager.scope as isolate:
        output = isolate.run(python_command("import os; from pathlib import Path; print(Path.cwd().name + '|' + os.environ['MUTACOMP_COMMAND_PROBE'])"))
        assert output.stdout == 'nested|works\n'


@pytest.mark.skipif(os.name == 'nt', reason='POSIX PATH resolution and executables are required')
def test_package_installation_crosses_http_with_the_pep668_flag(mock_api, monkeypatch, tmp_path):
    """Prove the PEP 668 flag reaches the remote executor as real argv and that failure evidence survives the wire."""
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    fake_bin = tmp_path / 'fake-bin'
    fake_bin.mkdir()
    (fake_bin / 'python3').write_text(
        '#!/bin/sh\n'
        "printf '%s\\n' \"$@\" >> \"$MUTACOMP_TEST_ARGV_LOG\"\n"
        "if [ \"$MUTACOMP_TEST_PIP_MODE\" = pep668 ]; then\n"
        "    echo 'error: externally-managed-environment' >&2\n"
        '    exit 1\n'
        'fi\n'
        'exit 0\n',
    )
    (fake_bin / 'python3').chmod(0o755)
    source = tmp_path / 'source'
    source.mkdir()
    expected_argv = ['-m', 'pip', 'install', '--break-system-packages', '--', 'six']

    def manager_for(mode, log, packages=None):
        return MutacompManager(source, packages=packages, settings=Settings(
            api_url=mock_api.url, poll_interval=0.01,
            env={'PATH': str(fake_bin) + os.pathsep + os.environ['PATH'], 'MUTACOMP_TEST_ARGV_LOG': str(log), 'MUTACOMP_TEST_PIP_MODE': mode},
        ))

    with manager_for('ok', tmp_path / 'successful.log').scope as isolate:
        isolate.install('six')
    assert (tmp_path / 'successful.log').read_text().splitlines() == expected_argv

    buffer = BytesIO()
    with open_tar(fileobj=buffer, mode='w'):
        pass
    with pytest.raises(InterruptedInstallationError) as caught:
        manager_for('pep668', tmp_path / 'blocked.log', packages=['six']).get(buffer.getvalue())
    failure = caught.value.__cause__
    assert type(failure) is CannotInstallDependencyError
    assert failure.result is not None
    assert failure.result.returncode == 1
    assert 'externally-managed-environment' in failure.result.stderr
    assert str(failure) == "The installation of package 'six' failed (command: 'python3 -m pip install --break-system-packages -- six')."
    assert (tmp_path / 'blocked.log').read_text().splitlines() == expected_argv


def test_shell_redirection_crosses_http(mock_api, monkeypatch, tmp_path):
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    manager = MutacompManager(tmp_path, settings=Settings(api_url=mock_api.url, poll_interval=0.01, shell=True))
    with manager.scope as isolate:
        output = isolate.run('"' + sys.executable + '" -c "print(123)" > saved.txt')
        assert output.success
        state = isolate.read()
    with open_tar(fileobj=BytesIO(state)) as archive:
        assert archive.extractfile('saved.txt').read().strip() == b'123'


def test_agent_command_timeout_crosses_http(mock_api, monkeypatch, tmp_path):
    """An agent timeout must reach throng over HTTP without a client cancellation."""
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    manager = MutacompManager(tmp_path, settings=Settings(api_url=mock_api.url, poll_interval=0.01, command_timeout=1))
    with manager.scope as isolate:
        output = isolate.run(python_command('import time; time.sleep(2)'))
        assert not output.success
        assert output.status == 'timed_out'
        assert output.killed_by_token is False
    assert not any(message['op'] == 'cancel' for _, message in mock_api.operations)


def test_provisioning_lease_is_renewed_over_http(mock_api, monkeypatch, tmp_path):
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    mock_api.provisioning_renewals_required = 2
    manager = MutacompManager(tmp_path, settings=Settings(api_url=mock_api.url, poll_interval=0.01, renew_interval=0.02, provisioning_timeout=10))
    with manager.scope as isolate:
        assert mock_api.renewals >= 2
        assert isolate.run(python_command('print(1)')).success


@pytest.mark.parametrize('phase', ['headers', 'body'])
def test_request_timeout_interrupts_a_stalled_http_response(phase, mock_api, monkeypatch):
    """Prevent missing socket timeouts from hanging allocation before any response bytes arrive."""
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    mock_api.stall_response = phase
    manager = MutacompManager(settings=Settings(api_url=mock_api.url, request_timeout=0.05, retry_attempts=1))
    with ThreadPoolExecutor(max_workers=1) as pool:
        allocation = pool.submit(manager.get, b'state')
        try:
            assert mock_api.response_started.wait(2)
            with pytest.raises(ServerUnavailableError):
                allocation.result(timeout=2)
        finally:
            mock_api.release_response.set()
    assert not mock_api.isolates


def test_fallback_transfers_multiframe_state_result_and_snapshot(mock_api, monkeypatch, tmp_path):
    """Cross relay boundaries with a binary file and verify the snapshot and stdout byte for byte."""
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-company')
    source = tmp_path / 'source'
    source.mkdir()
    data = bytes(range(256)) * 5000
    (source / 'data').write_bytes(data)
    manager = MutacompManager(source, settings=Settings(api_url=mock_api.url))
    mock_api.limit = len(manager.read())
    command = python_command(r"from pathlib import Path; sys.stdout.buffer.write(Path('data').read_bytes()); sys.stderr.buffer.write(b'\xff')")
    with manager.scope(transfer_timeout=120, provisioning_timeout=34) as isolate:
        output = isolate.run(command)
        assert output.success
        assert output.stdout_bytes == data
        assert output.stderr_bytes == b'\xff'
        assert output.stderr == '\ufffd'
        snapshot = isolate.read()
    with open_tar(fileobj=BytesIO(snapshot)) as archive:
        assert archive.extractfile('data').read() == data
    assert len(mock_api.frame_sizes) >= 3
    row, = mock_api.isolates.values()
    assert row['transfer']['transfer_timeout'] == 120
    assert row['transfer']['provisioning_timeout'] == 34
    assert [message['op'] for _, message in mock_api.operations] == ['hello', 'state', 'run', 'ack', 'snapshot', 'ack']
    assert mock_api.acknowledgments == [message['id'] for _, message in mock_api.operations if message['op'] in ('run', 'snapshot')]
    assert all(path != '/v1/artifacts' and '/commands' not in path for _, path, _, _ in mock_api.requests)


def test_artifact_limit_is_checked_before_allocation(mock_api, monkeypatch, tmp_path):
    """A per-tenant transport limit is refreshed even for manually supplied state."""
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    manager = MutacompManager(tmp_path, settings=Settings(api_url=mock_api.url))
    state = manager.read()
    mock_api.limit = len(state) - 1
    with pytest.raises(StateError):
        manager.get(state)
    assert not mock_api.isolates
    assert not mock_api.frame_sizes
    mock_api.limit = len(state)
    with manager.scope(state=state):
        assert len(mock_api.isolates) == 1
    requests = [headers for _, path, headers, _ in mock_api.requests if path == '/v1/artifacts/limit']
    assert len(requests) == 2
    assert all(headers['Authorization'] == 'Bearer valid-token' for headers in requests)


def test_direct_quic_state_command_cancellation_and_snapshot_bypass_api(quic_agent, tmp_path, monkeypatch):
    """The API can coordinate a complete session without seeing any command or state bytes."""
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    source = tmp_path / 'src'
    source.mkdir()
    payload = b'private-archive-data' * 5000
    (source / 'input').write_bytes(payload)
    settings = Settings(api_url=quic_agent.url, env={'VALUE': 'private-environment'}, poll_interval=0.01, command_timeout=15)
    manager = MutacompManager(source, settings=settings)
    with manager.scope(transfer_timeout=60, provisioning_timeout=30) as isolate:
        output = isolate.run(python_command(
            "import os; from pathlib import Path; print('private-command', os.environ['VALUE']); "
            "Path('saved').write_bytes(Path('input').read_bytes()[::-1])",
        ))
        assert output.stdout == 'private-command private-environment\n'
        assert quic_agent.ack_received.wait(10)
        quic_agent.ack_received.clear()
        cancelled = isolate.run(python_command('import time; time.sleep(10)'), token=TimeoutToken(0.5))
        assert cancelled.killed_by_token
        assert quic_agent.ack_received.wait(10)
        quic_agent.ack_received.clear()
        with open_tar(fileobj=BytesIO(isolate.read())) as archive:
            assert archive.extractfile('saved').read() == payload[::-1]
        assert quic_agent.ack_received.wait(10)
    row, = quic_agent.isolates.values()
    assert row['transport'] == 'p2p'
    assert row['status'] == 'destroyed'
    assert [message['op'] for _, message in quic_agent.operations] == [
        'hello', 'state', 'run', 'ack', 'run', 'cancel', 'ack', 'snapshot', 'ack',
    ]
    for _, path, _, body in quic_agent.requests:
        assert '/relay' not in path
        assert '/commands' not in path
        assert b'private-' not in body
        assert b'valid-token' not in body


@pytest.mark.parametrize('eof', [False, True])
def test_mock_quic_exchange_reaps_its_reader(eof, mock_api):
    """A lost reply must not leave a read behind or drop its exception.

    Complete a fake process immediately to abandon a pending read. In the
    second case let EOF win the race with a failed write and capture any
    unobserved task exception through the event loop's error handler.
    """
    async def exercise():
        errors = []
        asyncio.get_running_loop().set_exception_handler(lambda _loop, info: errors.append(info['message']))
        reader = asyncio.StreamReader()
        hello = b'J{"op":"hello","isolate_id":"a","ticket":"test"}'
        reader.feed_data(len(hello).to_bytes(4, 'big') + hello)
        mock_api.isolates['a'] = dict(id='a', ticket='test', pending=deque(), active='command')
        mock_api.agent.poll_process = lambda row: row.update(active=None)
        mock_api.lose_first_result = not eof

        async def drain():
            reader.feed_eof()
            await asyncio.sleep(0)
            raise ConnectionResetError

        writer = SimpleNamespace(write=lambda _: None, drain=drain, close=lambda: None)
        await _exchange(reader, writer, mock_api, errors)
        # Check before yielding. A stray cancel() could otherwise finish here.
        assert asyncio.all_tasks() == {asyncio.current_task()}
        gc.collect()
        assert not errors

    asyncio.run(exercise())


@pytest.mark.parametrize('retries', [0, 1])
def test_lost_quic_result_respects_throng_retry_policy(retries, quic_agent, tmp_path, monkeypatch):
    """Only a new allocation may repeat a command whose result could not be delivered."""
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    source = tmp_path / 'src'
    source.mkdir()
    marker = tmp_path / 'executions'
    quic_agent.lose_first_result = True
    manager = MutacompManager(source, settings=Settings(api_url=quic_agent.url, poll_interval=0.01))
    command = python_command(
        f"from pathlib import Path; marker = Path({str(marker)!r}); "
        "marker.write_text((marker.read_text() if marker.exists() else '') + 'x'); "
        "print(marker.read_text())",
    )
    if retries:
        assert manager.run(command, infrastructure_retries=retries).stdout == 'xx\n'
    else:
        with pytest.raises(InfrastructureError):
            manager.run(command, infrastructure_retries=retries)
    assert marker.read_text() == 'x' * (1 + retries)
    assert len(quic_agent.isolates) == 1 + retries
    assert [identifier for identifier, message in quic_agent.operations if message['op'] == 'run'] == list(quic_agent.isolates)
    assert all(row['transport'] == 'p2p' and row['status'] == 'destroyed' for row in quic_agent.isolates.values())
    assert not any('/relay' in path for _, path, _, _ in quic_agent.requests)


def test_short_request_timeout_allows_the_relay_to_wait(mock_api, monkeypatch, tmp_path):
    """A healthy long poll may exceed the network timeout. Delay one actual HTTP GET
    before sending its headers and check that throng runs the subprocess only once.
    """
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    settings = Settings(api_url=mock_api.url, request_timeout=0.5, retry_attempts=1)
    manager = MutacompManager(tmp_path, settings=settings)
    poll = mock_api.agent.poll_process

    def delayed(row):
        monkeypatch.setattr(mock_api.agent, 'poll_process', poll)
        time.sleep(0.75)
        poll(row)

    monkeypatch.setattr(mock_api.agent, 'poll_process', delayed)
    result = manager.run(python_command('print(42)'), infrastructure_retries=0)
    assert result.stdout.strip() == '42'
    assert len(mock_api.commands) == 1
