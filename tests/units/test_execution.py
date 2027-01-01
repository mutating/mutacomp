"""Remote lifecycle, cancellation and metadata contracts precede implementation."""

import hashlib
import json
import ntpath
import os
import stat
import sys
import threading
import tracemalloc
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from datetime import datetime
from io import BytesIO
from tarfile import open as open_tar
from uuid import uuid4

import httpx
import pytest
from cantok import SimpleToken, TimeoutToken
from throng import throng
from throng.errors import (
    CannotInstallDependencyError,
    InterruptedInstallationError,
    NotSuccessfulRunError,
    PreparationCommandFailedError,
)

from mutacomp import MutacompManager, Settings
from mutacomp.errors import (
    CancellationTimeoutError,
    ChannelProtocolError,
    IsolateClosedError,
    IsolateUnavailableError,
    MetadataError,
    OperationCancelledError,
    OperationTimeoutError,
    ProtocolError,
    StateError,
)


@pytest.mark.parametrize(('mode', 'exact_cap'), [(0o644, False), (0o755, False), (0o755, True)])
def test_directory_state_preserves_files_empty_directories_and_exclusions(tmp_path, mode, exact_cap):
    """Prevent lost permissions, excluded-file leaks or rejection of a state exactly at its limit."""
    (tmp_path / 'empty').mkdir()
    (tmp_path / 'source.txt').write_text('payload')
    (tmp_path / 'source.txt').chmod(mode)
    (tmp_path / 'ignored').mkdir()
    (tmp_path / 'ignored' / 'secret').write_text('private')
    manager = MutacompManager(tmp_path, exclude=['ignored/'])
    if exact_cap:
        manager.settings.max_artifact_bytes = len(manager.read())
    with open_tar(fileobj=BytesIO(manager.read())) as archive:
        assert set(archive.getnames()) == {'empty', 'source.txt'}
        assert archive.extractfile('source.txt').read() == b'payload'
        assert archive.getmember('source.txt').mode == stat.S_IMODE((tmp_path / 'source.txt').stat().st_mode)


def test_directory_state_rejects_missing_root(tmp_path):
    """State errors are raised before any credential or network operation."""
    with pytest.raises(StateError):
        MutacompManager(tmp_path / 'missing').read()


@pytest.mark.parametrize('target', ['outside', 'outside_prefix', 'dangling', 'loop', 'cross_drive'])
@pytest.mark.parametrize('excluded', [False, True])
def test_directory_state_rejects_escaping_links(tmp_path, target, excluded, monkeypatch):
    """Protect StateError for unsafe links, including different Windows drives, while honoring exclusions."""
    link = tmp_path / 'outside'
    prefix_target = tmp_path.with_name(tmp_path.name + '-private')
    if target == 'outside_prefix':
        prefix_target.mkdir()
    try:
        link.symlink_to({'outside': tmp_path.parent, 'outside_prefix': prefix_target, 'dangling': tmp_path / 'missing', 'loop': link, 'cross_drive': tmp_path.parent}[target])
    except OSError:
        pytest.skip('Symlink privileges unavailable')
    manager = MutacompManager(tmp_path, exclude=['outside'] if excluded else None)
    def cross_drive(_paths):
        return ntpath.commonpath((r'C:\state', r'D:\outside'))
    with monkeypatch.context() as patch:
        if target == 'cross_drive':
            patch.setattr(os.path, 'commonpath', cross_drive)
        if excluded:
            with open_tar(fileobj=BytesIO(manager.read())) as archive:
                assert archive.getnames() == []
        else:
            with pytest.raises(StateError):
                manager.read()


@pytest.mark.parametrize(('resources', 'expected', 'timeout'), [
    ({}, (1000, 536870912, 1073741824), 3600),
    ({'cpu': 2.125, 'ram': 0.75, 'disk': 2.5, 'image': 'custom/image:tag'}, (2125, 805306368, 2684354560), 3600),
    ({}, (1000, 536870912, 1073741824), 86400),
])
def test_fixed_runtime_resources_and_command_settings(resources, expected, timeout, configured, api_stub):
    """Protect requested resources, the fixed runtime and acceptance of the full 24-hour timeout."""
    for name, value in resources.items():
        setattr(configured.settings, name, value)
    if timeout != 3600:
        configured.settings.command_timeout = timeout
    isolate = configured.get(b'state')
    try:
        output = isolate.run('echo hello')
        assert output.success
        assert output.returncode == 0
        assert output.stdout == 'ok\n'
        creates = [r for r in api_stub.requests if r.url.path == '/v1/isolates']
        body = json.loads(creates[0].content)
        assert (body['os'], body['architecture'], body['runtime']) == ('linux', 'arm64', 'powercell-ubuntu-arm64-v1')
        assert (body['cpu_millis'], body['memory_bytes'], body['disk_bytes']) == expected
        assert body['image'] == configured.settings.image
        assert body['retry_allowed'] is False
        assert 'state_artifact_id' not in body
        assert body['transfer'] == {
            'size': 5, 'sha256': hashlib.sha256(b'state').hexdigest(),
            'client_candidates': api_stub.channels[0].candidates,
            'transfer_timeout': 600, 'provisioning_timeout': 600,
        }
        assert api_stub.channels[0].archive == b'state'
        assert not any(r.url.path == '/v1/artifacts' or '/commands' in r.url.path for r in api_stub.requests)
        assert 'company_id' not in body
        assert creates[0].headers['Idempotency-Key']
        command, = api_stub.commands
        assert command == {'op': 'run', 'id': output.id, 'command': 'echo hello', 'shell': False, 'cwd': '.', 'env': {}, 'timeout_seconds': timeout}
        assert api_stub.operations[-1] == {'op': 'ack', 'id': output.id}
        assert [request.url.path for request in api_stub.requests].count('/v1/artifacts/limit') == 1
        assert api_stub.requests[0].url.path == '/v1/auth/check'
    finally:
        isolate.kill()


def test_runtime_has_no_settings_override():
    """The first plugin version does not silently accept unsupported runtimes."""
    for name in ['os', 'architecture', 'runtime']:
        with pytest.raises(KeyError):
            Settings(**{name: 'other'})


@pytest.mark.parametrize('status', ['completed', 'failed', 'cancelled', 'timed_out'])
def test_terminal_results_and_standard_throng_exception_mode(status, configured, api_stub):
    """Preserve server truth even for cancellation and process-launch failure."""
    code = 1 if status == 'completed' else None
    api_stub.on_send['run'] = lambda peer, message: peer.result(
        message, status=status, returncode=code, stdout=b'', stderr=b'failure', error='failed',
    )
    with configured.scope as isolate:
        output = isolate.run('false')
        assert not output.success
        assert output.returncode == code
        assert output.stderr == 'failure'
        assert output.stdout == ''
        assert output.error == 'failed'
        assert output.status == status
    with configured.scope as isolate, pytest.raises(NotSuccessfulRunError) as caught:
        isolate.run('false', exception=True)
    assert caught.value.result.status == status


@pytest.mark.parametrize('reason', [None, 'guest declined'])
def test_launch_refusal_has_no_process_streams(reason, configured, api_stub):
    """No process ran on a confirmed refusal. A later process can produce two genuine empty strings."""
    def respond(peer, row):
        if row['command'] == 'refused':
            peer.result(row, status='failed', returncode=None, error=reason, stdout=b'', stderr=b'')
        else:
            peer.result(row, stdout=b'', stderr=b'', returncode=1)

    api_stub.on_send['run'] = respond
    with configured.scope(state=b'x') as isolate:
        output = isolate.run('refused')
        with pytest.raises(NotSuccessfulRunError) as caught:
            isolate.run('refused', exception=True)
        for result in (output, caught.value.result):
            assert result.returncode is result.stdout is result.stderr is None
            assert result.stdout_bytes is result.stderr_bytes is None
            assert result.error == (reason or 'Command launch failed')
        completed = isolate.run('empty')
        assert completed.returncode == 1
        assert completed.stdout == completed.stderr == ''
    assert len(api_stub.channels) == 1


def test_cancel_before_create_does_not_contact_server(configured, api_stub):
    """An already canceled allocation does not upload anything or consume capacity."""
    with pytest.raises(OperationCancelledError):
        configured.get(b'state', token=TimeoutToken(0))
    assert not api_stub.requests


def test_cancel_before_run_does_not_submit_command(configured, api_stub):
    """A canceled call returns a normal unsuccessful throng result without a remote launch."""
    with configured.scope as isolate:
        output = isolate.run('never', token=TimeoutToken(0))
        assert not output.success
        assert output.killed_by_token
        assert output.returncode is None
        assert not api_stub.commands


def test_kill_is_idempotent_and_blocks_further_operations(configured, api_stub):
    """A dead isolate cannot launch commands, snapshot state, or fetch live metadata."""
    isolate = configured.get(b'state')
    identity = isolate.get_id()
    isolate.kill()
    isolate.kill()
    assert isolate.get_id() == identity
    assert sum(r.method == 'DELETE' for r in api_stub.requests) == 1
    for operation in [lambda: isolate.run('x'), isolate.read, isolate.get_benchmarks]:
        with pytest.raises(IsolateClosedError):
            operation()


@pytest.mark.parametrize('phase', ['prepare', 'packages'])
@pytest.mark.parametrize('entrypoint', ['direct', 'plugin'])
@pytest.mark.parametrize('cleanup_status', [202, 403, 503])
def test_setup_failure_uses_throng_cleanup(phase, entrypoint, configured, api_stub, cleanup_status):
    """Preserve the failing setup command and close its resources even if deletion is rejected."""
    error = PreparationCommandFailedError if phase == 'prepare' else InterruptedInstallationError
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(cleanup_status)
    manager = (
        MutacompManager(settings=configured.settings, **{phase: ['failing']}) if entrypoint == 'direct'
        else throng['mutacomp']('.', **{phase: ['failing']})['mutacomp']
    )
    api_stub.on_send['run'] = lambda peer, message: peer.result(message, returncode=1, stdout=b'out')
    with pytest.raises(error) as caught:
        manager.get(b'state')
    assert caught.value.__cause__.result.stdout == 'out'
    assert caught.value.__cause__.result.returncode == 1
    assert any(r.method == 'DELETE' for r in api_stub.requests)
    assert api_stub.channels[0].closed


@pytest.mark.parametrize('extra_package', [False, True])
def test_package_installation_quotes_arguments_and_propagates_failure(extra_package, configured, api_stub):
    """Prevent dropping later packages, shell injection or continuing installation after a pip failure."""
    packages = ['example>=1; echo bad'] + (['second-package'] if extra_package else [])
    # Golden literals: the PEP 668 flag must stay present and before the '--' separator.
    expected = ["python3 -m pip install --break-system-packages -- 'example>=1; echo bad'"] + (['python3 -m pip install --break-system-packages -- second-package'] if extra_package else [])
    with configured.scope as isolate:
        isolate.install(*packages)
        commands = [message['command'] for message in api_stub.commands]
        assert commands == expected
        api_stub.on_send['run'] = lambda peer, message: peer.result(message, returncode=1, stdout=b'out')
        with pytest.raises(CannotInstallDependencyError) as caught:
            isolate.install('example', 'never-installed')
        assert str(caught.value) == "The installation of package 'example' failed (command: 'python3 -m pip install --break-system-packages -- example')."
        commands = [message['command'] for message in api_stub.commands]
        assert commands == [*expected, 'python3 -m pip install --break-system-packages -- example']


@pytest.mark.parametrize(('package', 'quoted'), [
    ('pytest', 'pytest'),
    ('example>=1; echo bad', "'example>=1; echo bad'"),
])
def test_package_installation_failure_names_the_package_and_command(package, quoted, configured, api_stub):
    """Tell the user exactly which package and command failed to install."""
    command = f'python3 -m pip install --break-system-packages -- {quoted}'
    api_stub.on_send['run'] = lambda peer, message: peer.result(message, returncode=1, stdout=b'out')
    with configured.scope as isolate:
        with pytest.raises(CannotInstallDependencyError) as caught:
            isolate.install(package)
        assert str(caught.value) == f'The installation of package {package!r} failed (command: {command!r}).'
        # The command result carries the remote evidence (e.g. PEP 668 stderr) that throngtest renders.
        assert caught.value.result is not None
        assert caught.value.result.returncode == 1
        assert caught.value.result.stdout == 'out'
        assert caught.value.result.stderr == ''
        commands = [message['command'] for message in api_stub.commands]
        assert commands == [command]


@pytest.mark.parametrize('records', [[], ['single_core'], ['multi_core'], ['single_core', 'multi_core']])
@pytest.mark.parametrize('benchmark_case', [
    ((0, 123.5), 1, '0.0.2'),
    ((123.5, 0), 1, '1.10.0-rc.2+build.7'),
    ((123.5, 456), 2.5, '2.0.0+build.01'),
    ((5e-324, sys.float_info.max), 1, '0.0.0'),
])
def test_benchmarks_are_optional_independently_and_fresh(records, benchmark_case, configured, api_stub):
    """Prevent hardcoded versions, rescaled scores, lost precision and fabricated missing measurements."""
    score_pair, cpu, version = benchmark_case
    configured.settings.cpu = cpu
    scores = {'single_core': score_pair[0], 'multi_core': score_pair[1]}
    dates = {'single_core': '2026-10-19T12:30:00.123456Z', 'multi_core': '2026-10-19T12:31:00.654321Z'}
    rows = [{'computer_id': api_stub.computer_id, 'benchmark_name': name,
             'number': scores[name], 'created_at': dates[name], 'benchmarker_version': version} for name in records]
    queries = []
    def benchmark_results(request):
        queries.append(request.url.params.get('latest_only'))
        return httpx.Response(200, json=rows)
    api_stub.routes['GET', f'/v1/computers/{api_stub.computer_id}/benchmark-results'] = benchmark_results
    with configured.scope as isolate:
        metadata = isolate.meta
        assert metadata.id == isolate.get_id()
        assert metadata.resources.shared is True
        assert metadata.resources.shared_with is None
        assert metadata.resources.internet is True
        assert metadata.resources.benchmarks.equivalent is None
        for name in ['single_core', 'multi_core']:
            value = getattr(metadata.resources.benchmarks, name)
            assert (value is None) == (name not in records)
            if value is not None:
                assert value.number == scores[name]
                assert value.benchmarker_version == version
                assert value.benchmarker == 'benchset'
                assert value.equivalent is None
                assert value.when == datetime.fromisoformat(dates[name].replace('Z', '+00:00'))
        rows.clear()
        assert isolate.meta.resources.benchmarks.single_core is None
        assert queries
        assert set(queries) == {'true'}


@pytest.mark.parametrize('bad', ['negative', 'nan', 'true_score', 'false_score', 'version', 'naive_time', 'duplicate', 'mixed_versions'])
def test_malformed_benchmark_records_are_errors_not_missing_data(bad, configured, api_stub):
    """Prevent malformed measurements, including JSON booleans, from becoming numeric scores."""
    row = {'computer_id': api_stub.computer_id, 'benchmark_name': 'single_core', 'number': 1.0,
           'created_at': '2026-10-19T12:30:00Z', 'benchmarker_version': '0.0.2'}
    rows = [row]
    if bad == 'negative':
        row['number'] = -1
    elif bad == 'nan':
        row['number'] = 'NaN'
    elif bad in ('true_score', 'false_score'):
        row['number'] = bad == 'true_score'
    elif bad == 'version':
        row['benchmarker_version'] = 'not-a-version'
    elif bad == 'naive_time':
        row['created_at'] = '2026-10-19T12:30:00'
    elif bad == 'duplicate':
        rows.append(dict(row))
    else:
        rows.append({**row, 'benchmark_name': 'multi_core', 'benchmarker_version': '0.0.3'})
    api_stub.routes['GET', f'/v1/computers/{api_stub.computer_id}/benchmark-results'] = lambda _request: httpx.Response(200, json=rows)
    with configured.scope as isolate, pytest.raises(MetadataError):
        isolate.get_benchmarks()


@pytest.mark.parametrize('status', [401, 403, 404, 503])
def test_metadata_access_errors_do_not_stop_command_execution(status, configured, api_stub):
    """An inaccessible measurement endpoint is distinct from an empty benchmark suite."""
    api_stub.routes['GET', f'/v1/computers/{api_stub.computer_id}/benchmark-results'] = lambda _request: httpx.Response(status)
    with configured.scope as isolate:
        with pytest.raises(MetadataError):
            isolate.get_benchmarks()
        assert isolate.run('work').success


@pytest.mark.parametrize('field', ['single_core', 'multi_core'])
def test_unknown_future_benchmarks_do_not_break_metadata(field, configured, api_stub):
    """Prevent unknown benchmark names from being misclassified into either known score field."""
    api_stub.routes['GET', f'/v1/computers/{api_stub.computer_id}/benchmark-results'] = lambda _request: httpx.Response(200, json=[{
        'computer_id': api_stub.computer_id, 'benchmark_name': 'future_gpu', 'number': 9,
        'created_at': '2026-10-19T12:30:00Z', 'benchmarker_version': '1.0.0',
    }])
    with configured.scope as isolate:
        benchmarks = isolate.get_benchmarks()
        assert getattr(benchmarks, field) is None
        assert benchmarks.equivalent is None


@pytest.mark.parametrize('entrypoint', ['get', 'run', 'chain', 'scope'])
def test_per_request_timeout_overrides_leave_settings_unchanged(entrypoint, configured, api_stub):
    """Allocation and transfer have distinct budgets, including on nested requests."""
    settings = configured.settings
    settings.provisioning_timeout = 777
    settings.transfer_timeout = 444
    overrides = {'provisioning_timeout': 321, 'transfer_timeout': 123}
    if entrypoint == 'get':
        configured.get(b'small', **overrides).kill()
    elif entrypoint == 'run':
        assert configured.run('work', **overrides).success
    elif entrypoint == 'chain':
        assert configured.chain('work', **overrides)[0].success
    else:
        with configured.scope(**overrides):
            pass
    configured.get(b'default').kill()
    transfers = [json.loads(request.content)['transfer'] for request in api_stub.requests if request.url.path == '/v1/isolates']
    assert [(row['provisioning_timeout'], row['transfer_timeout']) for row in transfers] == [(321, 123), (777, 444)]


@pytest.mark.parametrize('options', [
    {field: value} for field in ('provisioning_timeout', 'transfer_timeout') for value in (False, 0, 86401, 1.5)
])
@pytest.mark.parametrize('method', ['get', 'run', 'chain', 'scope'])
def test_invalid_timeout_override_fails_before_allocation(method, options, configured, api_stub, monkeypatch):
    """Reject invalid overrides before even prompting for a token or packing an implicit snapshot."""
    monkeypatch.setattr(configured, '_credential', lambda: pytest.fail('accessed credentials'))
    monkeypatch.setattr(configured, 'read', lambda: pytest.fail('packed state'))

    def allocate():
        if method == 'scope':
            with configured.scope(**options):
                pytest.fail('entered scope')
        else:
            getattr(configured, method)(b'state' if method == 'get' else 'work', **options)

    with pytest.raises(ValueError, match='Allocation timeouts'):
        allocate()
    assert not api_stub.requests


@pytest.mark.parametrize('limit', [True, -1, 0, 1.0, {'bytes': 1024}, '1024', None])
def test_limit_is_positive_integer_in_bytes(limit, configured, api_stub):
    """A changed wire shape must never accidentally allow unbounded uploads."""
    api_stub.limit = limit
    with pytest.raises(ProtocolError):
        configured.get(b'x')
    assert not any(request.url.path == '/v1/isolates' for request in api_stub.requests)


@pytest.mark.parametrize('local_limit', [None, 12, 13])
def test_server_limit_applies_to_incoming_snapshots(local_limit, configured, api_stub):
    """A snapshot one byte over the assigned limit must never receive an ACK."""
    configured.settings.max_artifact_bytes = local_limit
    api_stub.limit = 8
    api_stub.content = b'x' * 9
    with configured.scope(state=b'x') as isolate, pytest.raises(ChannelProtocolError):
        isolate.read()
    assert 'ack' not in [message['op'] for message in api_stub.operations]


def test_upload_frames_do_not_copy_intermediate_state_slices(configured, api_stub):
    """Budget one chunk for framing and check the offsets through a short tail.

    Trace only between the state header and the first binary send. This
    excludes both the original archive and the receiver's own copy.
    """
    state = b'a' * 524288 + b'b' * 524288 + b'!'
    peaks = []

    def watch(peer, header):
        peer.state_header = header
        send = peer.send

        def first_frame(frame, timeout):
            peaks.append(tracemalloc.get_traced_memory()[1])
            tracemalloc.stop()
            peer.send = send
            send(frame, timeout)

        peer.send = first_frame
        tracemalloc.start()

    if tracemalloc.is_tracing():
        pytest.skip('The test needs its own allocation trace.')
    api_stub.on_send['state'] = watch
    try:
        with configured.scope(state=state, transfer_timeout=2):
            assert api_stub.channels[0].archive == state
    finally:
        tracemalloc.stop()
    # Leave half a chunk for the header, timeout and Python bookkeeping.
    assert len(peaks) == 1
    assert 524288 <= peaks[0] < 524288 * 1.5


@pytest.mark.parametrize('value', [b'', b'x', b'x' * 524288, b'x' * 524289], ids=['empty', 'one', 'chunk', 'boundary'])
def test_explicit_state_and_snapshot_include_limit(value, configured, api_stub):
    """The byte limit includes exactly the stated number of bytes, independent of disk size."""
    api_stub.limit = max(len(value), 1)
    api_stub.content = value
    configured.settings.disk = 1 / 1024 ** 3
    with configured.scope(state=value) as isolate:
        assert api_stub.channels[0].archive == value
        assert isolate.read() == value
        assert api_stub.operations[-1]['op'] == 'ack'


@pytest.mark.parametrize('field', ['id', 'op', 'size', 'negative', 'oversized', 'sha256', 'mismatch', 'prefix', 'empty', 'overflow', 'chunk_size'])
def test_snapshot_validation_precedes_ack(field, configured, api_stub):
    """A damaged or unbounded snapshot must never be acknowledged."""
    def malformed(peer, message):
        info = {'op': 'snapshot', 'id': message['id'], **peer.descriptor(b'x')}
        info.update({
            'id': {'id': str(uuid4())}, 'op': {'op': 'result'}, 'size': {'size': True},
            'negative': {'size': -1}, 'oversized': {'size': api_stub.limit + 1},
            'sha256': {'sha256': 'bad'}, 'mismatch': {'sha256': '0' * 64},
            'chunk_size': {'size': 524289},
        }.get(field, {}))
        peer.control(**info)
        peer.incoming.put({'prefix': b'Jx', 'empty': b'B', 'overflow': b'Bxx', 'chunk_size': b'B' + b'x' * 524289}.get(field, b'Bx'))
    api_stub.on_send['snapshot'] = malformed
    with configured.scope as isolate, pytest.raises(ChannelProtocolError):
        isolate.read()
    assert 'ack' not in [message['op'] for message in api_stub.operations]


@pytest.mark.parametrize('frame', [b'', b'B', b'J{', b'J\xff', b'J[]', b'J' + b'[' * 10000],
                         ids=['empty', 'binary', 'bad_json', 'bad_utf8', 'array', 'depth'])
def test_control_frame_is_bounded_json_object(frame, configured, api_stub):
    """Malformed JSON cannot serve as a command receipt."""
    api_stub.on_send['run'] = lambda peer, _: peer.incoming.put(frame)
    with configured.scope as isolate, pytest.raises(ChannelProtocolError):
        isolate.run('work')


@pytest.mark.parametrize(('field', 'replacement'), [
    ('op', 'snapshot'), ('id', '00000000-0000-4000-a000-000000000001'), ('status', 'unknown'), ('returncode', True),
    ('returncode', '0'), ('returncode', None), ('error', 123), ('stdout', []), ('stderr', {}),
    ('stdout', {'binary': 'false', 'size': 0, 'sha256': hashlib.sha256(b'').hexdigest()}),
])
def test_corrupt_command_never_passes_as_success(field, replacement, configured, api_stub):
    """Replace one field in a completed result and ensure the client withholds its ACK."""
    def malformed(peer, message):
        empty = {'binary': False, **peer.descriptor(b'')}
        info = {'op': 'result', 'id': message['id'], 'status': 'completed', 'returncode': 0,
                'error': None, 'stdout': empty, 'stderr': empty}
        info[field] = replacement
        peer.control(**info)

    api_stub.on_send['run'] = malformed
    with configured.scope as isolate, pytest.raises(ProtocolError):
        isolate.run('work')
    assert 'ack' not in [message['op'] for message in api_stub.operations]


def test_message_size_limit_is_checked_on_encoded_bytes(configured, api_stub):
    """Escaped environment and tabs exceed two MiB before splitting the command.

    The short argv sent to the guest fits. A much larger environment must
    still be rejected locally without sending a second command.
    """
    env = {f'KEY{i}': '\x01' * 8192 for i in range(42)}
    configured.settings.env = env
    configured.settings.shell = False
    command = 'printf' + '\t' * 60000 + 'ok'
    with configured.scope as isolate:
        assert isolate.run(command).success
        assert api_stub.commands[0]['command'] == command
        configured.settings.env = {str(index): '界' * 8192 for index in range(100)}
        with pytest.raises(ValueError, match='size limit'):
            isolate.run('never')
    assert [row['env'] for row in api_stub.commands] == [env]


@pytest.mark.parametrize('op', ['state', 'snapshot'])
@pytest.mark.parametrize('no_space', [False, True])
def test_space_failure_is_identified_without_leaking_arbitrary_peer_text(op, no_space, configured, api_stub):
    """Disk space is checked by the guest even when the transport cap allows this archive."""
    reason = (
        'NoSpace: State archive does not fit on the isolate disk. Increase the disk allocation or reduce the archive size.'
        if op == 'state' else 'Snapshot archive does not fit on the isolate disk. Increase the disk allocation or reduce the workspace size.'
    ) if no_space else 'caller-supplied-secret'
    def reject(peer, message):
        if op == 'state':
            peer.state_header = message
        peer.control(op='error', kind=op, error=reason)
    api_stub.on_send[op] = reject
    error = StateError if op == 'state' else IsolateUnavailableError
    with pytest.raises(error) as caught, configured.scope as isolate:
        isolate.read()
    if no_space:
        assert 'archive does not fit' in str(caught.value)
    assert 'caller-supplied-secret' not in str(caught.value)
    assert api_stub.channels[0].closed


def test_snapshot_timeout_uses_operation_deadline(configured, api_stub):
    """A silent peer must not extend a snapshot deadline to the polling interval."""
    configured.settings.operation_timeout = 0.02
    configured.settings.poll_interval = 20
    api_stub.on_send['snapshot'] = lambda _peer, _message: None
    with configured.scope as isolate, pytest.raises(OperationTimeoutError):
        isolate.read()


@pytest.mark.parametrize('next_op', ['run', 'snapshot'])
def test_commands_are_serialized_through_their_ack(next_op, configured, api_stub):
    """Two threads must never consume each other's control or payload frames."""
    begin = threading.Event()
    release = threading.Event()
    def run(peer, message):
        if message['command'] == 'first':
            begin.set()
            assert release.wait(3)
        peer.result(message, stdout=message['command'].encode())
    api_stub.on_send['run'] = run
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(isolate.run, 'first')
        assert begin.wait(2)
        second = pool.submit(isolate.run, 'second') if next_op == 'run' else pool.submit(isolate.read)
        try:
            with pytest.raises(FutureTimeout):
                second.result(timeout=0.05)
        finally:
            release.set()
        assert first.result(timeout=2).stdout == 'first'
        result = second.result(timeout=2)
        if next_op == 'run':
            assert result.stdout == 'second'
        else:
            assert result == api_stub.content
    assert [message['op'] for message in api_stub.operations] == ['state', 'run', 'ack', next_op, 'ack']


@pytest.mark.parametrize('status', ['completed', 'cancelled', 'timed_out'])
def test_cancel_race_keeps_peer_terminal_outcome(status, configured, api_stub):
    """Cancel just after submission and preserve the peer's final status and command ID."""
    token = SimpleToken()
    api_stub.on_send['run'] = lambda _peer, _message: token.cancel()
    api_stub.on_send['cancel'] = lambda peer, message: peer.result(message, status=status, returncode=0)
    with configured.scope as isolate:
        output = isolate.run('work', token=token)
    assert output.status == status
    assert output.success == (status == 'completed')
    assert output.killed_by_token == (status == 'cancelled')
    assert [message['op'] for message in api_stub.operations] == ['state', 'run', 'cancel', 'ack']
    assert {message['id'] for message in api_stub.operations[1:]} == {output.id}


def test_lost_cancellation_confirmation_is_bounded(configured, api_stub):
    """A peer that never confirms cancellation must trigger the cancellation deadline."""
    token = SimpleToken()
    configured.settings.cancellation_timeout = 0.05
    api_stub.on_send['run'] = lambda _peer, _message: token.cancel()
    api_stub.on_send['cancel'] = lambda _peer, _message: None
    with configured.scope as isolate, pytest.raises(CancellationTimeoutError):
        isolate.run('work', token=token)


@pytest.mark.parametrize('entry', ['run', 'chain', 'scope', 'pool', 'reuse'])
def test_implicit_upload_checks_policy_before_copying_sparse_file(entry, configured, api_stub, tmp_path, monkeypatch):
    """Reject a known oversized file before copying its contents into memory.

    Even a file exactly as large as the limit cannot fit its tar header.
    Trap addfile after tarfile has identified the entry, before data is copied.
    """
    source = tmp_path / 'disk.img'
    api_stub.limit = 32768
    configured.path = tmp_path

    def unexpected_copy(*_args, **_kwargs):
        pytest.fail('started copying an oversized file')

    monkeypatch.setattr('tarfile.TarFile.addfile', unexpected_copy)

    def execute():
        if entry == 'scope':
            with configured.scope:
                pytest.fail('allocated an oversized state')
        elif entry in ('pool', 'reuse'):
            with configured.pool(size=1, reuse=entry == 'reuse'):
                pytest.fail('created a pool for an oversized state')
        else:
            getattr(configured, entry)('work')

    for size in (api_stub.limit + 1, api_stub.limit):
        with source.open('wb') as output:
            output.truncate(size)
        start = len(api_stub.requests)
        with pytest.raises(StateError, match='limit'):
            execute()
        assert any(r.url.path.endswith('/artifacts/limit') for r in api_stub.requests[start:])
        assert not api_stub.channels


@pytest.mark.parametrize('reuse', [True, False])
def test_pool_limit_is_checked_for_implicit_packing_only(reuse, configured, api_stub, tmp_path):
    """Only pool construction that packs files needs a server policy.

    Check the initial request separately from worker allocation. Supply
    identical bytes explicitly and ensure there is no extra API interaction.
    """
    configured.path = tmp_path
    (tmp_path / 'source').write_bytes(b'bytes')
    packed = configured.read()
    with configured.pool(size=1, reuse=reuse, state=packed) as explicit:
        assert explicit.state is packed
    assert not api_stub.requests
    with configured.pool(size=1, reuse=reuse) as implicit:
        assert implicit.state == packed
        assert [r.url.path for r in api_stub.requests] == ['/v1/artifacts/limit']
        future = implicit.run('work')
        assert future.done.wait(3)
        assert future.wait()[0].success
    assert sum(r.url.path.endswith('/artifacts/limit') for r in api_stub.requests) == 2


@pytest.mark.parametrize(('size', 'retries'), [(0, 1), (1, 0)])
def test_invalid_pool_never_packs_or_requests_policy(size, retries, configured, api_stub):
    """Throng's own parameter validation must precede any archive work or login."""
    with pytest.raises(ValueError, match='at least 1'):
        configured.pool(size=size, reuse=True, infrastructure_retries=retries)
    assert not api_stub.requests
