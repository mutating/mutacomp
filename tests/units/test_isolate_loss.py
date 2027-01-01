"""Lease and channel loss, cancellation, and the boundaries of throng retries."""

import asyncio
import gc
import json
import os
import pickle
import sys
import threading
import weakref
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import ExitStack, closing, suppress
from io import BytesIO
from traceback import clear_frames
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import httpx
import pytest
from cantok import ConditionToken, SimpleToken
from exceptiongroup import ExceptionGroup
from throng.errors import (
    CannotCancelNonExistingIsolateError,
    CannotInstallDependencyError,
    InfrastructureError,
    InterruptedChainError,
    InterruptedInstallationError,
    NotSuccessfulRunError,
    PreparationCommandFailedError,
)

from mutacomp import MutacompManager, Settings, isolate as isolate_module
from mutacomp.callbacks import TokenPoll, callback_call
from mutacomp.errors import (
    APIError,
    ChannelProtocolError,
    InvalidTokenError,
    IsolateChainInterruptedError,
    IsolateClosedError,
    IsolateLeaseExpiredError,
    IsolateLostError,
    IsolateUnavailableError,
    MutacompError,
    OperationCancelledError,
    OperationTimeoutError,
    PermissionDeniedError,
    StateError,
)
from mutacomp.isolate import MutacompIsolate, _CommandPoll
from mutacomp.lease import NO_SPACE
from mutacomp.transfer import Transfer


@pytest.mark.skipif(not hasattr(os, 'fork'), reason='fork is required')
@pytest.mark.filterwarnings('ignore:This process.*:DeprecationWarning')
def test_forked_child_does_not_touch_the_parent_isolate(configured, api_stub):
    """First use in the child must close its inherited HTTP pools without a remote DELETE.

    Report the state before scope exit, since teardown calls kill again.
    """
    path = f'/v1/isolates/{api_stub.isolate_id}'
    scope = configured.scope(state=b'state')
    with scope as isolate:
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(read_fd)
            try:
                before = len(api_stub.requests)
                outcome = 'ran'
                try:
                    isolate.run('child work')
                except IsolateClosedError:
                    outcome = 'closed' if isolate._api._client.is_closed else 'open'
                except BaseException:  # noqa: BLE001 - reported to the parent as an outcome.
                    outcome = 'error'
                scope.__exit__(None, None, None)
                try:
                    isolate.kill()
                except BaseException:  # noqa: BLE001 - reported to the parent as an outcome.
                    outcome += '-kill-error'
                requests = [
                    [request.method, request.url.path] for request in api_stub.requests[before:]
                ]
                payload = json.dumps({'outcome': outcome, 'requests': requests}).encode('utf-8')
            except BaseException:  # noqa: BLE001 - child reports failure through the pipe.
                payload = b'{\"outcome\": \"error\", \"requests\": []}'
            try:
                os.write(write_fd, payload)
            finally:
                os.close(write_fd)
                os._exit(0)
        os.close(write_fd)
        response = bytearray()
        while True:
            chunk = os.read(read_fd, 4096)
            if not chunk:
                break
            response.extend(chunk)
        os.close(read_fd)
        _, status = os.waitpid(pid, 0)
        assert os.WIFEXITED(status)
        assert os.WEXITSTATUS(status) == 0
        assert json.loads(response.decode('utf-8')) == {'outcome': 'closed', 'requests': []}
        assert not any(request.method == 'DELETE' and request.url.path == path for request in api_stub.requests)


def test_scope_cannot_close_before_entering(configured):
    with pytest.raises(CannotCancelNonExistingIsolateError):
        configured.scope.__exit__(None, None, None)


@pytest.mark.parametrize('status', [202, 403, 503])
def test_scope_closes_the_isolate_if_diagnostic_lookup_is_interrupted(status, configured, api_stub, monkeypatch):
    """Interrupt receipt lookup while a user error leaves the scope.

    Keep the exception and allocation alive so finalizers cannot mask a
    leaked lease. Neither a refused nor an unavailable DELETE may hide Ctrl+C.
    """
    interrupt = KeyboardInterrupt('interrupted while reading diagnostics')

    def lookup(_error):
        raise interrupt

    configured.settings.retry_attempts = 1
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(status)
    scope = configured.scope(state=b'x')

    def execute():
        with scope as isolate:
            monkeypatch.setattr(isolate, '_failure_report', lookup)
            raise ValueError('body failed')

    with pytest.raises(KeyboardInterrupt) as caught:
        execute()
    isolate = scope.isolate
    try:
        assert caught.value is interrupt
        assert not isolate._transfer.lease._worker.is_alive()
        assert api_stub.channels[0].closed
        assert all(client.is_closed for client in api_stub.clients)
        assert sum(request.method == 'DELETE' for request in api_stub.requests) == 1
    finally:
        with suppress(APIError):
            isolate.kill()


@pytest.mark.parametrize('invalid', ['command', 'env_key', 'env_value'])
@pytest.mark.parametrize('cancelled', [True, False])
def test_non_utf8_command_is_rejected_before_submission(invalid, cancelled, configured, api_stub):
    """Reject undecodable paths before a token callback can run or skip the command.

    Include an in-place edit of the environment after initial settings validation.
    """
    checked = []
    token = ConditionToken(lambda: checked.append(True) or cancelled, caching=False)
    with configured.scope as isolate:
        env = configured.settings.env
        if invalid != 'command':
            key, value = ('\ud800', 'x') if invalid == 'env_key' else ('key', '\ud800')
            env[key] = value
        with pytest.raises(UnicodeEncodeError):
            isolate.run('\ud800' if invalid == 'command' else 'work', token=token)
        assert not checked
        env.clear()
        assert isolate.run('valid').success
    assert [message['command'] for message in api_stub.commands] == ['valid']


@pytest.mark.parametrize('invalid', [
    {'BAD=KEY': 'x'}, {'A': 'x' * 8193}, {'': 'value'}, {'k' * 201: 'value'}, {'A': 'bad\0value'},
    {str(i): 'value' for i in range(101)}, {'A': 1},
])
def test_mutable_environment_is_checked_again_before_dispatch(invalid, configured, api_stub):
    """In-place changes bypass Settings. Invalid fields must not kill an isolate or trigger an allocation retry."""
    env = configured.settings.env
    env.update(invalid)
    with pytest.raises(ValueError, match='environment'):
        configured.run('never', state=b'x', infrastructure_retries=1)
    assert len(api_stub.channels) == 1
    assert not api_stub.commands
    env.clear()

    def change():
        env.update(invalid)
        return False

    with configured.scope(state=b'x') as isolate:
        with pytest.raises(ValueError, match='environment'):
            isolate.run('never', token=ConditionToken(change, caching=False, suppress_exceptions=False))
        env.clear()
        assert isolate.run('valid').success
    assert [row['command'] for row in api_stub.commands] == ['valid']


@pytest.mark.parametrize('phase', ['upload', 'start', 'output', 'ack', 'snapshot'])
def test_lost_peer_raises_infrastructure_error_and_releases_reservation(phase, configured, api_stub):
    """An uncertain operation must reach throng without replay on a different transport."""
    def disconnect(*_args):
        raise IsolateLostError('peer lost')
    def lose_stream(peer, message):
        peer.control(op='result', status='completed', id=message['id'], returncode=0, error=None,
                     stdout={**peer.descriptor(b'ok'), 'binary': False}, stderr={**peer.descriptor(b''), 'binary': False})
        api_stub.on_receive = lambda channel, _timeout: channel.incoming.get_nowait() if not channel.incoming.empty() else disconnect()
    operation = {'upload': 'state', 'start': 'run', 'output': 'run', 'ack': 'ack', 'snapshot': 'snapshot'}[phase]
    api_stub.on_send[operation] = lose_stream if phase == 'output' else disconnect
    with pytest.raises(InfrastructureError), configured.scope as isolate:
        isolate.read() if phase == 'snapshot' else isolate.run('work')
    assert len(api_stub.channels) == 1
    assert api_stub.channels[0].closed
    assert all(client.is_closed for client in api_stub.clients)
    assert sum(request.method == 'DELETE' for request in api_stub.requests) == 1
    assert not any('/relay' in request.url.path for request in api_stub.requests)


@pytest.mark.parametrize('entrypoint', ['run', 'chain', 'pool_reuse', 'pool_new'])
def test_infrastructure_loss_honors_throng_retry_count(entrypoint, configured, api_stub):
    """A retry gets a fresh isolated channel and the initial state; a chain restarts at its first command."""
    def fail_once(peer, message):
        if len(api_stub.channels) == 1 and message['command'] == 'second':
            raise IsolateLostError('outcome unknown')
        peer.result(message)
    api_stub.on_send['run'] = fail_once
    if entrypoint == 'run':
        assert configured.run('second', infrastructure_retries=1, state=b'initial').success
    elif entrypoint == 'chain':
        assert len(configured.chain('first', 'second', state=b'initial', infrastructure_retries=1)) == 2
    else:
        with configured.pool(size=1, reuse=entrypoint == 'pool_reuse', state=b'initial', infrastructure_retries=1) as pool:
            assert len(pool.run(['first', 'second']).wait()) == 2
    assert [message['command'] for message in api_stub.commands] == (['second'] if entrypoint == 'run' else ['first', 'second']) * 2
    assert len(api_stub.channels) == 2
    assert all(channel.closed for channel in api_stub.channels)
    assert all(channel.archive == b'initial' for channel in api_stub.channels)
    assert len({message['id'] for message in api_stub.commands}) == len(api_stub.commands)


@pytest.mark.parametrize('retries', [0, 1, 3])
def test_unknown_outcome_propagates_after_retry_budget(retries, configured, api_stub):
    """Repeated lost replies must exhaust only the allowed retries and close every channel."""
    def disconnect(_peer, _message):
        raise IsolateLostError('unknown outcome')
    api_stub.on_send['run'] = disconnect
    with pytest.raises(InfrastructureError):
        configured.run('work', infrastructure_retries=retries)
    assert len(api_stub.commands) == retries + 1
    assert all(channel.closed for channel in api_stub.channels)


def test_cancelled_retry_keeps_the_original_cause(configured, api_stub):
    """Cancelling after submission must not make the error its own cause.

    Drop the response and cancel just before the manager checks the token.
    The original connection failure must remain attached without a replay.
    """
    token = SimpleToken()
    cause = ConnectionError('disconnected')

    def disconnect(_peer, _message):
        token.cancel()
        raise IsolateLostError('outcome unknown') from cause

    api_stub.on_send['run'] = disconnect
    with pytest.raises(IsolateLostError) as caught:
        configured.run('work', state=b'x', token=token, infrastructure_retries=1)
    assert caught.value.__cause__ is cause
    assert len(api_stub.commands) == 1


def test_lost_chain_reports_prior_results(configured, api_stub):
    """After the second reply is lost, expose only the first confirmed step to throng."""
    def interrupted(peer, message):
        if message['command'] == 'second':
            peer.control(op='error', kind='infrastructure', error='private')
        else:
            peer.result(message, stdout=b'first done')
    api_stub.on_send['run'] = interrupted
    with configured.scope as isolate, pytest.raises(IsolateChainInterruptedError) as caught:
        isolate.chain('first', 'second', 'never')
    assert isinstance(caught.value, InfrastructureError)
    assert 'private' not in str(caught.value)
    assert [out.stdout for out in caught.value.results] == ['first done']
    assert len(api_stub.commands) == 2


@pytest.mark.parametrize('setup', ['prepare', 'packages'])
def test_setup_transport_loss_is_retryable(setup, configured, api_stub):
    """Setup failures due to connection loss must remain distinct from a nonzero exit status."""
    setattr(configured, setup, ['setup'])
    def fail_once(peer, message):
        if len(api_stub.channels) == 1:
            raise IsolateLostError('unknown outcome')
        peer.result(message)
    api_stub.on_send['run'] = fail_once
    assert configured.run('work', infrastructure_retries=1).success
    assert len(api_stub.channels) == 2
    assert api_stub.commands[0]['command'] == api_stub.commands[1]['command']
    assert api_stub.commands[2]['command'] == 'work'


@pytest.mark.parametrize('stage', ['prepare', 'packages'])
def test_setup_loss_preserves_explicit_cause(stage, configured, api_stub):
    """Unwrapping a setup failure must keep the original transport diagnosis.

    Inject the failure at the throng boundary. The temporary wrapper may
    not point back to itself through the propagated error's context.
    """
    setattr(configured, stage, ['setup'])
    cause = OSError('connection closed')
    failure = IsolateLostError('lost during setup')

    def fail(_peer, _row):
        raise failure from cause

    api_stub.on_send['run'] = fail
    with pytest.raises(IsolateLostError) as caught:
        configured.get(b'x')
    assert caught.value is failure
    assert caught.value.__cause__ is cause
    assert not isinstance(caught.value.__context__, (InterruptedInstallationError, PreparationCommandFailedError))
    assert api_stub.channels[0].closed


@pytest.mark.parametrize('policy', [True, False, RuntimeError, RuntimeError('custom')])
def test_chain_cancellation_policy(policy, configured, api_stub):
    """Apply the requested exception policy to a cancelled chain before any submission."""
    token = SimpleToken()
    token.cancel()
    with configured.scope as isolate:
        if policy is False:
            output = isolate.chain('first', 'second', token=token, exception=policy)
            assert [result.success for result in output] == [False, False]
        else:
            with pytest.raises(InterruptedChainError if policy is True else RuntimeError) as caught:
                isolate.chain('first', 'second', token=token, exception=policy)
            if isinstance(policy, RuntimeError):
                assert caught.value is policy
    assert not api_stub.commands


@pytest.mark.parametrize('policy', [True, False, RuntimeError, RuntimeError('custom')])
def test_failure_policy_is_applied_to_terminal_result(policy, configured, api_stub):
    """A failed command honors the caller's exception policy without another launch."""
    api_stub.on_send['run'] = lambda peer, message: peer.result(message, returncode=2)
    with configured.scope as isolate:
        if policy is False:
            assert isolate.run('work', exception=policy).success is False
        else:
            with pytest.raises(NotSuccessfulRunError if policy is True else RuntimeError) as caught:
                isolate.run('work', exception=policy)
            if isinstance(policy, RuntimeError):
                assert caught.value is policy
    assert len(api_stub.commands) == 1


@pytest.mark.parametrize('reason', [
    'Truncated tar header', 'Truncated tar', 'Empty state is not a tar archive', 'Invalid tar number',
    'Too many archive entries', 'Invalid tar checksum', 'Unsupported archive entry type', 'Invalid PAX record',
    'Path escapes workspace', 'Invalid archive modification time', 'Duplicate archive entry',
])
def test_confirmed_archive_format_refusal_stops_retries(reason, configured, api_stub):
    """An identical upload cannot repair a guest-confirmed tar format or entry error."""
    api_stub.routes['GET', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(200, json={
        'id': api_stub.isolate_id, 'status': 'failed', 'error': 'RuntimeFailed: ' + reason,
    })
    with pytest.raises(StateError, match=reason):
        configured.run('never', state=b'x', infrastructure_retries=1)
    assert len(api_stub.channels) == sum(r.method == 'DELETE' for r in api_stub.requests) == 1
    assert not api_stub.commands


@pytest.mark.parametrize('reason', ['Cannot create archive file', 'Truncated tar header /private', 'Runtime offline'])
def test_unconfirmed_archive_format_failure_remains_retryable(reason, configured, api_stub):
    """A guest I/O failure or similar-looking text cannot prove the archive is malformed."""
    api_stub.routes['GET', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(200, json={
        'id': api_stub.isolate_id, 'status': 'failed', 'error': 'RuntimeFailed: ' + reason,
    })
    with pytest.raises(IsolateLostError) as caught:
        configured.run('never', state=b'x', infrastructure_retries=1)
    assert reason not in str(caught.value)
    assert len(api_stub.channels) == sum(r.method == 'DELETE' for r in api_stub.requests) == 2


@pytest.mark.parametrize(('reason', 'error'), [
    ('lease_expired', IsolateLeaseExpiredError),
    ('isolate_expired', IsolateLeaseExpiredError),
    ('agent_lease_expired', IsolateLostError),
    ('unexpected_secret_detail', IsolateLostError),
    ('NoSpace: State archive does not fit on the isolate disk. Increase the disk allocation or reduce the archive size.', StateError),
])
def test_provisioning_failure_is_cleaned_up(reason, error, configured, api_stub):
    """Release a failed allocation once and preserve actionable archive errors."""
    api_stub.routes['GET', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(200, json={
        'id': api_stub.isolate_id, 'status': 'failed', 'error': reason,
    })
    with pytest.raises(error) as caught:
        configured.get(b'state')
    assert 'unexpected_secret_detail' not in str(caught.value)
    if error is StateError:
        assert 'State archive does not fit' in str(caught.value)
    assert sum(request.method == 'DELETE' for request in api_stub.requests) == 1


@pytest.mark.parametrize('outcome', ['malformed', 'invalid_status', 'invalid_id', 'expired', 401, 403])
@pytest.mark.parametrize('idle', [True, False])
def test_renewal_failure_stops_the_channel(outcome, idle, configured, api_stub):
    """Reject renewal before or during a command, preserving the specific error.

    Wait for the lease worker to finish in the idle case. Check disposal
    inside the open scope so its exit cannot hide a leaked reservation.
    """
    configured.settings.renew_interval = 0.05
    def renew(_request):
        if outcome in (401, 403):
            return httpx.Response(outcome)
        if outcome == 'malformed':
            return httpx.Response(200, content=b'not json')
        return httpx.Response(200, json={
            'id': str(uuid4()) if outcome == 'invalid_id' else api_stub.isolate_id,
            'status': 'impossible' if outcome == 'invalid_status' else 'ready',
            'expires_at': '2000-01-01T00:00:00Z' if outcome == 'expired' else '2099-01-01T00:00:00Z',
        })
    api_stub.on_send['run'] = lambda _peer, _message: None
    expected = {401: InvalidTokenError, 403: PermissionDeniedError, 'expired': IsolateLeaseExpiredError}.get(outcome, InfrastructureError)
    with configured.scope as isolate:
        api_stub.routes['POST', '/v1/isolates/' + api_stub.isolate_id + '/renew'] = renew
        lease = isolate._transfer.lease
        if idle:
            assert lease._stop.wait(3)
        with pytest.raises(expected):
            isolate.run('work')
        assert api_stub.channels[0].closed
        assert not lease._worker.is_alive()
        assert sum(request.method == 'DELETE' for request in api_stub.requests) == 1
        if idle:
            assert not api_stub.commands


def test_cancel_during_transfer_releases_only_current_allocation(configured, api_stub):
    """Cancel on the state header to check cleanup before sending any archive bytes."""
    token = SimpleToken()
    api_stub.on_send['state'] = lambda _peer, _message: token.cancel()
    with pytest.raises(OperationCancelledError):
        configured.get(b'x' * 1048577, token=token)
    assert api_stub.channels[0].closed
    assert not api_stub.channels[0].archive
    assert sum(request.method == 'DELETE' for request in api_stub.requests) == 1


def test_numbered_offers_wait_until_the_agent_is_assigned(configured, api_stub):
    """Two empty offers must keep the same reservation pending until the agent is assigned."""
    attempts = []
    def offer(request):
        attempts.append(request)
        return httpx.Response(200, json={**api_stub.offer, 'limit': api_stub.limit} if len(attempts) == 3 else {})
    api_stub.routes['GET', '/v1/isolates/' + api_stub.isolate_id + '/offer'] = offer
    with configured.scope as isolate:
        assert isolate.run('ok').success
    assert len(attempts) == 3


@pytest.mark.parametrize('stage', ['offer', 'upload', 'restore'])
def test_deadline_bounds_wait_at_each_allocation_stage(stage, configured, api_stub):
    """A very large polling interval must not defeat either timeout."""
    configured.settings.poll_interval = 15
    base = '/v1/isolates/' + api_stub.isolate_id
    if stage == 'offer':
        api_stub.routes['GET', base + '/offer'] = lambda _: httpx.Response(200, json={})
    elif stage == 'upload':
        api_stub.on_send['state'] = lambda _peer, _message: None
    else:
        api_stub.routes['GET', base] = lambda _: httpx.Response(200, json={'id': api_stub.isolate_id, 'status': 'provisioning'})
    with pytest.raises(OperationTimeoutError):
        configured.get(b'', provisioning_timeout=1, transfer_timeout=1)
    assert all(channel.closed for channel in api_stub.channels)


@pytest.mark.parametrize('setup', [False, True])
def test_short_api_outage_does_not_break_direct_execution(setup, configured, api_stub):
    """A temporary 503 must leave both setup and work usable through renewal.

    Hold the first preparation command across the outage or issue a manual
    command while offline, then verify the same channel after recovery.
    """
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.03
    failed = threading.Event()
    recovered = threading.Event()
    def renew(_request):
        if not failed.is_set():
            failed.set()
            return httpx.Response(503)
        recovered.set()
        return httpx.Response(200, json={
            'id': api_stub.isolate_id, 'status': 'ready', 'expires_at': '2099-01-01T00:00:00Z',
        })
    api_stub.routes['POST', '/v1/isolates/' + api_stub.isolate_id + '/renew'] = renew
    if setup:
        configured.prepare = ['prepare']

        def reply(peer, row):
            assert failed.wait(2)
            assert recovered.wait(3)
            assert not peer.closed
            peer.result(row)

        api_stub.on_send['run'] = reply
    with configured.scope as isolate:
        assert failed.wait(2)
        assert isolate.run('while offline').success
        assert recovered.wait(3)
        assert isolate.run('after recovery').success
    assert len(api_stub.channels) == 1


@pytest.mark.parametrize('exception', [KeyboardInterrupt(), RuntimeError('token')])
def test_interruption_after_submission_invalidates_stream(exception, configured, api_stub):
    """Unread replies cannot be mistaken for the next command's output."""
    def interrupt(_peer, _message):
        raise exception
    api_stub.on_send['run'] = interrupt
    with configured.scope as isolate:
        with pytest.raises(type(exception)) as caught:
            isolate.run('first')
        assert caught.value is exception
        with pytest.raises(IsolateLostError):
            isolate.run('second')
    assert len(api_stub.commands) == 1


@pytest.mark.parametrize('entry', ['run', 'chain', 'install'])
@pytest.mark.parametrize('reader', ['read', 'get_benchmarks', 'run'])
@pytest.mark.parametrize('suppress', [True, False])
def test_token_can_wait_for_an_independent_operation(entry, reader, suppress, configured, api_stub):
    """A token can wait for an independent operation before submission. A worker
    timeout must not silently turn cancellation into a real run when cantok suppresses it.
    """
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        def cancelled():
            future = executor.submit(isolate.run, 'probe') if reader == 'run' else executor.submit(getattr(isolate, reader))
            future.result(timeout=0.5)
            return True

        token = ConditionToken(cancelled, suppress_exceptions=suppress)
        if entry == 'install':
            with pytest.raises(InterruptedInstallationError):
                isolate.install('pkg', token=token)
        else:
            result = getattr(isolate, entry)('never submitted', token=token)
            assert not (result[0] if entry == 'chain' else result).success
    assert [c['command'] for c in api_stub.commands] == (['probe'] if reader == 'run' else [])


@pytest.mark.parametrize('reader', ['read', 'get_benchmarks', 'run'])
def test_token_worker_cannot_deadlock_an_active_run(reader, configured, api_stub):
    """While a result is pending, metadata stays independent but a nested exchange
    must refuse promptly so the worker cannot consume the current command's frames.
    """
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        def observe():
            if api_stub.commands:
                future = executor.submit(isolate.run, 'probe') if reader == 'run' else executor.submit(getattr(isolate, reader))
                if reader != 'get_benchmarks':
                    with pytest.raises(IsolateUnavailableError):
                        future.result(timeout=0.5)
                else:
                    future.result(timeout=0.5)
            return False

        assert isolate.run('work', token=ConditionToken(observe, suppress_exceptions=False)).success
    assert [event['op'] for event in api_stub.operations] == ['state', 'run', 'ack']


def test_reentrant_stream_call_does_not_steal_outer_frames(configured, api_stub):
    """Try reading a snapshot during a run and ensure the original reply can still be acknowledged."""
    with configured.scope as isolate:
        def callback(peer, message):
            with pytest.raises(IsolateUnavailableError):
                isolate.read()
            peer.result(message)
        api_stub.on_send['run'] = callback
        assert isolate.run('work').success
    assert [event['op'] for event in api_stub.operations] == ['state', 'run', 'ack']


def test_unhandled_reentrant_read_invalidates_pending_run(configured, api_stub):
    """A token callback that aborts a submitted run leaves an unread reply, so block reuse."""
    with configured.scope as isolate:
        def callback():
            if api_stub.commands:
                isolate.read()
            return False

        token = ConditionToken(callback, suppress_exceptions=False)
        with pytest.raises(IsolateUnavailableError):
            isolate.run('first', token=token)
        with pytest.raises(IsolateLostError):
            isolate.run('second')
    assert [command['command'] for command in api_stub.commands] == ['first']


def test_terminal_result_is_not_followed_by_spurious_cancel(configured, api_stub):
    """A token expiring during output transfer cannot cancel the completed command."""
    token = SimpleToken()
    with configured.scope as isolate:
        def finish(peer, _timeout):
            frame = peer.incoming.get_nowait()
            if frame.startswith(b'J'):
                token.cancel()
            return frame
        api_stub.on_receive = finish
        output = isolate.run('done', token=token)
    assert output.success
    assert not output.killed_by_token
    assert [event['op'] for event in api_stub.operations] == ['state', 'run', 'ack']


@pytest.mark.parametrize('entry', ['run', 'chain', 'manual'])
@pytest.mark.parametrize('instance', [False, True])
@pytest.mark.parametrize('delete_status', [202, 403])
def test_caller_loss_policy_precedes_delete(entry, instance, delete_status, configured, api_stub):
    """A caller-selected exit exception must exist before cleanup, stay out of
    retry handling and remain the actual context if DELETE itself fails.
    """
    events = []

    class PolicyError(IsolateLeaseExpiredError):
        def __init__(self, message):
            events.append('constructed')
            super().__init__(message)

    def delete(_request):
        events.append('deleted')
        return httpx.Response(delete_status)

    selected = PolicyError('caller') if instance else PolicyError
    cause = RuntimeError('original')
    if instance:
        selected.__cause__ = cause
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=1)
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = delete

    def execute():
        if entry == 'manual':
            with configured.scope(state=b'x') as isolate:
                isolate.run('work', exception=selected)
        else:
            getattr(configured, entry)('work', state=b'x', exception=selected)

    with pytest.raises(PolicyError if delete_status == 202 else PermissionDeniedError) as caught:
        execute()
    failure = caught.value if delete_status == 202 else caught.value.__context__
    assert isinstance(failure, PolicyError)
    assert events == ['constructed', 'deleted']
    assert len(api_stub.commands) == 1
    if instance:
        assert failure is selected
        assert failure.__cause__ is cause
    if delete_status == 403:
        assert [step.returncode for step in caught.value.results] == [1]


@pytest.mark.parametrize('entry', ['run', 'chain'])
@pytest.mark.parametrize('detached', [True, False])
def test_prior_loss_used_as_policy_keeps_delete_denial(entry, detached, configured, api_stub):
    """A reused exception describes a known exit this time, not a new loss.

    Obtain a real loss on another isolate, use it as an exit policy and
    optionally detach its traceback before DELETE. Cleanup must still expose
    the new command's result and retain the actual policy instance.
    """
    def send(peer, row):
        if row['command'] == 'lost':
            raise IsolateLostError('lost')
        peer.result(row, stdout=b'verify', returncode=1)

    api_stub.on_send['run'] = send
    with configured.scope(state=b'x') as first, pytest.raises(IsolateLostError) as old:
        first.run('lost')
    api_stub.isolate_id = str(uuid4())
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)
    def verify():
        with configured.scope(state=b'y') as second:
            try:
                getattr(second, entry)('verify', exception=old.value)
            except IsolateLostError as error:
                if detached:
                    error.__traceback__ = None
                raise

    with pytest.raises(PermissionDeniedError) as denial:
        verify()
    assert denial.value.__context__ is old.value
    assert [item.stdout for item in denial.value.results] == ['verify']
    assert [row['command'] for row in api_stub.commands] == ['lost', 'verify']


def test_rejected_submission_does_not_construct_a_command_error(configured, api_stub):
    """An API rejection has no exit code. The exit policy must leave that
    rejection and its context intact, even if the policy names a loss error.
    """
    rejection = PermissionDeniedError('rejected', 403)

    def reject(*_args):
        raise rejection

    api_stub.on_send['run'] = reject
    with pytest.raises(PermissionDeniedError) as caught:
        configured.run('work', state=b'x', exception=IsolateLeaseExpiredError)
    assert caught.value is rejection
    assert caught.value.__context__ is None
    assert len(api_stub.commands) == 1


class _QueuedLock:
    """Signal when the second worker really waits and give it the next turn.

    Ignore unsuccessful nonblocking probes. A handoff at that point could
    precede the blocking acquire and make the scheduler decide the test.
    """

    def __init__(self, waiting):
        self.lock = threading.RLock()
        self.waiting = waiting
        self.acquired = threading.Event()

    def acquire(self, blocking=True):
        if self.lock.acquire(blocking=False):
            return True
        if not blocking:
            return False
        self.waiting.set()
        self.lock.acquire()
        self.acquired.set()
        return True

    __enter__ = acquire

    def release(self):
        self.lock.release()
        if self.waiting.is_set():
            assert self.acquired.wait(3)

    def __exit__(self, *_args):
        self.release()


def test_waiting_for_snapshot_rechecks_cancellation(configured, api_stub):
    """Hold a real snapshot until the command is queued behind it. Cancel at
    that point and verify the stream never sees a run, even a short-lived one.
    """
    reading = threading.Event()
    waiting = threading.Event()
    release = threading.Event()
    token = SimpleToken()

    def snapshot(peer, row):
        reading.set()
        assert release.wait(3)
        peer.control(op='snapshot', id=row['id'], **peer.descriptor(api_stub.content))
        peer.data(api_stub.content)

    api_stub.on_send['snapshot'] = snapshot
    api_stub.on_send['cancel'] = lambda *_: None
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=2) as executor:
        isolate._stream = _QueuedLock(waiting)
        read = executor.submit(isolate.read)
        assert reading.wait(2)
        run = executor.submit(isolate.run, 'never', token=token)
        try:
            assert waiting.wait(2)
            token.cancel()
        finally:
            release.set()
        assert read.result(timeout=2) == api_stub.content
        result = run.result(timeout=2)
        assert not result.success
        assert result.killed_by_token
        assert isolate.run('next').success
    assert [row['command'] for row in api_stub.commands] == ['next']


@pytest.mark.parametrize('entry', ['run', 'chain', 'prepared'])
@pytest.mark.parametrize('policy', [False, True, ValueError('user policy')])
def test_delete_denial_keeps_acknowledged_results(entry, policy, configured, api_stub):
    """A denied DELETE must expose every confirmed output, including setup and
    a failing last step, without repeating work or hiding the original exception.
    """
    if entry == 'prepared':
        configured.prepare = ['first']
    commands = ['first', 'last'] if entry == 'chain' else ['last']

    def reply(peer, row):
        code = 42 if policy and row['command'] == 'last' else 0
        peer.result(row, returncode=code, stdout=row['command'].encode())

    api_stub.on_send['run'] = reply
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)
    invoke = configured.chain if entry == 'chain' else configured.run
    with pytest.raises(PermissionDeniedError) as caught:
        invoke(*commands, exception=policy, state=b'x')
    expected = [] if entry == 'run' else [('first', 0)]
    expected.append(('last', 42 if policy else 0))
    assert [(step.stdout, step.returncode) for step in caught.value.results] == expected
    assert [row['command'] for row in api_stub.commands] == [command for command, _ in expected]
    if policy is True:
        assert isinstance(caught.value.__context__, NotSuccessfulRunError)
    elif policy:
        assert caught.value.__context__ is policy


@pytest.mark.parametrize('concurrent', ['closed', 'empty', 'cancelled'])
def test_disposal_keeps_the_results_it_started_with(concurrent, configured, api_stub):
    """Hold DELETE until another local call has returned or failed on the closed isolate.

    The 403 belongs to the command confirmed before disposal began.
    """
    deleting, release = threading.Event(), threading.Event()

    def refuse(_request):
        deleting.set()
        assert release.wait(3)
        return httpx.Response(403)

    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = refuse
    with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(max_workers=1) as pool:
        completed = isolate.run('work')
        disposal = pool.submit(isolate.kill)
        try:
            assert deleting.wait(3)
            if concurrent == 'closed':
                with pytest.raises(IsolateClosedError):
                    isolate.run('never')
            elif concurrent == 'empty':
                isolate.chain()
            else:
                isolate.chain('never', token=SimpleToken(cancelled=True))
        finally:
            release.set()
        with pytest.raises(PermissionDeniedError) as caught:
            disposal.result(timeout=3)
    assert caught.value.results == (completed,)
    assert [row['command'] for row in api_stub.commands] == ['work']


@pytest.mark.parametrize('same', [True, False])
@pytest.mark.parametrize('call', [
    ('run', 'denied'), ('install', 'denied'), ('chain', 'denied'), ('get_benchmarks',),
    ('chain', 'nested-first', 'denied'), ('install', 'nested-first', 'denied'),
    ('chain', 'nested-first', 'lost'), ('install', 'nested-first', 'lost'),
])
def test_nested_interruption_preserves_its_own_isolate_prefix(same, call, configured, api_stub):
    """Interrupt a nested call after the first outer ACK, with or without a nested prefix.

    Only operations on the same isolate can combine their confirmed results.
    A denied nested call must still see only its own steps before propagation.
    Also check a lost reply and a metadata call on a closed isolate.
    """
    expected = {'denied': PermissionDeniedError, 'lost': IsolateChainInterruptedError, 'get_benchmarks': IsolateClosedError}

    def reply(peer, row):
        name = row['command'].split()[-1]
        if name == 'denied':
            raise PermissionDeniedError('denied', 403)
        if name == 'lost':
            raise IsolateLostError('lost reply')
        peer.result(row, stdout=name.encode())

    api_stub.on_send['run'] = reply
    with configured.scope(state=b'x') as isolate:
        inner = isolate
        if not same:
            api_stub.isolate_id = str(uuid4())
            inner = configured.get(b'y')

        nested = []

        def check():
            if api_stub.operations[-1]['op'] == 'ack':
                if call[0] == 'get_benchmarks':
                    inner.kill()
                try:
                    getattr(inner, call[0])(*call[1:])
                except PermissionDeniedError as error:
                    nested.append([row.stdout for row in error.results])
                    raise
            return False

        token = ConditionToken(check, caching=False, suppress_exceptions=False)
        try:
            with pytest.raises(expected[call[-1]]) as caught:
                isolate.chain('first', 'never', token=token)
        finally:
            if not same:
                inner.kill()
        if call[-1] == 'denied':
            assert nested == [list(call[1:-1])]
        prefix = ['first'] if same else []
        assert [row.stdout for row in caught.value.results] == [*prefix, *call[1:-1]]
        assert [row['command'].split()[-1] for row in api_stub.commands] == ['first', *call[1:]]


class _CapturingManager(MutacompManager):
    """Expose the allocated isolate to callbacks, including after the attempt ends."""

    allocation = None

    def get(self, *args, **kwargs):
        self.allocation = super().get(*args, **kwargs)
        return self.allocation


@pytest.mark.parametrize('prefix', [(), ('format',)])
@pytest.mark.parametrize('denial', ['command', 'snapshot', 'renew'])
def test_inline_manager_denial_preserves_nested_results(prefix, denial, configured, api_stub):
    """A token can start a separate chain on the manager's own thread.

    Interrupt it before or after its first ACK. Verify the error seen
    synchronously by that token, the retained error after propagation,
    and the full outer report including preparation exactly once.
    """
    manager = _CapturingManager(settings=configured.settings, prepare=['prep'])
    failures = []

    def reply(peer, row):
        if row['command'] == 'denied':
            raise PermissionDeniedError('command denied', 403)
        peer.result(row, stdout=row['command'].encode())

    def refuse(_peer, _row):
        if denial == 'renew':
            manager.allocation._transfer.lease._failure = PermissionDeniedError('renewal denied', 403)
            raise IsolateLostError('renewal interrupted read')
        raise PermissionDeniedError('snapshot denied', 403)

    def snapshot():
        if len(api_stub.commands) == 2 + len(prefix) and api_stub.operations[-1]['op'] == 'ack':
            manager.allocation.read()
        return False

    def check():
        if manager.allocation is not None and len(api_stub.commands) == 2 and api_stub.operations[-1]['op'] == 'ack':
            try:
                manager.allocation.chain(*prefix, 'denied', token=inner)
            except PermissionDeniedError as error:
                failures.append((error, error.results))
                raise
        return False

    api_stub.on_send.update(run=reply, snapshot=refuse)
    inner = SimpleToken() if denial == 'command' else ConditionToken(snapshot, caching=False, suppress_exceptions=False)
    token = ConditionToken(check, caching=False, suppress_exceptions=False)
    with pytest.raises(PermissionDeniedError) as caught:
        manager.chain('first', 'never', token=token, state=b'x')
    (nested, seen), = failures
    assert [row.stdout for row in seen] == list(prefix)
    assert nested.results == seen
    assert [row.stdout for row in caught.value.results] == ['prep', 'first', *prefix]
    sent = ['denied'] if denial == 'command' else []
    assert [row['command'] for row in api_stub.commands] == ['prep', 'first', *prefix, *sent]
    assert len(api_stub.channels) == 1


def _run_interrupted_chain(manager, entry, token):
    """Run the same chain through each public allocation path and release its isolate."""
    if entry == 'managed':
        manager.chain('first', 'never', token=token, state=b'x')
    elif entry == 'scope':
        with manager.scope(state=b'x') as isolate:
            isolate.chain('first', 'never', token=token)
    else:
        isolate = manager.get(b'x')
        try:
            isolate.chain('first', 'never', token=token)
        finally:
            isolate.kill()


@pytest.mark.parametrize('source', ['snapshot', 'external'])
@pytest.mark.parametrize('saved', [False, True])
@pytest.mark.parametrize('entry', ['managed', 'scope', 'get'])
@pytest.mark.parametrize('worker', ['none', 'child', 'parent'])
def test_nested_callback_retains_work_on_usable_stream(source, saved, entry, worker, configured, api_stub):  # noqa: PLR0913
    """A completed snapshot refusal or external error does not destroy the stream.

    Call the child directly or join a worker. Re-raise either failure immediately or
    after a further ACK. The child retains only its own work, while the
    outer report includes every ACK once. A worker has an independent
    stream of receipts appended after the calling thread's own steps.
    When the parent runs on a worker, its error must retain any later
    diagnostic even if DELETE would report only the original failure.
    """
    manager = _CapturingManager(settings=configured.settings, prepare=['prep'])
    api_stub.on_send['snapshot'] = lambda peer, _: peer.control(op='error', kind='snapshot', error='no snapshot')
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, stdout=row['command'].encode())
    seen = []

    def after_ack(index):
        return len(api_stub.commands) == index and api_stub.operations[-1]['op'] == 'ack'

    def interrupt():
        if after_ack(3):
            if source == 'external':
                raise InfrastructureError('independent check failed')
            manager.allocation.read()
        return False

    def check():
        if after_ack(2):
            try:
                chain = manager.allocation.chain
                if worker == 'child':
                    pool.submit(chain, 'format', 'skip', token=inner).result(timeout=3)
                else:
                    chain('format', 'skip', token=inner)
            except MutacompError as error:
                seen.append(error)
                if saved:
                    manager.allocation.run('flush')
                raise
        return False

    def join():
        if manager.allocation is not None and after_ack(1):
            pool.submit(manager.allocation.chain, 'first', 'never', token=parent).result(timeout=4)
        return False

    inner = ConditionToken(interrupt, caching=False, suppress_exceptions=False)
    parent = ConditionToken(check, caching=False, suppress_exceptions=False)
    token = ConditionToken(join, caching=False, suppress_exceptions=False) if worker == 'parent' else parent
    expected = MutacompError if source == 'external' else IsolateUnavailableError
    with ThreadPoolExecutor(1) as pool, pytest.raises(expected) as caught:
        _run_interrupted_chain(manager, entry, token)
    nested, = seen
    assert [row.stdout for row in nested.results] == ['format']
    extra = ['flush'] if saved else []
    suffix = [*extra, 'format'] if worker == 'child' else ['format', *extra]
    assert [row.stdout for row in caught.value.results] == ['prep', 'first', *suffix]
    assert [row['command'] for row in api_stub.commands] == ['prep', 'first', 'format', *extra]
    assert len(api_stub.channels) == 1


def test_managed_delete_in_nested_token_keeps_all_acks(configured, api_stub):
    """A DELETE initiated inside a nested token still closes the whole attempt.

    Capture the refusal before the outer chain can decorate it. Both the
    manager's earlier work and the nested command were acknowledged.
    """
    manager = _CapturingManager(settings=configured.settings, prepare=['prep'])
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)
    seen = []

    def close():
        if len(api_stub.commands) == 3 and api_stub.operations[-1]['op'] == 'ack':
            try:
                manager.allocation.kill()
            except PermissionDeniedError as error:
                seen.extend(row.id for row in error.results)
                raise
        return False

    def check():
        if manager.allocation is not None and len(api_stub.commands) == 2 and api_stub.operations[-1]['op'] == 'ack':
            manager.allocation.chain('nested', 'skip', token=ConditionToken(close, caching=False, suppress_exceptions=False))
        return False

    token = ConditionToken(check, caching=False, suppress_exceptions=False)
    with pytest.raises(PermissionDeniedError) as caught:
        manager.chain('first', 'never', token=token, state=b'x')
    assert [row['command'] for row in api_stub.commands] == ['prep', 'first', 'nested']
    assert seen == [row['id'] for row in api_stub.commands] == [r.id for r in caught.value.results]


def _check_worker_loss(allocation, mode, commands, diagnostics, api_stub):
    """Probe the broken channel on either thread, including while DELETE is in flight.

    In the race case, let diagnostics see a closed channel before the worker
    can finish reporting the command that actually broke it.
    """
    deleting, resume = threading.Event(), threading.Event()

    def pause_delete(_request):
        deleting.set()
        assert resume.wait(3)
        return httpx.Response(202)

    if mode == 'worker_closing':
        api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = pause_delete
    with ThreadPoolExecutor(1) as executor:
        job = executor.submit(allocation.chain, *commands)
        diagnostics.append(job)
        if mode == 'diagnose':
            with pytest.raises(IsolateLostError):
                executor.submit(allocation.run, 'diagnose').result(timeout=3)
        elif mode in ('worker_sync', 'worker_closing'):
            if mode == 'worker_sync':
                job.exception(timeout=3)
            else:
                assert deleting.wait(3)
            try:
                with pytest.raises(IsolateLostError):
                    allocation.run('diagnose')
            finally:
                resume.set()
        else:
            job.result(timeout=3)


def _check_nested_interrupt(execute, mode, prefix):
    """Keep the lost command as the cause and release its receipts after a synchronous interrupt."""
    with pytest.raises(KeyboardInterrupt) as interrupted:
        execute()
    cause = interrupted.value.__cause__
    assert isinstance(cause, IsolateLostError)
    assert [row.stdout for row in cause.results] == (['nested'] if prefix else [])
    refs = [weakref.ref(row) for row in cause.results]
    del cause, interrupted
    if mode == 'interrupt':
        assert all(ref() is None for ref in refs)


@pytest.mark.usefixtures('paused_cyclic_gc')
@pytest.mark.parametrize('mode', ['manual', 'managed', 'retry', 'suppressed', 'wrapped', 'interrupt', 'worker', 'diagnose', 'worker_wrapped', 'worker_sync', 'worker_interrupt', 'worker_closing'])
@pytest.mark.parametrize('prefix', [True, False])
def test_nested_channel_loss_is_an_infrastructure_failure(mode, prefix, configured, api_stub):
    """A lost callback command on this channel interrupts the same isolate.

    Capture the allocated isolate as a manager subclass would. Neither a first
    lost submission nor a partially completed nested chain may hide outer work.
    The callback only submits once, so a retry would silently skip the lost step.
    Wrapping the worker error or attempting diagnostics on either thread
    must not overwrite the first failure or its independent receipts. A user
    interrupt still takes priority and keeps the original cause. After
    releasing the reported error, keep just the manager and verify the
    closed allocation cannot keep callback results alive. For synchronous
    managed calls, check this before cyclic collection as well.
    """
    manager = _CapturingManager(settings=configured.settings)
    diagnostics = []

    def reply(peer, row):
        if row['command'] == 'lost':
            raise IsolateLostError('lost reply')
        peer.result(row, stdout=row['command'].encode())

    def check():
        if manager.allocation is not None and len(api_stub.channels) == 1 and api_stub.operations[-1]['op'] == 'ack':
            try:
                if mode.startswith('worker') or mode == 'diagnose':
                    _check_worker_loss(manager.allocation, mode, ['nested', 'lost'] if prefix else ['lost'], diagnostics, api_stub)
                elif prefix:
                    manager.allocation.chain('nested', 'lost')
                else:
                    manager.allocation.run('lost')
            except IsolateLostError as failure:
                if mode in ('interrupt', 'worker_interrupt'):
                    raise KeyboardInterrupt from failure
                if mode in ('wrapped', 'worker_wrapped'):
                    raise ValueError('publication failed') from failure
                raise
        return False

    api_stub.on_send['run'] = reply
    token = ConditionToken(check, caching=False, suppress_exceptions=mode in ('suppressed', 'worker'))

    def execute():
        if mode != 'manual':
            manager.chain('first', 'never', token=token, state=b'x', infrastructure_retries=int(mode != 'managed'))
        else:
            with manager.scope(state=b'x') as isolate:
                isolate.chain('first', 'never', token=token)

    if mode in ('interrupt', 'worker_interrupt'):
        _check_nested_interrupt(execute, mode, prefix)
        assert len(api_stub.channels) == 1
        return
    with pytest.raises(IsolateChainInterruptedError) as caught:
        execute()
    expected = ['first', 'nested'] if prefix else ['first']
    assert [row.stdout for row in caught.value.results] == expected
    assert [row['command'] for row in api_stub.commands] == [*expected, 'lost']
    if diagnostics:
        assert str(caught.value.__cause__) == 'lost reply'
        assert diagnostics.pop().exception(timeout=3).results == caught.value.results[1:]
    outputs = [weakref.ref(row) for row in caught.value.results]
    del caught
    if mode in {'managed', 'retry', 'suppressed', 'wrapped'}:
        assert all(ref() is None for ref in outputs)
    gc.collect()
    assert all(ref() is None for ref in outputs)


@pytest.mark.parametrize('entry', ['chain', 'install', 'packages'])
@pytest.mark.parametrize('denied', [True, False])
def test_interrupted_steps_retain_only_the_current_prefix(entry, denied, configured, api_stub):
    """Reject the second step on the channel. Preserve the first reply even
    through throng setup, excluding unrelated calls made earlier on this isolate.
    """
    failure = PermissionDeniedError('forbidden', 403) if denied else IsolateLostError('lost')

    def reply(peer, row):
        if row['command'].endswith('second'):
            raise failure
        peer.result(row, stdout=row['command'].split()[-1].encode())

    api_stub.on_send['run'] = reply
    expected = PermissionDeniedError if denied else IsolateChainInterruptedError
    if entry == 'packages':
        configured.packages = ['first', 'second']
        with pytest.raises(InterruptedInstallationError if denied else expected) as caught:
            configured.run('never', state=b'x', infrastructure_retries=0)
        error = caught.value.__cause__ if denied else caught.value
    else:
        with configured.scope as isolate:
            isolate.run('unrelated')
            with pytest.raises(expected) as caught:
                getattr(isolate, entry)('first', 'second')
        error = caught.value
    assert [step.stdout for step in error.results] == ['first']
    assert (error if denied else error.__cause__) is failure
    assert len(api_stub.commands) == (2 if entry == 'packages' else 3)


def test_lost_channel_preserves_original_error_across_failed_cleanup(configured, api_stub):
    """A failed DELETE must leave the socket failure visible and all clients closed."""
    def disconnected(_peer, _message):
        raise OSError('socket failure')
    api_stub.on_send['run'] = disconnected
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(503)
    with configured.scope as isolate, pytest.raises(IsolateLostError) as caught:
        isolate.run('work')
    assert isinstance(caught.value.__cause__, OSError)
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize(('data', 'binary'), [
    (b'\xff', False), (b'a\0b', False), (b'x' * 1_048_577, False), (b'text', True),
    (('🦀' * 1_048_576).encode(), True),
    (b'x' * 4_194_305, False),
], ids=['invalid_utf8', 'nul', 'long', 'unexpected_binary', 'four_byte_boundary', 'oversized_text'])
@pytest.mark.parametrize('name', ['stdout', 'stderr'])
def test_output_format_must_match_verified_bytes(configured, api_stub, name, data, binary, monkeypatch):  # noqa: PLR0913
    """Reject a false format flag without acknowledging or retaining either stream.

    Track the downloaded bytes and decoded strings while keeping the error alive.
    A bad stderr must also discard a valid, already downloaded binary stdout.
    """
    class Text(str):
        __slots__ = ('__weakref__',)

    class Payload(bytes):
        def decode(self, *args):
            value = Text(super().decode(*args))
            references.append(weakref.ref(value))
            return value

    def reply(peer, row):
        stdout = b'a\0b'
        streams = {'stdout': {**peer.descriptor(stdout), 'binary': True}, 'stderr': {**peer.descriptor(b''), 'binary': False}}
        streams[name] = {**peer.descriptor(data), 'binary': binary}
        peer.control(op='result', id=row['id'], status='completed', returncode=0, **streams)
        if name == 'stderr':
            peer.data(stdout)
        peer.data(data)

    references = []
    api_stub.on_send['run'] = reply
    with configured.scope as isolate:
        download = isolate._transfer.download

        def observe(*args):
            payload = Payload(download(*args))
            payload.marker = Text('marker')
            references.append(weakref.ref(payload.marker))
            return payload

        monkeypatch.setattr(isolate._transfer, 'download', observe)
        with pytest.raises(ChannelProtocolError, match=r'format|Invalid text') as caught:
            isolate.run('work')
        gc.collect()
        assert not caught.value.results
        assert caught.value.__context__ is None
        assert references
        assert all(ref() is None for ref in references)
        # Observe cleanup before scope exit can mask a leaked lease or channel.
        assert api_stub.channels[0].closed
        assert not isolate._transfer.lease._worker.is_alive()
        assert sum(row.method == 'DELETE' for row in api_stub.requests) == 1
        with pytest.raises(IsolateLostError):
            isolate.run('unreachable')
    assert 'ack' not in [message['op'] for message in api_stub.operations]
    assert len(api_stub.commands) == 1


@pytest.mark.parametrize('character', ['Ж', '🦀'])
def test_text_boundary_counts_unicode_characters(configured, api_stub, character):
    """At the inclusive text limit a multibyte UTF-8 stream stays plain text."""
    text = character * 1_048_576
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, stdout=text.encode())
    with configured.scope as isolate:
        result = isolate.run('work')
    assert result.stdout == text
    assert result.stdout_bytes is None
    assert api_stub.operations[-1]['op'] == 'ack'


def test_large_binary_output_decodes_once(configured, api_stub, monkeypatch):
    """Preserve the original bytes and replace a truncated UTF-8 tail in one pass.

    Count calls on the verified payload, without bypassing the real frame
    reader. The prefix is the largest possible UTF-8 encoding of a text result.
    """
    prefix = '🦀' * 1_048_576
    raw = prefix.encode() + b'\xe2'
    calls = []

    class Payload(bytes):
        def decode(self, *args):
            calls.append(args)
            return super().decode(*args)

    api_stub.on_send['run'] = lambda peer, row: peer.result(row, stdout=raw, stderr=b'\xff', binary=True)
    with configured.scope as isolate:
        download = isolate._transfer.download

        def observe(*args):
            data = download(*args)
            return Payload(data) if len(data) == len(raw) else data

        monkeypatch.setattr(isolate._transfer, 'download', observe)
        result = isolate.run('work')
    assert result.stdout == prefix + '\ufffd'
    assert result.stdout_bytes == raw
    assert len(calls) == 1
    assert api_stub.operations[-1]['op'] == 'ack'


def test_inherited_isolate_cleanup_does_not_send_delete(configured, api_stub, monkeypatch):
    """A foreign process must not modify the live peer or the parent reservation."""
    with configured.scope as isolate:
        with monkeypatch.context() as child:
            child.setattr(isolate, '_pid', os.getpid() + 1)
            # Simulate a separate copy of the API as well as a separate PID.
            closed = []
            child.setattr(isolate._api, 'close', lambda: closed.append(True))
            isolate.kill()
            assert closed
            assert not api_stub.channels[0].closed
            assert not any(request.method == 'DELETE' for request in api_stub.requests)
            with pytest.raises(IsolateClosedError):
                isolate.run('child')
        assert isolate.run('parent').success
    assert sum(request.method == 'DELETE' for request in api_stub.requests) == 1


def test_closing_during_renewal_outage_stops_the_background_worker(configured, api_stub):
    """Closing cancels the retry delay even if the lease renewal just failed."""
    configured.settings.renew_interval = 0.01
    attempted = threading.Event()
    def unavailable(_request):
        attempted.set()
        return httpx.Response(503)
    api_stub.routes['POST', '/v1/isolates/' + api_stub.isolate_id + '/renew'] = unavailable
    with configured.scope as isolate:
        assert attempted.wait(3)
        worker = isolate._transfer.lease._worker
    assert not worker.is_alive()
    assert api_stub.channels[0].closed
    assert sum(request.url.path.endswith('/renew') for request in api_stub.requests) == 1


def test_chain_exception_can_wait_for_an_independent_command(configured, api_stub):
    """After the failed command's ACK a custom exception may obtain diagnostics
    from another thread on this isolate. A timeout makes a lock leak observable.
    """
    def reply(peer, row):
        peer.result(row, returncode=1 if row['command'] == 'work' else 0)

    api_stub.on_send['run'] = reply
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        class DiagnosticsError(Exception):
            def __init__(self, message):
                super().__init__(message)
                self.diagnostics = executor.submit(isolate.run, 'probe').result(timeout=1)

        with pytest.raises(DiagnosticsError) as caught:
            isolate.chain('work', exception=DiagnosticsError)
        assert caught.value.diagnostics.success
    assert [row['op'] for row in api_stub.operations] == ['state', 'run', 'ack', 'run', 'ack']


@pytest.mark.parametrize('outcome', ['empty', 'error', 'late_denial'])
def test_kill_after_submission_leaves_the_command_outcome_unknown(outcome, configured, api_stub):
    """Stop an isolate while its command is waiting for a reply. Simulate
    either an empty poll or a channel error after kill. Only the in-flight
    operation has an uncertain outcome. A renewal rejected after explicit
    shutdown started must not reclassify it or lose its setup receipt.
    """
    configured.prepare = ['prep']
    polling = threading.Event()
    closed = threading.Event()

    renewal = threading.Event()

    def deny_after_shutdown(_request):
        renewal.set()
        assert isolate._transfer.lease._stop.wait(4)
        return httpx.Response(403)

    if outcome == 'late_denial':
        configured.settings.renew_interval = 0.05

    def receive(_peer, _timeout):
        polling.set()
        assert closed.wait(3)
        if outcome != 'empty':
            raise IsolateLostError('closed during receive')

    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        if outcome == 'late_denial':
            api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/renew'] = deny_after_shutdown
        api_stub.on_send['run'] = lambda *_: None
        api_stub.on_receive = receive
        command = executor.submit(isolate.run, 'work')
        try:
            assert polling.wait(3)
            if outcome == 'late_denial':
                assert renewal.wait(2)
            isolate.kill()
        finally:
            closed.set()
        with pytest.raises(IsolateLostError) as caught:
            command.result(timeout=3)
        assert [row.id for row in caught.value.results] == [api_stub.commands[0]['id']]
        with pytest.raises(IsolateClosedError):
            isolate.run('never')
    assert len(api_stub.commands) == 2
    assert sum(request.method == 'DELETE' for request in api_stub.requests) == 1


@pytest.mark.parametrize('entry', ['run', 'chain'])
@pytest.mark.parametrize(('base', 'propagation'), [
    (Exception, 'direct'), (IsolateLostError, 'direct'), (Exception, 'wrap'), (InfrastructureError, 'suppress'),
])
def test_diagnostic_loss_does_not_replay_a_finished_command(entry, base, propagation, configured, api_stub):
    """Losing a second isolate in an error constructor cannot invalidate an ACK.

    Return success on any duplicate execution to expose a hidden retry that
    would otherwise replace the caller's error with a successful result.
    The diagnostic can propagate the loss, wrap it or catch it internally.
    """
    lost = IsolateLostError('diagnostics failed')

    def execute(peer, row):
        if row['command'] == 'diagnose':
            raise lost
        peer.result(row, returncode=int(len(api_stub.commands) == 1))

    api_stub.on_send['run'] = execute
    with configured.scope(state=b'x') as diagnostic:
        api_stub.isolate_id = str(uuid4())

        class CommandError(base):
            def __init__(self, message):
                try:
                    diagnostic.run('diagnose')
                except IsolateLostError as failure:
                    if propagation == 'wrap':
                        raise InfrastructureError('reporter failed') from failure
                    if propagation == 'direct':
                        raise
                super().__init__(message)

        with pytest.raises(IsolateLostError) as caught:
            getattr(configured, entry)('write', exception=CommandError, state=b'x', infrastructure_retries=1)
    assert caught.value is lost
    assert [row['command'] for row in api_stub.commands] == ['write', 'diagnose']
    assert [row['id'] for row in api_stub.operations if row['op'] == 'ack'] == [api_stub.commands[0]['id']]


@pytest.mark.parametrize('entry', ['run', 'chain'])
@pytest.mark.parametrize('action', ['suppress', 'wrap', 'interrupt'])
def test_exit_policy_keeps_worker_loss_on_same_isolate(entry, action, configured, api_stub):
    """A failed command's exception constructor may wait for diagnostics.

    The manager must report both confirmed steps even when that constructor
    catches the worker error. Preserve explicit interrupts and keep the
    worker's own report independent of the outer result and its lifetime.
    """
    manager = _CapturingManager(settings=configured.settings)
    jobs = []
    interrupt = KeyboardInterrupt()

    def send(peer, row):
        if row['command'] == 'publish':
            raise IsolateLostError('report lost')
        peer.result(row, stdout=row['command'].encode(), returncode=int(row['command'] == 'work'))

    class CommandError(Exception):
        def __init__(self, message):
            with ThreadPoolExecutor(1) as pool:
                job = pool.submit(manager.allocation.chain, 'format', 'publish')
                jobs.append(job)
                try:
                    job.result(timeout=3)
                except IsolateLostError as failure:
                    if action == 'wrap':
                        raise ValueError('diagnostics failed') from failure
                    if action == 'interrupt':
                        raise interrupt from failure
            super().__init__(message)

    api_stub.on_send['run'] = send
    with pytest.raises(KeyboardInterrupt if action == 'interrupt' else IsolateChainInterruptedError) as caught:
        getattr(manager, entry)('work', exception=CommandError, state=b'x', infrastructure_retries=1)
    assert [row['command'] for row in api_stub.commands] == ['work', 'format', 'publish']
    assert len(api_stub.channels) == 1
    assert api_stub.channels[0].closed
    if action == 'interrupt':
        assert caught.value is interrupt
        return
    assert str(caught.value.__cause__) == 'report lost'
    assert [result.stdout for result in caught.value.results] == ['work', 'format']
    assert jobs.pop().exception().results == caught.value.results[1:]
    outputs = [weakref.ref(result) for result in caught.value.results]
    del caught
    gc.collect()
    assert all(ref() is None for ref in outputs)


@pytest.mark.parametrize('entry', ['run', 'chain'])
@pytest.mark.parametrize('worker_first', [True, False])
@pytest.mark.parametrize('action', ['suppress', 'wrap', 'interrupt'])
def test_exit_policy_keeps_first_loss_across_isolates(entry, worker_first, action, configured, api_stub):
    """The exit policy loses two commands, one in a worker on the original isolate.

    Finish each call before starting the next so the first loss is unambiguous.
    Only that isolate's receipts belong to the error. An explicit interrupt
    still wins, and the worker's Future must retain its own independent report.
    """
    manager = _CapturingManager(settings=configured.settings)
    interrupt = KeyboardInterrupt()
    jobs = []

    def reply(peer, row):
        if row['command'] in ('publish', 'later'):
            raise IsolateLostError(row['command'])
        peer.result(row, stdout=row['command'].encode(), returncode=int(row['command'] == 'work'))

    def local():
        with ThreadPoolExecutor(1) as executor:
            job = executor.submit(manager.allocation.chain, 'local', 'later')
            jobs.append(job)
            job.result(timeout=3)

    with configured.scope(state=b'x') as reporter:
        api_stub.isolate_id = str(uuid4())
        api_stub.on_send['run'] = reply

        def remote():
            reporter.chain('format', 'publish')

        class PolicyError(Exception):
            def __init__(self, message):
                first, second = (local, remote) if worker_first else (remote, local)
                with pytest.raises(IsolateLostError):
                    first()
                with pytest.raises(IsolateLostError) as failure:
                    second()
                if action == 'wrap':
                    raise ValueError('diagnostics failed') from failure.value
                if action == 'interrupt':
                    raise interrupt
                super().__init__(message)

        with pytest.raises(KeyboardInterrupt if action == 'interrupt' else IsolateChainInterruptedError) as caught:
            getattr(manager, entry)('work', exception=PolicyError, state=b'y', infrastructure_retries=1)
    assert len(api_stub.channels) == 2
    assert [row['command'] for row in api_stub.commands].count('work') == 1
    assert [value.stdout for value in jobs.pop().exception().results] == ['local']
    if action == 'interrupt':
        assert caught.value is interrupt
    else:
        assert str(caught.value.__cause__) == ('later' if worker_first else 'publish')
        assert [result.stdout for result in caught.value.results] == (['work', 'local'] if worker_first else ['format'])


@pytest.mark.parametrize('managed', [True, False])
def test_chain_keeps_earlier_policy_results(managed, configured, api_stub):
    """An exception reused as the exit policy must retain its own diagnostics."""
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=int(row['command'] == 'fail'))
    previous = PermissionDeniedError('previous failure', 403)
    with configured.scope(state=b'x') as isolate:
        original = previous.results = (isolate.run('diagnose'),)
        receiver = configured if managed else isolate
        with pytest.raises(PermissionDeniedError) as caught:
            receiver.chain('first', 'fail', exception=previous)
    assert caught.value is previous
    assert previous.results is original


@pytest.mark.parametrize('commands', [(), ('skip',)])
def test_closed_chain_resolves_local_steps_without_the_channel(commands, configured, api_stub):
    """Empty and pre-cancelled chains still follow throng policy after kill."""
    isolate = configured.get(b'x')
    isolate.kill()
    before = len(api_stub.requests)
    token = SimpleToken(cancelled=True)
    assert [r.success for r in isolate.chain(*commands, token=token)] == [False] * len(commands)
    if commands:
        with pytest.raises(InterruptedChainError):
            isolate.chain(*commands, token=token, exception=True)
        with pytest.raises(IsolateClosedError):
            isolate.chain(*commands)
    assert len(api_stub.requests) == before
    assert not api_stub.commands


@pytest.mark.parametrize('entry', ['run', 'chain', 'install'])
@pytest.mark.parametrize('previous', [False, True])
@pytest.mark.parametrize('failed', [False, True])
def test_direct_cleanup_preserves_the_last_operation(entry, previous, failed, configured, api_stub):
    """A denied DELETE includes setup only for the first manual operation.

    Exercise normal scope exit and an exception raised by throng after the
    last ACK. A separate previous run consumes both preparation results.
    """
    configured.packages, configured.prepare = ['pkg'], ['prepare']

    def execute(peer, row):
        step = row['command'].split()[-1]
        peer.result(row, stdout=step.encode(), returncode=int(failed and step == 'last'))

    api_stub.on_send['run'] = execute
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)

    def operation():
        with configured.scope(state=b'x') as isolate:
            if previous:
                isolate.run('previous')
            if entry == 'run':
                isolate.run('last', exception=True)
            elif entry == 'chain':
                isolate.chain('first', 'last', exception=True)
            else:
                isolate.install('first', 'last')

    with pytest.raises(PermissionDeniedError) as caught:
        operation()
    expected = [] if previous else [('pkg', 0), ('prepare', 0)]
    if entry != 'run':
        expected.append(('first', 0))
    expected.append(('last', int(failed)))
    assert [(r.stdout, r.returncode) for r in caught.value.results] == expected
    if failed:
        assert isinstance(caught.value.__context__, CannotInstallDependencyError if entry == 'install' else NotSuccessfulRunError)


@pytest.mark.usefixtures('paused_cyclic_gc')
@pytest.mark.parametrize('entry', ['run', 'chain', 'between', 'submission', 'install'])
def test_external_token_failure_cannot_replay_completed_work(entry, configured, api_stub):
    """Fail one token check after a confirmed setup or command.

    Count checks from the first ACK to distinguish the chain's admission
    check from the check just before sending. A mistaken retry would succeed.
    Discard both errors to detect cycles retaining the confirmed result.
    Installation uses a worker whose references can outlast thread exit
    on free-threaded Python. Check that path after collection.
    """
    external = InfrastructureError('callback failed')
    checks = 0

    def cancelled():
        nonlocal checks
        if api_stub.operations and api_stub.operations[-1]['op'] == 'ack':
            checks += 1
            if checks == (2 if entry == 'submission' else 1):
                raise external
        return False

    token = ConditionToken(cancelled, caching=False, suppress_exceptions=False)
    if entry in ('run', 'chain'):
        configured.prepare = ['first']

    def execute():
        if entry == 'install':
            with configured.scope(state=b'x') as isolate:
                isolate.install('first', 'second', token=token)
        elif configured.prepare:
            getattr(configured, entry)('second', token=token, state=b'x', infrastructure_retries=1)
        else:
            configured.chain('first', 'second', token=token, state=b'x', infrastructure_retries=1)

    with pytest.raises(MutacompError) as caught:
        execute()
    assert not isinstance(caught.value, InfrastructureError)
    assert caught.value.__cause__ is external
    assert [r.id for r in caught.value.results] == [api_stub.commands[0]['id']]
    assert len(api_stub.channels) == len(api_stub.commands) == 1
    output = weakref.ref(caught.value.results[0])
    del caught, external
    if entry == 'install' and not getattr(sys, '_is_gil_enabled', lambda: True)():
        gc.collect()
    assert output() is None


@pytest.mark.parametrize(('status', 'expected'), [
    (401, InvalidTokenError), (403, PermissionDeniedError), (None, IsolateLeaseExpiredError),
])
def test_lease_is_rechecked_after_the_final_setup_ack(status, expected, configured, api_stub, monkeypatch):
    """Do not hand out an isolate already lost during the last setup ACK.

    Let the real renewal worker observe an access denial before returning from ACK,
    or expire the local deadline at the same point. Retain both receipts through cleanup.
    """
    configured.packages = ['pkg']
    configured.prepare = ['prep']
    configured.settings.renew_interval = 0.02
    path = '/v1/isolates/' + api_stub.isolate_id
    ack = MutacompIsolate._ack

    def lose_lease(self, operation_id):
        ack(self, operation_id)
        if len(api_stub.commands) < 2:
            return
        lease = self._transfer.lease
        if status:
            api_stub.routes['POST', path + '/renew'] = lambda _: httpx.Response(status)
            assert lease._stop.wait(3)
        else:
            lease._deadline = 0

    monkeypatch.setattr(MutacompIsolate, '_ack', lose_lease)
    with pytest.raises(expected) as caught:
        configured.get(b'x')
    assert [row['command'].split()[-1] for row in api_stub.commands] == ['pkg', 'prep']
    assert [r.id for r in caught.value.results] == [row['id'] for row in api_stub.commands]
    assert [r.url.path for r in api_stub.requests if r.method == 'DELETE'] == [path]
    assert api_stub.channels[0].closed


@pytest.mark.parametrize('denied', [True, False])
def test_preparation_keeps_package_receipts_on_failure(denied, configured, api_stub):
    """Interrupt the second prepare command after a successful package installation.

    The caller needs both completed results even though throng runs two separate series.
    """
    configured.packages = ['pkg']
    configured.prepare = ['first', 'second']

    def run(peer, row):
        if row['command'] == 'second':
            raise PermissionDeniedError('denied') if denied else IsolateLostError('lost')
        peer.result(row)

    api_stub.on_send['run'] = run
    with pytest.raises(PreparationCommandFailedError if denied else IsolateChainInterruptedError) as caught:
        configured.get(b'x')
    error = caught.value.__cause__ if denied else caught.value
    assert [step.id for step in error.results] == [row['id'] for row in api_stub.commands[:2]]


def test_shutdown_during_benchmark_retry(configured, api_stub):
    """Close the HTTP client between a metadata GET and its retry.

    Block the first response until kill has returned to exercise the real HTTPX
    closed-client check on retry, which must not escape the plugin boundary.
    """
    entered, resume = threading.Event(), threading.Event()

    def pause(_request):
        entered.set()
        assert resume.wait(3)
        return httpx.Response(503)

    api_stub.routes['GET', f'/v1/computers/{api_stub.computer_id}/benchmark-results'] = pause
    with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(1) as pool:
        request = pool.submit(isolate.get_benchmarks)
        assert entered.wait(3)
        isolate.kill()
        resume.set()
        with pytest.raises(IsolateClosedError):
            request.result(timeout=3)


def test_install_reserves_the_stream_across_packages(configured, api_stub):
    """An observer queued after the first pip ACK must see the complete installation.

    A token callback starts the competing command exactly between the two packages.
    """
    with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(1) as pool:
        observer = None
        entered, finished = threading.Event(), threading.Event()

        def observe():
            entered.set()
            result = isolate.run('observer')
            finished.set()
            return result

        def check():
            nonlocal observer
            if observer is None and api_stub.operations[-1]['op'] == 'ack':
                observer = pool.submit(observe)
                assert entered.wait(3)
                finished.wait(0.2)
            if observer and len(api_stub.commands) == 2 and api_stub.operations[-1]['op'] == 'run':
                # Give the already queued observer a chance to enter during polling.
                wait([observer], timeout=0.2)
            return False

        isolate.install('first', 'second', token=ConditionToken(check, caching=False, suppress_exceptions=False))
        assert observer.result(timeout=3).success
    assert [row['command'].split()[-1] for row in api_stub.commands] == ['first', 'second', 'observer']


@pytest.mark.parametrize('entry', ['run', 'chain'])
@pytest.mark.parametrize('nested', ['run', 'chain'])
def test_probe_cannot_acknowledge_a_lost_step(entry, nested, configured, api_stub):
    """A callback on the replacement allocation runs a probe then cancels the replay.

    The unrelated probe cannot resolve the missing receipt for the original operation.
    """
    manager = _CapturingManager(settings=configured.settings)
    lost = IsolateLostError('missing reply')

    def run(peer, row):
        if row['command'] == 'write':
            raise lost
        peer.result(row)

    def cancel():
        if manager.allocation and len(api_stub.channels) == 2 and not manager.allocation._closed:
            getattr(manager.allocation, nested)('probe')
            return True
        return False

    api_stub.on_send['run'] = run
    with pytest.raises(IsolateLostError) as caught:
        getattr(manager, entry)('write', state=b'x', infrastructure_retries=1,
                                token=ConditionToken(cancel, caching=False, suppress_exceptions=False))
    assert caught.value is lost
    assert [row['command'] for row in api_stub.commands] == ['write', 'probe']


def test_running_package_cancellation_stops_install_and_releases_stream(configured, api_stub):
    """Cancel a running pip command and acknowledge its exit before reusing the stream."""
    token = SimpleToken()

    def cancel(_peer, _row):
        token.cancel()

    api_stub.on_send['run'] = cancel
    api_stub.on_send['cancel'] = lambda peer, row: peer.result(row, status='cancelled', returncode=137)
    with configured.scope(state=b'x') as isolate:
        with pytest.raises(InterruptedInstallationError):
            isolate.install('first', 'never', token=token)
        del api_stub.on_send['run']
        with ThreadPoolExecutor(1) as pool:
            assert pool.submit(isolate.run, 'next').result(timeout=3).success
    assert [row['command'].split()[-1] for row in api_stub.commands] == ['first', 'next']


def test_benchmark_error_on_open_client_is_not_misreported_as_shutdown(configured, api_stub):
    """A transport implementation bug on a live client must keep its original exception."""
    failure = RuntimeError('transport callback')

    def fail(_request):
        raise failure

    api_stub.routes['GET', f'/v1/computers/{api_stub.computer_id}/benchmark-results'] = fail
    with configured.scope(state=b'x') as isolate:
        with pytest.raises(RuntimeError) as caught:
            isolate.get_benchmarks()
        assert caught.value is failure
        assert isolate.run('still available').success


@pytest.mark.parametrize('entry', ['run', 'chain'])
@pytest.mark.parametrize('stage', ['send', 'renew'])
def test_denied_managed_submission_keeps_setup_results(entry, stage, configured, api_stub, monkeypatch):
    """Lose access after preparation and reject cleanup too.

    Fail either the next relay send or the real renewal while waiting for
    its reply. Both acknowledged setup results must reach the caller.
    """
    path = '/v1/isolates/' + api_stub.isolate_id
    configured.packages = ['package']
    configured.prepare = ['prepare']
    configured.settings.renew_interval = 0.02
    api_stub.routes['DELETE', path] = lambda _: httpx.Response(403)
    original = MutacompIsolate._wait_for_result

    def dispatch(peer, row):
        if row['command'] == 'second' and stage == 'send':
            raise PermissionDeniedError('denied', 403)
        peer.result(row)

    def deny(self, command_id, token):
        if api_stub.commands[-1]['command'] == 'second':
            api_stub.routes['POST', path + '/renew'] = lambda _: httpx.Response(401)
            assert self._transfer.lease._stop.wait(3)
        return original(self, command_id, token)

    monkeypatch.setattr(MutacompIsolate, '_wait_for_result', deny)
    api_stub.on_send['run'] = dispatch
    commands = ['first', 'second'] if entry == 'chain' else ['second']
    with pytest.raises(PermissionDeniedError if stage == 'send' else InvalidTokenError) as caught:
        getattr(configured, entry)(*commands, state=b'x')
    assert [step.id for step in caught.value.results] == [row['id'] for row in api_stub.commands[:-1]]
    assert len(api_stub.channels) == 1


@pytest.mark.parametrize('entry', ['run', 'chain'])
def test_cancelled_manual_call_replaces_previous_cleanup_receipts(entry, configured, api_stub):
    """A rejected DELETE must identify the last local cancellation, not an earlier command."""
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)
    isolate = configured.get(b'x')
    isolate.run('previous')
    result = getattr(isolate, entry)('never', token=SimpleToken(cancelled=True))
    with pytest.raises(PermissionDeniedError) as caught:
        isolate.kill()
    assert caught.value.results == (result[0] if entry == 'chain' else result,)
    assert [row['command'] for row in api_stub.commands] == ['previous']


@pytest.mark.parametrize('operation', ['read', 'run', 'between_packages', 'combined'])
def test_token_waits_for_already_queued_exchange(operation, configured, api_stub):
    """Polling must still reach ACK if cancellation waits on a queued exchange.

    Hold the first receive until the second thread blocks on the stream.
    Its Future cannot resolve until the command reply has been consumed.
    A timeout makes a circular wait fail the test instead of hanging pytest.
    """
    waiting, checked = threading.Event(), threading.Event()
    configured.settings.request_timeout = 0.2
    reading = operation != 'run'

    with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(1) as pool:
        isolate._stream = _QueuedLock(waiting)

        def pause(_peer, _timeout):
            nonlocal observer
            api_stub.on_receive = None
            observer = pool.submit(isolate.read) if reading else pool.submit(isolate.run, 'second')
            assert waiting.wait(3)

        def check():
            if waiting.is_set():
                result = observer.result(timeout=2)
                assert result == api_stub.content if reading else result.success
                checked.set()
            return False

        observer = None
        api_stub.on_receive = pause
        token = ConditionToken(check, caching=False, suppress_exceptions=False)
        if operation == 'combined':
            token = token + SimpleToken()
        if operation == 'between_packages':
            # The whole install owns the stream. A stalled check must stop
            # the next package before releasing the observer.
            with pytest.raises(InterruptedInstallationError, match='between packages'):
                isolate.install('first', 'never', token=token)
        else:
            assert isolate.run('first', token=token).success
        assert checked.is_set()
    assert [event['op'] for event in api_stub.operations] == [
        'state', 'run', 'ack', 'snapshot' if reading else 'run', 'ack',
    ]


@pytest.mark.usefixtures('paused_cyclic_gc')
def test_failed_poll_after_ack_releases_unscoped_isolate(configured, api_stub):
    """A token failure after ACK must not keep the output or the lease alive until GC.

    Queue a snapshot behind the command. The check can only fail once
    the stream has been released to that snapshot. Watch the discarded
    error and the last receipt without extending either lifetime.
    """
    class CheckError(RuntimeError):
        pass

    waiting = threading.Event()
    isolate = configured.get(b'x')
    lease = isolate._transfer.lease._worker
    isolate._stream = _QueuedLock(waiting)
    observer = None

    def pause(_peer, _timeout):
        nonlocal observer
        api_stub.on_receive = None
        observer = pool.submit(isolate.read)
        assert waiting.wait(3)

    def check():
        if waiting.is_set():
            assert observer.result(timeout=2) == api_stub.content
            raise CheckError
        return False

    with ThreadPoolExecutor(1) as pool:
        api_stub.on_receive = pause
        token = ConditionToken(check, caching=False, suppress_exceptions=False)
        with pytest.raises(CheckError) as caught:
            isolate.run('first', token=token)
    refs = [weakref.ref(value) for value in (caught.value, isolate, isolate._cleanup_results[0])]
    del caught, isolate
    assert [ref() is None for ref in refs] == [True, True, True]
    assert not lease.is_alive()
    assert api_stub.channels[0].closed
    assert [row.method for row in api_stub.requests].count('DELETE') == 1


@pytest.mark.parametrize('operation', ['run', 'read'])
def test_pending_poll_keeps_the_queue_until_ack(operation, configured, api_stub):
    """Hand the lock to a queued client at the first opportunity after an empty poll.

    The observer must still wait for ACK. Unlike a callback helper it started
    during receive, before token evaluation, and cannot steal the pending reply.
    """
    polling, waiting = threading.Event(), threading.Event()

    def pause(_peer, _timeout):
        api_stub.on_receive = None
        polling.set()
        assert waiting.wait(3)

    with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(2) as pool:
        api_stub.on_receive = pause
        isolate._stream = _QueuedLock(waiting)
        first = pool.submit(isolate.run, 'first', token=SimpleToken())
        assert polling.wait(3)
        observer = pool.submit(isolate.read) if operation == 'read' else pool.submit(isolate.run, 'second')
        assert first.result(timeout=4).success
        result = observer.result(timeout=4)
        assert result == api_stub.content if operation == 'read' else result.success
    assert [event['op'] for event in api_stub.operations] == [
        'state', 'run', 'ack', 'snapshot' if operation == 'read' else 'run', 'ack',
    ]


@pytest.mark.parametrize('entry', ['run', 'chain', 'install'])
@pytest.mark.parametrize('handling', ['direct', 'worker', 'cleared', 'wrapped', 'second_error'])
def test_scope_failure_receipts_survive_diagnostics(entry, handling, configured, api_stub):
    """An audit between a failed command and scope exit must not replace its output.

    Reject DELETE to expose the receipts, including a successful prefix for
    compound operations. Exercise a worker, cleared frames and exception chaining.
    """
    def dispatch(peer, row):
        name = row['command'].split()[-1]
        peer.result(row, stdout=name.encode(), returncode=int(name == 'verify' or (handling == 'second_error' and name == 'audit')))

    api_stub.on_send['run'] = dispatch
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)
    steps = ['verify'] if entry == 'run' else ['setup', 'verify']

    def invoke(isolate):
        if entry == 'install':
            isolate.install(*steps)
        else:
            getattr(isolate, entry)(*steps, exception=ValueError)

    def execute():
        with configured.scope(state=b'x') as isolate:
            try:
                if handling == 'worker':
                    with ThreadPoolExecutor(1) as worker:
                        worker.submit(invoke, isolate).result(timeout=3)
                else:
                    invoke(isolate)
            except (ValueError, CannotInstallDependencyError) as error:
                if handling == 'cleared':
                    clear_frames(error.__traceback__)
                if handling == 'second_error':
                    with pytest.raises(ValueError, match='audit'):
                        isolate.run('audit', exception=ValueError)
                else:
                    assert isolate.run('audit').success
                if handling == 'wrapped':
                    raise RuntimeError('could not verify') from error
                raise

    with pytest.raises(PermissionDeniedError) as caught:
        execute()
    assert [row.stdout for row in caught.value.results] == steps
    assert [row['command'].split()[-1] for row in api_stub.commands] == [*steps, 'audit']


@pytest.mark.parametrize('entry', ['run', 'chain'])
@pytest.mark.parametrize('diagnose', [True, False])
@pytest.mark.parametrize('propagation', ['none', 'inner', 'outer', 'cause', 'context', 'group'])
def test_scope_nested_receipts_preserve_completed_outer_steps(entry, diagnose, propagation, configured, api_stub):
    """Keep the outer prefix and the failing command issued by its token callback.

    Complete a flush before verification. Wrap failures inside the callback or detach the traceback before or after
    the chain unwinds. For a group, run one more command after catching the
    failure so that ignoring the group would also include that diagnostic.
    """
    def dispatch(peer, row):
        peer.result(row, stdout=row['command'].encode(), returncode=int(row['command'] == 'verify'))

    api_stub.on_send['run'] = dispatch
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)

    def execute():
        with configured.scope(state=b'x') as isolate:
            class VerificationError(ValueError):
                def __init__(self, message):
                    if diagnose:
                        isolate.run('audit')
                    super().__init__(message)

            def check():
                if api_stub.operations[-1]['op'] == 'ack':
                    isolate.run('flush')
                    try:
                        getattr(isolate, entry)('verify', exception=VerificationError)
                    except VerificationError as failure:
                        if propagation == 'inner':
                            raise failure.with_traceback(None) from None
                        if propagation == 'cause':
                            raise ValueError('wrapper') from failure
                        if propagation == 'context':
                            raise ValueError('wrapper')  # noqa: B904 - exercise implicit context.
                        if propagation == 'group':
                            isolate.run('inspect')
                            raise ExceptionGroup('wrapper', [failure]) from None
                        raise
                return False

            try:
                isolate.chain('first', 'never', token=ConditionToken(check, caching=False, suppress_exceptions=False))
            except VerificationError as failure:
                if propagation == 'outer':
                    raise failure.with_traceback(None) from None
                raise

    with pytest.raises(PermissionDeniedError) as caught:
        execute()
    assert isinstance(caught.value.__context__, ExceptionGroup if propagation == 'group' else ValueError)
    assert [row.stdout for row in caught.value.results] == ['first', 'flush', 'verify']
    expected = ['first', 'flush', 'verify'] + (['audit'] if diagnose else [])
    if propagation == 'group':
        expected.append('inspect')
    assert [row['command'] for row in api_stub.commands] == expected


@pytest.mark.parametrize('detach', [True, False])
def test_reused_exception_identifies_the_latest_failed_operation(detach, configured, api_stub):
    """Two independent failures may share an exception. Never merge their outputs, even without a traceback."""
    class VerificationError(ValueError):
        pass

    failure = VerificationError('failed')
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)

    def dispatch(peer, row):
        peer.result(row, stdout=row['command'].encode(), returncode=int(row['command'] != 'audit'))

    def execute():
        with configured.scope(state=b'x') as isolate:
            with pytest.raises(ValueError, match='failed'):
                isolate.run('previous', exception=failure)
            try:
                isolate.run('verify', exception=failure)
            except VerificationError as error:
                if detach:
                    raise error.with_traceback(None) from None
                raise
            finally:
                isolate.run('audit')

    api_stub.on_send['run'] = dispatch
    with pytest.raises(PermissionDeniedError) as caught:
        execute()
    assert caught.value.__context__ is failure
    assert [result.stdout for result in caught.value.results] == ['verify']


def test_wrapped_command_error_needs_no_truth_test(configured, api_stub):
    """Reading a caller's exception chain must not execute its truthiness hook."""
    class VerificationError(Exception):
        def __bool__(self):
            return False

    def execute():
        with configured.scope(state=b'x') as isolate:
            try:
                isolate.run('verify', exception=VerificationError)
            except VerificationError as failure:
                isolate.run('audit')
                raise ValueError('invalid result') from failure

    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=int(row['command'] == 'verify'))
    with pytest.raises(PermissionDeniedError) as caught:
        execute()
    assert [result.returncode for result in caught.value.results] == [1]


@pytest.mark.parametrize('entry', ['chain', 'install', 'invalid'])
@pytest.mark.parametrize('explicit', [True, False])
def test_local_rejection_cannot_reuse_an_earlier_receipt(entry, explicit, configured, api_stub):
    """A locally rejected operation did not produce any output for a denied DELETE.

    Exercise both an explicit kill after catching the failure and automatic
    cleanup while the original failure is still propagating.
    """
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)

    def execute():
        with configured.scope(state=b'x') as isolate:
            isolate.run('previous')
            token = SimpleToken(cancelled=True)
            try:
                if entry == 'chain':
                    isolate.chain('never', token=token, exception=True)
                elif entry == 'install':
                    isolate.install('never', token=token)
                else:
                    isolate.run(' ')
            except (InterruptedChainError, InterruptedInstallationError, ValueError):
                if not explicit:
                    raise
            isolate.kill()

    with pytest.raises(PermissionDeniedError) as caught:
        execute()
    assert caught.value.results == ()
    assert [row['command'] for row in api_stub.commands] == ['previous']


@pytest.mark.parametrize('entry', ['chain', 'install', 'between', 'managed_run', 'managed_chain'])
def test_readonly_traceback_callback_retains_its_identity(entry, configured, api_stub):
    """A cancellation hook can raise an exception that exposes a read-only traceback.

    Exercise manager allocation, first admission and a later check with the stream reserved.
    """
    class CallbackError(ValueError):
        @property
        def __traceback__(self):
            return vars(BaseException)['__traceback__'].__get__(self)

    failure = CallbackError('callback failed')

    def check():
        if entry != 'between' or api_stub.operations[-1]['op'] == 'ack':
            raise failure
        return False

    token = ConditionToken(check, caching=False, suppress_exceptions=False)
    if entry.startswith('managed_'):
        with pytest.raises(CallbackError) as caught:
            getattr(configured, entry.split('_')[1])('first', token=token, state=b'x')
    else:
        with configured.scope(state=b'x') as isolate:
            invoke = isolate.chain if entry == 'chain' else isolate.install
            with pytest.raises(CallbackError) as caught:
                invoke('first', 'second', token=token)
    assert caught.value is failure
    assert len(api_stub.commands) == int(entry == 'between')


def test_exception_group_keeps_the_failed_command_receipt(configured, api_stub):
    """Keep the original failure even if the caller reuses the list and a subclass hides the members."""
    accessed = []

    class Checks(ExceptionGroup):
        @property
        def exceptions(self):
            accessed.append(True)
            return ()


    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=int(row['command'] == 'verify'))

    def execute():
        with configured.scope(state=b'x') as isolate:
            with pytest.raises(ValueError, match='verify') as original:
                isolate.run('verify', exception=ValueError)
            isolate.run('audit')
            failures = [ValueError('unrelated'), original.value]
            group = Checks('checks', failures)
            failures.clear()
            raise group from None

    with pytest.raises(PermissionDeniedError) as caught:
        execute()
    assert not accessed
    assert [result.returncode for result in caught.value.results] == [1]


@pytest.mark.parametrize('entry', ['chain', 'install'])
def test_empty_manual_operation_has_no_previous_cleanup_receipts(entry, configured, api_stub):
    """An empty series completes locally. It cannot own another call's output on DELETE."""
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)
    isolate = configured.get(b'x')
    isolate.run('previous')
    getattr(isolate, entry)()
    with pytest.raises(PermissionDeniedError) as caught:
        isolate.kill()
    assert caught.value.results == ()
    assert [row['command'] for row in api_stub.commands] == ['previous']


@pytest.mark.parametrize('reuse', [True, False])
def test_empty_failure_receipts_take_precedence_over_diagnostics(reuse, configured, api_stub):
    """A cancelled chain owns an empty report even if another operation has output.

    Either reuse an exception raised by an older run or execute an audit while
    propagating cancellation. Neither result belongs to the cancelled chain.
    """
    marker = ValueError('cancelled')
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=int(row['command'] == 'previous'))

    def execute():
        with configured.scope(state=b'x') as isolate:
            if reuse:
                with pytest.raises(ValueError, match='cancelled'):
                    isolate.run('previous', exception=marker)
            try:
                isolate.chain('never', token=SimpleToken(cancelled=True), exception=marker)
            finally:
                if not reuse:
                    isolate.run('audit')

    with pytest.raises(PermissionDeniedError) as caught:
        execute()
    assert caught.value.__context__ is marker
    assert caught.value.results == ()
    assert [row['command'] for row in api_stub.commands] == ['previous' if reuse else 'audit']


@pytest.mark.parametrize('entry', ['run', 'chain'])
def test_detached_failure_keeps_its_receipts(entry, configured, api_stub):
    """Detaching the whole traceback must not make audit output replace the failed run."""
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, stdout=row['command'].encode(), returncode=int(row['command'] == 'verify'))
    steps = ['first', 'verify'] if entry == 'chain' else ['verify']

    def execute():
        with configured.scope(state=b'x') as isolate:
            try:
                getattr(isolate, entry)(*steps, exception=True)
            except NotSuccessfulRunError as error:
                isolate.run('audit')
                raise error.with_traceback(None) from None

    with pytest.raises(PermissionDeniedError) as caught:
        execute()
    assert [row.stdout for row in caught.value.results] == steps


def test_exception_properties_cannot_mask_the_cleanup_error(configured, api_stub):
    """Reading the original traceback must not call a user-defined exception property."""
    accessed = []

    class VerificationError(ValueError):
        @property
        def __traceback__(self):
            accessed.append(True)

    def execute():
        with configured.scope(state=b'x') as isolate:
            try:
                isolate.run('verify', exception=VerificationError)
            finally:
                isolate.run('audit')

    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=int(row['command'] == 'verify'))
    with pytest.raises(PermissionDeniedError) as caught:
        execute()
    assert not accessed
    assert [row.returncode for row in caught.value.results] == [1]


def test_detached_receipts_do_not_keep_old_results_alive(configured, api_stub):
    """A long-lived isolate may release old outputs once callers drop all exceptions."""
    def fail(isolate):
        try:
            isolate.run('verify', exception=True)
        except NotSuccessfulRunError as error:
            return weakref.ref(error.result)

    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=int(row['command'] == 'verify'))
    with configured.scope(state=b'x') as isolate:
        old = fail(isolate)
        isolate.run('audit')
        gc.collect()
        assert old() is None


@pytest.mark.parametrize(('entry', 'stage'), [
    (entry, stage) for entry in ('run', 'chain', 'manual') for stage in ('lease', 'sent', 'replacement')
    if entry != 'manual' or stage != 'replacement'
])
def test_work_loss_after_setup(entry, stage, configured, api_stub, monkeypatch):
    """Lose the first user step before or after submission and keep both setup ACKs.

    A rejected replacement must leave the submitted step at index zero even
    though the error carries two setup results. A manual call has no retries.
    """
    configured.packages, configured.prepare = ['pkg'], ['prepare']
    allocate = configured.get

    def get(*args, **kwargs):
        isolate = allocate(*args, **kwargs)
        if stage == 'lease':
            isolate._transfer.lease._deadline = 0
        return isolate

    def send(peer, row):
        if row['command'] == 'work':
            api_stub.routes['GET', '/v1/auth/check'] = lambda _: httpx.Response(403)
            raise IsolateLostError('reply missing')
        peer.result(row, stdout=row['command'].split()[-1].encode())

    def execute():
        if entry == 'manual':
            with configured.scope(state=b'x') as isolate:
                isolate.run('work')
        else:
            getattr(configured, entry)('work', state=b'x', infrastructure_retries=int(stage == 'replacement'))

    monkeypatch.setattr(configured, 'get', get)
    api_stub.on_send['run'] = send
    with pytest.raises(IsolateLostError) as caught:
        execute()
    assert [step.stdout for step in caught.value.results] == ['pkg', 'prepare']
    assert [step.id for step in caught.value.results] == [row['id'] for row in api_stub.commands[:2]]
    if stage == 'lease':
        assert isinstance(caught.value, IsolateChainInterruptedError)
    if stage == 'replacement' and entry != 'manual':
        assert isinstance(caught.value.__cause__, PermissionDeniedError)
    assert len(api_stub.commands) == 2 + int(stage != 'lease')


@pytest.mark.parametrize('kind', [InterruptedInstallationError, PreparationCommandFailedError])
def test_token_setup_exception_is_not_a_current_failure(kind, configured, api_stub):
    """An old setup error raised by the caller before allocation must escape unchanged.

    Allow later checks to succeed so an unintentional retry would dispatch work.
    """
    error = kind('previous failure')
    cause = IsolateLeaseExpiredError('old lease')
    error.__cause__ = cause
    checks = 0

    def check():
        nonlocal checks
        checks += 1
        if checks == 1:
            raise error
        return False

    token = ConditionToken(check, caching=False, suppress_exceptions=False)
    with pytest.raises(kind) as caught:
        configured.run('never', state=b'x', token=token, infrastructure_retries=1)
    assert caught.value is error
    assert error.__cause__ is cause
    assert not cause._during_setup
    assert not api_stub.channels


@pytest.mark.parametrize('phase', ['pack', 'allocation', 'setup', 'before', 'between', 'waiting'])
@pytest.mark.parametrize('suppress', [False, True])
def test_foreign_callback_command_cannot_be_skipped_on_retry(phase, suppress, configured, api_stub):
    """Lose a single-use callback's submission on a different live isolate.

    Check before allocation, around setup and during work. A second token
    check cannot replay the reporter, even if the token suppressed its error.
    """
    class Manager(MutacompManager):
        allocated = False

        def _get(self, state, token):
            isolate = super()._get(state, token)
            self.allocated = True
            return isolate

    manager = Manager(settings=configured.settings, prepare=['prep'] if phase == 'setup' else [])
    with configured.scope(state=b'x') as reporter:
        api_stub.isolate_id = str(uuid4())
        fired = False

        def send(peer, row):
            if row['command'] == 'publish':
                raise IsolateLostError('publish lost')
            peer.result(row)

        def check():
            nonlocal fired
            if fired:
                return False
            if phase in ('before', 'setup') and not manager.allocated:
                return False
            if phase in ('between', 'waiting') and (not api_stub.commands or api_stub.operations[-1]['op'] != ('ack' if phase == 'between' else 'run')):
                return False
            fired = True
            reporter.run('publish')
            return False

        api_stub.on_send['run'] = send
        token = ConditionToken(check, caching=False, suppress_exceptions=suppress)
        with pytest.raises(InfrastructureError):
            manager.chain('first', 'never', state=None if phase == 'pack' else b'x', token=token, infrastructure_retries=1)
        prefix = ['first'] if phase in ('between', 'waiting') else []
        assert [row['command'] for row in api_stub.commands] == [*prefix, 'publish']


@pytest.mark.parametrize('same', [True, False])
@pytest.mark.parametrize('worker', [True, False])
def test_snapshot_refusal_in_callback(same, worker, configured, api_stub):
    """Keep the current prefix only for a rejected read on this isolate.

    A bare read on a worker has no command report of its own. Its Future
    must keep an empty result list. Both streams must remain usable.
    """
    api_stub.on_send['snapshot'] = lambda peer, _: peer.control(op='error', kind='snapshot', error='no snapshot')
    failures = []
    with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(1) as pool:
        inner = isolate
        if not same:
            api_stub.isolate_id = str(uuid4())
            inner = configured.get(b'y')

        def check():
            if api_stub.operations[-1]['op'] == 'ack':
                if worker:
                    future = pool.submit(inner.read)
                    failures.append(future.exception(timeout=3))
                    future.result()
                inner.read()
            return False

        try:
            token = ConditionToken(check, caching=False, suppress_exceptions=False)
            with pytest.raises(IsolateUnavailableError) as caught:
                isolate.chain('first', 'never', token=token)
            assert [r.id for r in caught.value.results] == ([api_stub.commands[0]['id']] if same else [])
            if worker:
                assert not failures[0].results
            assert inner.run('next').success
        finally:
            if not same:
                inner.kill()


def _run_diagnostic_command(manager, entry, token, policy):
    """Use identical callbacks with automatic allocation, a scope and an explicit get."""
    if entry == 'managed':
        manager.run('work', token=token, state=b'x', exception=policy)
    elif entry == 'scope':
        with manager.scope(state=b'x') as isolate:
            isolate.run('work', token=token, exception=policy)
    else:
        manager.get(b'x').run('work', token=token, exception=policy)


@pytest.mark.parametrize('source', ['relay', 'renew', 'closed_relay', 'closed_renew', 'queued'])
@pytest.mark.parametrize('caller', ['token', 'policy'])
@pytest.mark.parametrize('entry', ['managed', 'scope', 'get'])
def test_snapshot_denial_has_receipts_inside_callback(source, caller, entry, configured, api_stub):
    """A synchronous callback sees the denial before the outer chain can attach receipts.

    Compare the manager with both manual entry points. Request a snapshot
    from a token before dispatch or from an exception constructor after ACK.
    Compare a direct refusal with a closed channel after renewal failed.
    In the closed cases let another thread finish cleanup first.
    Also queue this read behind a failing worker snapshot.
    Neither worker may inherit the command receipts. Once the manager
    returns, another read must see only a lost isolate.
    """
    manager = _CapturingManager(settings=configured.settings, prepare=['prepare'])
    observed = []
    entered, waiting = threading.Event(), threading.Event()

    def refuse(_peer, _row):
        if source == 'queued':
            entered.set()
            assert waiting.wait(3)
        denial = PermissionDeniedError('snapshot denied', 403)
        manager.allocation._transfer.lease._failure = denial
        if source.startswith('closed'):
            with ThreadPoolExecutor(1) as pool:
                failure = pool.submit(manager.allocation.get_benchmarks).exception(timeout=3)
            assert isinstance(failure, PermissionDeniedError)
            assert not failure.results
        if source.endswith('relay'):
            raise PermissionDeniedError('relay denied', 403)
        raise IsolateLostError('renewal interrupted snapshot')

    def check():
        isolate = manager.allocation
        if isolate is None:
            return False
        if source == 'queued':
            isolate._stream = _QueuedLock(waiting)
            worker = executor.submit(isolate.read)
            assert entered.wait(3)
        try:
            isolate.read()
        except PermissionDeniedError as error:
            if source == 'queued':
                assert isinstance(worker.exception(timeout=3), PermissionDeniedError)
                assert not worker.exception().results
            observed.extend(row.id for row in error.results)
            raise
        return False

    class CommandError(Exception):
        def __init__(self, message):
            check()
            super().__init__(message)

    api_stub.on_send['snapshot'] = refuse
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=int(row['command'] == 'work'))
    token = ConditionToken(check, caching=False, suppress_exceptions=False) if caller == 'token' else SimpleToken()

    with ThreadPoolExecutor(1) as executor, pytest.raises(PermissionDeniedError) as caught:
        _run_diagnostic_command(manager, entry, token, CommandError)
    assert [row['command'] for row in api_stub.commands] == (['prepare'] if caller == 'token' else ['prepare', 'work'])
    with pytest.raises(IsolateLostError) as later:
        manager.allocation.read()
    assert not later.value.results
    assert [row['op'] for row in api_stub.operations].count('snapshot') == 1
    assert [row.method for row in api_stub.requests].count('DELETE') == 1
    assert observed == [row['id'] for row in api_stub.commands] == [row.id for row in caught.value.results]


@pytest.mark.usefixtures('paused_cyclic_gc')
@pytest.mark.parametrize('denied', [InvalidTokenError, PermissionDeniedError])
def test_denied_snapshot_releases_the_chain_output(denied, configured, api_stub):
    """A token can request a snapshot after the first step has been acknowledged.

    Denying that read closes the channel. Preserve the acknowledged result
    in the report. The exception must die without collection. Free-threaded
    Python can retain the separate traceback report until a GC pass.
    """
    def refuse(_peer, _row):
        raise denied('snapshot denied')

    api_stub.on_send['snapshot'] = refuse
    with configured.scope(state=b'x') as isolate:
        def check():
            if api_stub.operations[-1]['op'] == 'ack':
                isolate.read()
            return False

        token = ConditionToken(check, caching=False, suppress_exceptions=False)
        with pytest.raises(denied, match='snapshot denied') as caught:
            isolate.chain('first', 'never', token=token)
        assert [row['command'] for row in api_stub.commands] == ['first']
        result, = caught.value.results
        assert result.id == api_stub.commands[0]['id']
        output = weakref.ref(result)
        error = weakref.ref(caught.value)
        del result, caught
    assert error() is None
    if not getattr(sys, '_is_gil_enabled', lambda: True)():
        gc.collect()
    assert output() is None


@pytest.mark.parametrize('independent', [True, False])
@pytest.mark.parametrize('handle', [True, False])
def test_callback_delete_receipts(independent, handle, configured, api_stub):
    """DELETE in a token callback belongs to the active call and its nested run.

    Let another thread complete a command before deletion. Check the error
    both inside the callback and after it unwinds through the outer chain.
    """
    api_stub.routes['DELETE', f'/v1/isolates/{api_stub.isolate_id}'] = lambda _: httpx.Response(403)
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, stdout=row['command'].encode())
    reported = []
    with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        def check():
            if api_stub.operations[-1]['op'] != 'ack':
                return False
            isolate.run('flush')
            if independent:
                assert executor.submit(isolate.run, 'independent').result(timeout=3).success
            if not handle:
                isolate.kill()
            with pytest.raises(PermissionDeniedError) as caught:
                isolate.kill()
            reported.extend(caught.value.results)
            return True

        token = ConditionToken(check, caching=False, suppress_exceptions=False)
        if handle:
            assert not isolate.chain('first', 'never', token=token)[-1].success
        else:
            with pytest.raises(PermissionDeniedError) as caught:
                isolate.chain('first', 'never', token=token)
            reported.extend(caught.value.results)
    assert [row.stdout for row in reported] == ['first', 'flush']


def test_unavailable_during_run_invalidates_the_stream(configured, api_stub):
    """Unlike a refused snapshot, a failed run send can leave an unread reply.

    Queue the real result before the adapter raises. A subsequent operation
    must never consume that stale result.
    """
    def interrupt(peer, row):
        peer.result(row)
        raise IsolateUnavailableError('send interrupted')

    api_stub.on_send['run'] = interrupt
    with configured.scope(state=b'x') as isolate:
        with pytest.raises(IsolateUnavailableError):
            isolate.run('first')
        with pytest.raises(IsolateLostError):
            isolate.run('never')
    assert [row['command'] for row in api_stub.commands] == ['first']


@pytest.mark.parametrize('entry', ['manual', 'managed', 'same'])
def test_callback_waits_for_interrupted_worker(entry, configured, api_stub):
    """A callback waiting on a worker receives the reporter's own interrupted chain.

    The other thread has no token context. Combine its completed steps only
    for the same isolate. The retained future keeps its own original results,
    and a fresh allocation must never skip publication.
    """
    def send(peer, row):
        if row['command'] == 'publish':
            raise IsolateLostError('lost')
        peer.result(row, stdout=row['command'].encode())

    api_stub.on_send['run'] = send
    with configured.scope(state=b'x') as reporter, ThreadPoolExecutor(max_workers=1) as executor:
        api_stub.isolate_id = str(uuid4())
        fired = False

        def check():
            nonlocal fired
            if not fired and (entry == 'managed' or api_stub.operations[-1]['op'] == 'ack'):
                fired = True
                target = reporter if entry != 'same' else shared[0]
                worker = executor.submit(target.chain, 'format', 'publish')
                failures.append(worker.exception(timeout=3))
                worker.result(timeout=3)
            return False

        token = ConditionToken(check, caching=False, suppress_exceptions=False)

        shared, failures = [], []

        def invoke():
            if entry == 'managed':
                configured.run('never', state=b'x', token=token, infrastructure_retries=1)
            else:
                with configured.scope(state=b'x') as outer:
                    shared.append(outer)
                    outer.chain('first', 'never', token=token)

        with pytest.raises(IsolateChainInterruptedError) as caught:
            invoke()
        prefix = ['first'] if entry == 'same' else []
        assert [row.stdout for row in caught.value.results] == [*prefix, 'format']
        assert api_stub.commands[-1]['command'] == 'publish'
        original, = failures
        assert [row.stdout for row in original.results] == ['format']
        assert caught.value.__context__ is original.__context__
        assert caught.value.__cause__ is original.__cause__


@pytest.mark.parametrize('nested', ['manual', 'managed', 'recovered', 'setup', 'setup_recovered'])
@pytest.mark.parametrize('propagation', ['raise', 'wrap', 'suppress'])
def test_nested_reporter_outcome_survives_the_token(nested, propagation, configured, api_stub):
    """A single-use token delegates publication before the outer allocation.

    The reporter can wrap or suppress a lost response. Only the reporter's
    own successful retry resolves the loss and permits the outer command.
    """
    fired = False

    def send(peer, row):
        if len(api_stub.commands) == 1:
            raise IsolateLostError('publish lost')
        peer.result(row)

    api_stub.on_send['run'] = send

    def check():
        nonlocal fired
        if not fired:
            fired = True
            try:
                if nested == 'manual':
                    with configured.scope(state=b'y') as reporter:
                        reporter.run('publish')
                elif nested.startswith('setup'):
                    reporter = MutacompManager(settings=configured.settings, prepare=['publish'])
                    if nested == 'setup':
                        with reporter.scope(state=b'y'):
                            pytest.fail('setup succeeded with a lost reply')
                    else:
                        reporter.run('verify', state=b'y', infrastructure_retries=1)
                else:
                    configured.run('publish', state=b'y', infrastructure_retries=int(nested == 'recovered'))
            except IsolateLostError as error:
                if propagation == 'wrap':
                    raise InfrastructureError('reporter failed') from error
                raise
        return False

    token = ConditionToken(check, caching=False, suppress_exceptions=propagation == 'suppress')
    if nested.endswith('recovered'):
        assert configured.run('work', state=b'x', token=token, infrastructure_retries=1).success
        extra = ['verify'] if nested == 'setup_recovered' else []
        assert [row['command'] for row in api_stub.commands] == ['publish', 'publish', *extra, 'work']
    else:
        with pytest.raises(IsolateLostError, match='publish lost'):
            configured.run('work', state=b'x', token=token, infrastructure_retries=1)
        assert [row['command'] for row in api_stub.commands] == ['publish']


@pytest.mark.parametrize('managed', [True, False])
@pytest.mark.parametrize('denied', [True, False])
@pytest.mark.parametrize('cancelled', [True, False])
@pytest.mark.parametrize('entry', ['chain', 'run'])
def test_returned_callback_command_is_part_of_the_interrupted_chain(entry, managed, denied, cancelled, configured, api_stub):  # noqa: PLR0913
    """Keep a completed callback command on the first or a later send failure.

    Setup and a cancelled command both have acknowledgements. Run an independent
    command on the same isolate from another thread in both ownership modes.
    """
    manager = _CapturingManager(settings=configured.settings, prepare=['prepare'])
    prefix = ['first'] if entry == 'chain' else []

    def send(peer, row):
        if row['command'] == 'next':
            if denied:
                raise PermissionDeniedError('denied', 403)
            raise IsolateLostError('lost')
        if row['command'] == 'nested' and cancelled:
            peer.result(row, status='cancelled', returncode=None)
        else:
            peer.result(row)

    api_stub.on_send['run'] = send
    with ThreadPoolExecutor(max_workers=1) as executor:
        def check():
            if manager.allocation is not None and len(api_stub.commands) == 1 + len(prefix) and api_stub.operations[-1]['op'] == 'ack':
                assert manager.allocation.run('nested').success is not cancelled
                assert executor.submit(manager.allocation.run, 'independent').result(timeout=3).success
            return False

        token = ConditionToken(check, caching=False, suppress_exceptions=False)

        def execute():
            if managed:
                getattr(manager, entry)(*prefix, 'next', state=b'x', token=token, infrastructure_retries=0)
            else:
                with manager.scope(state=b'x') as isolate:
                    getattr(isolate, entry)(*prefix, 'next', token=token)

        with pytest.raises(PermissionDeniedError if denied else IsolateChainInterruptedError) as caught:
            execute()
        assert [row.id for row in caught.value.results] == [row['id'] for row in api_stub.commands[:len(prefix) + 2]]


@pytest.mark.parametrize('threaded', [False, True])
def test_raw_allocation_uses_default_timeouts_without_setup(threaded, configured, api_stub):
    """Throng adapters may use the raw allocation hook before running setup.

    Call it without the public get context, directly or on a worker. It
    must use configured timeouts, start no setup commands and close cleanly.
    """
    configured.prepare = ['prepare']
    with ThreadPoolExecutor(max_workers=1) as executor:
        if threaded:
            isolate = executor.submit(configured._get, b'state').result(timeout=3)
        else:
            isolate = configured._get(b'state')
        try:
            assert isolate.get_id().endswith(':' + api_stub.isolate_id)
            reserve = next(r for r in api_stub.requests if r.url.path == '/v1/isolates')
            transfer = json.loads(reserve.content)['transfer']
            assert transfer['provisioning_timeout'] == configured.settings.provisioning_timeout
            assert transfer['transfer_timeout'] == configured.settings.transfer_timeout
            assert not api_stub.commands
        finally:
            isolate.kill()
    assert all(client.is_closed for client in api_stub.clients)
    assert all(channel.closed for channel in api_stub.channels)


@pytest.mark.parametrize('entry', ['run', 'chain'])
def test_restored_traceback_selects_original_receipt(entry, configured, api_stub):
    """A handler may reuse one error in a diagnostic then restore its traceback.

    A rejected DELETE must follow the restored frames, even though the last
    use of the same exception object recorded a different failed command.
    """
    class FailedError(ValueError):
        pass

    def invoke():
        with configured.scope(state=b'x') as isolate:
            try:
                getattr(isolate, entry)('verify', exception=FailedError)
            except FailedError as error:
                original = error.__traceback__
                with pytest.raises(FailedError):
                    isolate.run('audit', exception=error)
                raise error.with_traceback(original) from None

    api_stub.routes['DELETE', f'/v1/isolates/{api_stub.isolate_id}'] = lambda _: httpx.Response(403)
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, stdout=row['command'].encode(), returncode=1)
    with pytest.raises(PermissionDeniedError) as caught:
        invoke()
    assert [row.stdout for row in caught.value.results] == ['verify']


@pytest.mark.parametrize('phase', ['flush', 'middle', 'before', 'previous_call'])
def test_saved_snapshot_error_uses_its_own_chain(phase, configured, api_stub):
    """Re-raise a snapshot error after another ACK in this callback or a later one.

    Preserve the saved exception and include new results only in the outer
    report for its originating chain. A previous standalone snapshot
    and one propagated through a previous command both stay independent.
    """
    api_stub.on_send['snapshot'] = lambda peer, _: peer.control(op='error', kind='snapshot', error='no snapshot')
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, stdout=row['command'].encode())
    saved = []
    with configured.scope(state=b'x') as isolate:
        def remember():
            with pytest.raises(IsolateUnavailableError) as caught:
                isolate.read()
            saved.append(caught.value)

        if phase == 'before':
            remember()
        elif phase == 'previous_call':
            old = ConditionToken(isolate.read, caching=False, suppress_exceptions=False)
            with pytest.raises(IsolateUnavailableError) as caught:
                isolate.run('skipped', token=old)
            saved.append(caught.value)

        def check():
            if api_stub.operations[-1]['op'] != 'ack':
                return False
            if not saved:
                remember()
                if phase == 'middle':
                    return False
                isolate.run('flush')
            raise saved[0]

        token = ConditionToken(check, caching=False, suppress_exceptions=False)
        with pytest.raises(IsolateUnavailableError) as caught:
            isolate.chain('first', 'middle', 'never', token=token)
        expected = [] if phase in ('before', 'previous_call') else ['first', phase]
        assert [row.stdout for row in caught.value.results] == expected
        assert [row.stdout for row in saved[0].results] == expected[:1]


@pytest.mark.parametrize('chaining', ['explicit', 'implicit', 'suppressed'])
def test_closed_callback_error_keeps_its_original_context(chaining, configured, api_stub):
    """An interrupted chain needs its own receipt without modifying a saved error.

    Trigger a closed-isolate error during fallback and compare Python's
    context, cause and suppression flag for each form of exception chaining.
    """
    saved = []
    fallback, cause = ValueError('fallback'), RuntimeError('cause')
    with configured.scope(state=b'x') as isolate:
        def check():
            if api_stub.operations[-1]['op'] != 'ack':
                return False
            isolate.kill()
            try:
                raise fallback
            except ValueError:
                try:
                    isolate.get_benchmarks()
                except IsolateClosedError as error:
                    saved.append(error)
                    if chaining == 'explicit':
                        raise error from cause
                    if chaining == 'suppressed':
                        raise error from None
                    raise

        token = ConditionToken(check, caching=False, suppress_exceptions=False)
        with pytest.raises(IsolateClosedError) as caught:
            isolate.chain('first', 'never', token=token)
    original, = saved
    assert not original.results
    assert [step.id for step in caught.value.results] == [api_stub.commands[0]['id']]
    assert caught.value.__context__ is original.__context__ is fallback
    assert caught.value.__cause__ is (cause if chaining == 'explicit' else None)
    assert caught.value.__suppress_context__ is (chaining != 'implicit')


@pytest.mark.parametrize('outcome', ['success', 'failed', 'cancelled'])
def test_denied_delete_keeps_successful_callback_steps(outcome, configured, api_stub):
    """Include a nested command on cleanup even if the next result is local.

    Retain the synchronous callback receipt across success, an exception
    policy and cancellation, excluding a simultaneous worker's diagnostic.
    """
    def send(peer, row):
        failed = row['command'] == 'last' and outcome == 'failed'
        peer.result(row, stdout=row['command'].encode(), returncode=int(failed))

    api_stub.routes['DELETE', f'/v1/isolates/{api_stub.isolate_id}'] = lambda _: httpx.Response(403)
    api_stub.on_send['run'] = send

    def execute():
        with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(max_workers=1) as executor:
            def check():
                if len(api_stub.commands) == 1 and api_stub.operations[-1]['op'] == 'ack':
                    isolate.run('nested')
                    assert executor.submit(isolate.run, 'observer').result(timeout=3).success
                    return outcome == 'cancelled'
                return False

            token = ConditionToken(check, caching=False, suppress_exceptions=False)
            isolate.chain('first', 'last', token=token, exception=outcome == 'failed')

    with pytest.raises(PermissionDeniedError) as caught:
        execute()
    assert [row.stdout for row in caught.value.results] == ['first', 'nested', None if outcome == 'cancelled' else 'last']


@pytest.mark.parametrize('entry', ['run', 'chain', 'install'])
def test_interrupt_after_stream_acquisition_releases_the_lock(entry, configured, api_stub, monkeypatch):
    """Interrupt right after the first lock acquisition, before the command is sent.

    A worker must be able to acquire the stream afterwards. Release the real
    lock in the test's finally block so even a regression cannot hang pytest.
    """
    with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        stream = isolate._stream

        class Interrupted:
            def acquire(self, **kwargs):
                assert stream.acquire(**kwargs)
                raise KeyboardInterrupt

            release = stream.release

        with monkeypatch.context() as patch:
            patch.setattr(isolate, '_stream', Interrupted())
            with pytest.raises(KeyboardInterrupt):
                getattr(isolate, entry)('never')
        try:
            assert executor.submit(isolate.run, 'next').result(timeout=2).success
        finally:
            with suppress(RuntimeError):
                stream.release()
    assert [row['command'] for row in api_stub.commands] == ['next']


@pytest.mark.parametrize('prefix', [True, False])
@pytest.mark.parametrize('entry', ['run', 'chain'])
def test_foreign_loss_while_waiting_has_separate_receipts(entry, prefix, configured, api_stub):
    """Losing a callback on another isolate also leaves the current reply unread.

    Keep the two errors separate. The caller gets its own setup and command
    receipts and the inner exception retains only the reporter's results.
    """
    def reply(peer, row):
        if row['command'] == 'lost':
            raise IsolateLostError('foreign loss')
        peer.result(row, stdout=row['command'].encode())

    api_stub.on_send['run'] = reply
    with configured.scope(state=b'x') as reporter:
        api_stub.isolate_id = str(uuid4())
        configured.prepare = ['prepare']
        saved = []

        def check():
            if api_stub.operations and api_stub.operations[-1].get('command') == 'pending':
                try:
                    if prefix:
                        reporter.chain('foreign', 'lost')
                    else:
                        reporter.run('lost')
                except IsolateLostError as error:
                    saved.append(error)
                    raise
            return False

        commands = ['pending'] if entry == 'run' else ['first', 'pending']
        token = ConditionToken(check, caching=False, suppress_exceptions=False)
        with pytest.raises(IsolateLostError) as caught:
            getattr(configured, entry)(*commands, state=b'x', token=token, infrastructure_retries=1)
        inner, = saved
        assert [row.stdout for row in inner.results] == (['foreign'] if prefix else [])
        assert isinstance(caught.value, IsolateChainInterruptedError)
        assert [row.stdout for row in caught.value.results] == ['prepare', *commands[:-1]]
        assert caught.value.__cause__.__cause__ is inner
        assert [row['command'] for row in api_stub.commands] == ['prepare', *commands, *(['foreign'] if prefix else []), 'lost']


@pytest.mark.parametrize('entry', ['manual', 'managed'])
def test_loss_propagates_through_two_suppressing_tokens(entry, configured, api_stub):
    """The outer token must see work lost inside an inner token.

    Neither token propagates callback exceptions. The middle command has
    no submission of its own, so it cannot stand in for the missing reply.
    """
    def reply(peer, row):
        if row['command'] == 'publish':
            raise IsolateLostError('publish lost')
        peer.result(row)

    api_stub.on_send['run'] = reply
    with configured.scope(state=b'x') as reporter:
        api_stub.isolate_id = str(uuid4())
        with configured.scope(state=b'y') as middle:
            api_stub.isolate_id = str(uuid4())
            inner = ConditionToken(lambda: reporter.run('publish').success)
            fired = False

            def check():
                nonlocal fired
                if not fired:
                    fired = True
                    middle.run('middle', token=inner)
                return False

            target = configured if entry == 'managed' else middle
            options = {'state': b'x', 'infrastructure_retries': 1} if entry == 'managed' else {}
            with pytest.raises(IsolateLostError, match='publish lost'):
                target.run('work', token=ConditionToken(check), **options)
    assert [row['command'] for row in api_stub.commands] == ['publish']


@pytest.mark.parametrize('handling', ['suppress', 'wrap', 'reused'])
def test_worker_token_preserves_foreign_loss_without_claiming_it(handling, configured, api_stub):
    """A managed callback joins a worker that loses a separate reporting isolate.

    Neither cancellation check propagates exceptions. A fresh loss belongs
    to the reporter alone. Reusing an earlier loss as the worker's explicit
    exit policy must instead allow the healthy outer sequence to finish.
    """
    manager = _CapturingManager(settings=configured.settings)
    jobs = []

    def send(peer, row):
        if row['command'] == 'publish':
            raise IsolateLostError('report lost')
        peer.result(row, stdout=row['command'].encode(), returncode=int(row['command'] == 'exit'))

    def publish():
        reporter.chain('format', 'publish')
        return False

    api_stub.on_send['run'] = send
    with configured.scope(state=b'x') as reporter, ThreadPoolExecutor(1) as executor:
        api_stub.isolate_id = str(uuid4())
        if handling == 'reused':
            # Make the old exception itself a recorded callback failure.
            with pytest.raises(IsolateChainInterruptedError) as earlier:
                configured.run('previous', state=b'z', token=ConditionToken(publish))

        def check():
            if manager.allocation is not None and not jobs and api_stub.operations[-1]['op'] == 'ack':
                if handling == 'reused':
                    job = executor.submit(manager.allocation.run, 'exit', exception=earlier.value)
                else:
                    job = executor.submit(manager.allocation.run, 'nested', token=ConditionToken(publish))
                jobs.append(job)
                try:
                    job.result(timeout=3)
                except IsolateLostError as error:
                    if handling == 'wrap':
                        raise ValueError('report failed') from error
                    raise
            return False

        def execute():
            return manager.chain('first', 'last', state=b'y', token=ConditionToken(check, caching=False), infrastructure_retries=1)

        if handling == 'reused':
            assert [result.stdout for result in execute()] == ['first', 'last']
            assert jobs[0].exception() is earlier.value
        else:
            with pytest.raises(IsolateChainInterruptedError) as caught:
                execute()
            assert caught.value is jobs[0].exception()
            assert reporter._owns_loss(caught.value)
            assert str(caught.value.__cause__) == 'report lost'
            assert [row.stdout for row in caught.value.results] == ['format']
            assert [row['command'] for row in api_stub.commands] == ['first', 'format', 'publish']
    assert len(api_stub.channels) == 2


@pytest.mark.parametrize('queued', [True, False])
def test_worker_loss_while_polling_keeps_both_failures(queued, configured, api_stub):
    """Release a nested token after dispatch so its loss interrupts the reply.

    A queued snapshot forces background polling. In both modes, hold the work
    reply until another poll, which should never happen after a lost report.
    Neither token propagates the exception directly.
    """
    manager = _CapturingManager(settings=configured.settings)
    started, release, waiting = threading.Event(), threading.Event(), threading.Event()
    jobs, snapshots, pending = [], [], []

    def publish():
        started.set()
        assert release.wait(3)
        reporter.chain('format', 'publish')
        return False

    def send(peer, row):
        if row['command'] == 'work':
            pending.append((peer, row))
            if queued:
                snapshots.append(pool.submit(manager.allocation.read))
                assert waiting.wait(3)
        elif row['command'] == 'publish':
            raise IsolateLostError('report lost')
        else:
            peer.result(row, stdout=row['command'].encode())

    def check():
        if manager.allocation is not None and not jobs:
            manager.allocation._stream = _QueuedLock(waiting)
            jobs.append(pool.submit(manager.allocation.run, 'nested', token=ConditionToken(publish)))
            assert started.wait(3)
        elif pending:
            if not release.is_set():
                release.set()
                jobs[0].result(timeout=3)
            else:
                peer, row = pending.pop()
                peer.result(row)
        return False

    api_stub.on_send['run'] = send
    with configured.scope(state=b'x') as reporter, ThreadPoolExecutor(2) as pool:
        api_stub.isolate_id = str(uuid4())
        with pytest.raises(IsolateLostError) as caught:
            manager.run('work', state=b'y', token=ConditionToken(check, caching=False), infrastructure_retries=1)
        assert not caught.value.results
        assert caught.value.__cause__ is jobs[0].exception()
        assert [row.stdout for row in caught.value.__cause__.results] == ['format']
        assert str(caught.value.__cause__.__cause__) == 'report lost'
        if queued:
            assert isinstance(snapshots[0].exception(timeout=3), IsolateLostError)
    assert [row['command'] for row in api_stub.commands] == ['work', 'format', 'publish']
    assert len(api_stub.channels) == 2


@pytest.mark.parametrize('ending', ['handled', 'suppressed', 'explicit'])
def test_delete_after_nested_exception_keeps_both_receipts(ending, configured, api_stub):
    """An acknowledged nested command belongs to the manual call even on exception.

    Exercise both a later ACK and an explicit kill immediately after an
    interrupted callback. Neither may overwrite an earlier receipt.
    """
    def send(peer, row):
        nested = row['command'] == 'nested'
        peer.result(row, stdout=row['command'].encode(), returncode=42 if nested and ending != 'explicit' else 0)

    api_stub.routes['DELETE', f'/v1/isolates/{api_stub.isolate_id}'] = lambda _: httpx.Response(403)
    api_stub.on_send['run'] = send

    def execute():
        with configured.scope(state=b'x') as isolate:
            def check():
                if len(api_stub.commands) == 1 and api_stub.operations[-1]['op'] == 'ack':
                    if ending == 'handled':
                        with pytest.raises(NotSuccessfulRunError):
                            isolate.run('nested', exception=True)
                    else:
                        isolate.run('nested', exception=True)
                        raise ValueError('stop before last')
                return False

            token = ConditionToken(check, caching=False, suppress_exceptions=ending == 'suppressed')
            if ending == 'explicit':
                with pytest.raises(ValueError, match='stop before last'):
                    isolate.chain('first', 'last', token=token)
                isolate.kill()
            else:
                isolate.chain('first', 'last', token=token)

    with pytest.raises(PermissionDeniedError) as caught:
        execute()
    assert [row.stdout for row in caught.value.results] == ['first', 'nested'] + ([] if ending == 'explicit' else ['last'])


@pytest.mark.parametrize('entry', ['worker', 'inline', 'manual'])
@pytest.mark.parametrize('local', [True, False])
def test_denied_delete_reports_only_managed_acks(entry, local, configured, api_stub):
    """A worker must not add a locally skipped step to managed DELETE receipts.

    Join the nested call from the outer token. Compare a real cancellation
    receipt with a pre-cancelled call. Manual scopes retain both kinds.
    """
    manager = _CapturingManager(settings=configured.settings, prepare=['prep'])

    def reply(peer, row):
        if row['command'] == 'cancelled':
            peer.result(row, status='cancelled', returncode=None)
        else:
            peer.result(row)

    api_stub.on_send['run'] = reply
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)
    with ThreadPoolExecutor(1) as executor:
        def check():
            isolate = manager.allocation
            if isolate is not None:
                token = SimpleToken(cancelled=local)
                if entry == 'inline':
                    isolate.run('cancelled', token=token, exception=True)
                else:
                    executor.submit(isolate.run, 'cancelled', token=token, exception=True).result(timeout=3)
            return False

        def execute():
            token = ConditionToken(check, caching=False, suppress_exceptions=False)
            if entry == 'manual':
                with manager.scope(state=b'x') as isolate:
                    isolate.run('never', token=token)
            else:
                manager.run('never', state=b'x', token=token)

        with pytest.raises(PermissionDeniedError) as caught:
            execute()

    assert isinstance(caught.value.__context__, NotSuccessfulRunError)
    assert [row['command'] for row in api_stub.commands] == ['prep'] + ([] if local else ['cancelled'])
    expected = [row['id'] for row in api_stub.commands]
    if local and entry == 'manual':
        expected.append(None)
    assert [row.id for row in caught.value.results] == expected


@pytest.mark.parametrize('outer', ['manual', 'run', 'chain'])
def test_denied_delete_keeps_the_managed_prefix_on_worker_failure(outer, configured, api_stub):
    """Keep the whole attempt when DELETE fails after an acknowledged worker error.

    A token joins another thread on the same isolate. The worker has its own
    report. A manual scope must still ignore a later independent diagnostic.
    """
    manager = _CapturingManager(settings=configured.settings, prepare=['prep'])
    prefix = ['prep'] if outer == 'run' else ['prep', 'first']

    def reply(peer, row):
        peer.result(row, stdout=row['command'].encode(), returncode=int(row['command'] == 'verify'))

    api_stub.on_send['run'] = reply
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)
    failures = []
    with ThreadPoolExecutor(1) as executor:
        def check():
            isolate = manager.allocation
            if isolate is not None and len(api_stub.commands) == len(prefix) and api_stub.operations[-1]['op'] == 'ack':
                worker = executor.submit(isolate.chain, 'format', 'verify', exception=True)
                failures.append(worker.exception(timeout=3))
                worker.result()
            return False

        def execute():
            token = ConditionToken(check, caching=False, suppress_exceptions=False)
            if outer == 'manual':
                with manager.scope(state=b'x') as isolate:
                    try:
                        isolate.chain('first', 'never', token=token)
                    finally:
                        isolate.run('audit')
            else:
                getattr(manager, outer)(*prefix[1:], 'never', token=token, state=b'x')

        with pytest.raises(PermissionDeniedError) as caught:
            execute()

    original, = failures
    assert isinstance(original, NotSuccessfulRunError)
    assert caught.value.__context__ is original
    assert manager.allocation._attempt is None
    expected = [*prefix, 'format', 'verify']
    assert [row.stdout for row in caught.value.results] == expected
    assert [row['command'] for row in api_stub.commands] == expected + (['audit'] if outer == 'manual' else [])


@pytest.mark.parametrize('entry', ['chain', 'run', 'read', 'read_renew', 'read_refused', 'get_benchmarks'])
@pytest.mark.parametrize('outer', ['manual', 'run', 'chain', 'policy', 'manual_policy'])
def test_failed_worker_keeps_independent_receipts(entry, outer, configured, api_stub):
    """A worker's error must keep the caller's earlier steps separate.

    Join the worker from a token after setup or after the first command,
    or from an exception constructor after the failing command's ACK.
    Check both the manager's report and the exception retained by the Future.
    Compare rejected renewal and direct 403 with a refused snapshot
    that keeps the channel open.
    """
    manager = _CapturingManager(settings=configured.settings, prepare=['prep'])
    prefix = [] if outer == 'run' else ['work' if outer.endswith('policy') else 'first']

    def send(peer, row):
        if row['command'] == 'publish':
            raise PermissionDeniedError('refused', 403)
        peer.result(row, stdout=row['command'].encode(), returncode=int(row['command'] == 'work'))

    def deny_snapshot(peer, _row):
        if entry == 'read_refused':
            return peer.control(op='error', kind='snapshot', error='no snapshot')
        if entry == 'read_renew':
            manager.allocation._transfer.lease._failure = PermissionDeniedError('refused', 403)
            raise IsolateLostError('renewal interrupted snapshot')
        raise PermissionDeniedError('refused', 403)

    api_stub.on_send['run'] = send
    api_stub.on_send['snapshot'] = deny_snapshot
    steps = ['format'] if entry == 'chain' else []
    commands = [*steps, 'publish'] if entry in ('chain', 'run') else []
    failures = []
    with ThreadPoolExecutor(max_workers=1) as executor:
        def check():
            isolate = manager.allocation
            if isolate is not None and len(api_stub.commands) == 1 + len(prefix) and api_stub.operations[-1]['op'] == 'ack':
                if entry == 'get_benchmarks':
                    isolate._transfer.lease._failure = PermissionDeniedError('refused', 403)
                worker = executor.submit(getattr(isolate, 'read' if entry.startswith('read') else entry), *commands)
                failures.append(worker.exception(timeout=3))
                worker.result(timeout=3)
            return False

        class PolicyError(Exception):
            def __init__(self, message):
                check()
                super().__init__(message)

        def execute():
            token = ConditionToken(check, caching=False, suppress_exceptions=False)
            if outer.endswith('policy'):
                entrypoint = 'scope' if outer == 'manual_policy' else 'managed'
                _run_diagnostic_command(manager, entrypoint, SimpleToken(), PolicyError)
            elif outer == 'manual':
                with manager.scope(state=b'x') as isolate:
                    isolate.chain('first', 'never', token=token)
            else:
                getattr(manager, outer)(*prefix, 'never', token=token, state=b'x')

        with pytest.raises(IsolateUnavailableError if entry == 'read_refused' else PermissionDeniedError) as caught:
            execute()
    original, = failures
    assert [row.stdout for row in caught.value.results] == ['prep', *prefix, *steps]
    assert [row.stdout for row in original.results] == steps


@pytest.mark.usefixtures('paused_cyclic_gc')
@pytest.mark.parametrize('suppress_errors', [False, True])
@pytest.mark.parametrize('stage', ['first', 'nested', 'managed', 'retry', 'retry_bad_id'])
def test_reporter_loss_during_preflight_is_not_a_retryable_api_error(stage, suppress_errors, configured, api_stub):
    """A lost callback at auth check cannot be resolved by a new reservation.

    Corrupt a reporter reply between the two preflight requests. When this
    happens during a retry, retain the earlier loss and its completed prefix
    as well as the reporter error. Before the first submission, dropping
    the exception must release the unsent state without cyclic collection.
    Nest either another callback or a managed command to check that
    neither traceback keeps the enclosing loss and the archive alive.
    """
    class State(bytes):
        pass

    class Marker:
        pass

    def send(peer, row):
        if row['command'] == 'publish':
            if stage == 'retry':
                raise IsolateLostError('reporter lost')
            peer.control(op='result', id='wrong')
        elif row['command'] == 'lost':
            raise IsolateLostError('lost')
        else:
            peer.result(row, stdout=row['command'].encode())

    api_stub.on_send['run'] = send
    with configured.scope(state=b'x') as reporter:
        api_stub.isolate_id = str(uuid4())
        api_stub.requests.clear()
        fired = False
        first = stage in {'first', 'nested', 'managed'}

        def check():
            nonlocal fired
            attempts = sum(request.url.path == '/v1/auth/check' for request in api_stub.requests)
            if not fired and attempts == (1 if first else 2):
                fired = True
                if stage == 'nested':
                    callback_call(lambda: reporter.run('publish'))
                elif stage == 'managed':
                    configured.run('publish', state=b'x', infrastructure_retries=0)
                else:
                    reporter.run('publish')
            return False

        token = ConditionToken(check, caching=False, suppress_exceptions=suppress_errors)
        commands = ['work'] if first else ['first', 'lost']
        state = State(b'x')
        state.marker = Marker()
        marker = weakref.ref(state.marker)
        with pytest.raises(IsolateLostError) as caught:
            configured.chain(*commands, state=state, token=token, infrastructure_retries=2)
        if first:
            assert isinstance(caught.value, ChannelProtocolError)
            assert [row['command'] for row in api_stub.commands] == ['publish']
            del state, caught
            assert marker() is None
        else:
            assert [row.stdout for row in caught.value.results] == ['first']
            assert isinstance(caught.value.__cause__, IsolateLostError if stage == 'retry' else ChannelProtocolError)
            assert [row['command'] for row in api_stub.commands] == [*commands, 'publish']


@pytest.mark.parametrize('conflict', ['lease', 'archive', 'frame'])
def test_upload_failure_cannot_overwrite_a_lost_callback(conflict, configured, api_stub):
    """The state upload and a token's command on another isolate can both fail.

    Fail the new isolate immediately after its header. For the in-flight
    case, simulate the channel polling the token during a binary send while
    the pending reader finishes with an archive rejection. The lost command
    must remain visible even when the token swallows its exception.
    """
    with configured.scope(state=b'x') as reporter:
        api_stub.isolate_id = str(uuid4())
        path = '/v1/isolates/' + api_stub.isolate_id
        api_stub.operations.clear()
        api_stub.requests.clear()
        sending = False

        def failed(_):
            del api_stub.routes['GET', path]  # A fresh reservation would succeed.
            return httpx.Response(200, json={
                'id': api_stub.isolate_id, 'status': 'failed',
                'error': NO_SPACE if conflict == 'archive' else 'agent_lease_expired',
            })

        def connect(peer):
            original = peer.send

            def send(frame, timeout):
                nonlocal sending
                if frame.startswith(b'B'):
                    sending = True
                    peer.early_reply = b'J{"op":"error","kind":"state"}'
                    peer.check_wait()
                original(frame, timeout)

            peer.send = send

        def publish(peer, row):
            if row['command'] == 'publish':
                raise IsolateLostError('reporter lost')
            peer.result(row)

        def check():
            if not api_stub.commands and api_stub.operations and (conflict != 'frame' or sending):
                reporter.run('publish')
            return False

        api_stub.on_send['run'] = publish
        if conflict == 'frame':
            api_stub.on_connect = connect
        else:
            api_stub.routes['GET', path] = failed
        with pytest.raises(IsolateLostError, match='reporter lost'):
            configured.run('work', state=b'y', token=ConditionToken(check, caching=False), infrastructure_retries=1)
        assert [row['command'] for row in api_stub.commands] == ['publish']
        assert sum(row.method == 'POST' and row.url.path == '/v1/isolates' for row in api_stub.requests) == 1


@pytest.mark.parametrize('denied', [True, False])
def test_interrupted_retry_keeps_caller_exception_as_cause(denied, configured, api_stub):
    """Keep the caller's exception visible when a retry fails before the lost step.

    The second prefix returns a nonzero exit code. A failed DELETE adds a
    cleanup error between the unresolved command and the selected exit policy.
    """
    selected = IsolateLeaseExpiredError('caller policy')
    selected.__cause__ = cause = ValueError('caller cause')

    def send(peer, row):
        if row['command'] == 'write':
            raise IsolateLostError('unconfirmed')
        peer.result(row, returncode=int(len(api_stub.commands) > 1), stdout=b'prefix')

    def delete(_):
        return httpx.Response(403 if denied and len(api_stub.commands) == 3 else 202)

    api_stub.on_send['run'] = send
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = delete
    with pytest.raises(IsolateChainInterruptedError) as caught:
        configured.chain('prefix', 'write', state=b'x', exception=selected, infrastructure_retries=1)
    assert [row['command'] for row in api_stub.commands] == ['prefix', 'write', 'prefix']
    assert [row.returncode for row in caught.value.results] == [0]
    failure = caught.value.__cause__
    if denied:
        assert isinstance(failure, PermissionDeniedError)
        assert [row.returncode for row in failure.results] == [1]
        failure = failure.__context__
    assert failure is selected
    assert failure.__cause__ is cause


@pytest.mark.parametrize('prior', [False, True])
@pytest.mark.parametrize('mode', ['direct', 'detached', 'diagnose', 'inline_diagnose'])
def test_delete_after_callback_waits_for_failed_worker(prior, mode, configured, api_stub):
    """A denied DELETE retains the failed callback's worker receipts exactly once.

    Propagate a worker exception after a diagnostic or without its traceback. A failure
    from a previous call may be re-raised during this token check but must not
    contribute its old results.
    """
    def send(peer, row):
        peer.result(row, stdout=row['command'].encode(), returncode=7 if row['command'] == 'verify' else 0)

    def execute():
        with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(max_workers=1) as executor:
            def fail():
                if mode == 'inline_diagnose':
                    with pytest.raises(NotSuccessfulRunError) as caught:
                        isolate.chain('format', 'verify', exception=True)
                    return caught.value
                worker = executor.submit(isolate.chain, 'format', 'verify', exception=True)
                error = worker.exception(timeout=3)
                assert isinstance(error, NotSuccessfulRunError)
                return error

            saved = fail() if prior else None

            def check():
                if api_stub.commands and api_stub.commands[-1]['command'] == 'first' and api_stub.operations[-1]['op'] == 'ack':
                    error = saved or fail()
                    if mode.endswith('diagnose'):
                        assert isolate.run('audit').success
                    raise error.with_traceback(None) if mode == 'detached' else error
                return False

            isolate.chain('first', 'never', token=ConditionToken(check, caching=False, suppress_exceptions=False))

    api_stub.on_send['run'] = send
    api_stub.routes['DELETE', f'/v1/isolates/{api_stub.isolate_id}'] = lambda _: httpx.Response(403)
    with pytest.raises(PermissionDeniedError) as caught:
        execute()
    assert isinstance(caught.value.__context__, NotSuccessfulRunError)
    previous = ['first', 'audit'] if mode.endswith('diagnose') else ['first']
    assert [row.stdout for row in caught.value.results] == (previous if prior else ['first', 'format', 'verify'])


@pytest.mark.parametrize('suppress_errors', [True, False])
@pytest.mark.parametrize('entry', ['chain', 'run'])
def test_nested_token_propagates_entire_interrupted_command(entry, suppress_errors, configured, api_stub):
    """The outer token needs the middle command's interruption, including its cause.

    Interrupt the middle operation during a wait on a second isolate. Retain
    the distinct confirmed receipts even if both token handlers suppress errors.
    """
    def send(peer, row):
        if row['command'] == 'publish':
            raise IsolateLostError('publish lost')
        peer.result(row, stdout=row['command'].encode())

    api_stub.on_send['run'] = send
    with configured.scope(state=b'x') as reporter:
        api_stub.isolate_id = str(uuid4())
        with configured.scope(state=b'y') as middle:
            api_stub.isolate_id = str(uuid4())
            prefix = ['first'] if entry == 'chain' else []

            def inner():
                if api_stub.operations[-1].get('command') == 'pending':
                    reporter.chain('format', 'publish')
                return False

            def outer():
                if not api_stub.commands:
                    token = ConditionToken(inner, caching=False, suppress_exceptions=suppress_errors)
                    getattr(middle, entry)(*prefix, 'pending', token=token)
                return False

            token = ConditionToken(outer, caching=False, suppress_exceptions=suppress_errors)
            with pytest.raises(IsolateLostError) as caught:
                configured.run('never', state=b'z', token=token, infrastructure_retries=1)
            assert [row.stdout for row in caught.value.results] == prefix
            pending = caught.value.__cause__ if prefix else caught.value
            assert [row.stdout for row in pending.__cause__.results] == ['format']
            assert str(pending.__cause__.__cause__) == 'publish lost'
            assert [row['command'] for row in api_stub.commands] == [*prefix, 'pending', 'format', 'publish']


@pytest.mark.parametrize('nested_chain', [True, False])
def test_callback_preserves_enriched_first_loss_before_later_diagnostics(nested_chain, configured, api_stub):
    """An interrupted prefix and a later independent loss must stay distinct.

    Trigger the first loss from another token on the same isolate, then
    suppress both failures. Only the first operation belongs to this report.
    """
    def send(peer, row):
        if row['command'] in ('lost', 'later'):
            raise IsolateLostError(row['command'])
        peer.result(row, stdout=row['command'].encode())

    api_stub.on_send['run'] = send
    with configured.scope(state=b'x') as middle:
        api_stub.isolate_id = str(uuid4())
        with configured.scope(state=b'y') as other:
            def check():
                if api_stub.operations[-1]['op'] == 'ack':
                    if nested_chain:
                        middle.chain('format', 'lost')
                    else:
                        middle.run('lost')
                return False

            def outer():
                if not api_stub.commands:
                    with suppress(IsolateLostError):
                        middle.chain('first', 'never', token=ConditionToken(check, caching=False))
                    with suppress(IsolateLostError):
                        other.run('later')
                return False

            with pytest.raises(IsolateChainInterruptedError) as caught:
                configured.run('work', token=ConditionToken(outer), state=b'z')
            expected = ['first', 'format'] if nested_chain else ['first']
            assert [row.stdout for row in caught.value.results] == expected
            assert str(caught.value.__cause__) == 'lost'
            assert [row['command'] for row in api_stub.commands] == [*expected, 'lost', 'later']


@pytest.mark.parametrize('submitted', [False, True])
@pytest.mark.parametrize('suppress_errors', [False, True])
def test_expired_reporter_keeps_setup_receipts(submitted, suppress_errors, configured, api_stub):
    """The callback must propagate the final interruption including setup receipts.

    Expire the prepared reporter just before its first command or inside
    the send. The reporter can lose its lease before or after submission,
    and the outer manager must never allocate a replacement for that loss.
    """
    def send(peer, row):
        if row['command'] == 'publish':
            reporter._transfer.lease._deadline = 0
        peer.result(row, stdout=row['command'].split()[-1].encode())

    configured.packages, configured.prepare = ['pkg'], ['prepare']
    api_stub.on_send['run'] = send
    with configured.scope(state=b'x') as reporter:
        if not submitted:
            reporter._transfer.lease._deadline = 0
        token = ConditionToken(lambda: reporter.run('publish').success, suppress_exceptions=suppress_errors)
        with pytest.raises(IsolateChainInterruptedError) as caught:
            configured.run('never', state=b'y', token=token, infrastructure_retries=1)
        assert isinstance(caught.value.__cause__, IsolateLeaseExpiredError)
        assert [row.stdout for row in caught.value.results] == ['pkg', 'prepare']
    assert len(api_stub.commands) == 2 + int(submitted)
    assert len(api_stub.channels) == 1


@pytest.mark.parametrize('entry', ['run', 'chain'])
def test_kill_in_flight_cannot_hide_a_reporter_loss(entry, configured, api_stub):
    """A worker closes the reporting isolate during its nested command.

    The token suppresses exceptions. The pending command still needs a
    visible loss, while subsequent calls see the explicitly closed isolate.
    """
    with configured.scope(state=b'x') as reporter, ThreadPoolExecutor(max_workers=1) as executor:
        prefix = ['first'] if entry == 'chain' else []

        def send(peer, row):
            if row['command'] == 'publish':
                executor.submit(reporter.kill).result(timeout=3)
            else:
                peer.result(row, stdout=row['command'].encode())

        def check():
            if not api_stub.commands:
                getattr(reporter, entry)(*prefix, 'publish')
            return False

        api_stub.on_send['run'] = send
        with pytest.raises(IsolateLostError) as caught:
            configured.run('never', state=b'y', token=ConditionToken(check), infrastructure_retries=1)
        assert [row.stdout for row in caught.value.results] == prefix
        with pytest.raises(IsolateClosedError):
            reporter.run('again')
    assert [row['command'] for row in api_stub.commands] == [*prefix, 'publish']


@pytest.mark.parametrize(('entry', 'prefix'), [('chain', True), ('chain', False), ('run', False)])
def test_first_loss_keeps_only_its_isolate_results(entry, prefix, configured, api_stub):
    """Two suppressed losses in one token must not mix independent results.

    The reporter fails first. Losing the caller during the same check must
    not attach its earlier command or preparation to the reporter's error.
    """
    def send(peer, row):
        if row['command'] in ('publish', 'later'):
            raise IsolateLostError(row['command'])
        peer.result(row, stdout=row['command'].encode())

    api_stub.on_send['run'] = send
    with configured.scope(state=b'x') as reporter:
        api_stub.isolate_id = str(uuid4())
        configured.prepare = ['prepare']
        with configured.scope(state=b'y') as caller:
            def check():
                if api_stub.operations[-1]['op'] == 'ack' and api_stub.commands[-1]['command'] == before[-1]:
                    with suppress(IsolateLostError):
                        if prefix:
                            reporter.chain('format', 'publish')
                        else:
                            reporter.run('publish')
                    with suppress(IsolateLostError):
                        caller.run('later')
                return False

            before = ['prepare', 'first'] if entry == 'chain' else ['prepare']
            with pytest.raises(IsolateLostError) as caught:
                getattr(caller, entry)(*before[1:], 'never', token=ConditionToken(check, caching=False))
            expected = ['format'] if prefix else []
            assert [row.stdout for row in caught.value.results] == expected
            assert isinstance(caught.value, IsolateChainInterruptedError) == prefix
            assert str(caught.value.__cause__ if prefix else caught.value) == 'publish'
            assert [row['command'] for row in api_stub.commands] == [*before, *expected, 'publish', 'later']


def test_unrelated_loss_cannot_replace_a_closed_channel_report(configured, api_stub):
    """Keep the first diagnostic unless its own underlying loss arrives.

    Lose one isolate before the callback, then probe it twice and lose another
    isolate in that callback. Neither later error explains the first failure.
    """
    def lose(_peer, row):
        raise IsolateLostError(row['command'])

    api_stub.on_send['run'] = lose
    with configured.scope(state=b'x') as closed:
        api_stub.isolate_id = str(uuid4())
        with configured.scope(state=b'y') as other:
            with pytest.raises(IsolateLostError, match='earlier'):
                closed.run('earlier')
            observed = []

            def check():
                for isolate in (closed, closed, other):
                    with pytest.raises(IsolateLostError) as error:
                        isolate.run('probe')
                    observed.append(error.value)
                return False

            with pytest.raises(IsolateLostError) as caught:
                configured.run('never', state=b'z', token=ConditionToken(check, suppress_exceptions=False))
            assert caught.value is observed[0]
    assert [row['command'] for row in api_stub.commands] == ['earlier', 'probe']


@pytest.mark.parametrize('entry', ['run', 'chain', 'read'])
def test_worker_error_can_cross_process_boundary(entry, configured, api_stub):
    """A process pool must deliver the actual error and confirmed results.

    Round-trip the worker exception through pickle to check that the
    internal owner marker does not capture thread-local isolate state.
    """
    def send(peer, row):
        if row['command'] == 'lost':
            raise IsolateLostError('lost reply')
        peer.result(row, stdout=b'done')

    api_stub.on_send['run'] = send
    api_stub.on_send['snapshot'] = lambda peer, _: peer.control(op='error', kind='snapshot', error='no snapshot')
    args = {'run': ('lost',), 'chain': ('first', 'lost'), 'read': ()}
    with configured.scope(state=b'x') as isolate, pytest.raises(IsolateUnavailableError) as caught:
        getattr(isolate, entry)(*args[entry])
    restored = pickle.loads(pickle.dumps(caught.value))
    assert type(restored) is type(caught.value)
    assert str(restored) == str(caught.value)
    assert [row.stdout for row in restored.results] == (['done'] if entry == 'chain' else [])


@pytest.mark.parametrize('status', [401, 403])
@pytest.mark.parametrize('outcome', ['empty', 'closed', 'callback', 'between'])
def test_renewal_denial_survives_cleanup_by_another_observer(outcome, status, configured, api_stub, monkeypatch):
    """Let a diagnostics caller handle a renewal refusal before the command resumes.

    Pause a poll, a cancellation callback or the gap between steps while diagnostics
    closes the isolate. Both observers need independent reports. A separate
    lost command from the callback still takes priority over the refusal.
    """
    paused, resume = threading.Event(), threading.Event()
    allocated, get = [], configured.get
    expected = InvalidTokenError if status == 401 else PermissionDeniedError

    def capture(*args, **kwargs):
        isolate = get(*args, **kwargs)
        allocated.append(isolate)
        api_stub.on_receive = None if outcome == 'between' else receive
        return isolate

    def observe_denial():
        api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/renew'] = lambda _: httpx.Response(status)
        paused.set()
        assert resume.wait(5)

    def receive(_peer, _timeout):
        observe_denial()
        if outcome == 'closed':
            raise IsolateLostError('closed during read')

    def check():
        if outcome == 'between' and api_stub.commands and api_stub.operations[-1]['op'] == 'ack':
            observe_denial()
        if outcome == 'callback' and len(api_stub.commands) == 2:
            observe_denial()
            raise IsolateLostError('lost callback command')
        return False

    monkeypatch.setattr(configured, 'get', capture)
    configured.prepare = [] if outcome == 'between' else ['prepare']
    configured.settings.renew_interval = 0.05
    with ThreadPoolExecutor(1) as pool:
        token = ConditionToken(check, caching=False, suppress_exceptions=False)
        commands = ('prepare', 'work') if outcome == 'between' else ('work',)
        command = pool.submit(configured.chain, *commands, token=token, state=b'x', infrastructure_retries=1)
        try:
            assert paused.wait(5)
            isolate, = allocated
            assert isolate._transfer.lease._stop.wait(5)
            with pytest.raises(expected) as diagnostic:
                isolate.get_benchmarks()
        finally:
            resume.set()
        failure = command.exception(timeout=5)
    assert [row['command'] for row in api_stub.commands] == (['prepare'] if outcome == 'between' else ['prepare', 'work'])
    if outcome == 'callback':
        assert isinstance(failure, IsolateLostError)
        assert failure._callback_origin is not None
    else:
        assert isinstance(failure, expected)
        assert failure is not diagnostic.value
        assert failure.status_code == diagnostic.value.status_code == status
    assert not diagnostic.value.results
    assert [row.id for row in failure.results] == [api_stub.commands[0]['id']]
    assert sum(row.method == 'DELETE' for row in api_stub.requests) == 1


@pytest.mark.parametrize(('status', 'expected'), [(401, InvalidTokenError), (403, PermissionDeniedError)])
@pytest.mark.parametrize('entry', ['chain', 'install'])
def test_manual_prefix_survives_renewal_denial_in_another_thread(entry, status, expected, configured, api_stub):
    """A known refusal between steps must not invite a retry of the first step.

    After the first ACK let diagnostics dispose of the isolate, then resume
    the manual call. Only this call owns the result and a later call sees loss.
    """
    configured.settings.renew_interval = 0.05
    diagnostics = []
    with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(1) as pool:
        def check():
            if not diagnostics and api_stub.operations[-1]['op'] == 'ack':
                api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/renew'] = lambda _: httpx.Response(status)
                assert isolate._transfer.lease._stop.wait(5)
                diagnostics.append(pool.submit(isolate.get_benchmarks).exception(timeout=5))
            return False

        with pytest.raises(expected) as caught:
            getattr(isolate, entry)('prepare', 'never', token=ConditionToken(check, caching=False, suppress_exceptions=False))
        diagnostic, = diagnostics
        assert isinstance(diagnostic, expected)
        assert diagnostic is not caught.value
        assert caught.value.status_code == diagnostic.status_code == status
        assert not diagnostic.results
        first, = api_stub.commands
        assert first['command'].split()[-1] == 'prepare'
        assert [row.id for row in caught.value.results] == [first['id']]
        with pytest.raises(IsolateLostError) as later:
            isolate.run('again')
        assert not later.value.results
    assert len(api_stub.commands) == 1
    assert sum(row.method == 'DELETE' for row in api_stub.requests) == 1


@pytest.mark.parametrize(('status', 'expected'), [(401, InvalidTokenError), (403, PermissionDeniedError)])
def test_concurrent_renewal_denials_keep_independent_results(status, expected, configured, api_stub, monkeypatch):
    """A single renewal failure must give each concurrent chain its own report.

    Pause both workers in the lease check after their first ACK. Release
    the renewal response and let A finish reporting before B checks it.
    """
    revoke = threading.Event()
    first_done = threading.Event()
    checking = threading.Barrier(2, action=revoke.set, timeout=5)
    worker = threading.local()

    def renew(_):
        assert revoke.wait(5)
        return httpx.Response(status)

    configured.settings.renew_interval = 0.05
    api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/renew'] = renew
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, stdout=row['command'].encode())
    api_stub.on_send['ack'] = lambda *_: setattr(worker, 'confirmed', True)
    with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(max_workers=2) as pool:
        lease = isolate._transfer.lease
        check = lease.check

        def check_after_ack():
            if getattr(worker, 'confirmed', False):
                checking.wait()
                assert lease._stop.wait(5)
                if worker.command == 'B':
                    assert first_done.wait(5)
            return check()

        def run(command):
            worker.command = command
            isolate.chain(command, 'never')

        monkeypatch.setattr(lease, 'check', check_after_ack)
        first = pool.submit(run, 'A')
        first.add_done_callback(lambda _: first_done.set())
        second = pool.submit(run, 'B')
        for future, command in [(first, 'A'), (second, 'B')]:
            error = future.exception(timeout=8)
            assert isinstance(error, expected)
            assert error.status_code == status
            assert [row.stdout for row in error.results] == [command]
    assert len(api_stub.commands) == 2


def test_late_ack_does_not_retain_output_after_disposal(configured, api_stub):
    """Let DELETE finish between sending ACK and recording the command's result.

    The command still succeeds, but the closed isolate has no future DELETE
    to report and must release the result once the caller drops it.
    """
    with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(1) as worker:
        api_stub.on_send['ack'] = lambda *_: worker.submit(isolate.kill).result(timeout=3)
        result = isolate.run('work')
        assert result.success
        output = weakref.ref(result)
        del result
    gc.collect()
    assert isolate._api._client.is_closed
    assert output() is None


@pytest.mark.parametrize('snapshot', [False, True])
def test_disposal_releases_unclaimed_setup(snapshot, configured):
    """Closing after setup or a snapshot must release unclaimed preparation output.

    Keep the closed isolate alive and track its acknowledged setup result.
    Neither path claims preparation through run, chain or install.
    """
    configured.prepare = ['prepare']
    with configured.scope(state=b'x') as isolate:
        result = weakref.ref(isolate._cleanup_results[0])
        if snapshot:
            isolate.read()
    gc.collect()
    assert isolate._api._client.is_closed
    assert result() is None


def test_parallel_manual_calls_claim_setup_once(configured, api_stub, monkeypatch):
    """Concurrent calls must not both report the same preparation.

    Pause both threads after reading the setup field, as can happen without
    the GIL. Both token checks fail before send so only the owner of the
    preparation has any confirmed output to report.
    """
    configured.prepare = ['prepare']
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, stdout=row['command'].encode())
    barrier = threading.Barrier(2, timeout=5)

    def read(isolate, name):
        value = object.__getattribute__(isolate, name)
        if name == '_prepared':
            barrier.wait()
        return value

    def reject():
        raise InfrastructureError('token failed')

    with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(2) as pool:
        monkeypatch.setattr(MutacompIsolate, '__getattribute__', read)
        calls = [
            pool.submit(entry, 'never', token=ConditionToken(reject, suppress_exceptions=False))
            for entry in (isolate.run, isolate.chain)
        ]
        errors = [call.exception(timeout=8) for call in calls]
        assert sorted([row.stdout for row in getattr(error, 'results', ())] for error in errors) == [[], ['prepare']]
        assert {type(error) for error in errors} == {InfrastructureError, MutacompError}
    assert len(api_stub.commands) == 1


@pytest.mark.parametrize('entry', ['run', 'chain', 'install'])
@pytest.mark.parametrize('stage', ['lease', 'send', 'callback', 'later'])
def test_manual_work_owns_setup_only_on_first_call(stage, entry, configured, api_stub):
    """The first manual operation includes setup ACKs even if admission fails.

    Reject renewal, interrupt the token or deny a send after a confirmed
    prefix. A later independent call must keep only its own prefix.
    """
    configured.packages, configured.prepare = ['pkg'], ['prepare']
    interrupted = InfrastructureError('callback failed')

    def check():
        if stage == 'callback':
            raise interrupted
        return False

    def send(peer, row):
        word = row['command'].split()[-1]
        if word == 'work':
            raise PermissionDeniedError('denied', 403)
        peer.result(row, stdout=word.encode())

    api_stub.on_send['run'] = send
    with configured.scope(state=b'x') as isolate:
        if stage == 'lease':
            isolate._transfer.lease._failure = InvalidTokenError('revoked', 401)
        if stage == 'later':
            isolate.run('previous')
        prefix = ['first'] if entry != 'run' and stage in ('send', 'later') else []
        token = ConditionToken(check, suppress_exceptions=False)
        expected = {'lease': InvalidTokenError, 'callback': MutacompError}.get(stage, PermissionDeniedError)
        with pytest.raises(expected) as caught:
            getattr(isolate, entry)(*prefix, 'work', token=token)
        if stage == 'callback':
            assert caught.value.__cause__ is interrupted
        setup = [] if stage == 'later' else ['pkg', 'prepare']
        assert [row.stdout for row in caught.value.results] == [*setup, *prefix]


@pytest.mark.parametrize('source', ['manual', 'between', 'nested', 'policy'])
def test_delete_denial_cannot_hide_a_lost_reporter(source, configured, api_stub, monkeypatch):
    """Losing a different isolate takes priority over a denied DELETE.

    Interrupt a report from the body, a token or the exit policy. The nested
    token suppresses ordinary exceptions, so masking loss would launch work.
    In the policy case sample the outer tar during DELETE. Losing a different
    command does not permit replaying the outer one or retaining its tar.
    """
    references = _track_initial_state(configured, monkeypatch)
    alive = []

    def deny(_request):
        gc.collect()
        alive.append(references[0]() is not None)
        return httpx.Response(403)

    lost = IsolateLostError('publish lost')

    def send(peer, row):
        if row['command'] == 'publish':
            raise lost
        peer.result(row, returncode=int(source == 'policy'))

    api_stub.on_send['run'] = send
    with configured.scope(state=b'x') as reporter:
        api_stub.isolate_id = str(uuid4())
        path = f'/v1/isolates/{api_stub.isolate_id}'
        api_stub.routes['DELETE', path] = lambda _: httpx.Response(403)

        class PolicyError(ValueError):
            def __init__(self, message):
                reporter.run('publish')
                super().__init__(message)

        def report():
            if api_stub.operations and api_stub.operations[-1]['op'] == 'ack':
                reporter.run('publish')
            return False

        def chain():
            if not api_stub.commands:
                try:
                    configured.chain('first', 'never', state=b'y', token=ConditionToken(report, caching=False))
                finally:
                    api_stub.isolate_id = str(uuid4())  # A mistaken outer allocation would succeed.
            return False

        def execute():
            if source == 'manual':
                with configured.scope(state=b'y') as isolate:
                    isolate.run('first')
                    reporter.run('publish')
            elif source == 'policy':
                api_stub.routes['DELETE', path] = deny
                configured.run('first', exception=PolicyError)
            elif source == 'nested':
                configured.run('outer', state=b'z', token=ConditionToken(chain))
            else:
                chain()

        with pytest.raises(InfrastructureError) as caught:
            execute()
        assert caught.value is lost
        assert not caught.value.results
        assert [row['command'] for row in api_stub.commands] == ['first', 'publish']
        assert sum(r.method == 'DELETE' and r.url.path == path for r in api_stub.requests) == 1
        if source == 'policy':
            assert len(references) == 1
            assert alive == [False]


@pytest.mark.parametrize('stage', ['limit', 'upload', 'prepare', 'work'])
@pytest.mark.parametrize('nested', [False, True])
def test_lost_command_during_retry_check_survives_outer_token(nested, stage, configured, api_stub):
    """A failed preflight must not mask a command lost by the retry check.

    Run directly and from a suppressing token. Lose the limit or the upload
    before sending a command, then lose the reporter's second step. If an
    actual setup or work command went missing first, preserve it instead.
    """
    original = IsolateLostError('first command lost')
    reporter_loss = IsolateLostError('report lost')
    retry = threading.Event()

    def reject_limit(_):
        retry.set()
        return httpx.Response(200, json=0)

    def drop_upload(_peer, _row):
        retry.set()
        raise IsolateLostError('upload lost')

    def send(peer, row):
        if row['command'] in {'work', 'prepare'}:
            retry.set()
            raise original
        if row['command'] == 'publish':
            raise reporter_loss
        peer.result(row, stdout=row['command'].encode())

    api_stub.on_send['run'] = send
    with configured.scope(state=b'x') as reporter, configured.scope(state=b'y') as caller:
        if stage == 'limit':
            api_stub.routes['GET', '/v1/artifacts/limit'] = reject_limit
        elif stage == 'upload':
            api_stub.on_send['state'] = drop_upload
        elif stage == 'prepare':
            configured.prepare = ['prepare']

        def report():
            if retry.is_set():
                reporter.chain('format', 'publish')
            return False

        def invoke():
            if not retry.is_set():
                token = ConditionToken(report, caching=False)
                configured.run('work', state=b'z', token=token, infrastructure_retries=1)
            return False

        execute = (lambda: caller.run('outer', token=ConditionToken(invoke))) if nested else invoke
        with pytest.raises(IsolateLostError) as caught:
            execute()
        submitted = stage in {'prepare', 'work'}
        if submitted:
            assert caught.value is original
        lost = caught.value.__cause__ if submitted else caught.value
        assert isinstance(lost, IsolateChainInterruptedError)
        assert lost.__cause__ is reporter_loss
        assert [row.stdout for row in lost.results] == ['format']
        assert [row['command'] for row in api_stub.commands] == ([stage] if submitted else []) + ['format', 'publish']


def test_policy_constructor_plugin_error_cannot_repeat_an_ack(configured, api_stub):
    """A plugin error raised by an exit policy cannot retry a confirmed command.

    Use a retryable exception without an actual lost submission. A second
    launch would duplicate the failed command after its exit was acknowledged.
    """
    class DiagnosticError(MutacompError, InfrastructureError):
        pass

    failure = DiagnosticError('reporter unavailable')

    class PolicyError(ValueError):
        def __init__(self, _message):
            raise failure

    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=1)
    with pytest.raises(DiagnosticError) as caught:
        configured.run('once', exception=PolicyError, state=b'x', infrastructure_retries=1)
    assert caught.value is failure
    assert len(api_stub.commands) == 1


def _track_initial_state(configured, monkeypatch):
    """Track a marker on the manager's bytes, which cannot be weakly referenced directly."""
    class State(bytes):
        pass

    class Marker:
        pass

    references = []

    def read():
        archive = State(b'initial')
        archive.marker = Marker()
        references.append(weakref.ref(archive.marker))
        return archive

    monkeypatch.setattr(configured, 'read', read)
    return references


@pytest.mark.usefixtures('paused_cyclic_gc')
@pytest.mark.parametrize(('entry', 'status'), [('run', 403), ('chain', 404)])
def test_discarded_delete_error_releases_its_results(entry, status, configured, api_stub):
    """Expose all receipts on a refused DELETE and free them when its caller lets go."""
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(status)
    commands = ('first',) if entry == 'run' else ('first', 'second')
    try:
        getattr(configured, entry)(*commands, state=b'x')
    except APIError as error:
        code = error.status_code
        results = [weakref.ref(result) for result in error.results]
    else:
        pytest.fail('the refused DELETE must be reported')
    assert code == status
    assert len(results) == len(commands)
    assert all(ref() is None for ref in results)


@pytest.mark.usefixtures('paused_cyclic_gc')
def test_suppressed_delete_error_releases_manual_state(configured, api_stub, monkeypatch):
    """A temporary DELETE outage must not keep a one-use manual scope's archive alive."""
    references = _track_initial_state(configured, monkeypatch)
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(503)
    with configured.scope(state=configured.read()):
        pass
    assert any(request.method == 'DELETE' for request in api_stub.requests)
    assert len(references) == 1
    assert references[0]() is None


@pytest.mark.parametrize('entry', ['run', 'chain'])
@pytest.mark.usefixtures('paused_cyclic_gc')
def test_discarded_error_releases_rejected_state(entry, monkeypatch):
    """A caught local size error must not keep the caller's temporary archive alive.

    Pass a marked bytes object inline and catch the exception without retaining
    its traceback. A reference from the retry frame back to the error would
    keep the marker alive until cyclic collection.
    """
    manager = MutacompManager(settings=Settings(max_artifact_bytes=1))
    references = _track_initial_state(manager, monkeypatch)
    try:
        getattr(manager, entry)('work', state=manager.read())
    except StateError as error:
        message = str(error)
    else:
        pytest.fail('the oversized archive was accepted')
    assert 'configured artifact limit' in message
    assert len(references) == 1
    assert references[0]() is None


@pytest.mark.parametrize('entry', ['run', 'chain'])
@pytest.mark.parametrize('retries', [0, 1])
def test_last_attempt_releases_automatic_state(entry, retries, configured, api_stub, monkeypatch):
    """Retain the tar for a possible retry, then release it before running the command.

    Lose the first reply when one retry is allowed. Check the manager's
    reference during each run and the exact bytes received by both agents.
    """
    references = _track_initial_state(configured, monkeypatch)
    alive = []

    def submit(peer, row):
        gc.collect()
        alive.append(references[0]() is not None)
        if len(alive) <= retries:
            raise IsolateLostError('lost reply')
        peer.result(row)

    api_stub.on_send['run'] = submit
    getattr(configured, entry)('work', infrastructure_retries=retries)
    assert len(references) == 1
    assert alive == [True] * retries + [False]
    assert all(channel.archive == b'initial' for channel in api_stub.channels)


@pytest.mark.parametrize('entry', ['run', 'chain'])
@pytest.mark.parametrize('status', [202, 403, 503, 'lost_ack', 'retry_exit'])
def test_automatic_state_released_before_final_delete(entry, status, configured, api_stub, monkeypatch):
    """Keep the snapshot across a lost ACK or explicit retry, then free it before DELETE.

    Observe a weak marker in the HTTP handler, even on each repeated 503.
    Check the results as well so freeing the tar cannot discard the receipts.
    """
    references = _track_initial_state(configured, monkeypatch)
    alive = []
    commands = ['one'] if entry == 'run' else ['one', 'two']

    def ack(_peer, _row):
        if status == 'lost_ack' and len(api_stub.channels) == 1:
            raise IsolateLostError('lost first ACK')

    def delete(_request):
        gc.collect()
        alive.append(references[0]() is not None)
        return httpx.Response(status if isinstance(status, int) else 202)

    if status == 'retry_exit':
        api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=int(len(api_stub.commands) == 1))
    api_stub.on_send['ack'] = ack
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = delete
    if status == 403:
        with pytest.raises(PermissionDeniedError) as caught:
            getattr(configured, entry)(*commands)
        results = caught.value.results
    else:
        value = getattr(configured, entry)(*commands, exception=InfrastructureError if status == 'retry_exit' else False)
        results = [value] if entry == 'run' else value

    assert len(results) == len(commands)
    assert all(result.success for result in results)
    assert len(references) == 1
    retried = status in {'lost_ack', 'retry_exit'}
    assert [row['command'] for row in api_stub.commands] == (['one'] if retried else []) + commands
    assert all(channel.archive == b'initial' for channel in api_stub.channels)
    if retried:
        assert alive == [True, False]
    else:
        attempts = configured.settings.retry_attempts if status == 503 else 1
        assert alive == [False] * attempts


@pytest.mark.parametrize('returncode', [0, 1])
def test_cleanup_loss_cannot_replay_completed_work(returncode, configured, api_stub, monkeypatch):
    """A transport raising a late infrastructure error must not reread the project.

    Inject the error after the command returns, when its retry tar is gone.
    A retry here could run the same command on a different snapshot.
    """
    references = _track_initial_state(configured, monkeypatch)

    def fail(_request):
        raise IsolateLostError('cleanup transport failed')

    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=returncode)
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = fail
    with pytest.raises(IsolateLostError, match='cleanup transport failed'):
        configured.run('once', exception=True)
    assert len(references) == len(api_stub.commands) == 1


@pytest.mark.parametrize('entry', ['run', 'chain'])
@pytest.mark.parametrize('denied', [False, True])
def test_command_error_releases_automatic_state(entry, denied, configured, api_stub, monkeypatch):
    """Release the tar before DELETE even if a nonzero exit raises instead of returning.

    Observe it in the handler and again while the caller holds the error.
    A denied DELETE must still take precedence over the command error.
    """
    references = _track_initial_state(configured, monkeypatch)
    alive = []

    def delete(_request):
        gc.collect()
        alive.append(references[0]() is not None)
        return httpx.Response(403 if denied else 202)

    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=1)
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = delete
    with pytest.raises(PermissionDeniedError if denied else NotSuccessfulRunError) as caught:
        getattr(configured, entry)('work', exception=True)
    assert alive == [False]
    gc.collect()
    assert caught.value.__traceback__ is not None
    assert len(references) == 1
    assert references[0]() is None


@pytest.mark.parametrize('source', ['command', 'setup', 'detached'])
def test_kill_releases_output_after_unlock(source, configured, api_stub):
    """A result finalizer can wait for another thread to call kill.

    Probe the lock without blocking so a regression cannot hang pytest.
    Keep a detached exception alive while another command replaces its output.
    A reentrant close must see both transports closed and send no second DELETE.
    """
    class RejectedError(Exception):
        pass

    if source == 'setup':
        configured.prepare = ['prepare']
    observed = []
    with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(1) as pool:
        def close_again():
            if not isolate._closing.acquire(blocking=False):
                return False
            isolate._closing.release()
            isolate.kill()
            return isolate._transfer.channel.closed and isolate._api._client.is_closed

        def release():
            observed.append(pool.submit(close_again).result(10))

        if source == 'command':
            weakref.finalize(isolate.run('work'), release)
        elif source == 'setup':
            weakref.finalize(isolate._cleanup_results[0], release)
        else:
            api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=int(row['command'] == 'verify'))
            errors = []
            try:
                isolate.run('verify', exception=RejectedError)
            except RejectedError as error:
                errors.append(error.with_traceback(None))
            assert len(errors) == 1
            weakref.finalize(isolate._cleanup_results[0], release)
            assert isolate.run('audit').success
        gc.collect()
        assert not observed
        isolate.kill()
        gc.collect()
        assert observed == [True]
        assert sum(request.method == 'DELETE' for request in api_stub.requests) == 1


@pytest.mark.parametrize('entry', ['run', 'chain', 'install'])
def test_replaced_output_finalizes_outside_the_stream(entry, configured):
    """A finalizer may need another worker to read the same isolate.

    Try acquiring from that worker without blocking so a regression reports
    the lock state instead of hanging the test.
    """
    available = []
    with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(1) as pool:
        def probe():
            if not isolate._stream.acquire(blocking=False):
                return False
            isolate._stream.release()
            return True

        def release():
            available.append(pool.submit(probe).result(10))

        weakref.finalize(isolate.run('previous'), release)
        getattr(isolate, entry)('current')
        gc.collect()
        assert available == [True]


@pytest.mark.parametrize('publication', [True, False])
def test_interrupted_publication_releases_replaced_output(publication, configured, monkeypatch):
    """Even a traceback saved at unlock must not pin the previous command's output."""
    with configured.scope(state=b'x') as isolate:
        old = weakref.ref(isolate.run('previous'))
        with monkeypatch.context() as patch:
            lock = MagicMock()
            if publication:
                lock.__exit__.side_effect = KeyboardInterrupt
                patch.setattr(isolate, '_receipt_lock', lock)
            else:
                lock.acquire.return_value = True
                lock.release.side_effect = KeyboardInterrupt
                patch.setattr(isolate, '_stream', lock)
            with pytest.raises(KeyboardInterrupt) as caught:
                isolate.run('current')
        gc.collect()
        assert caught.value.__traceback__ is not None
        assert old() is None


def test_interrupted_cleanup_restores_invocation(configured, monkeypatch):
    """A signal while acquiring the receipt lock must not turn later calls into
    nested calls retaining the combined history of every subsequent command.
    """
    with configured.scope(state=b'x') as isolate:
        with monkeypatch.context() as patch:
            interrupted = MagicMock()
            interrupted.__enter__.side_effect = KeyboardInterrupt
            patch.setattr(isolate, '_receipt_lock', interrupted)
            with pytest.raises(KeyboardInterrupt):
                isolate.chain()
        old = weakref.ref(isolate.run('previous'))
        isolate.run('current')
        gc.collect()
        assert old() is None


def test_empty_cleanup_cannot_overwrite_concurrent_publication(configured, monkeypatch):
    """Pause an empty chain between checking its predecessor and clearing it.

    Signal at the writer's lock acquisition so the reader can resume
    without waiting for a blocked writer. A stale check outside the lock
    could otherwise let the empty chain clear the newer result. Force the
    writer to finish first on unlock to catch a write outside the lock too.
    """
    checked = threading.Event()
    publishing = threading.Event()
    published = threading.Event()
    reader = None
    with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(2) as pool:
        isolate.run('previous')
        lock = isolate._receipt_lock
        original = isolate._cleanup_key

        class ObserveLock:
            def __enter__(self):
                if checked.is_set():
                    publishing.set()
                lock.acquire()

            def __exit__(self, *_):
                lock.release()
                if threading.current_thread() is reader:
                    assert published.wait(5)
                else:
                    published.set()

        def check():
            nonlocal reader
            key = original()
            if lock.locked() and not checked.is_set():
                reader = threading.current_thread()
                checked.set()
                assert publishing.wait(5)
            return key

        monkeypatch.setattr(isolate, '_receipt_lock', ObserveLock())
        monkeypatch.setattr(isolate, '_cleanup_key', check)
        empty = pool.submit(isolate.chain)
        assert checked.wait(5)
        current = pool.submit(isolate.run, 'current')
        empty.result(10)
        result = current.result(10)
        assert isolate._cleanup_results == [result]


def test_command_frame_does_not_survive_until_the_reply(configured, api_stub, monkeypatch):
    """A long command should not retain a second copy of its environment.

    Attach a weakly observed marker to the real serialized command and
    inspect it before the first reply read, after the transport accepted it.
    """
    class Frame(bytes):
        pass

    class Marker:
        pass

    encode = isolate_module.message
    markers = []

    def track(**fields):
        data = encode(**fields)
        if fields['op'] != 'run':
            return data
        frame = Frame(data)
        frame.marker = Marker()
        markers.append(weakref.ref(frame.marker))
        return frame

    configured.settings.env = {'WORK': 'x' * 8192}
    with configured.scope(state=b'x') as isolate:
        channel = api_stub.channels[0]
        receive = channel.receive

        def check(timeout):
            assert len(markers) == 1
            assert markers[0]() is None
            return receive(timeout)

        monkeypatch.setattr(isolate_module, 'message', track)
        monkeypatch.setattr(channel, 'receive', check)
        assert isolate.run('work').success
    assert api_stub.commands[0]['env'] == configured.settings.env


def test_waiting_call_releases_replaced_output(configured, api_stub):
    """A waiting caller needs only the identity of the preceding receipts.

    Pause its token check while another call replaces the last output.
    The old result must die before the waiter resumes. Its empty failure
    must also leave the newer result available for a failed DELETE.
    """
    entered = threading.Event()
    resume = threading.Event()

    def pause():
        entered.set()
        assert resume.wait(10)
        raise ValueError('stop waiting')

    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(403)
    isolate = configured.get(b'x')
    try:
        old = weakref.ref(isolate.run('previous'))
        with ThreadPoolExecutor(1) as pool:
            token = ConditionToken(pause, suppress_exceptions=False)
            waiting = pool.submit(isolate.run, 'never', token=token)
            try:
                assert entered.wait(10)
                current = isolate.run('current')
                gc.collect()
                assert old() is None
            finally:
                resume.set()
            with pytest.raises(ValueError, match='stop waiting'):
                waiting.result(10)
    finally:
        with pytest.raises(PermissionDeniedError) as caught:
            isolate.kill()
    assert caught.value.results == (current,)


def test_retained_failure_releases_previous_output(configured, api_stub):
    """A later exception may keep its own failed command, never an earlier stdout."""
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=int(row['command'] == 'bad'))
    with configured.scope(state=b'x') as isolate:
        old = weakref.ref(isolate.run('ok'))
        with pytest.raises(NotSuccessfulRunError) as caught:
            isolate.run('bad', exception=True)
        isolate.run('fresh')
        gc.collect()
        assert caught.value.__traceback__ is not None
        assert old() is None


def test_interrupt_at_handoff_releases_reservation(configured, api_stub, monkeypatch):
    """Interrupt after setup and before get returns to the scope.

    Keep the exception alive to verify deterministic lease and stream cleanup
    without relying on the destructor of the never-returned isolate.
    """
    original = MutacompIsolate._check_alive
    saved = []

    def interrupt(isolate):
        original(isolate)
        saved.append(isolate)
        raise KeyboardInterrupt

    monkeypatch.setattr(MutacompIsolate, '_check_alive', interrupt)
    try:
        with pytest.raises(KeyboardInterrupt) as caught:
            configured.get(b'x')
        assert caught.value.__traceback__ is not None
        assert not saved[0]._transfer.lease._worker.is_alive()
        assert api_stub.channels[0].closed
        assert sum(row.method == 'DELETE' for row in api_stub.requests) == 1
    finally:
        for isolate in saved:
            isolate.kill()


@pytest.mark.usefixtures('paused_cyclic_gc')
@pytest.mark.parametrize('read_after_loss', [False, True])
def test_discarded_chain_error_releases_confirmed_output(configured, api_stub, read_after_loss):
    """Losing the second ACK must expose the first result only for the error's lifetime.

    Retain the closed isolate and a weak reference to the confirmed result.
    Try to salvage a snapshot inside the handler. Its own failure must keep
    the original context only while the diagnostic exception is in use.
    """
    def acknowledge(_peer, _row):
        if len(api_stub.commands) == 2:
            raise IsolateLostError('ack failed')

    api_stub.on_send['ack'] = acknowledge
    isolate = configured.get(state=b'x')
    try:
        isolate.chain('confirmed', 'interrupted')
    except IsolateChainInterruptedError as failure:
        receipts = failure.results
        if read_after_loss:
            with pytest.raises(IsolateLostError) as diagnostic:
                isolate.read()
            same_context = diagnostic.value.__context__ is failure
            assert same_context
            del diagnostic
    else:
        pytest.fail('the second ACK was lost')
    finally:
        isolate.kill()
    assert [row.id for row in receipts] == [api_stub.commands[0]['id']]
    output = weakref.ref(receipts[0])
    del receipts
    assert output() is None


@pytest.mark.parametrize('entry', ['run', 'read'])
def test_lost_ack_releases_unconfirmed_payload(entry, configured, api_stub, monkeypatch):
    """An ACK failure should retain neither unconfirmed output nor a snapshot.

    Track the completed value just before ACK and keep the exception alive.
    """
    class Payload(bytes):
        pass

    class Marker:
        pass

    references = []

    def lose(*_args):
        raise IsolateLostError('ack failed')

    api_stub.on_send['ack'] = lose
    with configured.scope(state=b'x') as isolate:
        owner, attr = (isolate, '_wait_for_result') if entry == 'run' else (isolate._transfer, 'download')
        original = getattr(owner, attr)

        def observe(*args):
            value = original(*args)
            if entry == 'read':
                value = Payload(value)
                value.marker = Marker()
                references.append(weakref.ref(value.marker))
            else:
                references.append(weakref.ref(value))
            return value

        monkeypatch.setattr(owner, attr, observe)
        with pytest.raises(IsolateLostError, match='ack failed') as caught:
            isolate.run('work') if entry == 'run' else isolate.read()
        gc.collect()
        assert not caught.value.results
        assert len(references) == 1
        assert references[0]() is None


@pytest.mark.parametrize('failure', ['checksum', 'interrupted', 'oversized', 'deadline'])
def test_invalid_snapshot_closes_buffer(failure, configured, api_stub, monkeypatch):
    """A retained snapshot error must release the partial archive and last frame.

    Track the frame via a weak marker. Fail after the final chunk, during
    the next read, on expiry after receive or while checking the frame itself.
    """
    class Frame(bytes):
        pass

    class Marker:
        pass

    markers = []

    def consume(peer, _timeout):
        if peer.incoming.empty():
            raise IsolateLostError('interrupted')
        frame = peer.incoming.get_nowait()
        if failure == 'deadline' and isinstance(frame, Frame):
            monkeypatch.setattr('mutacomp.transfer.time', SimpleNamespace(perf_counter=lambda: float('inf')))
        return frame

    def corrupt(peer, row):
        frame = Frame(b'B' + bytes(524288))
        frame.marker = Marker()
        markers.append(weakref.ref(frame.marker))
        size = 524288 + {'interrupted': 1, 'oversized': -1}.get(failure, 0)
        peer.control(op='snapshot', id=row['id'], size=size, sha256='0' * 64)
        peer.incoming.put(frame)

    api_stub.on_send['snapshot'] = corrupt
    buffer = BytesIO()
    monkeypatch.setattr('mutacomp.transfer.BytesIO', lambda: buffer)
    expected = {'interrupted': IsolateLostError, 'deadline': OperationTimeoutError}.get(failure, ChannelProtocolError)
    match = {'oversized': 'chunk', 'deadline': 'time budget'}.get(failure, failure)
    with configured.scope(state=b'x') as isolate:
        api_stub.on_receive = consume
        with pytest.raises(expected, match=match) as caught:
            isolate.read()
    gc.collect()
    assert caught.value.__traceback__ is not None
    assert buffer.closed
    assert markers[0]() is None


@pytest.mark.parametrize('status', [401, 403])
def test_idle_lease_denial_closes_channel_before_next_call(status, configured, api_stub):
    """The last renewal may fail while a pool holds an otherwise idle isolate.

    Wait for the lease worker to finish without issuing a command or killing
    the isolate, then verify that the denial remains available to the caller.
    """
    deny = threading.Event()

    def renewal(_request):
        assert deny.wait(5)
        return httpx.Response(status)

    configured.settings.renew_interval = 0.1
    api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/renew'] = renewal
    with configured.scope(state=b'x') as isolate:
        deny.set()
        worker = isolate._transfer.lease._worker
        worker.join(5)
        assert not worker.is_alive()
        assert api_stub.channels[0].closed
        with pytest.raises(InvalidTokenError if status == 401 else PermissionDeniedError):
            isolate.run('never')
    assert not api_stub.commands


@pytest.mark.usefixtures('paused_cyclic_gc')
def test_failed_package_check_releases_state_and_receipt(configured, api_stub, monkeypatch):
    """An exception between installs must not retain the archive until cyclic collection.

    Mark the state and the first confirmed result. Fail only after its ACK,
    then discard the installation error with the worker traceback intact.
    """
    class State(bytes):
        pass

    class Marker:
        pass

    state = State(b'x')
    state.marker = Marker()
    marker = weakref.ref(state.marker)
    outputs = []
    remember = MutacompIsolate._remember

    def observe(isolate, result, **kwargs):
        outputs.append(weakref.ref(result))
        remember(isolate, result, **kwargs)

    def check():
        if api_stub.commands and api_stub.operations[-1]['op'] == 'ack':
            raise RuntimeError('between installs')
        return False

    monkeypatch.setattr(MutacompIsolate, '_remember', observe)
    configured.packages = ['first', 'never']
    token = ConditionToken(check, caching=False, suppress_exceptions=False)
    with pytest.raises(InterruptedInstallationError) as caught:
        configured.get(state, token=token)
    assert isinstance(caught.value.__cause__, RuntimeError)
    assert str(caught.value.__cause__) == 'between installs'
    assert len(api_stub.commands) == len(outputs) == 1
    del caught, state
    assert marker() is outputs[0]() is None


@pytest.mark.usefixtures('paused_cyclic_gc')
@pytest.mark.parametrize('when', ['poll', 'exit', 'denied', 'ordinary', 'foreign'])
def test_failed_poll_drops_worker_future(when, configured):
    """Neither polling nor stream cleanup may retain the failed worker or its exception.

    Finish the check before consuming it and keep the poll alive. When
    both sides fail, the lost callback must take precedence over denial
    without the new traceback retaining that loss. An ordinary callback
    error must instead leave the original denial intact. Tag the foreign
    case as a previous loss reported by a different isolate.
    """
    class CheckError(RuntimeError):
        pass

    class PreviousLossError(IsolateLostError):
        _already_lost = True
        _loss_owner = object()

    def check():
        if when == 'ordinary':
            raise CheckError('token failed')
        if when == 'foreign':
            raise PreviousLossError('token failed')
        raise IsolateLostError('token failed')

    def consume():
        with poll:
            if when == 'poll':
                poll.allowed(True)
            elif when in ('denied', 'ordinary', 'foreign'):
                raise PermissionDeniedError('denied', 403)

    token = ConditionToken(check, caching=False, suppress_exceptions=False)
    with configured.scope(state=b'x') as isolate:
        poll = _CommandPoll(isolate, token)
        reference = weakref.ref(poll.start())
        poll.close()
        failure = weakref.ref(poll.pending.exception())
        expected = PermissionDeniedError if when == 'ordinary' else IsolateLostError
        with pytest.raises(expected):
            consume()
    assert poll.pending is None
    assert reference() is failure() is None


def test_contended_checks_reuse_one_worker_and_deliver_cancellation():
    """Repeated polls must neither stack checks nor ignore a completed cancellation.

    Hold the callback across a second poll and release it once per decision.
    The same worker should handle both decisions and exit on close.
    """
    entered, release = threading.Event(), threading.Event()
    workers = []

    def check():
        workers.append(threading.current_thread())
        entered.set()
        assert release.wait(3)
        return len(workers) == 2

    token = ConditionToken(check, caching=False, suppress_exceptions=False)
    with closing(TokenPoll(token)) as poll:
        for allowed in (True, False):
            assert poll.allowed(True)
            assert entered.wait(3)
            pending = poll.pending
            assert poll.allowed(True)
            assert poll.pending is pending
            release.set()
            assert pending.result(3) is allowed
            assert poll.allowed(True) is allowed
            assert poll.pending is None
            entered.clear()
            release.clear()
    assert len(workers) == 2
    assert workers[0] is workers[1]
    assert not workers[0].is_alive()


@pytest.mark.parametrize('propagate', [True, False])
@pytest.mark.parametrize('operation', ['read', 'run'])
def test_waiting_on_lost_channel_does_not_cancel_retry(operation, propagate, configured, api_stub, monkeypatch):
    """A queued operation observing an already lost channel sent no work.

    Keep the token worker waiting for that operation while the main
    command loses its reply. After observing the failure the token allows
    the manager to retry the only command that it submitted.
    """
    waiting, checking = threading.Event(), threading.Event()
    allocate = configured.get
    jobs = []

    def capture(*args, **kwargs):
        nonlocal isolate
        isolate = allocate(*args, **kwargs)
        if not jobs:
            isolate._stream = _QueuedLock(waiting)
            api_stub.on_receive = queue
        return isolate

    def queue(_peer, _timeout):
        api_stub.on_receive = lose
        jobs.append(pool.submit(isolate.read) if operation == 'read' else pool.submit(isolate.run, 'never'))
        assert waiting.wait(3)

    def lose(_peer, _timeout):
        api_stub.on_receive = None
        assert checking.wait(3)
        raise IsolateLostError('work reply lost')

    def check():
        if jobs and not checking.is_set():
            checking.set()
            if propagate:
                jobs[0].result(timeout=8)
            assert isinstance(jobs[0].exception(timeout=8), IsolateLostError)
        return False

    isolate = None
    monkeypatch.setattr(configured, 'get', capture)
    token = ConditionToken(check, caching=False, suppress_exceptions=False)
    with ThreadPoolExecutor(1) as pool:
        result = configured.run('work', token=token, state=b'x', infrastructure_retries=1)
    assert result.success
    assert [row['command'] for row in api_stub.commands] == ['work', 'work']
    assert jobs[0].exception()._already_lost


@pytest.mark.parametrize('denial', ['relay', 'renew401', 'renew403'])
@pytest.mark.parametrize('operation', ['read', 'run'])
def test_denial_survives_queued_exchange(operation, denial, configured, api_stub, monkeypatch):
    """An operation queued behind a denied command never reaches the agent.

    Make the background token depend on that operation. Reject access
    while the command still owns the stream, then wake its receive.
    Only the original denial can describe the interrupted exchange.
    """
    status = 401 if denial == 'renew401' else 403
    expected = InvalidTokenError if status == 401 else PermissionDeniedError
    waiting, checking = threading.Event(), threading.Event()
    configured.settings.renew_interval = 0.05
    configured.prepare = ['prepare']
    allocate = configured.get
    jobs = []

    def capture(*args, **kwargs):
        nonlocal isolate
        isolate = allocate(*args, **kwargs)
        isolate._stream = _QueuedLock(waiting)
        api_stub.on_receive = queue
        return isolate

    def queue(_peer, _timeout):
        api_stub.on_receive = deny
        jobs.append(pool.submit(isolate.read) if operation == 'read' else pool.submit(isolate.run, 'never'))
        assert waiting.wait(3)

    def deny(_peer, _timeout):
        api_stub.on_receive = None
        assert checking.wait(3)
        if denial == 'relay':
            raise PermissionDeniedError('relay denied', 403)
        api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/renew'] = lambda _: httpx.Response(status)
        assert isolate._transfer.lease._stop.wait(5)
        raise IsolateLostError('renewal interrupted receive')

    def check():
        if jobs:
            checking.set()
            jobs[0].result(timeout=8)
        return False

    isolate = None
    monkeypatch.setattr(configured, 'get', capture)
    token = ConditionToken(check, caching=False, suppress_exceptions=False)
    with ThreadPoolExecutor(1) as pool, pytest.raises(expected) as caught:
        configured.run('work', token=token, state=b'x', infrastructure_retries=1)
    assert [row['command'] for row in api_stub.commands] == ['prepare', 'work']
    assert [row.id for row in caught.value.results] == [api_stub.commands[0]['id']]
    assert isinstance(jobs[0].exception(), IsolateLostError)
    assert not jobs[0].exception().results
    with pytest.raises(IsolateLostError):
        isolate.read()
    assert not any(row['op'] == 'snapshot' for row in api_stub.operations)


@pytest.mark.parametrize('mode', [
    'both', 'denied', 'primary', 'interrupt', 'exit',
    'worker_interrupt', 'worker_exit', 'worker_cancel', 'two_interrupts',
])
def test_background_reporter_loss_survives_foreground_disconnect(mode, configured, api_stub, monkeypatch):
    """A queued read makes the token run in parallel with the main receive.

    Fail that receive as the token uses a different isolate. Keep both
    confirmed losses, prioritize a lost callback over a denial and avoid
    replay when the callback has no position in the outer command list.
    An interruption in either thread must prevent retry. If both threads
    are interrupted, the original foreground interruption takes precedence.
    """
    waiting, started, disconnect = threading.Event(), threading.Event(), threading.Event()
    primary = {
        'interrupt': KeyboardInterrupt(),
        'two_interrupts': KeyboardInterrupt(),
        'exit': SystemExit(2),
        'denied': PermissionDeniedError('denied', 403),
    }.get(mode, IsolateLostError('primary lost'))
    secondary = {
        'worker_interrupt': KeyboardInterrupt(),
        'worker_exit': SystemExit(3),
        'worker_cancel': asyncio.CancelledError(),
        'two_interrupts': SystemExit(4),
    }.get(mode, IsolateLostError('report lost'))
    allocation = configured.get
    calls = []

    def capture(*args, **kwargs):
        nonlocal caller
        caller = allocation(*args, **kwargs)
        if not calls:
            caller._stream = _QueuedLock(waiting)
        return caller

    def lose_reply(_peer, _timeout):
        api_stub.on_receive = None
        assert started.wait(3)
        disconnect.set()
        raise primary

    def queue(_peer, _timeout):
        api_stub.on_receive = lose_reply
        calls.append(pool.submit(caller.read))
        assert waiting.wait(3)

    def send(peer, row):
        if row['command'] == 'publish' and mode != 'primary':
            raise secondary
        if not calls:
            api_stub.on_receive = queue
        else:
            peer.result(row)

    def token():
        if waiting.is_set() and not started.is_set():
            started.set()
            assert disconnect.wait(3)
            reporter.run('publish')
        return False

    with configured.scope(state=b'x') as reporter, ThreadPoolExecutor(1) as pool:
        caller = None
        api_stub.isolate_id = str(uuid4())
        api_stub.on_send['run'] = send
        monkeypatch.setattr(configured, 'get', capture)
        expected = secondary if mode == 'denied' or mode.startswith('worker_') else primary
        with pytest.raises(type(expected)) as caught:
            configured.run('work', token=ConditionToken(token, caching=False), state=b'y', infrastructure_retries=int(mode != 'primary'))
        assert caught.value is expected
        if mode == 'both':
            assert caught.value.__cause__ is secondary
        if mode == 'primary':
            assert caught.value.__cause__ is None
        assert isinstance(calls[0].exception(timeout=2), IsolateLostError)
    assert len(api_stub.channels) == 2
    assert all(channel.closed for channel in api_stub.channels)
    assert [row['command'] for row in api_stub.commands] == ['work', 'publish']


@pytest.mark.parametrize('stage', ['ack', 'between', 'submission'])
def test_install_guards_new_waiters_between_packages(stage, configured, api_stub):
    """A token waiting for a snapshot must not deadlock the installation.

    Queue it during the first ACK or from either check before the next pip.
    Bound the callback wait separately so a regression cannot hang pytest.
    """
    waiting, finished = threading.Event(), threading.Event()
    configured.settings.request_timeout = 0.2
    with configured.scope(state=b'x') as isolate, ThreadPoolExecutor(1) as pool:
        isolate._stream = _QueuedLock(waiting)
        snapshots = []
        checks = 0

        def queue(*_args):
            api_stub.on_send.pop('ack', None)
            snapshots.append(pool.submit(isolate.read))
            assert waiting.wait(3)

        def check():
            nonlocal checks
            if api_stub.operations[-1]['op'] == 'ack':
                checks += 1
                if checks == {'ack': 0, 'between': 1, 'submission': 2}[stage]:
                    queue()
                if snapshots:
                    assert snapshots[0].result(timeout=2) == api_stub.content
                    finished.set()
            return False

        if stage == 'ack':
            api_stub.on_send['ack'] = queue
        with pytest.raises(InterruptedInstallationError, match='between packages'):
            isolate.install('first', 'never', token=ConditionToken(check, caching=False, suppress_exceptions=False))
        assert finished.is_set()
        assert isolate.run('after').success
    assert [row['command'].split()[-1] for row in api_stub.commands] == ['first', 'after']


def test_stalled_install_check_keeps_a_late_reporter_loss(configured, api_stub):
    """The callback can complete only after the installation releases its stream.

    Wait for an already queued snapshot, then lose a command on a different
    isolate. Its uncertain result must survive the interruption between packages.
    """
    waiting = threading.Event()
    configured.settings.request_timeout = 0.2
    with configured.scope(state=b'x') as reporter, ThreadPoolExecutor(1) as pool:
        api_stub.isolate_id = str(uuid4())
        with configured.scope(state=b'y') as target:
            target._stream = _QueuedLock(waiting)
            snapshots = []

            def pause(_peer, _timeout):
                api_stub.on_receive = None
                snapshots.append(pool.submit(target.read))
                assert waiting.wait(3)

            def send(peer, row):
                if row['command'] == 'publish':
                    raise IsolateLostError('report lost')
                peer.result(row)

            def check():
                if snapshots:
                    assert snapshots[0].result(timeout=3) == api_stub.content
                    reporter.run('publish')
                return False

            api_stub.on_send['run'] = send
            api_stub.on_receive = pause
            with pytest.raises(IsolateLostError, match='report lost') as caught:
                target.install('first', 'never', token=ConditionToken(check, caching=False))
            assert isinstance(caught.value.__context__, InterruptedInstallationError)
    assert [row['command'].split()[-1] for row in api_stub.commands] == ['first', 'publish']


@pytest.mark.parametrize('stage', ['packages', 'prepare'])
def test_repeated_setup_loss_releases_intermediate_output(stage, configured, api_stub, monkeypatch):
    """An exhausted retry reports the first lost setup and the final failure.

    Track the confirmed step of each attempt. Check during the third setup
    as well as after exit, since clearing the retry list on exit can hide
    accumulated outputs while the manager is still running.
    """
    setattr(configured, stage, ['large', 'lost'])
    outputs = []
    released_before_last = False
    remember = MutacompIsolate._remember

    def observe(isolate, result, **kwargs):
        nonlocal released_before_last
        outputs.append(weakref.ref(result))
        if len(outputs) == 3:
            gc.collect()
            released_before_last = outputs[1]() is None
        remember(isolate, result, **kwargs)

    def reply(peer, row):
        if row['command'].endswith('lost'):
            raise IsolateLostError('setup reply lost')
        peer.result(row, stdout=b'x' * 524288)

    monkeypatch.setattr(MutacompIsolate, '_remember', observe)
    api_stub.on_send['run'] = reply
    with pytest.raises(IsolateLostError) as caught:
        configured.run('never', infrastructure_retries=2, state=b'x')
    gc.collect()
    assert len(outputs) == 3
    assert released_before_last
    assert caught.value.results[0] is outputs[0]()
    assert caught.value.__cause__.results[0] is outputs[2]()
    assert outputs[1]() is None


@pytest.mark.parametrize('disposal', ['scope', 'kill', 'get', 'get-cleared', 'get-plugin'])
def test_disposal_releases_detached_receipts(disposal, configured, api_stub):
    """A closed isolate must stop retaining outputs for detached custom errors.

    Keep exceptions and isolate alive. Clear traceback frames or detach the traceback.
    An unrelated success replaces the latest result. Direct get has no
    scope to consume old reports, so it must release them before kill.
    """
    class RejectedError(MutacompError if disposal == 'get-plugin' else Exception):
        pass

    failures, outputs = [], []
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=int(row['command'] == 'verify'))
    with ExitStack() as stack:
        if disposal.startswith('get'):
            isolate = configured.get(b'x')
            stack.callback(isolate.kill)
        else:
            isolate = stack.enter_context(configured.scope(state=b'x'))
        for _ in range(3):
            try:
                isolate.run('verify', exception=RejectedError)
            except RejectedError as error:
                if disposal in {'get-cleared', 'get-plugin'}:
                    clear_frames(error.__traceback__)
                    failures.append(error)
                else:
                    failures.append(error.with_traceback(None))
                outputs.append(weakref.ref(isolate._cleanup_results[0]))
        assert isolate.run('audit').success
        if disposal == 'kill':
            isolate.kill()
        if disposal != 'scope':
            gc.collect()
            assert all(output() is None for output in outputs)
    gc.collect()
    assert len(failures) == 3
    assert isolate._api._client.is_closed
    assert all(output() is None for output in outputs)


@pytest.mark.parametrize('entry', ['get', 'scope', 'propagate'])
def test_diagnostic_receipts_release_the_handled_command(entry, configured, api_stub, monkeypatch):
    """A diagnostic run by an exception constructor must not pin a handled failure.

    Keep the isolate open and observe the results by weak reference before
    DELETE. If the exception escapes the scope, its chain still takes priority.
    """
    outputs = []
    remember = MutacompIsolate._remember

    def track(owner, result, **kwargs):
        outputs.append(weakref.ref(result))
        remember(owner, result, **kwargs)

    class DiagnosticError(Exception):
        def __init__(self, message):
            assert isolate.run('audit').success
            super().__init__(message)

    def reply(peer, row):
        command = row['command']
        peer.result(row, stdout=b'x' * 524288 if command == 'large' else b'ok', returncode=int(command == 'fail'))

    monkeypatch.setattr(MutacompIsolate, '_remember', track)
    api_stub.on_send['run'] = reply
    api_stub.routes['DELETE', f'/v1/isolates/{api_stub.isolate_id}'] = lambda _: httpx.Response(403)
    stack = ExitStack()
    if entry == 'get':
        isolate = configured.get(b'x')
        stack.callback(isolate.kill)
    else:
        isolate = stack.enter_context(configured.scope(state=b'x'))
    alive = []

    def invoke():
        with stack:
            try:
                isolate.chain('large', 'fail', exception=DiagnosticError)
            except DiagnosticError:
                if entry == 'propagate':
                    raise
            gc.collect()
            alive.extend(ref() is not None for ref in outputs)

    with pytest.raises(PermissionDeniedError) as caught:
        invoke()
    if entry == 'propagate':
        assert isinstance(caught.value.__context__, DiagnosticError)
    else:
        assert caught.value.__context__ is None
        assert alive == [False, False, True]
    assert [row['command'] for row in api_stub.commands] == ['large', 'fail', 'audit']
    expected = api_stub.commands[:2] if entry == 'propagate' else api_stub.commands[2:]
    assert [result.id for result in caught.value.results] == [row['id'] for row in expected]


@pytest.mark.parametrize('entry', ['run', 'chain'])
@pytest.mark.usefixtures('paused_cyclic_gc')
def test_successful_policy_releases_unscoped_isolate(entry, configured, api_stub):
    """A local policy class must not keep a lease, output or caller exception alive.

    Pause cyclic GC to expose references that would otherwise disappear on
    a later collection. Check the real lease thread and DELETE as well.
    """
    class RejectedError(Exception):
        pass

    isolate = configured.get(b'x')
    lease = isolate._transfer.lease._worker
    policy = RejectedError()
    reply = getattr(isolate, entry)('ok', exception=policy)
    result = reply if entry == 'run' else reply[0]
    refs = [weakref.ref(value) for value in (isolate, policy, result)]
    del isolate, policy, reply, result
    assert all(ref() is None for ref in refs)
    assert not lease.is_alive()
    assert api_stub.channels[0].closed
    assert [row.method for row in api_stub.requests].count('DELETE') == 1


@pytest.mark.parametrize('entry', ['run', 'chain'])
@pytest.mark.parametrize(('error_type', 'form'), [
    (RuntimeError, 'class'), (RuntimeError, 'instance'),
    (StateError, 'class'), (StateError, 'instance'), (StateError, 'constructor'),
])
@pytest.mark.usefixtures('paused_cyclic_gc')
def test_discarded_policy_failure_releases_isolate(entry, error_type, form, configured, api_stub):
    """A discarded exception must not keep output or a lease via its traceback.

    Use both exception classes and preconstructed instances, including a
    plugin error raised inside a constructor. That traceback also includes
    the constructor wrapper. Catch directly so pytest does not keep the error.
    """
    class BrokenPolicyError(Exception):
        def __init__(self, _message):
            raise StateError('diagnostic')

    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=1)
    isolate = configured.get(b'x')
    lease = isolate._transfer.lease._worker
    policy = error_type('custom') if form == 'instance' else error_type
    if form == 'constructor':
        policy = BrokenPolicyError
    try:
        getattr(isolate, entry)('fail', exception=policy)
    except error_type as error:
        caught = error
    else:
        pytest.fail('the command policy did not raise')
    assert type(caught) is error_type
    if form == 'instance':
        assert caught is policy
    if form == 'constructor':
        assert str(caught) == 'diagnostic'
    assert caught.__traceback__ is not None
    del caught
    refs = [weakref.ref(value) for value in (isolate, isolate._cleanup_results[0])]
    del isolate, policy
    assert all(ref() is None for ref in refs)
    assert not lease.is_alive()
    assert api_stub.channels[0].closed
    assert [row.method for row in api_stub.requests].count('DELETE') == 1


@pytest.mark.parametrize('entry', ['run', 'chain'])
@pytest.mark.parametrize('plugin', [False, True])
@pytest.mark.usefixtures('paused_cyclic_gc')
def test_manager_discards_policy_traceback(entry, plugin, configured, api_stub, monkeypatch):
    """A policy instance must not keep its manager frame and results alive.

    Follow the error and every receipt by weak reference, including the
    successful prefix of a failed chain. Catch directly so pytest does not
    retain the traceback after the caller discards the error.
    """
    class RejectedError(StateError if plugin else RuntimeError):
        pass

    outputs = []
    remember = MutacompIsolate._remember

    def observe(isolate, result, **kwargs):
        outputs.append(weakref.ref(result))
        remember(isolate, result, **kwargs)

    monkeypatch.setattr(MutacompIsolate, '_remember', observe)
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=int(row['command'] == 'fail'))
    commands = ('ok', 'fail') if entry == 'chain' else ('fail',)
    policy = RejectedError('exit')
    error = weakref.ref(policy)
    try:
        getattr(configured, entry)(*commands, state=b'x', exception=policy)
    except RejectedError as failure:
        caught = failure
    else:
        pytest.fail('the manager did not raise the supplied error')
    assert caught is policy
    # Clearing the traceback in the manager would leave only this caller.
    assert caught.__traceback__ is not None
    assert caught.__traceback__.tb_next is not None
    del caught, policy
    assert len(outputs) == len(commands)
    assert all(ref() is None for ref in outputs)
    assert error() is None
    assert [row.method for row in api_stub.requests].count('DELETE') == 1


def test_exit_policy_cannot_restore_receipts_after_close(configured, api_stub):
    """An exception constructor can close the isolate before the error propagates.

    Retain its detached exception and check that the failing command cannot
    repopulate the cache cleared by kill.
    """
    outputs = []

    class RejectedError(Exception):
        def __init__(self, message):
            outputs.append(weakref.ref(isolate._cleanup_results[0]))
            isolate.kill()
            super().__init__(message)

    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=1)
    with configured.scope(state=b'x') as isolate:
        try:
            isolate.run('verify', exception=RejectedError)
        except RejectedError as error:
            saved = error.with_traceback(None)
    gc.collect()
    assert saved.__traceback__ is None
    assert outputs[0]() is None


@pytest.mark.parametrize('stage', ['_explicit_close', '_closed'])
def test_interrupted_kill_setup_keeps_cleanup_retryable(stage, configured, api_stub, monkeypatch):
    """An interruption before committing to close must leave both transports open.

    Interrupt assignment at either side of the last decision before shutdown.
    The next kill must still stop renewal, issue exactly one DELETE and close
    the transports. A final cleanup also handles a failed assertion.
    """
    isolate = configured.get(b'x')
    lease = isolate._transfer.lease
    channel = isolate._transfer.channel
    assign = type(isolate).__setattr__

    def interrupt(owner, name, value):
        if owner is isolate and name == stage:
            raise KeyboardInterrupt
        assign(owner, name, value)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(type(isolate), '__setattr__', interrupt)
            with pytest.raises(KeyboardInterrupt):
                isolate.kill()
        assert not channel.closed
        assert not isolate._api._client.is_closed
        isolate.kill()
        assert not lease._worker.is_alive()
        assert channel.closed
        assert isolate._api._client.is_closed
        assert sum(request.method == 'DELETE' for request in api_stub.requests) == 1
    finally:
        lease.stop()
        channel.close()
        isolate._api.close()


def test_interrupted_renewal_join_drops_setup_output(configured, monkeypatch):
    """A retained interrupt during close must not keep unused setup output.

    Interrupt just after the real renewal thread finishes, before DELETE.
    A second kill cannot help because the isolate already considers itself closed.
    """
    configured.prepare = ['prepare']
    with configured.scope(state=b'x') as isolate:
        result = weakref.ref(isolate._cleanup_results[0])
        worker = isolate._transfer.lease._worker
        join = worker.join

        def interrupt():
            join()
            raise KeyboardInterrupt

        monkeypatch.setattr(worker, 'join', interrupt)
        with pytest.raises(KeyboardInterrupt) as caught:
            isolate.kill()
        isolate.kill()
        gc.collect()
        assert caught.value.__traceback__ is not None
        assert not worker.is_alive()
        assert isolate._api._client.is_closed
        assert result() is None


@pytest.mark.parametrize('stage', ['chain', 'prepare', 'packages'])
@pytest.mark.parametrize('loss', ['before', 'after', 'first', 'second'])
def test_ack_ends_uncertainty_before_the_next_send(stage, loss, configured, api_stub, monkeypatch):
    """Only an unacknowledged command can take priority over a rejected retry.

    Expire the lease at the first send or just after the first ACK. Contrast
    both with losing either ACK. Preserve all earlier receipts on loss.
    """
    commands = ['first', 'second']
    lost = IsolateLostError('ack lost')
    if stage != 'chain':
        setattr(configured, stage, commands)
    send = Transfer.send
    ack = MutacompIsolate._ack

    def deny_retry():
        api_stub.routes['GET', '/v1/auth/check'] = lambda _: httpx.Response(403)

    def submit(transfer, frame, deadline, *, on_submit=None):
        if loss == 'before' and on_submit is not None:
            deny_retry()
            transfer.lease._deadline = 0
        send(transfer, frame, deadline, on_submit=on_submit)

    def confirm(isolate, command_id):
        if loss == commands[len(api_stub.commands) - 1]:
            deny_retry()
            raise lost
        ack(isolate, command_id)
        if loss == 'after':
            deny_retry()
            isolate._transfer.lease._deadline = 0

    monkeypatch.setattr(Transfer, 'send', submit)
    monkeypatch.setattr(MutacompIsolate, '_ack', confirm)
    with pytest.raises(IsolateLostError if loss in commands else PermissionDeniedError) as caught:
        configured.chain(*(commands if stage == 'chain' else ['never']), state=b'x', infrastructure_retries=1)
    if loss in commands:
        assert isinstance(caught.value.__cause__, PermissionDeniedError)
        assert [row.id for row in caught.value.results] == [row['id'] for row in api_stub.commands[:-1]]
        if loss == 'first':
            assert caught.value is lost
        else:
            assert isinstance(caught.value, IsolateChainInterruptedError)
    sent = {'before': 0, 'after': 1, 'first': 1, 'second': 2}[loss]
    assert [row['command'].split()[-1] for row in api_stub.commands] == commands[:sent]
    assert len(api_stub.channels) == 1


@pytest.mark.usefixtures('paused_cyclic_gc')
@pytest.mark.parametrize('case', ['prepare', 'prepare_ack', 'packages', 'packages_ack', 'reply', 'callback', 'policy'])
def test_resubmission_releases_old_output_during_the_retry(case, configured, api_stub, monkeypatch):
    """Discard resolved setup and chain outputs before a long command can block.

    Track only the first attempt by weak reference. Sample it on the next
    submission and again on a later step, before the attempt can unwind.
    A token failure or a lost setup reply or ACK must release the resolved
    prefix before cyclic GC. Only the plain command reply case forces GC.
    """
    stage = case.split('_')[0]
    setup = stage in {'prepare', 'packages'}
    callback = case in {'callback', 'policy'}
    exception = RuntimeError if case == 'policy' else False
    outputs, live = [], []
    remember = MutacompIsolate._remember

    def observe(isolate, result, **kwargs):
        if len(api_stub.channels) == 1:
            outputs.append(weakref.ref(result))
        remember(isolate, result, **kwargs)

    fired = False

    def check():
        nonlocal fired
        if not fired and len(api_stub.commands) == 2:
            fired = True
            raise RuntimeError('token check failed')
        return False

    def ack(_peer, _row):
        if len(api_stub.commands) == 2:
            raise IsolateLostError('setup ACK lost')

    def reply(peer, row):
        command = row['command'].split()[-1]
        if case in {'reply', 'prepare', 'packages'} and len(api_stub.channels) == 1 and command == 'lost':
            raise IsolateLostError('reply lost')
        if len(api_stub.channels) == 2 and command in {'lost', 'long'}:
            if case == 'reply':
                gc.collect()
            live.append(outputs[0]() is not None)
        peer.result(row, stdout=b'x' * 524288 if command == 'large' else b'ok')

    monkeypatch.setattr(MutacompIsolate, '_remember', observe)
    api_stub.on_send['run'] = reply
    prefix = ['large', 'lost']
    if setup:
        setattr(configured, stage, prefix)
    if case.endswith('_ack'):
        api_stub.on_send['ack'] = ack
    options = {'token': ConditionToken(check, caching=False, suppress_exceptions=False)} if callback else {}
    configured.chain(
        *([] if setup else prefix), 'long', state=b'x', infrastructure_retries=1, exception=exception, **options,
    )
    assert len(outputs) == 1
    assert live == [setup, False]


@pytest.mark.parametrize('cancellable', [False, True])
def test_exhausted_chain_releases_unreported_attempts(cancellable, configured, api_stub, monkeypatch):
    """Fail at successively earlier steps so no retry resolves a prior loss.

    Without cancellation the third attempt must resend c before d. The
    middle loss cannot win. Inspect weak references before the third a
    returns to catch retention during retries as well as after exit.
    A cancellable token may skip c, so both losses must remain available.
    In both cases report the first loss with the final failure as its cause.
    """
    outputs = []
    live_before_third = []
    remember = MutacompIsolate._remember

    def observe(isolate, result, **kwargs):
        outputs.append(weakref.ref(result))
        remember(isolate, result, **kwargs)

    def reply(peer, row):
        if len(api_stub.channels) == 3 and row['command'] == 'a':
            gc.collect()
            live_before_third.extend(ref() is not None for ref in outputs)
        if row['command'] == 'dcb'[len(api_stub.channels) - 1]:
            raise IsolateLostError('missing reply')
        peer.result(row, stdout=row['command'].encode())

    monkeypatch.setattr(MutacompIsolate, '_remember', observe)
    api_stub.on_send['run'] = reply
    options = {'token': ConditionToken(lambda: False, caching=False)} if cancellable else {}
    with pytest.raises(IsolateChainInterruptedError) as caught:
        configured.chain('a', 'b', 'c', 'd', state=b'x', infrastructure_retries=2, **options)
    gc.collect()
    assert [row.stdout for row in caught.value.results] == ['a', 'b', 'c']
    assert [row.stdout for row in caught.value.__cause__.results] == ['a']
    assert live_before_third == [True, True, True, cancellable, cancellable]
    assert len(outputs) == 6
    assert [ref() is None for ref in outputs] == [False, False, False, True, True, False]


def test_late_worker_loss_releases_prefix_on_retained_isolate(configured, api_stub):
    """A background chain can fail after the manager returned a cancelled call.

    Keep the closed allocation alive while releasing the worker's Future.
    Only the worker should own the prefix of its interrupted chain.
    """
    pending, release = threading.Event(), threading.Event()
    manager = _CapturingManager(settings=configured.settings)
    jobs = []

    def send(peer, row):
        if row['command'] == 'pending':
            pending.set()
            assert release.wait(5)
            raise IsolateLostError('worker lost its command')
        peer.result(row)

    def cancel():
        if manager.allocation is None:
            return False
        jobs.append(worker.submit(manager.allocation.chain, 'prefix', 'pending'))
        assert pending.wait(5)
        return True

    api_stub.on_send['run'] = send
    with ThreadPoolExecutor(1) as worker:
        try:
            token = ConditionToken(cancel, caching=False, suppress_exceptions=False)
            assert manager.run('cancelled', state=b'x', token=token).killed_by_token
        finally:
            release.set()
        error = jobs.pop().exception(timeout=5)
        assert isinstance(error, IsolateChainInterruptedError)
        assert [row.id for row in error.results] == [api_stub.commands[0]['id']]
        output = weakref.ref(error.results[0])
        del error
    gc.collect()
    assert manager.allocation._api._client.is_closed
    assert output() is None


@pytest.mark.parametrize('prepare', [[], ['prepare']])
@pytest.mark.parametrize('failure', [InvalidTokenError, PermissionDeniedError, IsolateLostError, IsolateClosedError])
def test_managed_late_ack_belongs_to_interrupted_chain(failure, prepare, configured, api_stub):
    """Keep every acknowledged result when disposal races the first command's ACK.

    Close on a worker before the ACK send returns, either explicitly or
    through a failed lease check. A diagnostic must not inherit the manager's
    results. The chain needs them even if it started with no setup receipts.
    """
    manager = _CapturingManager(settings=configured.settings, prepare=prepare)

    def acknowledge(_peer, _row):
        if api_stub.commands[-1]['command'] != 'first':
            return
        isolate = manager.allocation
        if failure is IsolateClosedError:
            pool.submit(isolate.kill).result(timeout=3)
        else:
            isolate._transfer.lease._failure = failure('lease failed')
            diagnostic = pool.submit(isolate.get_benchmarks).exception(timeout=3)
            assert isinstance(diagnostic, failure)
            assert not diagnostic.results

    api_stub.on_send['ack'] = acknowledge
    expected = IsolateChainInterruptedError if failure is IsolateLostError else failure
    with ThreadPoolExecutor(1) as pool, pytest.raises(expected) as caught:
        manager.chain('first', 'never', state=b'x', infrastructure_retries=0)
    assert [row['command'] for row in api_stub.commands] == [*prepare, 'first']
    assert [row.id for row in caught.value.results] == [row['id'] for row in api_stub.commands]
    assert [row.method for row in api_stub.requests].count('DELETE') == 1


def test_managed_late_ack_cannot_retain_disposed_output(configured, api_stub):
    """A manager observing allocations can keep a closed isolate alive after run.

    Race disposal against ACK bookkeeping inside a managed call, which does
    not use the manual operation's cleanup path.
    """
    class Manager(MutacompManager):
        def get(self, *args, **kwargs):
            self.allocation = super().get(*args, **kwargs)
            return self.allocation

    manager = Manager(settings=configured.settings)
    with ThreadPoolExecutor(1) as worker:
        api_stub.on_send['ack'] = lambda *_: worker.submit(manager.allocation.kill).result(timeout=3)
        result = manager.run('work', state=b'x')
        assert result.success
        output = weakref.ref(result)
        del result
    gc.collect()
    assert manager.allocation._api._client.is_closed
    assert output() is None


@pytest.mark.parametrize('inserted', [False, True])
def test_interrupted_snapshot_registration_preserves_token_thread(inserted, configured, api_stub):
    """Interrupt just before or after registration and keep the failed read alive.

    A stale waiter would move the next command's token check to a worker,
    losing the caller's thread-local state even with no concurrent readers.
    """
    class Interrupted(set):
        def add(self, item):
            if inserted:
                super().add(item)
            raise KeyboardInterrupt

    checks = []
    token = ConditionToken(lambda: checks.append(threading.get_ident()) or False, caching=False)
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, stdout=b'done')
    with configured.scope(state=b'x') as isolate:
        isolate._waiters = Interrupted()
        with pytest.raises(KeyboardInterrupt) as caught:
            isolate.read()
        assert isolate.run('work', token=token).success
        assert caught.value.__traceback__ is not None
        assert len(checks) >= 2
        assert set(checks) == {threading.get_ident()}
        assert not isolate._waiters
