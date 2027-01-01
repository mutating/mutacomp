"""Check control-plane failures at the boundaries of the agent session."""

import asyncio
import gc
import json
import time
import weakref
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest.mock import Mock, patch

import httpx
import pytest
from cantok import ConditionToken, DefaultToken, SimpleToken
from throng.errors import InfrastructureError, NotSuccessfulRunError

from mutacomp import MutacompManager, Settings
from mutacomp.channel import Channel, _Direct, _Stream
from mutacomp.errors import (
    APIError,
    CancellationTimeoutError,
    InvalidTokenError,
    IsolateChainInterruptedError,
    IsolateClosedError,
    IsolateLeaseExpiredError,
    IsolateLostError,
    OperationTimeoutError,
    PermissionDeniedError,
    ProtocolError,
    ServerUnavailableError,
    StateError,
)
from mutacomp.isolate import MutacompIsolate
from mutacomp.lease import NO_SPACE
from mutacomp.transfer import Transfer


@pytest.mark.parametrize('source', ['environment', 'toml'])
def test_local_cap_is_optional_and_cannot_enlarge_the_server_limit(configured, api_stub, monkeypatch, tmp_path, source):
    """Preserve local limit settings while querying the authenticated server for each allocation."""
    if source == 'environment':
        monkeypatch.setenv('MUTACOMP_MAX_ARTIFACT_BYTES', '4096')
    else:
        (tmp_path / 'mutacomp.toml').write_text('max_artifact_bytes = 4096')
    configured.settings = Settings()
    assert configured.settings.max_artifact_bytes == 4096
    assert Settings(max_artifact_bytes=32).max_artifact_bytes == 32
    api_stub.limit = 4096
    configured.get(b'x' * 4096).kill()
    api_stub.limit = 4095
    with pytest.raises(StateError, match='4095'):
        configured.get(b'x' * 4096)
    requests = [r for r in api_stub.requests if r.url.path == '/v1/artifacts/limit']
    assert len(requests) == 2
    assert all(r.headers['authorization'] == 'Bearer valid-token' for r in requests)
    assert len(api_stub.channels) == 1


@pytest.mark.parametrize(('before', 'assigned'), [(3, 4), (5, 3)])
def test_offer_pins_the_reservation_limit(configured, api_stub, before, assigned):
    """Change policy after preflight. A valid four-byte reply must not be
    replayed on a higher cap, and a lower cap must supersede the old value.
    """
    api_stub.limit = assigned
    api_stub.routes['GET', '/v1/artifacts/limit'] = lambda _: httpx.Response(200, json=before)
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, stdout=b'four')
    with configured.scope(state=b'abc') as isolate:
        if assigned == 4:
            assert isolate.run('work').stdout == 'four'
        else:
            with pytest.raises(InfrastructureError):
                isolate.run('work')
    assert len(api_stub.commands) == 1


@pytest.mark.parametrize('limit', [None, True, 0, 2])
def test_invalid_assigned_limit_stops_before_upload(configured, api_stub, limit):
    """A missing or inconsistent offer cannot authorize sending the initial tar."""
    offer = dict(api_stub.offer)
    if limit is not None:
        offer['limit'] = limit
    route = ('GET', '/v1/isolates/' + api_stub.isolate_id + '/offer')
    api_stub.routes[route] = lambda _: httpx.Response(200, json=offer)
    with pytest.raises(ProtocolError, match='limit'):
        configured.get(b'abc')
    assert not api_stub.operations
    assert sum(request.method == 'DELETE' for request in api_stub.requests) == 1


@pytest.mark.parametrize('field', ['id', 'computer_id'])
def test_malformed_resource_id_never_selects_a_different_agent(field, configured, api_stub):
    """A bad isolate identifier cannot safely be used even in a cleanup URL."""
    route = ('POST', '/v1/isolates') if field == 'id' else ('GET', '/v1/isolates/' + api_stub.isolate_id)
    row = {'id': api_stub.isolate_id, 'status': 'ready', field: 'invalid/id'}
    api_stub.routes[route] = lambda _: httpx.Response(200, json=row)
    with pytest.raises(ProtocolError, match='identifier'):
        configured.get(b'state')
    assert len([r for r in api_stub.requests if r.method == 'DELETE']) == int(field == 'computer_id')
    assert all(channel.closed for channel in api_stub.channels)
    assert not api_stub.commands


@pytest.mark.parametrize('entry', ['get', 'run', 'chain'])
@pytest.mark.parametrize('body', ['truncated', 'invalid_id', 'invalid_lease', 'too_large'])
def test_invalid_reservation_response_retains_key(entry, body, configured, api_stub):
    """The server may have committed before sending a damaged 202. Expose its
    key without a fresh reservation. Only a valid ID permits cleanup.
    """
    route = ('POST', '/v1/isolates')
    if body == 'too_large':
        configured.settings.max_response_bytes = 128
    elif body == 'truncated':
        api_stub.routes[route] = lambda _: httpx.Response(202, content=b'{"id":')
    else:
        value = api_stub.isolate_id if body == 'invalid_lease' else 'invalid/id'
        api_stub.routes[route] = lambda _: httpx.Response(202, json={'id': value, 'status': 'provisioning'})
    args = () if entry == 'get' else ('never',)
    with pytest.raises(ProtocolError) as caught:
        getattr(configured, entry)(*args, state=b'x')
    assert isinstance(caught.value, InfrastructureError)
    assert caught.value.status_code == 202
    request, = [row for row in api_stub.requests if row.method == 'POST']
    assert request.headers['Idempotency-Key'] == caught.value.idempotency_key
    deletes = [row.url.path for row in api_stub.requests if row.method == 'DELETE']
    assert deletes == (['/v1/isolates/' + api_stub.isolate_id] if body == 'invalid_lease' else [])
    assert api_stub.channels[0].closed
    assert not api_stub.operations


@pytest.mark.parametrize('reuse', [True, False])
def test_pool_malformed_replacement_preserves_infrastructure_error(reuse, configured, api_stub):
    """The pool exposes its last failure. A damaged replacement receipt
    must not conceal the initial command loss behind an ordinary parsing error.
    """
    def lose_result(*_args):
        api_stub.routes['POST', '/v1/isolates'] = lambda _: httpx.Response(202, content=b'{')
        raise IsolateLostError('lost')

    api_stub.on_send['run'] = lose_result
    with configured.pool(state=b'x', size=1, reuse=reuse, infrastructure_retries=1) as pool, pytest.raises(InfrastructureError) as caught:
        pool.run('work').wait()
    assert isinstance(caught.value, ProtocolError)
    first, last = [row.headers['Idempotency-Key'] for row in api_stub.requests if row.url.path == '/v1/isolates']
    assert first != last
    assert last == caught.value.idempotency_key
    assert len(api_stub.commands) == 1


@pytest.mark.parametrize('denial', [401, 409])
def test_failed_offer_stops_before_upload(denial, configured, api_stub):
    """Distinguish an authorization failure from an agent that disappeared before its offer."""
    base = '/v1/isolates/' + api_stub.isolate_id
    api_stub.routes['GET', base + '/offer'] = lambda _: httpx.Response(denial)
    api_stub.routes['GET', base] = lambda _: httpx.Response(200, json={'id': api_stub.isolate_id, 'status': 'destroyed'})
    with pytest.raises(InvalidTokenError if denial == 401 else IsolateLostError):
        configured.get(b'state')
    assert not api_stub.operations
    assert api_stub.channels[0].closed


@pytest.mark.parametrize('status', [403, 404, 503])
def test_explicit_cleanup_still_reports_failures(configured, api_stub, status):
    """Explicit kill reports the error and retains the last confirmed result, even on 503."""
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(status)
    isolate = configured.get(b'state')
    result = isolate.run('work')
    with pytest.raises(APIError) as caught:
        isolate.kill()
    assert caught.value.results == (result,)
    assert caught.value.status_code == status
    assert api_stub.channels[0].closed


@pytest.mark.usefixtures('paused_cyclic_gc')
@pytest.mark.parametrize('entry', ['run', 'chain'])
def test_suppressed_cleanup_releases_successful_results(entry, configured, api_stub):
    """A suppressed DELETE outage must not hold discarded results through its traceback."""
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(503)
    if entry == 'run':
        results = [configured.run('once', state=b'x')]
    else:
        results = configured.chain('first', 'last', state=b'x')
    assert len(results) == (1 if entry == 'run' else 2)
    assert all(result.success for result in results)
    refs = [weakref.ref(result) for result in results]
    del results
    assert all(ref() is None for ref in refs)
    assert len(api_stub.commands) == len(refs)
    assert any(request.method == 'DELETE' for request in api_stub.requests)


@pytest.mark.parametrize('exit_status', [0, 1])
def test_scope_cleanup_outage_preserves_known_outcomes(exit_status, configured, api_stub):
    """A transient failure deleting a lease cannot invalidate the known result or run it again."""
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(503)
    api_stub.on_send['run'] = lambda peer, message: peer.result(message, returncode=exit_status)
    if exit_status:
        with pytest.raises(NotSuccessfulRunError):
            configured.run('run-once', exception=True)
    else:
        assert configured.run('run-once').success
    assert len(api_stub.commands) == 1
    assert api_stub.channels[0].closed


def test_concurrent_allocations_keep_independent_overrides(configured, api_stub):
    """Changing allocation budgets on one thread must not affect the next allocation or its siblings."""
    with ThreadPoolExecutor(max_workers=3) as pool:
        calls = [pool.submit(configured.run, 'work', state=b'state', transfer_timeout=value) for value in (10, 20, 30)]
        assert all(call.result(timeout=5).success for call in calls)
    configured.get(b'state').kill()
    transfers = [json.loads(r.content)['transfer'] for r in api_stub.requests if r.url.path == '/v1/isolates']
    assert sorted(row['transfer_timeout'] for row in transfers) == [10, 20, 30, 600]
    assert {row['provisioning_timeout'] for row in transfers} == {600}


def test_inherited_isolate_fails_before_touching_parent_locks(configured, monkeypatch):
    """A child closes its HTTP copy without waiting on inherited stream or receipt locks.

    Simulate the missing parent thread with a broken lock. Give the simulated
    child a separate close method so the real parent can still send DELETE.
    """
    with configured.scope as isolate, monkeypatch.context() as child:
        close = Mock()
        child.setattr(isolate._api, 'close', close)
        child.setattr(isolate, '_pid', -1)
        child.setattr(isolate, '_stream', None)
        child.setattr(isolate, '_receipt_lock', None)
        for action in (isolate.read, isolate.get_benchmarks, lambda: isolate.run('work'), lambda: isolate.install('pkg')):
            with pytest.raises(IsolateClosedError):
                action()
            close.assert_called_once_with()
            close.reset_mock()


@pytest.mark.parametrize('command', [False, True])
def test_pending_work_never_sleeps_beyond_current_lease(command, configured, api_stub):
    """A polling interval longer than the remaining lease cannot delay expiry or start new work."""
    configured.settings.poll_interval = 60

    def wait_for_expiry(_channel, timeout):
        assert 0 < timeout <= 5
        isolate._transfer.lease._deadline = time.perf_counter() - 1

    with configured.scope as isolate:
        api_stub.on_receive = wait_for_expiry
        isolate._transfer.lease._deadline = time.perf_counter() + 5
        action = (lambda: isolate.run('work')) if command else isolate.read
        with pytest.raises(IsolateLeaseExpiredError):
            action()


@pytest.mark.parametrize('invalid', [
    b'J{"op":"error","op":"received"}',
    b'J{"op":"received","unexpected":NaN}',
])
def test_invalid_receipt_does_not_authorize_restore(invalid, configured, api_stub):
    """Reject ambiguous control messages before handing the isolate to user code."""
    api_stub.on_receive = lambda *_: invalid
    with pytest.raises(ProtocolError):
        configured.get(b'state')
    assert api_stub.channels[0].closed
    assert not api_stub.commands


def test_host_staging_space_failure_is_identified(configured, api_stub):
    """Staging on the host can fail independently of the guest disk allocation."""
    reason = 'Insufficient disk space to receive the state archive'
    api_stub.on_send['state'] = lambda peer, _: peer.control(op='error', kind='state', error=reason)
    with pytest.raises(StateError, match=reason):
        configured.get(b'')
    assert not api_stub.commands


@pytest.mark.parametrize('premature', [False, True])
def test_staging_rejection_ends_large_upload_early(premature, configured, api_stub):
    """Stop producing chunks if the peer fails during staging. Never trust an early receipt."""
    def reject(peer, message):
        peer.state_header = message
        if premature:
            peer.control(op='received')
        else:
            peer.control(op='error', kind='state', error='Insufficient disk space to receive the state archive')

    api_stub.on_send['state'] = reject
    with pytest.raises(ProtocolError if premature else StateError):
        configured.get(b'x' * (3 * 524288))
    assert len(api_stub.channels[0].archive) <= 524288
    assert api_stub.channels[0].closed


@pytest.mark.parametrize('during_setup', [False, True])
@pytest.mark.parametrize('status', [202, 503])
def test_delete_precedes_channel_close_even_on_setup_failure(configured, api_stub, during_setup, status):
    """A clean disconnect must not reach the agent as an unexpected QUIC loss before DELETE."""
    calls = []
    base = '/v1/isolates/' + api_stub.isolate_id

    def delete(_request):
        calls.append(api_stub.channels[0].closed)
        return httpx.Response(status)

    api_stub.routes['DELETE', base] = delete
    if during_setup:
        api_stub.routes['GET', base] = lambda _: httpx.Response(200, json={
            'id': api_stub.isolate_id, 'status': 'failed', 'error': 'agent_lease_expired',
        })
        with pytest.raises(IsolateLostError):
            configured.get(b'state')
    else:
        assert configured.run('work', state=b'state').success
    assert calls == [False] * (1 if status == 202 else configured.settings.retry_attempts)
    assert api_stub.channels[0].closed
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize(('stage', 'status'), [('offer', 409), ('offer', 404), ('ready', 503), ('ready', 404)])
def test_unconfirmed_provisioning_allows_a_fresh_allocation(configured, api_stub, stage, status):
    """Retry an unusable reservation even when the scheduler still lists it as provisioning.

    Reject the first offer or readiness check, then let the stub serve the next allocation.
    Only the second allocation may execute the command.
    """
    base = '/v1/isolates/' + api_stub.isolate_id
    route = ('GET', base + ('/offer' if stage == 'offer' else ''))

    def reject_once(_request):
        del api_stub.routes[route]
        if stage == 'offer':
            def stale(_request):
                del api_stub.routes['GET', base]
                return httpx.Response(200, json={'id': api_stub.isolate_id, 'status': 'provisioning'})
            api_stub.routes['GET', base] = stale
        return httpx.Response(status)

    configured.settings.retry_attempts = 1
    api_stub.routes[route] = reject_once
    assert configured.run('work', state=b'state', infrastructure_retries=1).success
    assert len(api_stub.channels) == 2
    assert all(peer.closed for peer in api_stub.channels)
    assert len(api_stub.commands) == 1


def test_renewal_conflict_preserves_guest_disk_failure(configured, api_stub, monkeypatch):
    """A failed restore is deterministic even when renewal sees the failure before polling.

    Hold the caller just after upload until the renewal worker handles the 409. Retrying this
    archive on another isolate would waste bandwidth and hide the actionable disk error.
    """
    upload = Transfer.upload
    base = '/v1/isolates/' + api_stub.isolate_id
    configured.settings.renew_interval = 0.01

    def pause_after_upload(stream, *args):
        upload(stream, *args)
        api_stub.routes['GET', base] = lambda _: httpx.Response(200, json={
            'id': api_stub.isolate_id, 'status': 'failed', 'error': NO_SPACE,
        })
        api_stub.routes['POST', base + '/renew'] = lambda _: httpx.Response(409)
        assert stream.lease._stop.wait(3)

    monkeypatch.setattr(Transfer, 'upload', pause_after_upload)
    with pytest.raises(StateError, match='does not fit'):
        configured.run('work', state=b'state', infrastructure_retries=1)
    assert len(api_stub.channels) == 1
    assert api_stub.channels[0].closed


def test_failed_delete_does_not_hide_idle_lease_loss(configured, api_stub, monkeypatch):
    """Expire the idle pool worker between jobs. A failed DELETE must not block its replacement."""
    leases = []
    allocate = configured.get

    def capture(*args, **kwargs):
        isolate = allocate(*args, **kwargs)
        leases.append(isolate._transfer.lease)
        return isolate

    monkeypatch.setattr(configured, 'get', capture)
    configured.settings.retry_attempts = 1
    route = ('DELETE', '/v1/isolates/' + api_stub.isolate_id)
    with configured.pool(size=1, reuse=True, state=b'initial', infrastructure_retries=1) as pool:
        assert pool.run('first').wait()[0].success
        leases[0]._deadline = 0
        api_stub.routes[route] = lambda _: httpx.Response(503 if len(leases) == 1 else 202)
        assert pool.run('second').wait()[0].success
    assert len(leases) == 2
    assert [command['command'] for command in api_stub.commands] == ['first', 'second']


@pytest.mark.parametrize('late', [True, False])
def test_cancel_send_and_receipt_share_a_deadline(configured, api_stub, monkeypatch, late):
    """Spend most of the cancellation budget sending cancel and simulate an on-time or late reply."""
    token = SimpleToken()
    with configured.scope(state=b'state') as isolate:
        configured.settings.cancellation_timeout = 1
        configured.settings.poll_interval = 5
        now = [time.perf_counter()]
        monkeypatch.setattr(time, 'perf_counter', lambda: now[0])
        api_stub.on_send['run'] = lambda *_: token.cancel()

        def cancel(peer, request):
            now[0] += 0.875
            peer.result(request, status='cancelled', returncode=137, stdout=b'')

        def receive(peer, timeout):
            if late:
                now[0] += 0.25
            else:
                assert timeout == pytest.approx(0.125)
            return peer.incoming.get_nowait()

        api_stub.on_send['cancel'] = cancel
        api_stub.on_receive = receive
        if late:
            with pytest.raises(CancellationTimeoutError):
                isolate.run('slow', token=token)
        else:
            assert isolate.run('slow', token=token).killed_by_token


@pytest.mark.parametrize('entry', ['run', 'chain'])
@pytest.mark.parametrize('stage', ['send', 'receive'])
def test_cancelled_token_cannot_hide_unknown_outcome(configured, api_stub, entry, stage):
    """Losing a cancellation receipt is infrastructure failure even with default retries.

    Cancel immediately after run and lose either the send or the response. A fresh allocation
    would just report that the token is cancelled and mask the actual failure.
    """
    token = SimpleToken()
    configured.settings.cancellation_timeout = 0.03
    api_stub.on_send['run'] = lambda *_: token.cancel()

    def lose_cancel(*_args):
        if stage == 'send':
            raise OperationTimeoutError('Send expired')

    api_stub.on_send['cancel'] = lose_cancel
    with pytest.raises(CancellationTimeoutError):
        getattr(configured, entry)('work', state=b'state', token=token)
    assert len(api_stub.channels) == len(api_stub.commands) == 1


@pytest.mark.parametrize('entry', ['run', 'chain'])
@pytest.mark.parametrize('stage', ['connect', 'ready', 'auth'])
def test_aborted_retry_preserves_the_submitted_commands_loss(configured, api_stub, monkeypatch, entry, stage):
    """A lost reply may hide side effects. Abort the replacement before it submits any work.

    Cancel during allocation or after get, or fail the second credential check. The caller
    must still see the original infrastructure failure with any later error as its cause.
    """
    token = SimpleToken()
    lost = IsolateLostError('first reply lost')
    get = configured.get

    def allocate(*args, **kwargs):
        isolate = get(*args, **kwargs)
        if stage == 'ready' and api_stub.commands:
            token.cancel()
        return isolate

    def lose_reply(*_args):
        if stage == 'auth':
            api_stub.routes['GET', '/v1/auth/check'] = lambda _: httpx.Response(503)
        elif stage == 'connect':
            api_stub.on_connect = lambda _: token.cancel()
        raise lost

    monkeypatch.setattr(configured, 'get', allocate)
    api_stub.on_send['run'] = lose_reply
    with pytest.raises(InfrastructureError) as caught:
        getattr(configured, entry)('write', state=b'x', token=token, infrastructure_retries=1)
    assert caught.value is lost
    assert (lost.__cause__ is None) == (stage == 'ready')
    assert len(api_stub.commands) == 1


@pytest.mark.parametrize('stage', ['prepare', 'packages'])
def test_retry_preserves_a_lost_setup_command(configured, api_stub, stage):
    """A setup command may already have side effects when authentication blocks the next attempt."""
    setattr(configured, stage, ['bootstrap'])
    lost = IsolateLostError('setup reply lost')

    def interrupt(*_args):
        api_stub.routes['GET', '/v1/auth/check'] = lambda _: httpx.Response(503)
        raise lost

    api_stub.on_send['run'] = interrupt
    with pytest.raises(InfrastructureError) as caught:
        configured.run('work', state=b'x', infrastructure_retries=1)
    assert caught.value is lost
    assert isinstance(lost.__cause__, APIError)
    assert len(api_stub.commands) == 1
    assert api_stub.commands[0]['command'].endswith('bootstrap')


@pytest.mark.parametrize('reuse', [True, False])
@pytest.mark.parametrize(('endpoint', 'status'), [
    ('auth/check', 503), ('artifacts/limit', 503), ('isolates', 503), ('isolates', 429),
])
def test_unavailable_allocation_during_pool_retry_is_infrastructure_failure(configured, api_stub, reuse, endpoint, status):
    """Throng pools expose only the last attempt's exception. Keep an outage retryable
    when a replacement cannot check credentials, fetch policy or reserve resources.
    This includes a slot still held by a destroying isolate (429). Repeated
    HTTP attempts for that reservation must all share the reported key.
    """
    def interrupt(*_args):
        method = 'POST' if endpoint == 'isolates' else 'GET'
        api_stub.routes[method, '/v1/' + endpoint] = lambda _: httpx.Response(status)
        raise IsolateLostError('previous reply lost')

    api_stub.on_send['run'] = interrupt
    with configured.pool(size=1, reuse=reuse, state=b'x', infrastructure_retries=1) as pool, pytest.raises(InfrastructureError) as caught:
        pool.run('work').wait()
    assert isinstance(caught.value, ServerUnavailableError)
    assert caught.value.status_code == status
    assert len(api_stub.commands) == 1
    reservations = [r for r in api_stub.requests if r.url.path == '/v1/isolates']
    if endpoint == 'isolates':
        assert len(reservations) == 1 + configured.settings.retry_attempts
        assert {r.headers['Idempotency-Key'] for r in reservations[1:]} == {caught.value.idempotency_key}
        assert caught.value.idempotency_key != reservations[0].headers['Idempotency-Key']
    else:
        assert len(reservations) == 1


@pytest.mark.parametrize('entry', ['run', 'chain'])
def test_renewal_denied_before_retry_send_keeps_original_loss(entry, configured, api_stub, monkeypatch):
    """Deny renewal at the final lease check on a replacement. A prepared
    request that never entered the channel cannot resolve the lost reply.
    Keep the exact denial observed by the sender as the cause, including
    its HTTP status, while the renewal worker retains its own exception.
    """
    lost = IsolateLostError('first reply lost')
    denied = PermissionDeniedError('renew denied', 403)
    observed = []
    send = Transfer.send

    def lose_first(*_args):
        raise lost

    def revoke(self, frame, *args, **kwargs):
        if len(api_stub.channels) == 2 and frame.startswith(b'J') and json.loads(frame[1:])['op'] == 'run':
            self.lease._failure = denied
        try:
            return send(self, frame, *args, **kwargs)
        except PermissionDeniedError as failure:
            observed.append(failure)
            raise

    api_stub.on_send['run'] = lose_first
    monkeypatch.setattr(Transfer, 'send', revoke)
    with pytest.raises(IsolateLostError) as caught:
        getattr(configured, entry)('work', state=b'x', infrastructure_retries=1)
    assert caught.value is lost
    failure, = observed
    assert lost.__cause__ is failure
    assert failure is not denied
    assert (failure.status_code, str(failure)) == (403, str(denied))
    assert len(api_stub.commands) == 1


def _quic_submission(channel, outcome, queued):
    """Run a real stream on its event loop, with a controlled failure on either side of queueing."""
    async def stream():
        peer = _Stream(('127.0.0.1', 3478), b'dummy')
        peer.close = lambda: None
        peer._quic.send_stream_data = queued
        peer.transmit = Mock(side_effect=ConnectionError)
        peer.valid = True
        if outcome == 'reset':
            peer._lost()
        return peer

    channel.transport = 'p2p'
    direct = channel._direct = _Direct()
    direct.thread.start()
    direct.stream = asyncio.run_coroutine_threadsafe(stream(), direct.loop).result(timeout=5)


def _relay_submission(peer, channel, outcome, posts, clock):
    """Record POST attempts and simulate dropped responses without shortening other deadlines."""
    def relay(request):
        posts.append(json.loads(request.content[1:]))
        if outcome == 'connect':
            raise httpx.ConnectError('no connection')
        if outcome == 'busy' or (outcome == 'retry_busy' and len(posts) == 2):
            channel.close()
            return httpx.Response(429)
        if outcome in ('retry409', 'retry403', 'retry_busy', 'deadline'):
            if len(posts) == 1:
                if outcome == 'deadline':
                    clock.perf_counter.return_value = time.perf_counter() + 3600
                raise httpx.ReadError('lost acknowledgement')
            return httpx.Response(409 if outcome == 'retry409' else 403)
        if outcome == 'lost':
            return httpx.Response(200, content=b'invalid receipt')
        if outcome == 200:
            peer.result(posts[-1], stdout=b'done')
        return httpx.Response(outcome, json={})

    return relay


@pytest.mark.parametrize(('outcome', 'owner', 'attempts'), [
    ('closed', '1', 0), ('reset', '1', 0), ('transmit', '2', 0),
    (401, '1', 1), (403, '1', 1), (404, '1', 1), (409, '1', 1),
    ('connect', '1', 2), ('busy', '1', 1), ('retry_busy', '2', 2),
    (503, '2', 1), (200, '2', 1), ('lost', '2', 1),
    ('retry409', '2', 2), ('retry403', '2', 2), ('deadline', '2', 1),
])
def test_retry_releases_old_loss_only_on_submission(outcome, owner, attempts, configured, api_stub, monkeypatch):  # noqa: PLR0913
    """Resolve a missing reply only when the replacement could have sent the command.

    Use the real channel for the retried frame. Close it after the lease
    check, reject the POST, or accept the frame with and without a reply.
    For QUIC, stop the stream before queuing bytes or fail the flush
    after the frame reaches the stream. Distinct prefix outputs identify
    the attempt that owns the failure. After a lost HTTP response, a
    rejection or an expired deadline cannot rule out earlier delivery.
    """
    configured.settings.retry_attempts = 2 if outcome == 'deadline' else max(1, attempts)
    original = Transfer.send
    posts = []
    queued = Mock()

    def first(peer, row):
        if row['command'] == 'work':
            raise IsolateLostError('first reply lost')
        peer.result(row, stdout=str(len(api_stub.channels)).encode())

    def send(transfer, frame, *args, **kwargs):
        if len(api_stub.channels) != 2 or frame[:1] != b'J' or json.loads(frame[1:]).get('command') != 'work':
            return original(transfer, frame, *args, **kwargs)
        peer = transfer.channel

        def submit(*args, **kwargs):
            if outcome == 'closed':
                transfer.lease._failure = PermissionDeniedError('renew denied', 403)
                channel.close()
            return channel.send(*args, **kwargs)

        with closing(Channel(peer.api)) as channel, patch.object(peer, 'send', submit):
            if outcome in ('reset', 'transmit'):
                _quic_submission(channel, outcome, queued)
                return original(transfer, frame, *args, **kwargs)
            channel.transport = 'http'
            channel._url = 'isolates/' + api_stub.isolate_id
            with patch('mutacomp.api.time', wraps=time) as clock:
                api_stub.routes['POST', '/v1/' + channel._url + '/relay'] = _relay_submission(peer, channel, outcome, posts, clock)
                return original(transfer, frame, *args, **kwargs)

    monkeypatch.setattr('mutacomp.channel._open_udp', lambda _api: (None, []))
    monkeypatch.setattr(Transfer, 'send', send)
    api_stub.on_send['run'] = first
    if outcome == 200:
        results = configured.chain('prefix', 'work', state=b'x', infrastructure_retries=1)
        assert [result.stdout for result in results] == ['2', 'done']
    else:
        with pytest.raises(IsolateChainInterruptedError) as caught:
            configured.chain('prefix', 'work', state=b'x', infrastructure_retries=1)
        assert [result.stdout for result in caught.value.results] == [owner]
        if outcome in ('closed', 401, 403):
            assert isinstance(caught.value.__cause__, InvalidTokenError if outcome == 401 else PermissionDeniedError)
            assert caught.value.__cause__.status_code == (403 if outcome == 'closed' else outcome)
    assert [row['command'] for row in api_stub.commands] == ['prefix', 'work', 'prefix']
    assert [row['command'] for row in posts] == ['work'] * attempts
    if attempts == 2:
        assert posts[0] == posts[1]
    assert queued.call_count == int(outcome == 'transmit')


def test_cancelled_replay_of_chain_prefix_does_not_resolve_the_lost_step(configured, api_stub):
    """Replaying the prefix cannot resolve the lost step or replace its original setup and command ACKs."""
    token = SimpleToken()
    configured.prepare = ['prep']

    def execute(peer, row):
        if row['command'] == 'lost':
            raise IsolateLostError('reply missing')
        if len(api_stub.channels) == 2 and row['command'] == 'first':
            api_stub.on_send['ack'] = lambda *_: token.cancel()
        peer.result(row)

    api_stub.on_send['run'] = execute
    with pytest.raises(IsolateChainInterruptedError) as caught:
        configured.chain('first', 'lost', state=b'x', token=token, infrastructure_retries=1)
    assert [r.id for r in caught.value.results] == [row['id'] for row in api_stub.commands[:2]]
    assert [row['command'] for row in api_stub.commands] == ['prep', 'first', 'lost', 'prep', 'first']


def test_nested_run_has_its_own_time_budgets(configured, api_stub):
    """Re-enter one manager from a token callback. Only the outer request has overrides."""
    def callback():
        if not api_stub.channels:
            assert configured.run('inner', state=b'inner').success
        return False

    token = ConditionToken(callback, suppress_exceptions=False)
    assert configured.run('outer', state=b'outer', token=token, provisioning_timeout=3, transfer_timeout=7).success
    values = [json.loads(r.content)['transfer'] for r in api_stub.requests if r.url.path == '/v1/isolates']
    assert [(row['provisioning_timeout'], row['transfer_timeout']) for row in values] == [(600, 600), (3, 7)]


@pytest.mark.parametrize('entry', ['run', 'chain'])
def test_negative_retry_count_is_rejected_before_allocation(configured, api_stub, entry):
    """Both manager entry points must preserve throng's validation before reserving any resources."""
    with pytest.raises(ValueError, match='infrastructure_retries'):
        getattr(configured, entry)('work', state=b'state', infrastructure_retries=-1)
    assert not api_stub.requests


@pytest.mark.parametrize('entry', ['run', 'chain'])
def test_retries_keep_the_original_directory(configured, api_stub, tmp_path, entry):
    """Change a real file before losing the first result. Only a new invocation may see the edit."""
    source = tmp_path / 'input'
    source.write_bytes(b'before')

    def interrupt_once(peer, message):
        if len(api_stub.commands) == 1:
            source.write_bytes(b'after')
            raise IsolateLostError('lost reply')
        peer.result(message)

    api_stub.on_send['run'] = interrupt_once
    getattr(configured, entry)('work', infrastructure_retries=1)
    first, second = api_stub.channels
    assert first.archive == second.archive
    assert configured.read() != second.archive


@pytest.mark.parametrize('entry', ['run', 'chain', 'pool', 'snapshot'])
def test_local_download_cap_does_not_repeat_completed_work(configured, api_stub, entry):
    """A valid reply that exceeds a smaller local cap cannot succeed by retrying the command."""
    configured.settings.max_artifact_bytes = 8
    api_stub.content = b'x' * 9
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, stdout=api_stub.content)

    def download():
        if entry == 'snapshot':
            with configured.scope(state=b'x') as isolate:
                isolate.read()
        elif entry == 'pool':
            with configured.pool(size=1, reuse=True, state=b'x', infrastructure_retries=1) as pool:
                pool.run('work').wait()
        else:
            getattr(configured, entry)('work', state=b'x', infrastructure_retries=1)

    with pytest.raises(StateError, match='local'):
        download()
    assert len(api_stub.channels) == 1
    assert len(api_stub.commands) == int(entry != 'snapshot')
    assert api_stub.channels[0].closed
    assert 'ack' not in [row['op'] for row in api_stub.operations]


def test_lost_upload_preserves_confirmed_host_storage_error(configured, api_stub):
    """Simulate the API closing relay after create failed, before the client could read its error."""
    reason = 'Insufficient disk space to receive the state archive'

    def withdraw(*_args):
        raise IsolateLostError('relay closed')

    api_stub.on_send['state'] = withdraw
    api_stub.routes['GET', '/v1/isolates/' + api_stub.isolate_id] = lambda _: httpx.Response(200, json={
        'id': api_stub.isolate_id, 'status': 'failed', 'error': 'Protocol: ' + reason,
    })
    with pytest.raises(StateError, match=reason):
        configured.run('work', state=b'archive')
    assert len(api_stub.channels) == 1
    assert not api_stub.commands


@pytest.mark.parametrize('entry', ['run', 'chain', 'isolate_chain'])
@pytest.mark.parametrize('instance', [False, True])
def test_caller_exception_is_not_an_infrastructure_failure(configured, api_stub, entry, instance):
    """A custom exit-code policy may itself name an infrastructure error.

    Complete a command with code 1 after any earlier steps. Preserve the caller's
    exception and its context without replaying even the successful prefix.
    """
    policy = IsolateLeaseExpiredError('caller policy') if instance else IsolateLeaseExpiredError
    api_stub.on_send['run'] = lambda peer, row: peer.result(row, returncode=int(row['command'] == 'fail'))
    commands = ['fail'] if entry == 'run' else ['first', 'fail']

    def execute():
        if entry == 'isolate_chain':
            with configured.scope(state=b'x') as isolate:
                isolate.chain(*commands, exception=policy)
        else:
            getattr(configured, entry)(*commands, exception=policy, state=b'x', infrastructure_retries=1)

    with pytest.raises(IsolateLeaseExpiredError) as caught:
        execute()
    assert [row['command'] for row in api_stub.commands] == commands
    assert caught.value.__context__ is None
    if instance:
        assert caught.value is policy
    else:
        assert 'return code 1' in str(caught.value)


@pytest.mark.parametrize('retries', [0, 1])
def test_malformed_readiness_after_upload_loses_the_isolate(configured, api_stub, retries):
    """Damage the first readiness reply. Only a freshly allocated peer may execute work."""
    route = ('GET', '/v1/isolates/' + api_stub.isolate_id)

    def corrupt(_request):
        del api_stub.routes[route]
        return httpx.Response(200, content=b'{')

    api_stub.routes[route] = corrupt
    if retries:
        assert configured.run('work', state=b'x', infrastructure_retries=retries).success
    else:
        with pytest.raises(IsolateLostError):
            configured.run('work', state=b'x', infrastructure_retries=retries)
    assert len(api_stub.channels) == retries + 1
    assert all(channel.closed for channel in api_stub.channels)
    assert len(api_stub.commands) == retries


@pytest.mark.parametrize('entry', ['run', 'chain'])
def test_fractional_retry_budget_rejected_before_allocation(configured, api_stub, entry):
    """A fractional counter would pass zero without ever terminating a retry loop."""
    with pytest.raises(ValueError, match='infrastructure_retries'):
        getattr(configured, entry)('work', state=b'x', infrastructure_retries=0.5)
    assert not api_stub.requests


def test_slow_token_crossing_command_deadline_still_sends_cancel(configured, api_stub, monkeypatch):
    """Advance the clock in the token callback. Cancellation gets its own budget after the call."""
    configured.settings.command_timeout = 1
    configured.settings.request_timeout = 1
    now = [time.perf_counter()]

    def delayed_check():
        if api_stub.commands:
            now[0] += 2.01
        return False

    api_stub.on_send['run'] = lambda *_: None
    api_stub.on_send['cancel'] = lambda peer, row: peer.result(row, status='timed_out', returncode=124)
    with configured.scope(state=b'x') as isolate:
        monkeypatch.setattr(time, 'perf_counter', lambda: now[0])
        token = ConditionToken(delayed_check, suppress_exceptions=False)
        result = isolate.run('slow', token=token)
        assert result.status == 'timed_out'
        assert not result.killed_by_token
    assert [row['op'] for row in api_stub.operations][-3:] == ['run', 'cancel', 'ack']


@pytest.mark.parametrize('policy', [InfrastructureError, InfrastructureError('explicit')])
def test_explicit_throng_retry_policy_is_preserved(configured, api_stub, policy):
    """The generic throng exception deliberately requests a retry after a nonzero exit."""
    def fail_once(peer, row):
        peer.result(row, returncode=int(len(api_stub.commands) == 1))

    api_stub.on_send['run'] = fail_once
    results = configured.chain('work', state=b'x', exception=policy, infrastructure_retries=1)
    assert results[0].success
    assert len(api_stub.commands) == len(api_stub.channels) == 2


def test_lower_limit_at_reservation_rejects_upload_without_retry(configured, api_stub):
    """Model an organization policy change after the initial authenticated limit lookup."""
    api_stub.limit = 18
    api_stub.routes['POST', '/v1/isolates'] = lambda _: httpx.Response(413)
    with pytest.raises(StateError, match='limit'):
        configured.run('work', state=b'x' * 18)
    assert len([r for r in api_stub.requests if r.url.path == '/v1/isolates']) == 1
    assert not api_stub.operations
    assert api_stub.channels[0].closed


@pytest.mark.parametrize(('entry', 'commands'), [('run', ('write',)), ('chain', ('first', 'write'))])
@pytest.mark.parametrize('stage', ['waiting', 'retry'])
def test_retry_token_failure_preserves_unknown_outcome(configured, api_stub, entry, commands, stage):
    """A broken cancellation callback must not hide an uncertain write.

    Fail while the reply waits unread, or lose it on send and fail the retry
    check. Keep the original cause and the acknowledged prefix in either case.
    """
    missing = IsolateLostError('lost after send')
    broken = ValueError('token failed')

    def cancelled():
        if len(api_stub.commands) == len(commands):
            raise broken
        return False

    def run(peer, row):
        if stage == 'retry' and row['command'] == 'write':
            raise missing
        peer.result(row)

    api_stub.on_send['run'] = run
    token = ConditionToken(cancelled, caching=False, suppress_exceptions=False)
    with pytest.raises(InfrastructureError) as caught:
        getattr(configured, entry)(*commands, state=b'x', token=token, infrastructure_retries=int(stage == 'retry'))
    error = caught.value
    if entry == 'chain':
        assert isinstance(error, IsolateChainInterruptedError)
        assert [r.id for r in error.results] == [api_stub.commands[0]['id']]
        if stage == 'waiting':
            error = error.__cause__
    elif stage == 'retry':
        assert error is missing
    assert isinstance(error, IsolateLostError)
    assert error.__cause__ is broken
    assert [row['command'] for row in api_stub.commands] == list(commands)
    assert [row['id'] for row in api_stub.operations if row['op'] == 'ack'] == [row['id'] for row in api_stub.commands[:-1]]
    assert api_stub.channels[0].closed


@pytest.mark.parametrize('entry', ['run', 'chain'])
def test_default_scope_calls_the_public_get_signature(configured, api_stub, entry):
    """A manager that measures allocations can override throng's get(state, token)
    without accepting plugin-specific timeout options the caller never supplied.
    """
    class MeasuredManager(MutacompManager):
        def get(self, state, token):
            self.allocation = super().get(state, token=token)
            return self.allocation

    manager = MeasuredManager(settings=configured.settings)
    getattr(manager, entry)('work', state=b'x')
    assert manager.allocation._computer_id == api_stub.computer_id
    assert [row['command'] for row in api_stub.commands] == ['work']


@pytest.mark.parametrize('reuse', [True, False])
@pytest.mark.parametrize('endpoint', ['auth/check', 'artifacts/limit'])
def test_invalid_preflight_during_pool_retry_is_infrastructure_failure(configured, api_stub, reuse, endpoint):
    """A broken replacement response must not hide the uncertain result in a pool.

    Inject invalid JSON after the first submission. Both pool modes expose
    the last error, which must retain protocol and infrastructure semantics.
    """
    def interrupt(*_args):
        api_stub.routes['GET', '/v1/' + endpoint] = lambda _: httpx.Response(200, content=b'{')
        raise IsolateLostError('previous reply lost')

    api_stub.on_send['run'] = interrupt
    with configured.pool(size=1, reuse=reuse, state=b'x', infrastructure_retries=1) as pool, pytest.raises(InfrastructureError) as caught:
        pool.run('work').wait()
    assert isinstance(caught.value, ProtocolError)
    assert len(api_stub.commands) == 1
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1


@pytest.mark.parametrize('skip', ['first', 'lost', 'first_after_two_losses', 'derived_after_two_losses'])
def test_replay_matches_step_even_with_transient_cancellation(skip, configured, api_stub, monkeypatch):
    """Only resending a lost step clears its uncertainty, even after two losses.

    Arm a real non-caching token on the previous ACK to skip one step of the
    final attempt. A DefaultToken subclass can also skip a step, so it
    must keep the middle loss when the final attempt only resends 'lost'.
    Match the retained setup to that exact attempt, independently of step indices.
    Track replay outputs to ensure the earlier error cannot pin a discarded replay.
    """
    configured.prepare = ['prep']
    twice = skip.endswith('_after_two_losses')
    attempts = 3 if twice else 2
    cancel = False
    missing_first = IsolateLostError('first reply missing')

    def pulse():
        nonlocal cancel
        current, cancel = cancel, False
        return current

    def acknowledge(*_args):
        nonlocal cancel
        previous = 'first' if skip == 'lost' else 'prep'
        cancel = len(api_stub.channels) == attempts and api_stub.commands[-1]['command'] == previous

    def execute(peer, row):
        if len(api_stub.channels) == 1 and row['command'] == 'lost':
            raise IsolateLostError('reply missing')
        if twice and len(api_stub.channels) == 2 and row['command'] == 'first':
            raise missing_first
        peer.result(row)

    class SkippingToken(DefaultToken):
        def keep_on(self):
            return not pulse()

    api_stub.on_send.update(run=execute, ack=acknowledge)
    token = SkippingToken() if skip == 'derived_after_two_losses' else ConditionToken(pulse, caching=False, suppress_exceptions=False)
    if skip == 'lost':
        outputs = []
        remember = MutacompIsolate._remember

        def observe(isolate, result, **kwargs):
            if len(api_stub.channels) == attempts and getattr(result, 'id', None) and not isolate._setting_up:
                outputs.append(weakref.ref(result))
            remember(isolate, result, **kwargs)

        monkeypatch.setattr(MutacompIsolate, '_remember', observe)
        with pytest.raises(IsolateChainInterruptedError) as caught:
            configured.chain('first', 'lost', 'third', state=b'x', token=token, infrastructure_retries=1)
        assert [r.id for r in caught.value.results] == [row['id'] for row in api_stub.commands[:2]]
        gc.collect()
        assert len(outputs) == 2
        assert all(ref() is None for ref in outputs)
        replay = ['first', 'third']
    elif twice:
        with pytest.raises(IsolateLostError) as unresolved:
            configured.chain('first', 'lost', state=b'x', token=token, infrastructure_retries=2)
        assert isinstance(unresolved.value, IsolateChainInterruptedError)
        assert unresolved.value.__cause__ is missing_first
        assert [r.id for r in unresolved.value.results] == [api_stub.commands[3]['id']]
        replay = ['first', 'prep', 'lost']
    else:
        results = configured.chain('first', 'lost', state=b'x', token=token, infrastructure_retries=1)
        assert [result.success for result in results] == [False, True]
        replay = ['lost']
    assert [row['command'] for row in api_stub.commands] == ['prep', 'first', 'lost', 'prep', *replay]


@pytest.mark.parametrize('status', [503, 200])
def test_failed_limit_check_prevents_implicit_snapshot(status, configured, api_stub, monkeypatch):
    """A failed lookup before packing must use the same retry contract as get().

    Treat an invalid success body as a protocol failure. Neither a transfer
    nor a possibly expensive local archive may start in either case.
    """
    api_stub.routes['GET', '/v1/artifacts/limit'] = lambda _: httpx.Response(status, json={})
    monkeypatch.setattr(configured, 'read', lambda: pytest.fail('packed without a limit'))
    with pytest.raises(InfrastructureError) as caught:
        configured.run('work', infrastructure_retries=0)
    assert isinstance(caught.value, ProtocolError if status == 200 else ServerUnavailableError)
    assert not api_stub.channels


def test_callback_failure_before_a_new_operation_has_no_prefix(configured, api_stub):
    """An independent manual run cannot turn a previous receipt into a chain prefix."""
    external = InfrastructureError('external')

    def fail():
        raise external

    with configured.scope(state=b'x') as isolate:
        isolate.run('earlier')
        with pytest.raises(InfrastructureError) as caught:
            isolate.run('never', token=ConditionToken(fail, suppress_exceptions=False))
    assert caught.value is external
    assert [row['command'] for row in api_stub.commands] == ['earlier']
